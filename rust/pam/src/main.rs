#![forbid(unsafe_code)]
mod audit;
mod cache;
use audit::Audit;
mod config;
use anyhow::{Result, ensure};
use cache::Cache;
use chrono::Utc;
use config::{Config, var};
use pushgate_core::{RESPONSE_SIGNATURE, equal, nonce, sign, sign_response};
use reqwest::{Method, blocking::Client};
use serde_json::{Value as V, json};
use std::{
    io::{IsTerminal, Read},
    time::{Duration, Instant},
};

const REDEEM: &str = "/api/v1/auth/ssh/redeem";
const PREFLIGHT: &str = "/api/v1/auth/preflight";
const START: &str = "/api/v1/auth/requests";
struct Session<'a> {
    cfg: &'a Config,
    client: Client,
    deadline: Instant,
}
impl Session<'_> {
    fn send(&self, method: Method, path: &str, body: Vec<u8>) -> Result<Option<V>> {
        let ts = Utc::now().timestamp().to_string();
        let n = nonce();
        let sig = sign(&self.cfg.secret, method.as_str(), path, &ts, &n, &body);
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "deadline");
        let req = self
            .client
            .request(method, format!("{}{path}", self.cfg.server))
            .header("X-PushGate-Client-Id", &self.cfg.client)
            .header("X-PushGate-Timestamp", ts)
            .header("X-PushGate-Nonce", &n)
            .header("X-PushGate-Signature", sig)
            .header("Content-Type", "application/json")
            .body(body)
            .timeout(remaining.min(Duration::from_secs(5)))
            .build()?;
        let r = match self.client.execute(req) {
            Err(e) if path != PREFLIGHT && (e.is_connect() || e.is_timeout()) => return Ok(None),
            r => r?,
        };
        // Preflight reports HTTP failures directly. Login can only use
        // outage policy for server errors or transport unavailability.
        if matches!(r.status().as_u16(), 502..=504)
            || (path == PREFLIGHT && !r.status().is_success())
        {
            return Ok(None);
        }
        ensure!(r.status().is_success(), "authoritative error");
        let status = r.status().as_u16();
        let mut tags = r.headers().get_all(RESPONSE_SIGNATURE).iter();
        let presented = tags.next().cloned();
        ensure!(tags.next().is_none(), "duplicate response signature");
        let mut bytes = Vec::new();
        r.take(1_048_577).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 1_048_576, "response too large");
        if let Some(tag) = presented {
            let expected = sign_response(&self.cfg.secret, &n, status, &bytes);
            ensure!(
                equal(tag.to_str()?, &expected),
                "invalid response signature"
            );
        } else {
            ensure!(
                path != REDEEM && !self.cfg.require_signed_responses,
                "unsigned response"
            );
        }
        let v: V = serde_json::from_slice(&bytes)?;
        ensure!(
            v["data"].is_object() && Instant::now() < self.deadline,
            "bad response"
        );
        Ok(Some(v["data"].clone()))
    }
    fn consume(&self, id: &str) -> Result<bool> {
        let Some(d) = self.send(Method::POST, &format!("{START}/{id}/consume"), vec![])? else {
            return Ok(false);
        };
        Ok(d["id"] == id
            && d["status"] == "approved"
            && d["allowed"] == true
            && d["consumed"] == true
            && cache::time(&d["consumed_at"]).is_ok()
            && Instant::now() < self.deadline)
    }
}
fn run() -> Result<i32> {
    let mut user = var("PAM_USER").unwrap_or_default();
    let mut service = var("PAM_SERVICE").unwrap_or_else(|| "ssh".into());
    let mut source = var("PAM_RHOST");
    let mut code = None;
    let mut redeem = false;
    let mut pre = false;
    let mut online_only = false;
    let mut protected = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if matches!(arg.as_str(), "-h" | "--help") {
            println!(
                "usage: pushgate-pam [-h] [--user USER] [--service SERVICE] [--source-ip SOURCE_IP] [--offline-code OFFLINE_CODE] [--preflight] [--online-only] [--fail-closed-user USER]\n\nPushGate PAM helper for pam_exec."
            );
            return Ok(0);
        }
        if arg == "--redeem-ssh" {
            redeem = true;
            continue;
        }
        if arg == "--online-only" {
            online_only = true;
            continue;
        }
        if arg == "--preflight" {
            pre = true;
            continue;
        }
        let (k, v) = if let Some((k, v)) = arg.split_once('=') {
            (k, v.to_owned())
        } else if let Some(v) = args.next() {
            (arg.as_str(), v)
        } else {
            return Ok(2);
        };
        match k {
            "--user" => user = v,
            "--fail-closed-user" if !v.trim().is_empty() => protected.push(v),
            "--service" => service = v,
            "--source-ip" => source = Some(v),
            "--offline-code" => code = Some(v),
            _ => return Ok(2),
        }
    }
    let mut audit = Audit {
        user: &user,
        service: &service,
        rhost: source.as_deref().unwrap_or(""),
        started: Instant::now(),
        mode: "online",
        reason: "started",
        pam: var("PAM_TYPE").is_some() || var("PUSHGATE_PAM_LAUNCHER").as_deref() == Some("1"),
    };
    if !pre {
        audit.log("auth_start", None);
    }
    online_only |= protected
        .iter()
        .any(|u| u.trim().to_lowercase() == user.trim().to_lowercase());
    let result = execute(
        &mut audit,
        source.as_deref(),
        pre,
        online_only,
        code,
        redeem,
    );
    let outcome = match result {
        Ok(0) => "allow",
        Ok(1) => "deny",
        _ => "error",
    };
    if audit.mode != "online" {
        audit.log("cache_fallback", Some(outcome));
        if audit.mode == "offline" {
            audit.log("offline_code", Some(outcome));
        }
    }
    audit.log(
        if pre { "preflight" } else { "auth_decision" },
        Some(outcome),
    );
    result
}

fn execute(
    audit: &mut Audit<'_>,
    source: Option<&str>,
    pre: bool,
    online_only: bool,
    mut code: Option<String>,
    redeem: bool,
) -> Result<i32> {
    let user = audit.user;
    let service = audit.service;
    if user.is_empty() {
        audit.reason = "missing_user";
        return Ok(1);
    }
    audit.reason = "invalid_config";
    let cfg = config::load(user)?;
    let online_only = online_only || cfg.fail_closed;
    audit.reason = "client_init";
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let mut payload = json!({"username":user,"approver_username":cfg.approver,"system":cfg.system});
    if redeem {
        audit.reason = "ssh_redemption_failed";
        ensure!(
            !pre && service == "sshd" && online_only && code.is_none(),
            "invalid login"
        );
        let parent = rustix::process::getppid();
        let mut buf = Vec::new();
        std::io::stdin().take(513).read_to_end(&mut buf)?;
        ensure!(buf.len() <= 512, "frame too large");
        let frame: V = serde_json::from_slice(&buf)?;
        payload["source_ip"] = json!(source);
        payload["pam_service"] = json!(service);
        payload["session_ttl_seconds"] = json!(43200);
        for k in ["id", "generation", "proof", "expires"] {
            payload[k] = frame[k].clone();
        }
        let s = Session {
            cfg: &cfg,
            client,
            deadline: Instant::now() + Duration::from_secs(5),
        };
        let Some(v) = s.send(Method::POST, REDEEM, serde_json::to_vec(&payload)?)? else {
            return Ok(1);
        };
        ensure!(
            v["id"] == frame["id"]
                && v["generation"] == frame["generation"]
                && v["expires"] == frame["expires"]
                && v["allowed"] == true
                && v["consumed"] == true
                && v["status"] == "approved"
                && cache::time(&v["consumed_at"]).is_ok()
                && parent == rustix::process::getppid(),
            "invalid receipt"
        );
        audit.reason = "ssh_redeemed";
        println!("SSHLEASE2 redeemed");
        return Ok(0);
    }
    if pre {
        let s = Session {
            cfg: &cfg,
            client,
            deadline: Instant::now() + Duration::from_secs(5),
        };
        let failure = match s.send(Method::POST, PREFLIGHT, serde_json::to_vec(&payload)?) {
            Ok(Some(v)) => {
                audit.reason = "preflight_ok";
                println!("{v}");
                return Ok(0);
            }
            Ok(None) => "HTTPStatusError",
            Err(e) if e.is::<serde_json::Error>() => "JSONDecodeError",
            Err(e) => match e.downcast_ref::<reqwest::Error>() {
                Some(err) if err.is_timeout() => "ReadTimeout",
                Some(err) if err.is_connect() => "ConnectError",
                Some(_) => "RequestError",
                None => "KeyError",
            },
        };
        audit.reason = failure;
        return Ok(2);
    }
    let caller = rustix::process::getppid();
    audit.reason = "cache_read";
    let cache = Cache::new(&cfg, user)?;
    if online_only {
        code = None;
    } else if !cfg.pam && code.is_none() {
        code = var("PUSHGATE_OFFLINE_CODE").or_else(|| var("DUOHOME_OFFLINE_CODE"))
    }
    let mut input = String::new();
    if !online_only && code.is_none() && !std::io::stdin().is_terminal() {
        std::io::stdin().take(4096).read_to_string(&mut input)?;
        if cache.check(Some(input.trim()), false)? {
            code = Some(input.trim().to_string())
        }
    } else {
        cache.check(None, false)?;
    }
    let deadline = Instant::now() + Duration::from_secs(cfg.timeout.min(50));
    let s = Session {
        cfg: &cfg,
        client,
        deadline,
    };
    payload["offline_code"] = json!(code);
    payload["pam_service"] = json!(service);
    payload["source_ip"] = json!(source);
    payload["client_timeout_seconds"] = json!(
        deadline
            .saturating_duration_since(Instant::now())
            .as_secs_f64()
    );
    audit.reason = "start_failed";
    let mut reply = s.send(Method::POST, START, serde_json::to_vec(&payload)?)?;
    let mut expected = None;
    loop {
        audit.reason = "deadline";
        ensure!(Instant::now() < deadline, "deadline");
        let Some(mut d) = reply else {
            if online_only {
                audit.reason = "online_required";
                return Ok(1);
            }
            audit.mode = "cache";
            audit.reason = "cache_error";
            let decision = cache.decision(code.as_deref(), true)?;
            if decision == cache::Decision::Code
                || (decision == cache::Decision::Deny && code.is_some())
            {
                audit.mode = "offline";
            }
            if Instant::now() >= deadline {
                audit.reason = "deadline";
                return Ok(1);
            }
            audit.reason = match decision {
                cache::Decision::Code => "code_accepted",
                cache::Decision::Open => "cached_open",
                cache::Decision::Deny => "cache_denied",
            };
            return Ok(i32::from(decision == cache::Decision::Deny));
        };
        audit.reason = "invalid_response";
        let id = d["id"].as_str().unwrap_or("").to_string();
        ensure!(
            !id.is_empty()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                && expected.as_ref().is_none_or(|x| x == &id),
            "bad id"
        );
        let approved = d["status"] == "approved" && d["allowed"] == true;
        ensure!(
            matches!(
                d["status"].as_str(),
                Some("pending" | "denied" | "timeout" | "approved")
            ),
            "bad status"
        );
        audit.reason = "cache_write";
        if let Err(error) = cache.accept(d["cache"].take(), code.as_deref().filter(|_| approved)) {
            // A failed disk write cannot undo a live approval. If a code was
            // supplied, losing the local spend record must deny this attempt.
            if code.is_some() || !error.is::<std::io::Error>() {
                return Err(error);
            }
        }
        audit.reason = "deadline";
        ensure!(Instant::now() < deadline, "deadline");
        if approved {
            audit.reason = "caller_exited";
            ensure!(rustix::process::getppid() == caller, "caller exited");
            audit.reason = "consume_failed";
            let allowed = s.consume(&id)?;
            if allowed {
                audit.reason = "approved";
            }
            return Ok(i32::from(!allowed));
        }
        if d["status"] != "pending" {
            audit.reason = if d["status"] == "timeout" {
                "timeout"
            } else {
                "denied"
            };
            return Ok(1);
        }
        std::thread::sleep(
            Duration::from_millis(500).min(deadline.saturating_duration_since(Instant::now())),
        );
        audit.reason = "caller_exited";
        ensure!(rustix::process::getppid() == caller, "caller exited");
        audit.reason = "poll_failed";
        reply = s.send(Method::GET, &format!("{START}/{id}"), vec![])?;
        expected = Some(id);
    }
}
fn main() {
    std::process::exit(run().unwrap_or(1))
}
