#![forbid(unsafe_code)]
mod cache;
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
            ensure!(!self.cfg.require_signed_responses, "unsigned response");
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
    let mut pre = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if matches!(arg.as_str(), "-h" | "--help") {
            println!(
                "usage: pushgate-pam [-h] [--user USER] [--service SERVICE] [--source-ip SOURCE_IP] [--offline-code OFFLINE_CODE] [--preflight]\n\nPushGate PAM helper for pam_exec."
            );
            return Ok(0);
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
            "--service" => service = v,
            "--source-ip" => source = Some(v),
            "--offline-code" => code = Some(v),
            _ => return Ok(2),
        }
    }
    if user.is_empty() {
        eprintln!("missing PAM user");
        return Ok(1);
    }
    let cfg = config::load(&user)?;
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let mut payload = json!({"username":user,"approver_username":cfg.approver,"system":cfg.system});
    if pre {
        let s = Session {
            cfg: &cfg,
            client,
            deadline: Instant::now() + Duration::from_secs(5),
        };
        let failure = match s.send(Method::POST, PREFLIGHT, serde_json::to_vec(&payload)?) {
            Ok(Some(v)) => {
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
        eprintln!("PushGate preflight failed: {failure}");
        return Ok(2);
    }
    let caller = rustix::process::getppid();
    let cache = Cache::new(&cfg, &user)?;
    if cfg.fail_closed {
        code = None;
    } else if !cfg.pam && code.is_none() {
        code = var("PUSHGATE_OFFLINE_CODE").or_else(|| var("DUOHOME_OFFLINE_CODE"))
    }
    let mut input = String::new();
    if !cfg.fail_closed && code.is_none() && !std::io::stdin().is_terminal() {
        std::io::stdin().take(4096).read_to_string(&mut input)?;
        if cache.check(Some(input.trim()), false)? {
            code = Some(input.trim().to_string())
        }
    } else {
        cache.check(None, false)?;
    }
    let deadline = Instant::now() + Duration::from_secs(cfg.timeout);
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
    let mut reply = s.send(Method::POST, START, serde_json::to_vec(&payload)?)?;
    let mut expected = None;
    loop {
        ensure!(Instant::now() < deadline, "deadline");
        let Some(mut d) = reply else {
            if cfg.fail_closed {
                return Ok(1);
            }
            return Ok(i32::from(
                !(cache.check(code.as_deref(), true)? && Instant::now() < deadline),
            ));
        };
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
        if let Err(error) = cache.accept(d["cache"].take(), code.as_deref().filter(|_| approved)) {
            // A failed disk write cannot undo a live approval. If a code was
            // supplied, losing the local spend record must deny this attempt.
            if code.is_some() || !error.is::<std::io::Error>() {
                return Err(error);
            }
        }
        ensure!(Instant::now() < deadline, "deadline");
        if approved {
            ensure!(rustix::process::getppid() == caller, "caller exited");
            return Ok(i32::from(!s.consume(&id)?));
        }
        if d["status"] != "pending" {
            return Ok(1);
        }
        std::thread::sleep(
            Duration::from_millis(500).min(deadline.saturating_duration_since(Instant::now())),
        );
        ensure!(rustix::process::getppid() == caller, "caller exited");
        reply = s.send(Method::GET, &format!("{START}/{id}"), vec![])?;
        expected = Some(id);
    }
}
fn main() {
    std::process::exit(run().unwrap_or(1))
}
