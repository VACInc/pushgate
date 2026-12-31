use super::*;
use std::collections::HashSet;
use url::Url;
type Origin = (String, u16);
fn origin(s: &str) -> Option<Origin> {
    let authority = s.strip_prefix("https://")?.split(['/', '?', '#']).next()?;
    if authority.is_empty()
        || authority.contains(['@', '%'])
        || s.contains('\\')
        || s.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let u = Url::parse(s).ok()?;
    Some((
        u.host_str()?.to_owned(),
        u.port_or_known_default().filter(|p| *p > 0)?,
    ))
}
fn entry(s: &str) -> Option<Origin> {
    let s = s.trim();
    if s.contains(['/', '?', '#']) {
        return None;
    }
    origin(&format!("https://{s}"))
}
fn allowed(token: &str, list: &str) -> bool {
    if !token.starts_with("https://") {
        return true;
    }
    let Some(o) = origin(token) else { return false };
    list.split(',').all(|s| s.trim().is_empty())
        || list.split(',').filter_map(entry).any(|e| e == o)
}
pub fn validate(token: &str) -> Result<()> {
    if !allowed(token, &env("UNIFIEDPUSH_ALLOWED_HOSTS", "")) {
        return Err(err(422, "push_endpoint_not_allowed")
            .msg("UnifiedPush endpoint host is not in PUSHGATE_UNIFIEDPUSH_ALLOWED_HOSTS"));
    }
    Ok(())
}
pub fn event(g: &App, r: &V, bio: bool) -> V {
    if r["status"] != "pending" {
        return json!({"type":"auth_decided","data":{"id":r["id"],"status":r["status"],"decided_at":r["decided_at"]}});
    }
    let mut d = r.clone();
    let detail = &r["detail"];
    if let Some(obj) = d["detail"].as_object_mut() {
        obj.remove("ssh");
    }
    d["source_ip"] = detail.get("source_name").unwrap_or(&r["source_ip"]).clone();
    d["push_text"] = json!(g.display.line(r, text(&d, "source_ip")));
    if let Some(ttl) = hints::duration(&detail["session_ttl_seconds"]) {
        d["session_ttl_seconds"] = json!(ttl);
    }
    d["push_title"] = json!("PushGate");
    d["geolocation"] = detail["geolocation"].clone();
    d["approver_username"] = detail
        .get("approver_username")
        .unwrap_or(&r["username"])
        .clone();
    d["requested_at"] = detail.get("timestamp").unwrap_or(&r["created_at"]).clone();
    d["require_biometric"] = json!(bio || detail["require_biometric"] != false);
    json!({"type":"auth_request","data":d})
}
enum Delivery {
    Accepted,
    Unrouted,
    Failed(&'static str),
    /// The provider was unreachable, so the phone cannot have the message.
    Down(&'static str),
}
impl Delivery {
    fn error(&self) -> Option<&'static str> {
        match self {
            Self::Failed(code) | Self::Down(code) => Some(code),
            _ => None,
        }
    }
}

// Store only the release's bounded error category. reqwest errors can carry
// endpoint URLs, response bodies or credentials.
async fn post(req: reqwest::RequestBuilder, retry: bool) -> Delivery {
    for n in 0..=u8::from(retry) {
        let Some(r) = req.try_clone() else {
            return Delivery::Failed("RequestError");
        };
        match r.send().await {
            Ok(res) if res.status().is_success() => return Delivery::Accepted,
            Ok(res) if !res.status().is_server_error() || !retry || n > 0 => {
                return if matches!(res.status().as_u16(), 502 | 503) {
                    Delivery::Down("HTTPStatusError")
                } else {
                    Delivery::Failed("HTTPStatusError")
                };
            }
            Err(e) if !retry || n > 0 => {
                if e.is_connect() {
                    return Delivery::Down(if e.is_timeout() {
                        "ConnectTimeout"
                    } else {
                        "ConnectError"
                    });
                }
                return Delivery::Failed(if e.is_timeout() {
                    "ReadTimeout"
                } else if e.is_builder() {
                    "InvalidURL"
                } else {
                    "RequestError"
                });
            }
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    Delivery::Failed("RequestError")
}

fn event_wire(device: &str, e: &V) -> V {
    json!({"type":e["type"],"device_id":device,"data":e["data"]})
}

// Everything but a login request is a small event that keeps its own type.
async fn provider(g: &App, d: &V, mut e: V) -> Delivery {
    let token = text(d, "push_token");
    let id = text(d, "id");
    let lifecycle = e["type"] != "auth_request";
    let mut wire = json!({"type":e["type"],"device_id":id,"payload":e.to_string()});
    if token.starts_with("https://") {
        if validate(token).is_err() {
            return Delivery::Unrouted;
        }
        let mut req = g.http.post(token);
        let auth = env("UNIFIEDPUSH_AUTH", "");
        if !auth.is_empty() && entry(&env("UNIFIEDPUSH_AUTH_HOST", "")) == origin(token) {
            req = req.header("Authorization", auth)
        }
        if lifecycle {
            wire = event_wire(id, &e)
        } else if wire.to_string().len() > 4000 {
            e["data"].as_object_mut().unwrap().retain(|k, _| {
                matches!(
                    k.as_str(),
                    "id" | "username"
                        | "approver_username"
                        | "system"
                        | "pam_service"
                        | "source_ip"
                        | "push_title"
                        | "push_text"
                        | "status"
                        | "created_at"
                        | "expires_at"
                        | "requested_at"
                        | "session_ttl_seconds"
                        | "require_biometric"
                        | "device_id"
                )
            });
            wire["payload"] = json!(e.to_string())
        }
        if wire.to_string().len() > 4000 {
            return Delivery::Failed("ValueError");
        }
        return post(req.json(&wire), lifecycle).await;
    }
    let project = env("FCM_PROJECT_ID", "");
    let access = env("FCM_ACCESS_TOKEN", "");
    if !token.is_empty() && !project.is_empty() && !access.is_empty() {
        let endpoint = env(
            "FCM_ENDPOINT",
            "https://fcm.googleapis.com/v1/projects/{project_id}/messages:send",
        )
        .replace("{project_id}", &project);
        return post(
            g.http.post(endpoint).bearer_auth(access).json(
                &json!({"message":{"token":token,"data":wire,"android":{"priority":"high"}}}),
            ),
            lifecycle,
        )
        .await;
    }
    Delivery::Unrouted
}

async fn wakeup(g: &App, message: String) -> Option<Delivery> {
    let topic = env("NTFY_URL", "");
    if topic.is_empty() {
        return None;
    }
    let mut req = g
        .http
        .post(topic)
        .header("Priority", env("NTFY_PRIORITY", "high"))
        .header("Tags", "key,pushgate");
    let auth = env("NTFY_AUTH", "");
    if !auth.is_empty() {
        req = req.header("Authorization", auth)
    }
    Some(post(req.body(message), false).await)
}

/// What one request already reached. A resend skips it, so a real failure is
/// retried without a second notification where the first one arrived.
#[derive(Default)]
struct Reached {
    devices: HashSet<String>,
    topic: bool,
}

async fn send(g: &App, d: &V, e: V, reached: &mut Reached) -> Delivery {
    let message = text(&e["data"], "push_text").to_owned();
    let result = provider(g, d, e).await;
    if matches!(result, Delivery::Accepted) {
        reached.devices.insert(text(d, "id").to_owned());
    }
    if !reached.topic {
        match wakeup(g, message).await {
            None => return result,
            Some(Delivery::Accepted) => reached.topic = true,
            Some(failed) if matches!(result, Delivery::Unrouted) => return failed,
            Some(_) => {}
        }
    }
    if matches!(result, Delivery::Unrouted) {
        reached.devices.insert(text(d, "id").to_owned());
        return Delivery::Accepted;
    }
    result
}

/// Tell every target once, and the shared ntfy topic once. Failures are logged.
pub async fn alert(g: &App, targets: &[V], event: &V) {
    let mut results = vec![];
    for d in targets {
        results.push(provider(g, d, event.clone()).await);
    }
    results.extend(wakeup(g, text(&event["data"], "push_text").to_owned()).await);
    for result in results {
        if let Some(code) = result.error() {
            transport::syslog(
                "registration_notify_error",
                json!({"device_id":event["data"]["id"],"error":code}),
            );
        }
    }
}
async fn deliver(g: App, id: String, retries: u64) -> Result<()> {
    let mut reached = Reached::default();
    for n in 0.. {
        let db = g.pool.get().await?;
        let r: V = db
            .query_one("select to_json(r) from auth_requests r where id=$1", &[&id])
            .await?
            .get(0);
        let pending = r["status"] == "pending";
        let ttl = date(&r["expires_at"])? - Utc::now();
        if (!pending && n > 0) || (pending && ttl.num_milliseconds() <= 0) {
            break;
        }
        let phone_only = r["detail"]["ssh"]["kind"] == "broker_consent";
        let devices = if phone_only {
            db.query(
                "select to_json(d) from devices d where user_id=$1 and kind='phone' and not revoked and public_key is not null",
                &[&auth::approver(&r)],
            )
            .await?
        } else {
            db.query(
                "select to_json(d) from devices d where user_id=$1 and not revoked and public_key is not null",
                &[&auth::approver(&r)],
            )
            .await?
        };
        drop(db);
        let events = devices
            .into_iter()
            .map(|row| {
                let d: V = row.get(0);
                let e = event(&g, &r, d["require_biometric"] == true);
                (d, e)
            })
            .collect::<Vec<_>>();
        if n == 0 {
            events::mirror(&g, &r, &events, ttl.num_seconds()).await;
        }
        let (mut waiting, mut down) = (false, false);
        for (d, e) in events {
            if !pending {
                if let Some(code) = provider(&g, &d, e).await.error() {
                    eprintln!("push delivery failed: {code}");
                }
                continue;
            }
            if reached.devices.contains(text(&d, "id")) {
                continue;
            }
            let channel = if text(&d, "push_token").starts_with("https://") {
                "unifiedpush"
            } else if !env("NTFY_URL", "").is_empty() {
                "ntfy"
            } else if !env("FCM_ACCESS_TOKEN", "").is_empty() {
                "fcm"
            } else {
                "none"
            };
            let delivery = |status, reason| Event::Push {
                device: text(&d, "id"),
                channel,
                attempt: n + 1,
                status,
                reason,
            };
            g.delivery(&id, delivery("attempted", None)).await?;
            let sent = send(&g, &d, e, &mut reached).await;
            down |= matches!(sent, Delivery::Down(_));
            let result = match sent {
                Delivery::Accepted => delivery("accepted", None),
                Delivery::Unrouted => delivery("not_sent", Some("no_push_route")),
                Delivery::Failed(code) | Delivery::Down(code) => {
                    transport::syslog(
                        "push_error",
                        json!({"auth_request_id":id,"device_id":d["id"],"attempt":n+1,"attempts":retries+1,"error":code}),
                    );
                    delivery("failed", Some(code))
                }
            };
            g.delivery(&id, result).await?;
            waiting |= !reached.devices.contains(text(&d, "id"));
        }
        // While the provider is unreachable, keep trying until the request is
        // decided or expires. A count of zero still means no resend at all.
        if !waiting || retries == 0 || (n >= retries && !down) {
            break;
        }
        let delay = if n < retries {
            (ttl.num_seconds() as f64 / (retries + 1 - n) as f64).clamp(0.2, 2.)
        } else {
            2f64.powi((n - retries + 1).min(5) as i32).min(30.)
        };
        tokio::time::sleep(Duration::from_secs_f64(delay)).await;
    }
    Ok(())
}
pub fn notify(g: &App, id: &str, retries: u64) {
    let work = deliver(g.clone(), id.to_string(), retries);
    tokio::spawn(async move {
        if work.await.is_err() {
            eprintln!("delivery lookup failed")
        }
    });
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unifiedpush_events_keep_their_type() {
        for kind in ["auth_decided", "device_registered"] {
            let wire = event_wire("phone", &json!({"type":kind,"data":{"id":"x"}}));
            assert_eq!(
                wire,
                json!({"type":kind,"device_id":"phone","data":{"id":"x"}})
            );
        }
    }
    #[test]
    fn malformed_origins() {
        for s in [
            "@a", "a:0", "a:65536", "a:x", "user@a", "a\\b", "[bad", "a%20", "a\n", "a:1:2",
        ] {
            assert!(!allowed(&format!("https://{s}/x"), ""));
        }
        for bad in ["https://a", "@a", "a:0", "a:bad", "a/p", "[", "a?z", "a#z"] {
            assert!(!allowed("https://a/p", bad))
        }
        assert!(allowed("https://A/p", "bad/,a:443"));
        assert!(!allowed("https://a:444/p", "a"));
        assert!(allowed("fcm", "bad/"));
        for port in 0..=65536 {
            assert_eq!(allowed(&format!("https://a:{port}/p"), "a"), port == 443)
        }
    }
}
