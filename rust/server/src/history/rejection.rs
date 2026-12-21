use super::*;
use snapshot::{client_kind, context, safe};
use std::time::Instant;

#[derive(Clone)]
pub struct Rejection {
    pub code: String,
    pub meta: V,
}

impl Rejection {
    pub fn start(p: &V, i: &V) -> V {
        json!({
            "context":context(p), "client_kind":client_kind(p,i),
            "system":i["system_name"].as_str().map(str::to_owned).or_else(||safe(&p["system"],128)),
            "target_user":i["principal_username"].as_str().map(str::to_owned).or_else(||safe(&p["username"],128)),
            "source_ip":safe(&p["source_ip"],64),
        })
    }
}

pub struct Attempt {
    path: String,
    peer: IpAddr,
    at: DateTime<Utc>,
    clock: Instant,
}
impl Attempt {
    pub fn begin(path: &str, peer: IpAddr) -> Option<Self> {
        (path.starts_with("/api/v1/auth/") || path == "/api/v1/authentik/verify").then(|| Self {
            path: path.into(),
            peer,
            at: now(),
            clock: Instant::now(),
        })
    }
}

pub async fn reject(g: &Gateway, attempt: Attempt, error: Rejection) -> Result<String> {
    let cfg = &g.history;
    let mut db = g.pool.get().await?;
    let mut tx = g.journal(&mut db).await?;
    let mut meta = error.meta;
    let mut reason = error.code;
    let mut existing = None;
    if let Some((id, action)) = attempt
        .path
        .strip_prefix("/api/v1/auth/requests/")
        .and_then(|s| s.split_once('/'))
        && matches!(action, "decision" | "consume" | "received")
        && id.len() == 36
        && let Some(row) = tx
            .query_opt(
                "select username,system,source_ip,detail->'audit_context'->>'client_kind',
             coalesce(approver_user_id,user_id) from auth_requests where id=$1",
                &[&id],
            )
            .await?
    {
        existing = Some(id.to_owned());
        if action == "decision"
            && let Some(did) = meta
                .as_object_mut()
                .and_then(|m| m.remove("decision_device"))
        {
            meta["target_user"] = json!(row.get::<_, &str>(0));
            meta["system"] = json!(row.get::<_, &str>(1));
            meta["source_ip"] = json!(row.get::<_, Option<&str>>(2));
            meta["client_kind"] = json!(row.get::<_, Option<&str>>(3).unwrap_or("unknown"));
            let device = tx
                .query_opt(
                    "select id,name,kind,revoked,user_id from devices where id=$1",
                    &[&did.as_str()],
                )
                .await?;
            if let Some(d) = &device {
                meta["device_id"] = json!(d.get::<_, &str>(0));
                meta["device_name"] = json!(d.get::<_, &str>(1));
                meta["device_kind"] = json!(d.get::<_, &str>(2));
            }
            if reason == "device_rejected" {
                reason = match device {
                    None => "unknown_device",
                    Some(d) if d.get::<_, bool>(3) => "revoked_device",
                    Some(d) if d.get::<_, &str>(4) != row.get::<_, &str>(4) => {
                        "wrong_approver_device"
                    }
                    _ => "device_rejected",
                }
                .into();
            }
        }
    }
    // Never include a caller-supplied device identifier unless resolved above.
    meta.as_object_mut().unwrap().remove("decision_device");
    let known = existing.is_some();
    let id = match existing {
        Some(id) => id,
        None => tx
            .query_one("select gen_random_uuid()::text", &[])
            .await?
            .get(0),
    };
    let at = now();
    if !reason.starts_with(|c: char| c.is_ascii_lowercase())
        || reason.len() > 64
        || !reason
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
    {
        reason = "request_rejected".into();
    }
    meta["request_id"] = json!(id);
    meta["event"] = json!("rejected");
    meta["event_at"] = json!(iso(at));
    meta["reason"] = json!(reason);
    meta["created_at"] = json!(iso(attempt.at));
    meta["elapsed_ms"] = json!(attempt.clock.elapsed().as_millis());
    meta["existing_request"] = json!(known);
    meta["peer_ip"] = json!(attempt.peer);
    if meta["client_kind"].is_null() {
        meta["client_kind"] = json!("unknown");
    }
    meta["edge_node"] = json!(cfg.node);
    meta["server_version"] = json!(cfg.version);
    let eid = tx
        .append_event(cfg, &id, "rejected", at, meta.clone())
        .await?;
    if !known {
        meta["decision"] = json!("denied");
        tx.execute(INSERT_OUTCOME, &[&id, &"denied", &at, &meta])
            .await?;
    }
    tx.commit().await?;
    Ok(eid)
}
