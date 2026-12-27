use super::*;
use std::sync::LazyLock;

pub(super) fn safe(value: &V, limit: usize) -> Option<String> {
    static SENSITIVE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(?i)bearer\s|https?://|token[=:]|secret[=:]|password[=:]").unwrap()
    });
    let s = value.as_str()?;
    (auth::text_fits(s, limit) && !SENSITIVE.is_match(s)).then(|| s.replace(['\n', '\r'], " "))
}

pub(super) fn context(p: &V) -> V {
    let mut out = json!({});
    for name in ["client_kind", "harness", "agent", "model", "session"] {
        if let Some(s) = safe(&p[name], 128) {
            out[name] = json!(s);
        }
    }
    out
}

pub(super) fn client_kind(p: &V, integration: &V) -> &'static str {
    match text(p, "client_kind")
        .to_lowercase()
        .replace('_', "-")
        .as_str()
    {
        "pam" | "linux-pam" => return "PAM",
        "forcecommand" | "force-command" => return "ForceCommand",
        "broker" => return "broker",
        "windows" | "windows-signin" | "windows sign-in" => return "Windows sign-in",
        "authentik" => return "Authentik",
        _ => {}
    }
    let kind = text(integration, "system_type").to_lowercase();
    let service = text(p, "pam_service").to_lowercase();
    if kind.contains("broker")
        || text(integration, "name").to_lowercase().contains("broker")
        || service.starts_with("ssh as ")
    {
        "broker"
    } else if kind.contains("windows")
        || service.contains("winlogon")
        || matches!(service.as_str(), "rdp" | "logon" | "unlock")
    {
        "Windows sign-in"
    } else if kind.contains("forcecommand") || service.contains("forcecommand") {
        "ForceCommand"
    } else if kind.contains("authentik") {
        "Authentik"
    } else if kind == "linux-pam" || matches!(service.as_str(), "ssh" | "sshd" | "sudo" | "login") {
        "PAM"
    } else {
        "unknown"
    }
}

pub fn set_context(detail: &mut V, p: &V, integration: &V, name: Option<&str>) {
    let source = p["source_ip"].as_str();
    let mut metadata = context(p);
    metadata["client_kind"] = json!(client_kind(p, integration));
    detail["audit_context"] = metadata;
    detail["audit_source_name"] = json!(name.or(source));
    let suffix = env("SOURCE_NAME_SUFFIX", "");
    detail["audit_reverse_dns"] = json!(
        name.filter(|_| !suffix.is_empty()
            && source != name
            && source.is_some_and(|s| s.parse::<IpAddr>().is_ok()))
            .map(|n| format!("{n}.{suffix}"))
    );
}

pub(super) fn now() -> DateTime<Utc> {
    // PostgreSQL and datetime.isoformat() both preserve microseconds.
    DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).unwrap()
}

pub(crate) fn iso(at: DateTime<Utc>) -> String {
    let precision = if at.timestamp_subsec_micros() == 0 {
        chrono::SecondsFormat::Secs
    } else {
        chrono::SecondsFormat::Micros
    };
    at.to_rfc3339_opts(precision, false)
}

fn timestamp(value: &V) -> Result<V> {
    if value.is_null() {
        return Ok(V::Null);
    }
    Ok(json!(iso(date(value)?)))
}

pub(super) fn snapshot(cfg: &History, r: &V, kind: &str, at: DateTime<Utc>) -> Result<V> {
    let detail = &r["detail"];
    let created = date(&r["created_at"])?;
    let reason = if r["factor"] == "push" {
        &r["status"]
    } else {
        &r["factor"]
    };
    Ok(json!({
        "schema":1, "event":kind, "event_at":iso(at),
        "request_id":r["id"], "created_at":iso(created),
        "expires_at":timestamp(&r["expires_at"])?,
        "decided_at":timestamp(&r["decided_at"])?,
        "consumed_at":timestamp(&r["consumed_at"])?,
        "system":r["system"], "target_user":r["username"],
        "pam_service":r["pam_service"], "source_ip":r["source_ip"],
        "source_name":detail["audit_source_name"],
        "reverse_dns":detail["audit_reverse_dns"],
        "context":context(&detail["audit_context"]),
        "device_id":r["approved_by_device_id"],
        "decision":r["status"], "reason":reason,
        "elapsed_ms":(at-created).num_milliseconds().max(0),
        "edge_node":cfg.node, "server_version":cfg.version,
    }))
}
