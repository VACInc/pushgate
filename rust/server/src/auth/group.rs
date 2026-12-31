//! One decision, independently consumed by each configured SSH integration.
//! The original destination bindings are frozen and checked again on use.
use super::*;
use deferred::{hex, pair, refuse};

pub(super) fn active(r: &V) -> bool {
    r["detail"]["ssh"]["members"].is_object()
}

fn policy_hosts(name: &str, seconds: &V) -> Result<Vec<String>> {
    let ssh_policy = deferred::SshPolicy::load()?;
    let policy = &ssh_policy.groups[name];
    let hosts: Vec<String> =
        serde_json::from_value(policy["hosts"].clone()).map_err(|_| refuse())?;
    let max = policy["max_hours"]
        .as_u64()
        .filter(|n| (1..=12).contains(n))
        .ok_or_else(refuse)?;
    let ttl = seconds.as_u64().ok_or_else(refuse)?;
    let valid = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    };
    if !valid(name)
        || hosts.is_empty()
        || hosts.len() > 16
        || hosts.iter().any(|s| {
            !valid(s)
                || !ssh_policy.targets.contains_key(s)
                || ssh_policy.broker_consent_hosts.contains(s)
                || ssh_policy.akc_targets.contains_key(s)
        })
        || ttl == 0
        || ttl % 3600 != 0
        || ttl > max * 3600
    {
        return Err(refuse());
    }
    Ok(hosts)
}

pub(super) async fn file(tx: &Tx<'_>, i: &V, p: &V) -> Result<(V, Vec<V>)> {
    let group = required(p, "system")?;
    let reason = text(p, "reason");
    let hosts = policy_hosts(group, &p["session_ttl_seconds"])?;
    let members = p["members"].as_object().ok_or_else(refuse)?;
    let hours = p["session_ttl_seconds"].as_u64().ok_or_else(refuse)? / 3600;
    let line = format!(
        "SSH group {group} · {hours}h · {} · {reason}",
        hosts.join(", ")
    );
    // Keep the full text visible even on previous phone builds. Refuse
    // ambiguous whitespace and directional overrides instead of rewriting it.
    if members.len()!=hosts.len() || p.as_object().map(|o|o.len()) != Some(9)
        || reason.trim()!=reason || !reason.chars().any(char::is_alphabetic)
        || reason.contains("  ") || reason.chars().any(|c| c.is_control() || (c.is_whitespace() && c!=' ')
            || matches!(c,'\u{061c}'|'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}'))
        || line.encode_utf16().count()>160 {
        return Err(refuse());
    }
    let mut seen = std::collections::HashSet::new();
    let mut bindings = json!({});
    let mut targets = vec![];
    for host in &hosts {
        let digest = required(&p["members"], host)?;
        if !hex(digest) || !seen.insert(digest) {
            return Err(refuse());
        }
        let mut member = p.clone();
        member["system"] = json!(host);
        // SSHLEASE2's helper advertises its fixed maximum. The signed
        // absolute deadline, checked below, controls the actual lease.
        member["session_ttl_seconds"] = json!(43200);
        let (_, target) = pair(tx, i, &member, false).await?;
        bindings[host] = json!({"target":target["id"],"proof_digest":digest});
        targets.push(target);
    }
    Ok((
        json!({"generation":p["generation"],"members":bindings,"hosts":hosts,
               "reason":reason,"text":line,"spent":[]}),
        targets,
    ))
}

pub(super) fn current(r: &V) -> Result<()> {
    let hosts = policy_hosts(text(r, "system"), &r["detail"]["session_ttl_seconds"])?;
    if json!(hosts) != r["detail"]["ssh"]["hosts"] {
        return Err(refuse());
    }
    Ok(())
}

pub(super) async fn revoke(g: &App, i: &V, p: &V) -> Result<V> {
    let id = required(p, "id")?;
    let mut db = g.pool.get().await?;
    let mut tx = g.journal(&mut db).await?;
    let (r, _) = locked(&tx, id).await?;
    if !active(&r) || i["id"] != r["integration_id"] {
        return Err(refuse());
    }
    if matches!(text(&r, "status"), "approved" | "pending") && r["consumed_at"].is_null() {
        // Closing a used grant must retain the signed approval in history.
        if r["status"] == "approved" {
            tx.execute(
                "update auth_requests set consumed_at=clock_timestamp() where id=$1",
                &[&id],
            )
            .await?;
            tx.record(id, Event::Consumed).await?;
        } else {
            tx.execute(REVOKE, &[&"denied", &"group_revoked", &id])
                .await?;
            tx.record(id, Event::Transition).await?;
        }
        audit(
            &tx,
            &format!("integration:{}", text(i, "client_id")),
            "ssh.group_revoke",
            "auth_request",
            Some(id),
            json!({}),
        )
        .await?;
    }
    tx.commit().await?;
    push::notify(g, id, 0);
    Ok(json!({"id":id,"revoked":true}))
}
