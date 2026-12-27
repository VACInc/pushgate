//! Bind a broker request to one independently authenticated SSH destination.
use super::*;

pub(super) fn refuse() -> Error {
    err(403, "invalid_ssh_approval")
}

pub(super) fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

// Use the integrations selected by deployment policy and lock their current
// bindings for each transaction, including redemption, to prevent changes mid-request.
pub(super) async fn pair(tx: &Tx<'_>, caller: &V, p: &V, redeem: bool) -> Result<(V, V)> {
    let cfg: V = serde_json::from_str(&env("SSH_APPROVALS", "{}")).map_err(|_| refuse())?;
    let host = required(p, "system")?;
    let broker = required(&cfg, "broker")?;
    let target = required(&cfg["targets"], host)?;
    if broker == target
        || caller["client_id"] != if redeem { target } else { broker }
        || p["source_ip"] != required(&cfg, "source")?
        || p["pam_service"] != "sshd"
        || p["session_ttl_seconds"] != 43200
        || !p["generation"]
            .as_u64()
            .is_some_and(|n| (1..(1_u64 << 52)).contains(&n))
    {
        return Err(refuse());
    }
    let rows=tx.query("select to_json(i) from integrations i where enabled and client_id in ($1,$2) order by id for share", &[&broker,&target]).await?;
    let find = |id: &str| {
        rows.iter()
            .map(|row| row.get::<_, V>(0))
            .find(|i| i["client_id"] == id)
            .ok_or_else(refuse)
    };
    let (b, t) = (find(broker)?, find(target)?);
    let current = if redeem { &t } else { &b };
    if current["id"] != caller["id"]
        || !equal(text(current, "secret"), text(caller, "secret"))
        || t["system_name"] != host
        || b["system_name"].is_string()
        || b["principal_username"] != required(p, "username")?
        || b["approver_username"] != required(p, "approver_username")?
        || bindings(p, &b)? != bindings(p, &t)?
    {
        return Err(refuse());
    }
    Ok((b, t))
}

pub(super) async fn file(tx: &Tx<'_>, i: &V, p: &V) -> Result<(V, Vec<V>)> {
    if p.get("members").is_some() {
        return group::file(tx, i, p).await;
    }
    let (_, target) = pair(tx, i, p, false).await?;
    if !hex(text(p, "proof_digest")) || p.as_object().map(|o| o.len()) != Some(8) {
        return Err(refuse());
    }
    let binding = json!({"target":target["id"],"generation":p["generation"],"proof_digest":p["proof_digest"]});
    Ok((binding, vec![target]))
}

pub(super) async fn validate(tx: &Tx<'_>, i: &V, p: &V, r: &V) -> Result<()> {
    let (broker, target) = pair(tx, i, p, true).await?;
    let ssh = &r["detail"]["ssh"];
    let grouped = group::active(r);
    let binding = if grouped {
        group::current(r)?;
        &ssh["members"][required(p, "system")?]
    } else {
        ssh
    };
    if !hex(text(p, "proof"))
        || !equal(&hash(text(p, "proof")), text(binding, "proof_digest"))
        || broker["id"] != r["integration_id"]
        || target["id"] != binding["target"]
        || p["generation"] != ssh["generation"]
        || p["username"] != r["username"]
        || (!grouped && p["system"] != r["system"])
        || p["source_ip"] != r["source_ip"]
        || p["pam_service"] != r["pam_service"]
        || p["approver_username"] != r["detail"]["approver_username"]
        || (!grouped && p["session_ttl_seconds"] != r["detail"]["session_ttl_seconds"])
        || r["factor"] != "push"
        || r["status"] != "approved"
        || !r["approved_by_device_id"].is_string()
        || p["expires"]
            != date(&r["decided_at"])?.timestamp()
                + r["detail"]["session_ttl_seconds"]
                    .as_i64()
                    .ok_or_else(refuse)?
    {
        return Err(refuse());
    }
    Ok(())
}

pub(super) fn public(r: &V) -> Result<V> {
    let mut v = json!({"id":r["id"],"status":r["status"],"deadline":date(&r["expires_at"])?.timestamp(),
        "generation":r["detail"]["ssh"]["generation"],"consumed":!r["consumed_at"].is_null()});
    if r["status"] == "approved" {
        v["approved_at"] = json!(date(&r["decided_at"])?.timestamp())
    }
    if group::active(r) {
        for k in ["spent", "hosts", "text"] {
            v[k] = r["detail"]["ssh"][k].clone();
        }
    }
    Ok(v)
}
