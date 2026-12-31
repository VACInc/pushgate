//! Bind a broker request to one independently authenticated SSH destination,
//! a key-fingerprint-bound AKC destination, or a broker-consent native host.
use super::*;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RedeemKind {
    Destination,
    BrokerConsent,
}

pub(super) enum ValidatedRedeem {
    Destination {
        expires: i64,
    },
    Akc {
        ephemeral_pubkey: String,
        key_fp: String,
        expires: i64,
    },
    BrokerConsent {
        login_user: String,
        system: String,
        expires: i64,
    },
}

pub(super) struct SshPolicy {
    pub(super) broker: String,
    pub(super) source: String,
    pub(super) targets: HashMap<String, String>,
    pub(super) akc_targets: HashMap<String, String>,
    pub(super) broker_consent_hosts: HashSet<String>,
    pub(super) groups: V,
}

enum HostClass<'a> {
    Destination,
    Akc(&'a str),
    BrokerConsent,
}

pub(super) fn refuse() -> Error {
    err(403, "invalid_ssh_approval")
}

pub(super) fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn valid_login_user(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_key_fp(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("SHA256:") else {
        return false;
    };
    rest.len() == 43
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
}

fn validate_akc_key(key_fp: &str, pubkey: &str) -> bool {
    if !valid_key_fp(key_fp) || pubkey.chars().any(char::is_control) {
        return false;
    }
    let mut parts = pubkey.split(' ');
    let (Some("ssh-ed25519"), Some(b64), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if b64.is_empty() {
        return false;
    }
    let Ok(blob) = data_encoding::BASE64.decode(b64.as_bytes()) else {
        return false;
    };
    // OpenSSH wire format for ssh-ed25519:
    // uint32(11) || "ssh-ed25519" || uint32(32) || <32-byte pubkey> = 51 bytes
    if blob.len() != 51
        || blob[0..4] != 11u32.to_be_bytes()
        || &blob[4..15] != b"ssh-ed25519"
        || blob[15..19] != 32u32.to_be_bytes()
    {
        return false;
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, &blob);
    let computed = format!(
        "SHA256:{}",
        data_encoding::BASE64_NOPAD.encode(digest.as_ref())
    );
    equal(&computed, key_fp)
}

fn parse_target_map(
    v: &V,
    broker: &str,
    required_present: bool,
) -> Result<HashMap<String, String>> {
    if v.is_null() {
        return if required_present {
            Err(refuse())
        } else {
            Ok(HashMap::new())
        };
    }
    let obj = v.as_object().ok_or_else(refuse)?;
    let mut out = HashMap::with_capacity(obj.len());
    for (host, cid_val) in obj {
        let cid = cid_val
            .as_str()
            .filter(|s| !s.is_empty() && *s != broker)
            .ok_or_else(refuse)?;
        if host.is_empty() {
            return Err(refuse());
        }
        out.insert(host.clone(), cid.to_owned());
    }
    Ok(out)
}

impl SshPolicy {
    pub(super) fn load() -> Result<Self> {
        let cfg: V = serde_json::from_str(&env("SSH_APPROVALS", "{}")).map_err(|_| refuse())?;
        let broker = cfg["broker"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(refuse)?
            .to_owned();
        let source = cfg["source"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(refuse)?
            .to_owned();
        let targets = parse_target_map(&cfg["targets"], &broker, false)?;
        let akc_targets = parse_target_map(&cfg["akc_targets"], &broker, false)?;
        let mut broker_consent_hosts = HashSet::new();
        if !cfg["broker_consent_hosts"].is_null() {
            let arr = cfg["broker_consent_hosts"].as_array().ok_or_else(refuse)?;
            for item in arr {
                let host = item.as_str().filter(|s| !s.is_empty()).ok_or_else(refuse)?;
                if !broker_consent_hosts.insert(host.to_owned()) {
                    return Err(refuse());
                }
            }
        }
        // Hard pairwise disjointness across targets, akc_targets, and broker_consent_hosts.
        for host in targets.keys() {
            if akc_targets.contains_key(host) || broker_consent_hosts.contains(host) {
                return Err(refuse());
            }
        }
        for host in akc_targets.keys() {
            if broker_consent_hosts.contains(host) {
                return Err(refuse());
            }
        }
        Ok(Self {
            broker,
            source,
            targets,
            akc_targets,
            broker_consent_hosts,
            groups: cfg["groups"].clone(),
        })
    }

    fn classify(&self, host: &str) -> Result<HostClass<'_>> {
        if self.targets.contains_key(host) {
            return Ok(HostClass::Destination);
        }
        if let Some(cid) = self.akc_targets.get(host) {
            return Ok(HostClass::Akc(cid));
        }
        if self.broker_consent_hosts.contains(host) {
            return Ok(HostClass::BrokerConsent);
        }
        Err(refuse())
    }
}

fn check_generation(p: &V) -> Result<()> {
    if !p["generation"]
        .as_u64()
        .is_some_and(|n| (1..(1_u64 << 52)).contains(&n))
    {
        return Err(refuse());
    }
    Ok(())
}

struct PairSpec<'a> {
    broker: &'a str,
    target: &'a str,
    host: &'a str,
    redeem: bool,
    check_approver_in_p: bool,
}

async fn load_pair(tx: &Tx<'_>, caller: &V, p: &V, spec: PairSpec<'_>) -> Result<(V, V)> {
    let PairSpec {
        broker,
        target,
        host,
        redeem,
        check_approver_in_p,
    } = spec;
    if broker == target || caller["client_id"] != if redeem { target } else { broker } {
        return Err(refuse());
    }
    let rows = tx
        .query(
            "select to_json(i) from integrations i where enabled and client_id in ($1,$2) order by id for share",
            &[&broker, &target],
        )
        .await?;
    let find = |id: &str| {
        rows.iter()
            .map(|row| row.get::<_, V>(0))
            .find(|i| i["client_id"] == id)
            .ok_or_else(refuse)
    };
    let (b, t) = (find(broker)?, find(target)?);
    let current = if redeem { &t } else { &b };
    let user = p["username"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(refuse)?;
    if current["id"] != caller["id"]
        || !equal(text(current, "secret"), text(caller, "secret"))
        || t["system_name"] != host
        || b["system_name"].is_string()
        || b["principal_username"] != user
        || t["principal_username"] != user
        || b["approver_username"] != t["approver_username"]
        || !b["approver_username"].is_string()
    {
        return Err(refuse());
    }
    if check_approver_in_p {
        let approver = p["approver_username"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(refuse)?;
        if b["approver_username"] != approver || bindings(p, &b)? != bindings(p, &t)? {
            return Err(refuse());
        }
    }
    Ok((b, t))
}

// Only deployment policy selects integrations. Re-read their current bindings
// and hold them through the transaction, including on the redemption path.
pub(super) async fn pair(tx: &Tx<'_>, caller: &V, p: &V, redeem: bool) -> Result<(V, V)> {
    let policy = SshPolicy::load()?;
    let host = p["system"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(refuse)?;
    let target = policy.targets.get(host).ok_or_else(refuse)?;
    if p["source_ip"] != policy.source
        || p["pam_service"] != "sshd"
        || p["session_ttl_seconds"] != 43200
    {
        return Err(refuse());
    }
    check_generation(p)?;
    load_pair(
        tx,
        caller,
        p,
        PairSpec {
            broker: &policy.broker,
            target,
            host,
            redeem,
            check_approver_in_p: true,
        },
    )
    .await
}

async fn load_broker(tx: &Tx<'_>, caller: &V, p: &V, policy: &SshPolicy) -> Result<V> {
    if caller["client_id"] != policy.broker || p["source_ip"] != policy.source {
        return Err(refuse());
    }
    let row = tx
        .query_opt(
            "select to_json(i) from integrations i where enabled and client_id=$1 for share",
            &[&policy.broker],
        )
        .await?
        .ok_or_else(refuse)?;
    let b: V = row.get(0);
    let user = p["username"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(refuse)?;
    let approver = p["approver_username"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(refuse)?;
    if b["id"] != caller["id"]
        || !equal(text(&b, "secret"), text(caller, "secret"))
        || b["system_name"].is_string()
        || b["principal_username"] != user
        || b["approver_username"] != approver
    {
        return Err(refuse());
    }
    bindings(p, &b)?;
    Ok(b)
}

pub(super) async fn file(tx: &Tx<'_>, i: &V, p: &V) -> Result<(V, Vec<V>)> {
    if p.get("members").is_some() {
        return group::file(tx, i, p).await;
    }
    let policy = SshPolicy::load()?;
    let host = p["system"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(refuse)?;
    match policy.classify(host)? {
        HostClass::Destination => {
            let (_, target) = pair(tx, i, p, false).await?;
            if !hex(text(p, "proof_digest")) || p.as_object().map(|o| o.len()) != Some(8) {
                return Err(refuse());
            }
            let binding = json!({
                "kind": "destination",
                "target": target["id"],
                "generation": p["generation"],
                "proof_digest": p["proof_digest"]
            });
            Ok((binding, vec![target]))
        }
        HostClass::Akc(target_cid) => {
            if p["source_ip"] != policy.source
                || p["pam_service"] != "sshd"
                || p["session_ttl_seconds"] != 43200
                || !hex(text(p, "proof_digest"))
                || p.as_object().map(|o| o.len()) != Some(10)
            {
                return Err(refuse());
            }
            check_generation(p)?;
            let key_fp = p["key_fp"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(refuse)?;
            let pubkey = p["ephemeral_pubkey"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(refuse)?;
            if !validate_akc_key(key_fp, pubkey) {
                return Err(refuse());
            }
            let (_, target) = load_pair(
                tx,
                i,
                p,
                PairSpec {
                    broker: &policy.broker,
                    target: target_cid,
                    host,
                    redeem: false,
                    check_approver_in_p: true,
                },
            )
            .await?;
            // Ephemeral keys are strictly single-request; reject any reused fingerprint.
            let dup = tx
                .query_opt(
                    "select 1 from auth_requests where detail->'ssh'->>'key_fp'=$1 limit 1",
                    &[&key_fp],
                )
                .await?;
            if dup.is_some() {
                return Err(refuse());
            }
            let binding = json!({
                "kind": "akc",
                "target": target["id"],
                "generation": p["generation"],
                "proof_digest": p["proof_digest"],
                "key_fp": key_fp,
                "ephemeral_pubkey": pubkey
            });
            Ok((binding, vec![target]))
        }
        HostClass::BrokerConsent => {
            if p["session_ttl_seconds"] != 43200
                || !hex(text(p, "proof_digest"))
                || p.as_object().map(|o| o.len()) != Some(9)
            {
                return Err(refuse());
            }
            check_generation(p)?;
            let login_user = p["login_user"]
                .as_str()
                .filter(|s| valid_login_user(s))
                .ok_or_else(refuse)?;
            let expected_service = format!("SSH as {login_user}");
            if p["pam_service"] != expected_service {
                return Err(refuse());
            }
            load_broker(tx, i, p, &policy).await?;
            let line = format!("SSH as {login_user}@{host}");
            let binding = json!({
                "kind": "broker_consent",
                "login_user": login_user,
                "generation": p["generation"],
                "proof_digest": p["proof_digest"],
                "text": line
            });
            Ok((binding, vec![]))
        }
    }
}

pub(super) async fn resolve_redeem_id(tx: &Tx<'_>, p: &V, mode: RedeemKind) -> Result<String> {
    if let Some(id) = p["id"].as_str().filter(|s| !s.is_empty()) {
        return Ok(id.to_owned());
    }
    if mode == RedeemKind::Destination
        && let Some(key_fp) = p["key_fp"].as_str().filter(|s| valid_key_fp(s))
        && let Some(host) = p["system"].as_str().filter(|s| !s.is_empty())
    {
        let policy = SshPolicy::load()?;
        if !policy.akc_targets.contains_key(host) {
            return Err(refuse());
        }
        let row = tx
            .query_opt(
                "select id from auth_requests
                 where system=$1 and detail->'ssh'->>'kind'='akc' and detail->'ssh'->>'key_fp'=$2
                 order by created_at desc limit 1",
                &[&host, &key_fp],
            )
            .await?
            .ok_or_else(refuse)?;
        return Ok(row.get(0));
    }
    Err(refuse())
}

pub(super) async fn validate(
    tx: &Tx<'_>,
    i: &V,
    p: &V,
    r: &V,
    mode: RedeemKind,
) -> Result<ValidatedRedeem> {
    let policy = SshPolicy::load()?;
    let ssh = &r["detail"]["ssh"];
    if !ssh.is_object() {
        return Err(refuse());
    }
    let kind = ssh["kind"].as_str().unwrap_or("destination");
    match (mode, kind) {
        (RedeemKind::Destination, "destination") => {
            if p.get("key_fp").is_some() || p.get("ephemeral_pubkey").is_some() {
                return Err(refuse());
            }
            let (broker, target) = pair(tx, i, p, true).await?;
            let grouped = group::active(r);
            let binding = if grouped {
                group::current(r)?;
                &ssh["members"][required(p, "system")?]
            } else {
                ssh
            };
            if r["status"] != "approved"
                || r["factor"] != "push"
                || !r["approved_by_device_id"].is_string()
            {
                return Err(refuse());
            }
            let ttl = r["detail"]["session_ttl_seconds"]
                .as_i64()
                .ok_or_else(refuse)?;
            let expires = date(&r["decided_at"])?.timestamp() + ttl;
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
                || p["expires"] != expires
            {
                return Err(refuse());
            }
            Ok(ValidatedRedeem::Destination {
                expires: if grouped {
                    date(&r["expires_at"])?.timestamp()
                } else {
                    expires
                },
            })
        }
        (RedeemKind::Destination, "akc") => {
            if group::active(r) {
                return Err(refuse());
            }
            let host = p["system"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(refuse)?;
            let target_cid = policy.akc_targets.get(host).ok_or_else(refuse)?;
            let key_fp = p["key_fp"]
                .as_str()
                .filter(|s| valid_key_fp(s))
                .ok_or_else(refuse)?;
            let obj_len = p.as_object().map(|o| o.len()).unwrap_or(0);
            let allowed_len = if p.get("id").is_some() { 5 } else { 4 };
            if obj_len != allowed_len || p["source_ip"] != policy.source {
                return Err(refuse());
            }
            if let Some(id) = p.get("id")
                && id != &r["id"]
            {
                return Err(refuse());
            }
            let (broker, target) = load_pair(
                tx,
                i,
                p,
                PairSpec {
                    broker: &policy.broker,
                    target: target_cid,
                    host,
                    redeem: true,
                    check_approver_in_p: false,
                },
            )
            .await?;
            let stored_fp = ssh["key_fp"].as_str().ok_or_else(refuse)?;
            let stored_pub = ssh["ephemeral_pubkey"].as_str().ok_or_else(refuse)?;
            if !equal(key_fp, stored_fp)
                || !validate_akc_key(stored_fp, stored_pub)
                || broker["id"] != r["integration_id"]
                || target["id"] != ssh["target"]
                || p["username"] != r["username"]
                || p["system"] != r["system"]
                || p["source_ip"] != r["source_ip"]
                || r["factor"] != "push"
                || r["status"] != "approved"
                || !r["approved_by_device_id"].is_string()
            {
                return Err(refuse());
            }
            let ttl = r["detail"]["session_ttl_seconds"]
                .as_i64()
                .ok_or_else(refuse)?;
            let expires = date(&r["decided_at"])?.timestamp() + ttl;
            Ok(ValidatedRedeem::Akc {
                ephemeral_pubkey: stored_pub.to_owned(),
                key_fp: stored_fp.to_owned(),
                expires,
            })
        }
        (RedeemKind::BrokerConsent, "broker_consent") => {
            if group::active(r) {
                return Err(refuse());
            }
            let host = p["system"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(refuse)?;
            if !policy.broker_consent_hosts.contains(host) {
                return Err(refuse());
            }
            if p.as_object().map(|o| o.len()) != Some(11) || p["session_ttl_seconds"] != 43200 {
                return Err(refuse());
            }
            check_generation(p)?;
            let login_user = p["login_user"]
                .as_str()
                .filter(|s| valid_login_user(s))
                .ok_or_else(refuse)?;
            let expected_service = format!("SSH as {login_user}");
            let broker = load_broker(tx, i, p, &policy).await?;
            if r["status"] != "approved"
                || r["factor"] != "push"
                || !r["approved_by_device_id"].is_string()
            {
                return Err(refuse());
            }
            let ttl = r["detail"]["session_ttl_seconds"]
                .as_i64()
                .ok_or_else(refuse)?;
            let expires = date(&r["decided_at"])?.timestamp() + ttl;
            if !hex(text(p, "proof"))
                || !equal(&hash(text(p, "proof")), text(ssh, "proof_digest"))
                || broker["id"] != r["integration_id"]
                || p["id"] != r["id"]
                || p["generation"] != ssh["generation"]
                || p["username"] != r["username"]
                || p["login_user"] != ssh["login_user"]
                || p["system"] != r["system"]
                || p["source_ip"] != r["source_ip"]
                || p["pam_service"] != expected_service
                || p["pam_service"] != r["pam_service"]
                || p["approver_username"] != r["detail"]["approver_username"]
                || p["session_ttl_seconds"] != r["detail"]["session_ttl_seconds"]
                || p["expires"] != expires
            {
                return Err(refuse());
            }
            Ok(ValidatedRedeem::BrokerConsent {
                login_user: login_user.to_owned(),
                system: host.to_owned(),
                expires,
            })
        }
        _ => Err(refuse()),
    }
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
