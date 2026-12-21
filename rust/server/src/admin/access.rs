use super::*;
pub async fn permissions(tx: &Tx<'_>, role: &str) -> Result<V> {
    let (r, w, a) = match role {
        "admin" => (true, true, true),
        "read-write" => (true, true, false),
        "read-only" => (true, false, false),
        "integration-provisioner" => (false, false, false),
        _ => {
            let p: V = tx
                .query_opt(
                    "select permissions from roles where name=$1 and enabled",
                    &[&role],
                )
                .await?
                .ok_or_else(|| {
                    err(403, "role_disabled").msg("API key role is disabled or missing")
                })?
                .get(0);
            (
                p["read"].as_bool().unwrap_or(true),
                p["write"] == true,
                p["admin"] == true,
            )
        }
    };
    Ok(json!({"read":r,"write":w,"admin":a}))
}
fn groups(s: &str) -> Vec<&str> {
    s.split([',', '|', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}
pub async fn authenticate(
    g: &App,
    tx: &Tx<'_>,
    h: &HeaderMap,
    m: &str,
    path: &[&str],
) -> Result<V> {
    let user = header(
        h,
        &env("TRUSTED_PROXY_AUTH_USERNAME_HEADER", "x-authentik-username"),
    );
    let proxy = flag("TRUSTED_PROXY_AUTH_ENABLED") && !user.is_empty();
    let (actor, role) = if proxy {
        if !equal(header(h, "x-pushgate-proxy-secret"), &g.proxy) {
            return Err(err(403, "untrusted_proxy").msg("trusted proxy secret rejected"));
        }
        let required = env("TRUSTED_PROXY_AUTH_ADMIN_GROUPS", "duohome-admins");
        let offered = groups(header(
            h,
            &env("TRUSTED_PROXY_AUTH_GROUPS_HEADER", "x-authentik-groups"),
        ));
        if !groups(&required).is_empty() && !groups(&required).iter().any(|x| offered.contains(x)) {
            return Err(err(403, "proxy_group_required")
                .msg("Authentik user is missing a required PushGate admin group"));
        }
        if !matches!(m, "GET" | "HEAD") && header(h, "x-pushgate-csrf") != "1" {
            return Err(err(403, "csrf_header_required").msg("X-PushGate-CSRF: 1 required"));
        }
        (
            format!("authentik:{user}"),
            env("TRUSTED_PROXY_AUTH_ROLE", "admin"),
        )
    } else {
        let bearer = header(h, "authorization")
            .strip_prefix("Bearer ")
            .ok_or_else(|| err(401, "missing_token").msg("Bearer token required"))?
            .trim();
        if !bearer.is_empty() && equal(bearer, &env("BOOTSTRAP_TOKEN", "")) {
            ("bootstrap".into(), "admin".into())
        } else {
            let key = tx
                .query_opt(API_KEY, &[&hash(bearer)])
                .await?
                .ok_or_else(|| err(403, "invalid_token").msg("API key rejected"))?;
            let id: &str = key.get(0);
            let role: &str = key.get(2);
            if let Some(row) = tx
                .query_opt(
                    "select to_jsonb(s)-'api_key_id' from provisioner_scopes s where api_key_id=$1",
                    &[&id],
                )
                .await?
            {
                if !matches!(
                    (m, path),
                    ("GET", ["whoami"] | ["integrations"] | ["integrations", _])
                        | ("POST", ["integrations"])
                        | ("PATCH", ["integrations", _])
                ) {
                    return Err(err(403, "insufficient_scope"));
                }
                let actor = format!("api-key:{id}");
                audit(
                    tx,
                    &actor,
                    "api_key.use",
                    "api_key",
                    Some(id),
                    json!({"role":role}),
                )
                .await?;
                return Ok(
                    json!({"actor":actor,"role":"integration-provisioner","permissions":permissions(tx,"integration-provisioner").await?,"key_id":id,"scope":row.get::<_,V>(0),"capabilities":{"integration_metadata":"allowlisted-systems","integration_create":"canonical-linux-pam-online-only","integration_disable":"owned-only","approval":false,"offline_factors":false,"trusted_session_reuse":false}}),
                );
            }
            if role == "integration-provisioner" {
                return Err(err(403, "provisioner_scope_missing"));
            }
            (
                format!("api-key:{}", key.get::<_, &str>(1)),
                role.to_string(),
            )
        }
    };
    let perms = permissions(tx, &role).await?;
    if matches!(m, "GET" | "HEAD") {
        if perms["read"] != true {
            return Err(err(403, "insufficient_scope").msg("read scope required"));
        }
    } else if path.first() == Some(&"rbac") {
        if perms["admin"] != true {
            return Err(err(403, "admin_required"));
        }
    } else if perms["write"] != true {
        return Err(err(403, "insufficient_scope").msg("write scope required"));
    }
    let kind = if proxy { "proxy_auth" } else { "api_key" };
    audit(
        tx,
        &actor,
        &format!("{kind}.use"),
        kind,
        None,
        json!({"role":role}),
    )
    .await?;
    Ok(json!({"actor":actor,"role":role,"permissions":perms}))
}
fn canonical(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
}
pub fn visible(auth: &V, r: &V) -> bool {
    let scope = &auth["scope"];
    scope.is_null()
        || (!r["system_name"].is_null()
            && if scope["systems"] == json!(["*"]) {
                canonical(text(r, "system_name"))
            } else {
                scope["systems"]
                    .as_array()
                    .is_some_and(|a| a.contains(&r["system_name"]))
            })
}
pub async fn issue(tx: &Tx<'_>, actor: &str, p: &V) -> Result<V> {
    if p.as_object().unwrap().len() != 4 {
        return Err(bad());
    }
    let name = required(p, "name")?;
    let user = required(p, "principal_username")?;
    let approver = required(p, "approver_username")?;
    let systems: Vec<String> = serde_json::from_value(p["systems"].clone()).map_err(|_| bad())?;
    if !(1..=512).contains(&systems.len())
        || (systems != ["*"]
            && (systems.iter().any(|s| !canonical(s))
                || systems
                    .iter()
                    .collect::<std::collections::HashSet<_>>()
                    .len()
                    != systems.len()))
    {
        return Err(err(422, "invalid_system_allowlist"));
    }
    for u in [user, approver] {
        if tx
            .query_opt("select id from users where username=$1", &[&u])
            .await?
            .is_none()
        {
            return Err(err(422, "unknown_binding_user"));
        }
    }
    let secret = token();
    let mut k = public(
        tx.query_one(ISSUE_KEY, &[&name, &hash(&secret)])
            .await?
            .get(0),
    );
    let id = text(&k, "id").to_owned();
    k["scope"] = tx
        .query_one(ISSUE_SCOPE, &[&id, &user, &approver, &p["systems"]])
        .await?
        .get(0);
    k["token"] = json!(secret);
    audit(
        tx,
        actor,
        "provisioner.issue",
        "api_key",
        Some(&id),
        p.clone(),
    )
    .await?;
    Ok(k)
}

const API_KEY: &str = "
    update api_keys set last_used_at=clock_timestamp() where token_hash=$1 and enabled returning
    id, name, role";

const ISSUE_KEY: &str = "
    insert into api_keys as k(id, name, token_hash, role, enabled, created_at)
    values(gen_random_uuid()::text, $1, $2, 'integration-provisioner', true, clock_timestamp())
    returning to_json(k)";

const ISSUE_SCOPE: &str = "
    insert into provisioner_scopes as s(api_key_id, principal_username, approver_username,
    systems) values($1, $2, $3, $4) returning to_json(s)";
