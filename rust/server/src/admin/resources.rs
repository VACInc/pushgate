use super::*;

// These literals are the only source of SQL identifiers, including PATCH columns.
struct Model {
    table: &'static str,
    kind: &'static str,
    sort: &'static str,
    mutable: &'static str,
    create: &'static str,
    defaults: V,
}
fn model(name: &str) -> Result<Model> {
    let (table, kind, sort, mutable, create, defaults) = match name {
        "users" => (
            "users",
            "user",
            "username",
            "display_name fail_mode locked",
            "username",
            json!({"locked":false}),
        ),
        "groups" => ("groups", "group", "name", "name description", "", json!({})),
        "devices" => (
            "devices",
            "device",
            "created_at",
            "name key_type public_key push_token revoked require_biometric",
            "user_id kind",
            json!({"key_type":"ed25519","kind":"phone","revoked":false,"require_biometric":false}),
        ),
        "integrations" => (
            "integrations",
            "integration",
            "name",
            "name principal_username approver_username system_name fail_mode enabled",
            "client_id system_type",
            json!({"system_type":"linux-pam","enabled":true}),
        ),
        "roles" => (
            "roles",
            "role",
            "name",
            "description permissions enabled",
            "name",
            json!({"built_in":false,"enabled":true,"permissions":{}}),
        ),
        "api-keys" => (
            "api_keys",
            "api_key",
            "created_at",
            "name role enabled",
            "",
            json!({"enabled":true,"role":"read-only"}),
        ),
        "policies" => (
            "policies",
            "policy",
            "name",
            "name description fail_mode auth_ttl_seconds push_retry_count require_biometric trusted_session_window_seconds enabled",
            "subject_type subject_id",
            json!({"enabled":true}),
        ),
        _ => return Err(missing()),
    };
    Ok(Model {
        table,
        kind,
        sort,
        mutable,
        create,
        defaults,
    })
}
impl Model {
    fn validate_patch(&self, p: &V) -> Result<()> {
        let required = match self.table {
            "users" => "locked",
            "groups" => "name",
            "devices" => "name revoked require_biometric",
            "integrations" | "policies" => "name enabled",
            "roles" => "permissions enabled",
            "api_keys" => "name role enabled",
            _ => "",
        };
        for field in required.split_whitespace() {
            if p.get(field).is_some_and(V::is_null) {
                return Err(bad().msg(&format!("{field} cannot be null")));
            }
        }
        if self.table == "devices" && p.get("key_type").is_some_and(V::is_null) {
            return Err(err(422, "bad_key_type").msg("key_type must be ed25519 or ecdsa_p256"));
        }
        Ok(())
    }
}

fn duplicate_client() -> Error {
    err(409, "duplicate_client_id").msg("an integration with this client_id already exists")
}

fn user_in_use() -> Error {
    err(409, "user_in_use").msg("user has devices or authentication history; lock the user instead")
}

async fn clear_memberships(tx: &Tx<'_>, table: &str, id: &str) -> Result<()> {
    match table {
        "groups" => {
            tx.execute("delete from user_groups where group_id=$1", &[&id])
                .await?;
        }
        "users" => {
            let referenced:bool=tx.query_one(
                "select exists(select from devices where user_id=$1) or exists(select from auth_requests
                 where user_id=$1 or approver_user_id=$1)",&[&id]).await?.get(0);
            if referenced {
                return Err(user_in_use());
            }
            tx.execute("delete from user_groups where user_id=$1", &[&id])
                .await?;
            tx.execute("delete from backup_codes where user_id=$1", &[&id])
                .await?;
        }
        _ => {}
    }
    Ok(())
}

pub fn fields(p: &V, keys: &str) -> Result<V> {
    let mut v = json!({});
    for k in keys.split_whitespace() {
        let Some(x) = p.get(k) else { continue };
        let valid = match k {
            "enabled" | "locked" | "revoked" => x.is_boolean(),
            "require_biometric" => x.is_boolean() || x.is_null(),
            "auth_ttl_seconds" => x.is_null() || x.as_u64().is_some_and(|n| (5..=600).contains(&n)),
            "push_retry_count" => x.is_null() || x.as_u64().is_some_and(|n| n <= 10),
            "trusted_session_window_seconds" => {
                x.is_null() || x.as_u64().is_some_and(|n| n <= 2592000)
            }
            "permissions" => x.as_object().is_some_and(|o| o.values().all(V::is_boolean)),
            "fail_mode" | "global_fail_mode" => x.is_null() || x == "open" || x == "closed",
            "kind" => x == "wear" || x == "phone",
            "key_type" => x == "ed25519" || x == "ecdsa_p256",
            "subject_type" => x == "user" || x == "global" || x == "integration",
            "principal_username" | "approver_username" | "system_name" => {
                x.is_null()
                    || x.as_str()
                        .is_some_and(|s| (1..=128).contains(&s.chars().count()))
            }
            "system_type" => x
                .as_str()
                .is_some_and(|s| (1..=64).contains(&s.chars().count())),
            "name" | "username" | "role" | "user_id" => x.is_string(),
            _ => x.is_null() || x.is_string(),
        };
        if !valid {
            return Err(bad());
        }
        v[k] = x.clone();
    }
    Ok(v)
}
fn qr(v: &mut V, secret: &str) {
    v["enrollment_qr_payload"]=json!(json!({"device_id":v["id"],"enrollment_token":secret,"enroll_api":"/api/v1/devices/{id}/enroll","decision_api":"/api/v1/auth/requests/{id}/decision"}).to_string());
}
fn expiry() -> DateTime<Utc> {
    Utc::now() + chrono::Duration::seconds(num("ENROLLMENT_TOKEN_TTL_SECONDS", 600, 1, 86400))
}
pub async fn rotate(tx: &Tx<'_>, actor: &str, id: &str) -> Result<V> {
    let secret = token();
    let mut v = public(
        tx.query_opt(ROTATE, &[&hash(&secret), &expiry(), &id])
            .await?
            .ok_or_else(missing)?
            .get(0),
    );
    qr(&mut v, &secret);
    audit(
        tx,
        actor,
        "device.rotate_key",
        "device",
        Some(id),
        json!({}),
    )
    .await?;
    Ok(v)
}
async fn reserve(tx: &Tx<'_>, auth: &V, p: &V, r: &V, old: &V) -> Result<()> {
    let scope = &auth["scope"];
    let create = old.is_null();
    let system = text(r, "system_name");
    if !scope.is_null() {
        let bound = access::visible(auth, r)
            && r["principal_username"] == scope["principal_username"]
            && r["approver_username"] == scope["approver_username"]
            && r["system_type"] == "linux-pam"
            && r["fail_mode"] == "closed";
        if create{
 if !bound||p["enabled"]!=true||p["name"]!=format!("SSH {system}")||p.as_object().unwrap().keys().any(|k|!matches!(k.as_str(),"name"|"system_name"|"principal_username"|"approver_username"|"system_type"|"fail_mode"|"enabled")){return Err(err(403,"binding_outside_scope"))}
 }else if !bound||*p!=json!({"enabled":false})||tx.query_opt("select 1 from provisioned_integrations where integration_id=$1 and api_key_id=$2",&[&text(old,"id"),&text(auth,"key_id")]).await?.is_none(){return Err(err(403,"owned_disable_only"))}
    }
    if old["online_only"] == true
        && p.as_object()
            .unwrap()
            .keys()
            .any(|k| !matches!(k.as_str(), "name" | "enabled"))
    {
        return Err(err(403, "immutable_provisioned_binding"));
    }
    if !system.is_empty() && (create || p.get("system_name").is_some()) {
        tx.query_one("select pg_advisory_xact_lock(739102847112)", &[])
            .await?;
        if tx
            .query_opt(
                "select 1 from provisioned_integrations where system_name=$1",
                &[&system],
            )
            .await?
            .is_some()
            || (!scope.is_null()
                && tx
                    .query_opt(
                        "select 1 from integrations where system_name=$1 limit 1",
                        &[&system],
                    )
                    .await?
                    .is_some())
        {
            return Err(err(409, "system_already_bound"));
        }
    }
    Ok(())
}
async fn list(
    tx: &Tx<'_>,
    auth: &V,
    model: &Model,
    id: Option<&str>,
    q: &Params,
    lock: bool,
) -> Result<V> {
    let Model { table, sort, .. } = model;
    let projection = if *table == "integrations" {
        "to_jsonb(t)||jsonb_build_object('online_only',exists(select from provisioned_integrations where integration_id=t.id))"
    } else {
        "to_jsonb(t)"
    };
    let mut sql = format!("select {projection} from {table} t");
    if let Some(id) = id {
        sql.push_str(" where id=$1");
        if lock {
            sql.push_str(" for update")
        }
        return Ok(tx
            .query_opt(&sql, &[&id])
            .await?
            .map(|r| r.get(0))
            .unwrap_or(V::Null));
    }
    let mut filter = json!({});
    for k in match *table {
        "devices" => &["user_id"][..],
        "policies" => &["subject_type", "subject_id"][..],
        _ => &[],
    } {
        if let Some(s) = q.get(*k) {
            filter[*k] = json!(s)
        }
    }
    sql.push_str(&format!(" where to_jsonb(t) @> $1 order by {sort}"));
    Ok(V::Array(
        tx.query(&sql, &[&filter])
            .await?
            .iter()
            .map(|row| public(row.get(0)))
            .filter(|v| access::visible(auth, v))
            .collect(),
    ))
}
async fn subject(tx: &Tx<'_>, r: &V) -> Result<V> {
    let kind = text(r, "subject_type");
    let id = text(r, "subject_id");
    if kind == "global" && id.is_empty() {
        return Ok(json!("global"));
    }
    if id.is_empty() || !matches!(kind, "user" | "integration") {
        return Err(err(422, "bad_policy_subject"));
    }
    if tx
        .query_opt(
            if kind == "user" {
                "select id from users where id=$1"
            } else {
                "select id from integrations where id=$1"
            },
            &[&id],
        )
        .await?
        .is_none()
    {
        return Err(err(404, &format!("{kind}_not_found")));
    }
    Ok(json!(id))
}
pub async fn crud(tx: &Tx<'_>, auth: &V, m: &str, path: &[&str], p: &V, q: &Params) -> Result<V> {
    let (name, id) = match path {
        ["rbac", name @ ("roles" | "api-keys")] => (*name, None),
        ["rbac", name @ ("roles" | "api-keys"), id] => (*name, Some(*id)),
        [name] if !matches!(*name, "roles" | "api-keys") => (*name, None),
        [name, id] if !matches!(*name, "roles" | "api-keys") => (*name, Some(*id)),
        _ => return Err(missing()),
    };
    let model = model(name)?;
    if m == "PATCH" {
        model.validate_patch(p)?;
    }
    let Model { kind, table, .. } = model;
    let actor = text(auth, "actor");
    if m == "GET" {
        let v = list(tx, auth, &model, id, q, false).await?;
        if v.is_null() {
            return Err(missing());
        }
        if id.is_some() && !access::visible(auth, &v) {
            return Err(err(403, "binding_outside_scope"));
        }
        return Ok(public(v));
    }
    if !matches!((m, id), ("POST", None) | ("PATCH" | "DELETE", Some(_))) {
        return Err(err(405, "method_not_allowed"));
    }
    let create = m == "POST";
    let old = if create {
        V::Null
    } else {
        list(tx, auth, &model, id, q, true).await?
    };
    if !create && old.is_null() {
        return if m == "DELETE" {
            Ok(V::Null)
        } else {
            Err(missing())
        };
    }
    if old["built_in"] == true {
        return Err(err(409, "built_in_role").msg("built-in roles are immutable"));
    }
    if m == "DELETE" {
        let id = id.unwrap();
        let (op, sql) = match table {
            "devices" => (
                "revoke",
                "update devices set revoked=true where id=$1".to_string(),
            ),
            "integrations" | "roles" | "api_keys" => (
                "disable",
                format!("update {table} set enabled=false where id=$1"),
            ),
            _ => ("delete", format!("delete from {table} where id=$1")),
        };
        clear_memberships(tx, table, id).await?;
        tx.execute(&sql, &[&id]).await.map_err(|e| {
            if table == "users"
                && e.code() == Some(&tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION)
            {
                user_in_use()
            } else {
                e.into()
            }
        })?;
        audit(
            tx,
            actor,
            &format!("{kind}.{op}"),
            kind,
            Some(id),
            json!({}),
        )
        .await?;
        return Ok(V::Null);
    }
    let mut r = if create { model.defaults } else { old.clone() };
    let mut columns = model.mutable.to_owned();
    if create {
        columns.push(' ');
        columns.push_str(model.create)
    }
    let changes = fields(p, &columns)?;
    for (k, v) in changes.as_object().unwrap() {
        r[k] = v.clone()
    }
    if create {
        required(&r, if table == "users" { "username" } else { "name" })?;
        r["id"] = json!(
            tx.query_one("select gen_random_uuid()::text", &[])
                .await?
                .get::<_, String>(0)
        );
        if table != "groups" {
            r["created_at"] = json!(Utc::now().to_rfc3339())
        }
    }
    let id = text(&r, "id").to_owned();
    let mut detail = if create { json!({}) } else { public(changes) };
    if table == "roles" && (create || p.get("permissions").is_some()) {
        let perms = &r["permissions"];
        r["permissions"] = json!({"read":perms["read"].as_bool().unwrap_or(true),
            "write":perms["write"]==true,"admin":perms["admin"]==true});
    }
    let mut new_secret = None;
    match table {
        "policies" if create => {
            r["subject_key"] = subject(tx, &r).await?;
            detail = json!({"subject_type":r["subject_type"],"subject_id":r["subject_id"]})
        }
        "users" if create => detail = json!({"username":r["username"]}),
        "roles" if create => {
            if matches!(
                text(&r, "name"),
                "admin" | "read-only" | "read-write" | "integration-provisioner"
            ) {
                return Err(err(409, "built_in_role"));
            }
            detail = json!({"name":r["name"]})
        }
        "api_keys" => {
            if create || p.get("role").is_some() {
                access::permissions(tx, required(&r, "role")?)
                    .await
                    .map_err(|_| {
                        err(422, "unknown_role").msg("API key role must be an enabled RBAC role")
                    })?;
            }
            if create {
                let secret = token();
                r["token_hash"] = json!(hash(&secret));
                new_secret = Some(secret);
                detail = json!({"role":r["role"]})
            }
        }
        "integrations" => {
            reserve(tx, auth, p, &r, &old).await?;
            if create {
                if text(&r, "client_id").is_empty() {
                    r["client_id"] = json!(&pushgate_core::nonce()[..16])
                } else if tx
                    .query_opt(
                        "select id from integrations where client_id=$1",
                        &[&text(&r, "client_id")],
                    )
                    .await?
                    .is_some()
                {
                    return Err(duplicate_client());
                }
                let secret = token();
                r["secret"] = json!(secret);
                new_secret = Some(secret)
            }
        }
        "devices" => {
            if create {
                if tx
                    .query_opt(
                        "select 1 from users where id=$1",
                        &[&required(&r, "user_id")?],
                    )
                    .await?
                    .is_none()
                {
                    return Err(err(404, "user_not_found"));
                }
                detail = json!({"kind":r["kind"]})
            }
            if create || p.get("push_token").is_some() {
                push::validate(text(&r, "push_token"))?
            }
            if !r["public_key"].is_null() {
                device::key(text(&r, "key_type"), text(&r, "public_key"))?;
                if create
                    || p.get("public_key").is_some()
                    || (old["revoked"] == true && p["revoked"] == false)
                {
                    r["enrollment_token_hash"] = V::Null;
                    r["enrollment_expires_at"] = V::Null;
                    r["enrolled_at"] = json!(Utc::now().to_rfc3339())
                }
            } else if create {
                let secret = token();
                r["enrollment_token_hash"] = json!(hash(&secret));
                r["enrollment_expires_at"] = json!(expiry().to_rfc3339());
                new_secret = Some(secret)
            } else {
                r["enrolled_at"] = V::Null
            }
        }
        _ => {}
    }
    // Populate only model-owned columns to preserve additional schema fields.
    let mut keys = columns.split_whitespace().collect::<Vec<_>>();
    if create {
        keys.push("id");
        if table != "groups" {
            keys.push("created_at")
        }
    }
    if table == "devices" {
        keys.extend([
            "enrollment_token_hash",
            "enrollment_expires_at",
            "enrolled_at",
        ])
    }
    if create {
        match table {
            "integrations" => keys.push("secret"),
            "policies" => keys.push("subject_key"),
            "api_keys" => keys.push("token_hash"),
            "roles" => keys.push("built_in"),
            _ => {}
        }
    }
    let cols = keys.join(",");
    let sql = if create {
        format!(
            "insert into {table} as t ({cols}) select {cols} from json_populate_record(null::{table},$1) returning to_json(t)"
        )
    } else {
        format!(
            "update {table} as t set ({cols})=(select {cols} from json_populate_record(null::{table},$1)) where id=$2 returning to_json(t)"
        )
    };
    let row = if create {
        tx.query_one(&sql, &[&r]).await
    } else {
        tx.query_one(&sql, &[&r, &id]).await
    };
    let mut out = public(
        row.map_err(|e| {
            if e.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) {
                if create && table == "integrations" {
                    duplicate_client()
                } else {
                    err(409, &format!("duplicate_{kind}"))
                }
            } else {
                e.into()
            }
        })?
        .get(0),
    );
    if table == "integrations" {
        if create && !auth["scope"].is_null() {
            tx.execute("insert into provisioned_integrations(system_name,integration_id,api_key_id) values($1,$2,$3)",&[&text(&r,"system_name"),&id,&text(auth,"key_id")]).await?;
        }
        out["online_only"] = json!(if create {
            !auth["scope"].is_null()
        } else {
            old["online_only"] == true
        });
    }
    if let Some(secret) = new_secret {
        match table {
            "devices" => qr(&mut out, &secret),
            "api_keys" => out["token"] = json!(secret),
            _ => out["secret"] = json!(secret),
        }
    }
    audit(
        tx,
        actor,
        &format!("{kind}.{}", if create { "create" } else { "update" }),
        kind,
        Some(&id),
        detail,
    )
    .await?;
    Ok(out)
}

const ROTATE: &str = "
    update devices as d set public_key=null, key_type='ed25519', enrollment_token_hash=$1,
    enrollment_expires_at=$2, enrolled_at=null where id=$3 returning to_json(d)";
