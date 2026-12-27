use super::*;
pub fn public(mut v: V) -> V {
    if let Some(o) = v.as_object_mut() {
        if let Some(token) = o.remove("push_token") {
            o.insert(
                "push_token_configured".into(),
                json!(token.as_str().is_some_and(|s| !s.is_empty())),
            );
        }
        for k in [
            "secret",
            "token_hash",
            "totp_secret",
            "enrollment_token_hash",
            "code_hash",
        ] {
            o.remove(k);
        }
    }
    v
}
mod access;
mod resources;
use axum::extract::Query;
type Params = HashMap<String, String>;

fn token() -> String {
    data_encoding::BASE64URL_NOPAD.encode(&pushgate_core::random::<32>())
}
fn bad() -> Error {
    err(422, "invalid_payload")
}
fn number(q: &Params, key: &str, d: i64, min: i64, max: i64) -> Result<i64> {
    match q.get(key) {
        Some(v) => v
            .parse()
            .ok()
            .filter(|n| *n >= min && *n <= max)
            .ok_or_else(bad),
        None => Ok(d),
    }
}
pub async fn route(
    State(g): State<App>,
    method: Method,
    uri: Uri,
    h: HeaderMap,
    Query(q): Query<Params>,
    body: Bytes,
) -> Result<Response> {
    let m = method.as_str();
    let path = uri
        .path()
        .trim_start_matches("/api/admin/")
        .split('/')
        .collect::<Vec<_>>();
    let mut db = g.pool.get().await?;
    let tx = db.transaction().await?;
    let auth = access::authenticate(&g, &tx, &h, m, &path).await?;
    tx.commit().await?;
    let p = parse(&body)?;
    let mut tx = g.journal(&mut db).await?;
    let actor = text(&auth, "actor");
    let registered = registration::authorize(&tx, &auth, m, &path, &p).await?;
    let mut cancelled = vec![];
    let mut status = if m == "POST"
        && matches!(
            path.as_slice(),
            [_] | ["rbac", _] | ["groups", _, "users", _]
        ) {
        201
    } else if m == "DELETE" {
        204
    } else {
        200
    };
    let value = match (m, path.as_slice()) {
        ("GET", ["whoami"]) => auth.clone(),
        ("GET", ["audit-logs" | "auth-logs"]) => {
            return logs(&tx, &q, path[0] == "auth-logs").await;
        }
        ("GET", [kind @ ("auth-outcomes" | "auth-events" | "auth-export-receipts")]) => {
            let cfg = &g.history;
            return history_rows(&tx, &q, kind, cfg.retention).await;
        }
        ("GET" | "PATCH", ["settings", "global"]) => {
            tx.execute(
                "insert into settings(key,value) values('global',$1) on conflict do nothing",
                &[&g.defaults],
            )
            .await?;
            let mut value: V = tx
                .query_one(
                    "select value from settings where key='global' for update",
                    &[],
                )
                .await?
                .get(0);
            if m == "PATCH" {
                let changes = resources::fields(
                    &p,
                    "global_fail_mode auth_ttl_seconds push_retry_count require_biometric trusted_session_window_seconds",
                )?;
                for (k, v) in changes.as_object().unwrap() {
                    if !v.is_null() {
                        value[k] = v.clone()
                    }
                }
                tx.execute("update settings set value=$1 where key='global'", &[&value])
                    .await?;
                audit(
                    &tx,
                    actor,
                    "settings.update",
                    "settings",
                    Some("global"),
                    value.clone(),
                )
                .await?;
            }
            value
        }
        ("POST" | "DELETE", ["users", id, "lockout"]) => {
            status = 200;
            let lock = m == "POST";
            let row = tx
                .query_opt(
                    "update users as u set locked=$1 where id=$2 returning to_json(u)",
                    &[&lock, id],
                )
                .await?
                .ok_or_else(missing)?;
            if lock {
                cancelled = cancel(&mut tx, actor, id).await?
            }
            audit(
                &tx,
                actor,
                if lock { "user.lock" } else { "user.unlock" },
                "user",
                Some(id),
                json!({}),
            )
            .await?;
            public(row.get(0))
        }
        ("POST", ["users", id, "totp"]) => {
            let secret = data_encoding::BASE32.encode(&pushgate_core::random::<20>());
            let name:String=tx.query_opt("update users set totp_secret=$1,totp_last_used_step=null where id=$2 returning username",&[&secret,id]).await?.ok_or_else(missing)?.get(0);
            audit(&tx, actor, "totp.enroll", "user", Some(id), json!({})).await?;
            let escaped = url::form_urlencoded::byte_serialize(name.as_bytes())
                .collect::<String>()
                .replace('+', "%20");
            json!({"secret":secret,"uri":format!("otpauth://totp/PushGate:{escaped}?secret={secret}&issuer=PushGate")})
        }
        ("POST" | "GET" | "DELETE", ["users", id, "backup-codes"]) => {
            backup(&tx, actor, m, id, &q).await?
        }
        ("DELETE", ["backup-codes", id]) => {
            if tx
                .execute("delete from backup_codes where id=$1", &[id])
                .await?
                > 0
            {
                audit(
                    &tx,
                    actor,
                    "backup_code.delete",
                    "backup_code",
                    Some(id),
                    json!({}),
                )
                .await?
            }
            V::Null
        }
        ("GET", ["groups", id, "users"]) => {
            if tx
                .query_opt("select id from groups where id=$1", &[id])
                .await?
                .is_none()
            {
                return Err(missing());
            }
            V::Array(
                tx.query(MEMBERS, &[id])
                    .await?
                    .iter()
                    .map(|row| public(row.get(0)))
                    .collect(),
            )
        }
        ("POST" | "DELETE", ["groups", id, "users", uid]) => {
            let add = m == "POST";
            let row = if add {
                if tx
                    .query_opt("select id from groups where id=$1 for key share", &[id])
                    .await?
                    .is_none()
                {
                    return Err(err(404, "group_not_found"));
                }
                if tx
                    .query_opt("select id from users where id=$1 for key share", &[uid])
                    .await?
                    .is_none()
                {
                    return Err(err(404, "user_not_found"));
                }
                tx.query_opt(ADD_MEMBER, &[id, uid]).await?
            } else {
                tx.query_opt("delete from user_groups as m where group_id=$1 and user_id=$2 returning to_json(m)",&[id,uid]).await?
            };
            if row.is_some() {
                audit(
                    &tx,
                    actor,
                    if add {
                        "group.user.add"
                    } else {
                        "group.user.remove"
                    },
                    "group",
                    Some(id),
                    json!({"user_id":uid}),
                )
                .await?
            }
            row.map(|row| row.get(0)).unwrap_or(V::Null)
        }
        ("POST", ["rbac", "provisioners"]) => access::issue(&tx, actor, &p).await?,
        ("POST", ["devices", id, "rotation"]) => resources::rotate(&tx, actor, id).await?,
        _ => {
            let v = resources::crud(&tx, &auth, m, &path, &p, &q).await?;
            if m == "PATCH" && path.first() == Some(&"users") && p["locked"] == true {
                cancelled = cancel(&mut tx, actor, text(&v, "id")).await?
            }
            v
        }
    };
    let notice = match registered {
        Some(before) => registration::notice(&tx, &before, &value, &p).await?,
        None => None,
    };
    tx.commit().await?;
    registration::send(&g, notice);
    if let ["devices", id, ..] = path.as_slice()
        && (m == "DELETE"
            || path.get(2) == Some(&"rotation")
            || m == "PATCH"
                && ["revoked", "key_type", "public_key"]
                    .iter()
                    .any(|name| p.get(name).is_some()))
    {
        events::security(&g, id).await;
    }
    for id in cancelled {
        push::notify(&g, &id, 0)
    }
    let status = StatusCode::from_u16(status).unwrap();
    Ok(if status == StatusCode::NO_CONTENT {
        status.into_response()
    } else {
        (status, data(value)).into_response()
    })
}
async fn cancel(tx: &mut history::Journal<'_>, actor: &str, user: &str) -> Result<Vec<String>> {
    let mut ids = vec![];
    for row in tx.query(CANCEL_REQUESTS, &[&user]).await? {
        let id: &str = row.get(0);
        tx.record(id, Event::Transition).await?;
        audit(
            tx,
            actor,
            "auth.cancel_lockout",
            "auth_request",
            Some(id),
            json!({"user_id":user}),
        )
        .await?;
        ids.push(id.to_owned());
    }
    Ok(ids)
}
async fn backup(tx: &Tx<'_>, actor: &str, m: &str, id: &str, q: &Params) -> Result<V> {
    if tx
        .query_opt("select id from users where id=$1", &[&id])
        .await?
        .is_none()
    {
        return Err(missing());
    }
    if m == "GET" {
        return Ok(V::Array(
            tx.query(
                "select to_json(c) from backup_codes c where user_id=$1 order by created_at",
                &[&id],
            )
            .await?
            .iter()
            .map(|row| public(row.get(0)))
            .collect(),
        ));
    }
    if m == "DELETE" {
        tx.execute("delete from backup_codes where user_id=$1", &[&id])
            .await?;
        audit(
            tx,
            actor,
            "backup_codes.delete_all",
            "user",
            Some(id),
            json!({}),
        )
        .await?;
        return Ok(V::Null);
    }
    let count = number(q, "count", 10, 1, 50)?;
    let mut codes = vec![];
    for _ in 0..count {
        let code = pushgate_core::nonce().to_uppercase();
        tx.execute(ADD_CODE, &[&id, &hash(&code)]).await?;
        codes.push(code)
    }
    audit(
        tx,
        actor,
        "backup_codes.create",
        "user",
        Some(id),
        json!({"count":count}),
    )
    .await?;
    Ok(json!({"codes":codes}))
}
async fn history_rows(tx: &Tx<'_>, q: &Params, kind: &str, retention: i64) -> Result<Response> {
    let limit = number(q, "limit", 100, 1, 500)?;
    let offset = number(q, "offset", 0, 0, i64::MAX)?;
    let id = q.get("request_id").filter(|s| !s.is_empty());
    let rows = match kind {
        "auth-export-receipts" => {
            let event_id = q.get("event_id").ok_or_else(bad)?;
            tx.query("select to_json(r) from auth_export_receipts r where event_id=$1 order by created_at",&[event_id]).await?
        }
        "auth-events" => {
            tx.query(
                "select to_json(e) from auth_events e where ($1::text is null or request_id=$1)
             order by created_at,id limit $2 offset $3",
                &[&id, &limit, &offset],
            )
            .await?
        }
        _ => {
            tx.query(
                "select to_json(o) from auth_outcomes o where ($1::text is null or request_id=$1)
             order by occurred_at desc,request_id limit $2 offset $3",
                &[&id, &limit, &offset],
            )
            .await?
        }
    };
    let items: Vec<V> = rows.iter().map(|row| row.get(0)).collect();
    let mut response = json!({"data":items});
    match kind {
        "auth-events" => {
            response["meta"] = json!({"count":items.len(),"minimum_retention_days":retention,"automatic_deletion":false})
        }
        "auth-outcomes" => {
            response["meta"] = json!({"count":items.len(),"limit":limit,"offset":offset})
        }
        _ => {}
    }
    Ok(Json(response).into_response())
}

async fn logs(tx: &Tx<'_>, q: &Params, auth: bool) -> Result<Response> {
    let limit = number(q, "limit", 100, 1, 500)?;
    let offset = number(q, "offset", 0, 0, i64::MAX)?;
    let parse_time = |k: &str| {
        q.get(k)
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse::<DateTime<Utc>>()
                    .or_else(|_| s.parse::<chrono::NaiveDateTime>().map(|t| t.and_utc()))
                    .or_else(|_| {
                        s.parse::<chrono::NaiveDate>()
                            .map(|t| t.and_time(chrono::NaiveTime::MIN).and_utc())
                    })
                    .map_err(|_| err(422, "bad_datetime").msg("datetime must be ISO-8601"))
            })
            .transpose()
    };
    let (table, keys) = if auth {
        (
            "auth_log_entries",
            vec![
                ("user", "username"),
                ("system", "system"),
                ("request_id", "auth_request_id"),
                ("result", "status"),
            ],
        )
    } else {
        (
            "audit_logs",
            vec![
                ("actor", "actor"),
                ("action", "action"),
                ("resource_type", "resource_type"),
                ("resource_id", "resource_id"),
            ],
        )
    };
    let mut filter = json!({});
    for (k, f) in keys {
        if let Some(s) = q.get(k).filter(|v| !v.is_empty()) {
            filter[f] = json!(s)
        }
    }
    let rows=tx.query(&format!("select to_json(r) from {table} r where to_jsonb(r) @> $1 and ($2::timestamptz is null or created_at>=$2) and ($3::timestamptz is null or created_at<=$3) order by created_at desc limit $4 offset $5"),&[&filter,&parse_time("from")?,&parse_time("to")?,&limit,&offset]).await?;
    let items: Vec<V> = rows
        .iter()
        .map(|row| {
            let mut v: V = row.get(0);
            if auth {
                v["log_id"] = v["id"].clone();
                v["id"] = v
                    .as_object_mut()
                    .unwrap()
                    .remove("auth_request_id")
                    .unwrap()
            }
            v
        })
        .collect();
    Ok(
        Json(json!({"data":items,"meta":{"limit":limit,"offset":offset,"count":items.len()}}))
            .into_response(),
    )
}

pub async fn initialize(g: &App) -> Result<()> {
    let mut db = g.pool.get().await?;
    let tx = db.transaction().await?;
    for role in [
        "read-only",
        "read-write",
        "admin",
        "integration-provisioner",
    ] {
        let perms = access::permissions(&tx, role).await?;
        tx.execute(BUILTIN, &[&role, &format!("Built-in {role} role"), &perms])
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

const MEMBERS: &str = "
    select to_json(u) from users u join user_groups m on u.id=m.user_id where m.group_id=$1
    order by username";

const ADD_MEMBER: &str = "
    insert into user_groups as m(group_id, user_id) values($1, $2) on conflict (group_id,
    user_id) do update set user_id=excluded.user_id returning to_json(m)";

const CANCEL_REQUESTS: &str = "
    update auth_requests set status='denied', factor=case when user_id=$1 then 'lockout' else
    'approver_lockout' end, decided_at=coalesce(decided_at, clock_timestamp()) where (user_id=$1
    or approver_user_id=$1) and status in ('pending', 'approved') and consumed_at is null
    returning id";

const ADD_CODE: &str = "
    insert into backup_codes(id, user_id, code_hash, created_at) values(gen_random_uuid()::text,
    $1, $2, clock_timestamp())";

const BUILTIN: &str = "
    insert into roles (id, name, description, permissions, built_in, enabled, created_at)
    values(gen_random_uuid()::text, $1, $2, $3, true, true, clock_timestamp()) on conflict(name)
    do update set permissions=excluded.permissions, enabled=true where roles.built_in and (not
    roles.enabled or roles.permissions::jsonb<>excluded.permissions::jsonb)";
