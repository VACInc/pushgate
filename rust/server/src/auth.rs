mod deferred;
mod group;
use super::*;
use tokio::time::{Instant, sleep};

struct Authenticated {
    integration: V,
    nonce: String,
    registration: Result<()>,
}

async fn verify(
    g: &App,
    h: &HeaderMap,
    method: &Method,
    path: &str,
    body: &[u8],
) -> Result<Authenticated> {
    let field = |name: &str| {
        h.get(format!("x-pushgate-{name}"))
            .filter(|s| !s.is_empty())
            .or_else(|| h.get(format!("x-duohome-{name}")).filter(|s| !s.is_empty()))
    };
    let [Some(client), Some(ts), Some(n), Some(sig)] =
        ["client-id", "timestamp", "nonce", "signature"].map(field)
    else {
        return Err(err(401, "missing_signature").msg("signed integration headers required"));
    };
    let client = client
        .to_str()
        .map_err(|_| err(403, "unknown_integration"))?;
    let ts = ts.to_str().map_err(|_| err(401, "bad_timestamp"))?;
    let n = n.to_str().map_err(|_| err(403, "bad_signature"))?;
    let sig = sig.to_str().map_err(|_| err(403, "bad_signature"))?;
    g.clock(ts)?;
    let mut db = g.pool.get().await?;
    let i: V = db
        .query_opt(INTEGRATION, &[&client])
        .await?
        .ok_or_else(|| err(403, "unknown_integration").msg("integration rejected"))?
        .get(0);
    if !equal(
        &sign(required(&i, "secret")?, method.as_str(), path, ts, n, body),
        sig,
    ) {
        return Err(err(403, "bad_signature").msg("signature mismatch"));
    }
    let registration = remember(&mut db, text(&i, "id"), n, g.window).await;
    Ok(Authenticated {
        integration: i,
        nonce: n.to_owned(),
        registration,
    })
}

// A typed UTC cutoff keeps the replay window independent of the DB session zone.
pub async fn prune(tx: &Tx<'_>, window: i64) -> Result<()> {
    let cutoff = Utc::now() - chrono::Duration::seconds(window * 2);
    tx.execute(
        "with old_devices as (delete from device_nonces where created_at<$1)
        delete from nonces where created_at<$1",
        &[&cutoff],
    )
    .await?;
    Ok(())
}

async fn remember(
    db: &mut deadpool_postgres::Client,
    integration_id: &str,
    nonce: &str,
    window: i64,
) -> Result<()> {
    let tx = db.transaction().await?;
    prune(&tx, window).await?;
    if nonce.len() > 128
        || tx
            .execute(REMEMBER_NONCE, &[&integration_id, &nonce])
            .await?
            != 1
    {
        return Err(err(409, "replay").msg("nonce already used"));
    }
    tx.commit().await?;
    Ok(())
}

pub async fn signed(
    State(g): State<App>,
    method: Method,
    uri: Uri,
    h: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    let path = uri.path();
    let Authenticated {
        integration,
        nonce,
        registration,
    } = verify(
        &g,
        &h,
        &method,
        path,
        if method == Method::GET { &[] } else { &body },
    )
    .await?;
    // Authentication is complete. Sign the actual serialized response, including
    // nonce conflicts and refusals returned by the business logic.
    let answer = match registration {
        Ok(()) => dispatch(&g, &integration, method, path, &body).await,
        Err(e) => Err(e),
    };
    let (mut parts, body) = answer.into_response().into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX)
        .await
        .map_err(|_| err(500, "response_encoding_failed"))?;
    let tag = pushgate_core::sign_response(
        text(&integration, "secret"),
        &nonce,
        parts.status.as_u16(),
        &bytes,
    );
    parts.headers.insert(
        pushgate_core::RESPONSE_SIGNATURE,
        tag.parse().expect("ASCII HMAC"),
    );
    Ok(Response::from_parts(parts, bytes.into()))
}

async fn dispatch(
    g: &App,
    i: &V,
    method: Method,
    path: &str,
    body: &[u8],
) -> Result<(StatusCode, Json<V>)> {
    if let Some(suffix) = path.strip_prefix("/api/v1/auth/requests/") {
        let id = suffix.split('/').next().unwrap();
        let v = if method == Method::GET {
            let mut db = g.pool.get().await?;
            let mut tx = g.journal(&mut db).await?;
            let mut r = load(&tx, id, i).await?;
            let mut expired = false;
            if matches!(text(&r, "status"), "pending" | "approved")
                && r["consumed_at"].is_null()
                && date(&r["expires_at"])? <= Utc::now()
            {
                if let Some(row) = tx.query_opt(EXPIRE_POLL, &[&id]).await? {
                    tx.record(id, Event::Transition).await?;
                    r = row.get(0);
                    expired = true;
                } else {
                    r = load(&tx, id, i).await?
                }
            }
            if group::active(&r) && r["status"] == "approved" {
                let (fresh, reason) = locked(&tx, id).await?;
                r = fresh;
                group::current(&r)?;
                if r["status"] == "approved" {
                    let device = required(&r, "approved_by_device_id")?;
                    let row = tx
                        .query_opt(LIVE_DEVICE, &[&device, &approver(&r)])
                        .await?
                        .ok_or_else(deferred::refuse)?;
                    let approved = date(&r["decided_at"])?;
                    if reason.is_some()
                        || row
                            .get::<_, Option<DateTime<Utc>>>(0)
                            .is_some_and(|t| t > approved)
                    {
                        return Err(deferred::refuse());
                    }
                }
            }
            let v = response(&tx, i, &r, false).await?;
            tx.commit().await?;
            if expired {
                push::notify(g, id, 0)
            }
            v
        } else {
            consume(g, Some(id), i, false, None).await?
        };
        return Ok((StatusCode::OK, data(v)));
    }
    let p = parse(body).map_err(|e| {
        // serde_json refuses non-finite values before field validation.
        // Preserve the release's field-specific error without accepting them.
        static NUMBER: std::sync::LazyLock<regex::bytes::Regex> = std::sync::LazyLock::new(|| {
            regex::bytes::Regex::new(r#""(client_timeout_seconds|geolocation|wait_seconds)"\s*:\s*(-?Infinity|NaN|-?[0-9]+(?:\.[0-9]+)?(?:[Ee][+-]?[0-9]+)?)\s*[,}]"#).unwrap()
        });
        for c in NUMBER.captures_iter(body) {
            if let Ok(Ok(n))=std::str::from_utf8(&c[2]).map(str::parse::<f64>) && !n.is_finite() {
                return match &c[1] {
                    b"client_timeout_seconds"=>err(422,"invalid_client_timeout").msg("client_timeout_seconds must be greater than 0 and at most 600"),
                    b"geolocation"=>err(422,"invalid_geolocation").msg("geolocation must be text of at most 128 characters"),
                    _=>err(422,"bad_wait_seconds").msg("wait_seconds must be an integer"),
                };
            }
        }
        e
    })?;
    if path == "/api/v1/auth/ssh/revoke" {
        return Ok((StatusCode::OK, data(group::revoke(g, i, &p).await?)));
    }
    if path == "/api/v1/auth/ssh/redeem" {
        let v = consume(
            g,
            None,
            i,
            false,
            Some((&p, deferred::RedeemKind::Destination)),
        )
        .await?;
        return Ok((StatusCode::OK, data(v)));
    }
    if path == "/api/v1/auth/ssh/broker-redeem" {
        let v = consume(
            g,
            None,
            i,
            false,
            Some((&p, deferred::RedeemKind::BrokerConsent)),
        )
        .await?;
        return Ok((StatusCode::OK, data(v)));
    }
    if path.ends_with("/session-hint") {
        return Ok((StatusCode::OK, data(g.hints.store(g, i, &p).await?)));
    }
    let external = path.ends_with("/verify");
    let wait = if external && !p["wait_seconds"].is_null() {
        p["wait_seconds"]
            .as_u64()
            .or_else(|| text(&p, "wait_seconds").parse().ok())
            .ok_or_else(|| err(422, "bad_wait_seconds").msg("wait_seconds must be an integer"))?
    } else {
        600
    };
    let pre = path.ends_with("/preflight");
    let v = start(g, i, &p, pre, path == "/api/v1/auth/ssh")
        .await
        .map_err(|e| {
            if !external && !pre {
                e.metadata(history::Rejection::start(&p, i))
            } else {
                e
            }
        })?;
    if !external {
        return Ok((
            if pre {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            },
            data(v),
        ));
    }
    let id = required(&v, "id")?;
    let limit = Instant::now() + Duration::from_secs(wait.min(600));
    loop {
        let r = {
            let db = g.pool.get().await?;
            db.query_opt(
                "select to_json(r) from auth_requests r where id=$1 and integration_id=$2",
                &[&id, &text(i, "id")],
            )
            .await?
            .ok_or_else(missing)?
            .get::<_, V>(0)
        };
        if r["status"] == "approved" {
            return Ok((
                StatusCode::OK,
                data(consume(g, Some(id), i, true, None).await?),
            ));
        }
        if r["status"] != "pending" || Instant::now() >= limit {
            return Ok((StatusCode::OK, data(external_data(&r))));
        }
        sleep(Duration::from_millis(250)).await;
    }
}
fn external_data(r: &V) -> V {
    json!({"id":r["id"],"username":r["username"],"approver_username":r["detail"].get("approver_username").unwrap_or(&r["username"]),"system":r["system"],"pam_service":r["pam_service"],"source_ip":r["source_ip"],"status":r["status"],"allowed":r["status"]=="approved","factor":r["factor"],"fail_mode":r["fail_mode_effective"],"expires_at":r["expires_at"]})
}
async fn response(tx: &Tx<'_>, i: &V, r: &V, started: bool) -> Result<V> {
    if !r["detail"]["ssh"].is_null() {
        return deferred::public(r);
    }
    let mut cache = json!({"username":r["username"],"fail_mode":r["fail_mode_effective"],"updated_at":Utc::now().to_rfc3339()});
    let locked: bool = tx
        .query_one(
            "select coalesce(bool_or(locked),true) from users where id=$1 or id=$2",
            &[&text(r, "user_id"), &approver(r)],
        )
        .await?
        .get(0);
    if locked {
        cache["fail_mode"] = json!("closed");
    } else if i["online_only"] == false && i["principal_username"] == r["username"] {
        let u = tx.query_one(CACHE_FACTORS, &[&text(r, "user_id")]).await?;
        cache["totp_secret"] = json!(u.get::<_, Option<String>>(0));
        cache["last_totp_counter"] = json!(u.get::<_, Option<i32>>(1));
        cache["backup_code_hashes"] = json!(u.get::<_, Vec<String>>(2));
    }
    let mut v = json!({"id":r["id"],"status":r["status"],"allowed":r["status"]=="approved","fail_mode":r["fail_mode_effective"],"approver_username":r["detail"].get("approver_username").unwrap_or(&r["username"]),"cache":cache});
    if started {
        v["expires_at"] = r["expires_at"].clone()
    }
    Ok(v)
}
async fn policy(tx: &Tx<'_>, g: &App, i: &V, u: &V) -> Result<V> {
    let mut settings = tx
        .query_opt("select value from settings where key='global'", &[])
        .await?
        .map(|r| r.get::<_, V>(0))
        .unwrap_or_else(|| g.defaults.clone());
    for (kind, key, mode) in [
        ("global", "global", &V::Null),
        ("integration", text(i, "id"), &i["fail_mode"]),
        ("user", text(u, "id"), &u["fail_mode"]),
    ] {
        if !mode.is_null() {
            settings["global_fail_mode"] = mode.clone()
        }
        if let Some(row) = tx.query_opt(POLICY, &[&kind, &key]).await? {
            let p: V = row.get(0);
            for k in [
                "fail_mode",
                "auth_ttl_seconds",
                "require_biometric",
                "push_retry_count",
                "trusted_session_window_seconds",
            ] {
                if !p[k].is_null() {
                    settings[if k == "fail_mode" {
                        "global_fail_mode"
                    } else {
                        k
                    }] = p[k].clone()
                }
            }
        }
    }
    if i["online_only"] == true {
        settings["global_fail_mode"] = json!("closed");
        settings["trusted_session_window_seconds"] = json!(0)
    }
    Ok(settings)
}
pub fn text_fits(s: &str, limit: usize) -> bool {
    !s.contains('\0') && s.chars().count() <= limit
}
fn bindings<'a>(p: &'a V, i: &'a V) -> Result<(&'a str, &'a str, &'a str)> {
    let user = required(p, "username").map_err(|_| err(422, "username_required"))?;
    if user.contains('\0') || text(p, "approver_username").contains('\0') {
        return Err(err(422, "invalid_request_data")
            .msg("request contains a value the server cannot store"));
    }
    if !i["principal_username"].is_null() && i["principal_username"] != user {
        return Err(err(403, "principal_binding_mismatch"));
    }
    for (key, code) in [
        ("approver_username", "invalid_approver"),
        ("system", "invalid_system"),
    ] {
        if !p[key].is_null() && text(p, key).is_empty() {
            return Err(err(422, code));
        }
    }
    let approver = i["approver_username"].as_str().unwrap_or(user);
    if !p["approver_username"].is_null() && p["approver_username"] != approver {
        return Err(err(
            403,
            if i["approver_username"].is_null() {
                "delegated_approver_not_bound"
            } else {
                "approver_binding_mismatch"
            },
        ));
    }
    if approver != user && i["principal_username"].is_null() {
        return Err(err(403, "delegated_principal_binding_required"));
    }
    if !text_fits(text(p, "system"), 128) {
        return Err(err(422, "invalid_system").msg("system must be 1-128 characters"));
    }
    if !i["system_name"].is_null() && !p["system"].is_null() && i["system_name"] != p["system"] {
        return Err(err(403, "system_binding_mismatch"));
    }
    Ok((
        user,
        approver,
        i["system_name"]
            .as_str()
            .or_else(|| p["system"].as_str())
            .unwrap_or(text(i, "name")),
    ))
}
fn deadline(p: &V, ttl: i64) -> Result<DateTime<Utc>> {
    if p.get("client_expires_at").is_some() {
        return Err(err(422, "invalid_client_timeout").msg("use client_timeout_seconds"));
    }
    let t = if p["client_timeout_seconds"].is_null() {
        ttl as f64
    } else {
        p["client_timeout_seconds"].as_f64().ok_or_else(|| {
            err(422, "invalid_client_timeout")
                .msg("client_timeout_seconds must be a positive finite number")
        })?
    };
    if !(0. < t && t <= 600.) {
        return Err(err(422, "invalid_client_timeout")
            .msg("client_timeout_seconds must be greater than 0 and at most 600"));
    }
    Ok(Utc::now() + chrono::Duration::microseconds((t.min(ttl as f64) * 1e6).round() as i64))
}
async fn offline(g: &App, tx: &Tx<'_>, u: &V, code: &str) -> Result<(&'static str, &'static str)> {
    let id = text(u, "id");
    let failures: i64 = tx
        .query_one(
            "select count(*) from auth_requests where user_id=$1
        and factor in ('offline_code','totp_replay') and created_at>=$2",
            &[&id, &(Utc::now() - g.offline_window)],
        )
        .await?
        .get(0);
    if failures >= g.offline_limit {
        return Ok(("denied", "offline_code_throttled"));
    }
    if let Some(step) =
        pushgate_core::totp(text(u, "totp_secret"), code, Utc::now().timestamp(), -1)
    {
        if tx.execute(CLAIM_TOTP, &[&(step as i32), &id]).await? == 1 {
            return Ok(("approved", "totp"));
        }
        return Ok(("denied", "totp_replay"));
    }
    if tx.execute(CLAIM_BACKUP, &[&id, &hash(code)]).await? == 1 {
        return Ok(("approved", "backup_code"));
    }
    Ok(("denied", "offline_code"))
}
async fn start(g: &App, i: &V, p: &V, pre: bool, ssh: bool) -> Result<V> {
    if !pre {
        for (field, limit, code) in [
            ("geolocation", 128, "invalid_geolocation"),
            ("pam_service", 64, "invalid_pam_service"),
            ("source_ip", 64, "invalid_source_ip"),
        ] {
            if !p[field].is_null() && !p[field].as_str().is_some_and(|s| text_fits(s, limit)) {
                return Err(err(422, code).msg(&format!(
                    "{field} must be text of at most {limit} characters"
                )));
            }
        }
    }
    let (user, approver, system) = bindings(p, i)?;
    let name = if let Some(names) = &g.names
        && !pre
    {
        names.display(text(p, "source_ip")).await
    } else {
        None
    };
    let mut db = g.pool.get().await?;
    let mut tx = g.journal(&mut db).await?;
    let users: Vec<V> = tx
        .query(
            "select to_json(u) from users u where username in ($1,$2) order by id for update",
            &[&user, &approver],
        )
        .await?
        .iter()
        .map(|row| row.get(0))
        .collect();
    let u = users
        .iter()
        .find(|v| v["username"] == user)
        .ok_or_else(|| err(404, "unknown_user"))?;
    let a = users
        .iter()
        .find(|v| v["username"] == approver)
        .ok_or_else(|| err(404, "unknown_approver"))?;
    let (uid, aid, iid) = (text(u, "id"), text(a, "id"), text(i, "id"));
    let mut settings = policy(&tx, g, i, u).await?;
    let binding = if ssh {
        let (binding, targets) = deferred::file(&tx, i, p).await?;
        for target in targets {
            let destination = policy(&tx, g, &target, u).await?;
            // The phone must satisfy the stricter requirement of the two integrations.
            if destination["require_biometric"] != false {
                settings["require_biometric"] = json!(true);
            }
        }
        settings["global_fail_mode"] = json!("closed");
        Some(binding)
    } else {
        None
    };
    let mode = required(&settings, "global_fail_mode")?;
    if pre {
        let count = if a["locked"] == true {
            0
        } else {
            tx.query_one("select count(*) from devices where user_id=$1 and not revoked and public_key is not null",&[&aid]).await?.get::<_,i64>(0)
        };
        tx.commit().await?;
        return Ok(
            json!({"principal_username":user,"approver_username":approver,"system":system,"fail_mode":mode,"principal_locked":u["locked"],"approver_locked":a["locked"],"active_approver_devices":count,"online_only":i["online_only"],"integration":{"client_id":i["client_id"],"principal_username":i["principal_username"],"approver_username":i["approver_username"],"system_name":i["system_name"]}}),
        );
    }
    let expires = if ssh {
        Utc::now() + chrono::Duration::seconds(1800)
    } else {
        deadline(
            p,
            settings["auth_ttl_seconds"]
                .as_i64()
                .ok_or_else(|| err(503, "bad_settings"))?,
        )?
    };
    if i["online_only"] == true && !p["offline_code"].is_null() {
        return Err(err(403, "online_approval_required"));
    }
    let service = p["pam_service"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("ssh");
    let source = p["source_ip"].as_str();
    let attempt = text(p, "attempt_id");
    if !p["attempt_id"].is_null()
        && (!(16..=128).contains(&attempt.len())
            || !attempt
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)))
    {
        return Err(
            err(422, "invalid_attempt_id").msg("attempt_id must be 16-128 URL-safe characters")
        );
    }
    let mut detail = json!({"source_ip":source,"geolocation":p["geolocation"],"timestamp":Utc::now().to_rfc3339(),"approver_username":approver,"require_biometric":settings["require_biometric"]});
    history::set_context(&mut detail, p, i, name.as_deref());
    let action = display::service(service, user, system);
    if let Some(binding) = binding {
        detail["ssh"] = binding;
    }
    let force_push = ssh || p["force_push"] == true || action.starts_with("SSH extend");
    let session = if !p["session_ttl_seconds"].is_null() {
        Some(hints::duration(&p["session_ttl_seconds"]).ok_or_else(|| {
            err(422, "invalid_session_ttl_seconds")
                .msg("session_ttl_seconds must be a positive integer")
        })?)
    } else if action == "SSH" || action.starts_with("SSH ") {
        g.hints
            .take(&tx, user, system, source, name.as_deref())
            .await?
    } else {
        None
    };
    if let Some(ttl) = session {
        detail["session_ttl_seconds"] = json!(ttl);
    }
    if let Some(phrase) = display::phrase(text(p, "display_reason")) {
        detail["display_reason"] = json!(phrase);
    }
    if !i["system_name"].is_null() {
        detail["display_system_bound"] = json!(true);
    }
    if let Some(name) = name {
        detail["source_name"] = json!(name)
    }
    if !attempt.is_empty() {
        detail["attempt_id"] = json!(attempt)
    }
    let mut device: Option<String> = None;
    let window = settings["trusted_session_window_seconds"]
        .as_i64()
        .unwrap_or(0);
    let (status, factor) = if u["locked"] == true {
        ("denied", "lockout")
    } else if a["locked"] == true {
        ("denied", "approver_lockout")
    } else if !p["offline_code"].is_null() && p["offline_code"] != "" {
        offline(g, &tx, u, required(p, "offline_code")?).await?
    } else if !force_push
        && window > 0
        && let Some(row) = tx
            .query_opt(
                TRUSTED_SESSION,
                &[
                    &uid,
                    &aid,
                    &iid,
                    &system,
                    &source,
                    &service,
                    &(Utc::now() - chrono::Duration::seconds(window)),
                ],
            )
            .await?
    {
        device = row.get(0);
        ("approved", "trusted_session")
    } else {
        ("pending", "push")
    };
    let actor = format!("integration:{}", text(i, "client_id"));
    if status == "pending"
        && !attempt.is_empty()
        && let Some(row) = tx
            .query_opt(
                DUPLICATE,
                &[&uid, &aid, &iid, &system, &source, &service, &attempt],
            )
            .await?
    {
        let mut r: V = row.get(0);
        let id = text(&r, "id").to_owned();
        let shortened = expires < date(&r["expires_at"])?;
        if shortened {
            tx.execute(
                "update auth_requests set expires_at=$1 where id=$2",
                &[&expires, &id],
            )
            .await?;
            r["expires_at"] = json!(expires.to_rfc3339())
        }
        audit(
            &tx,
            &actor,
            "auth.deduplicate",
            "auth_request",
            Some(&id),
            json!({"username":user,"system":system,"pam_service":service}),
        )
        .await?;
        tx.record(&id, Event::Duplicate).await?;
        let mut v = response(&tx, i, &r, true).await?;
        v["duplicate"] = json!(true);
        tx.commit().await?;
        if shortened {
            push::notify(g, &id, 0)
        }
        return Ok(v);
    }
    let now = Utc::now();
    let r: V = tx
        .query_one(
            INSERT_REQUEST,
            &[
                &uid,
                &aid,
                &iid,
                &user,
                &system,
                &service,
                &source,
                &status,
                &factor,
                &device,
                &mode,
                &detail,
                &expires,
                &now,
                &(status != "pending").then_some(now),
            ],
        )
        .await?
        .get(0);
    let id = text(&r, "id");
    tx.record(id, Event::Transition).await?;
    audit(
        &tx,
        &actor,
        "auth.start",
        "auth_request",
        Some(id),
        json!({"username":user,"approver_username":approver,"status":status}),
    )
    .await?;
    let v = response(&tx, i, &r, true).await?;
    tx.commit().await?;
    if status == "pending" {
        push::notify(
            g,
            id,
            settings["push_retry_count"].as_u64().unwrap_or(0).min(10),
        )
    }
    Ok(v)
}
pub async fn locked(tx: &Tx<'_>, id: &str) -> Result<(V, Option<&'static str>)> {
    let locks = tx.query(LOCK_USERS, &[&id]).await?;
    let r: V = tx
        .query_opt(
            "select to_json(r) from auth_requests r where id=$1 for update",
            &[&id],
        )
        .await?
        .ok_or_else(missing)?
        .get(0);
    let reason = if locks
        .iter()
        .any(|l| l.get::<_, bool>(0) && l.get::<_, bool>(1))
    {
        Some("lockout")
    } else if locks.iter().any(|l| l.get::<_, bool>(0)) {
        Some("approver_lockout")
    } else {
        None
    };
    Ok((r, reason))
}
async fn load(tx: &Tx<'_>, id: &str, i: &V) -> Result<V> {
    let r: V = tx
        .query_opt(
            "select to_json(r) from auth_requests r where id=$1 and integration_id=$2",
            &[&id, &text(i, "id")],
        )
        .await?
        .ok_or_else(missing)?
        .get(0);
    Ok(r)
}
async fn consume(
    g: &App,
    id: Option<&str>,
    i: &V,
    external: bool,
    proof: Option<(&V, deferred::RedeemKind)>,
) -> Result<V> {
    let mut db = g.pool.get().await?;
    let mut tx = g.journal(&mut db).await?;
    let resolved_id = match (id, proof) {
        (Some(id), _) => id.to_owned(),
        (None, Some((p, mode))) => deferred::resolve_redeem_id(&tx, p, mode).await?,
        (None, None) => return Err(missing()),
    };
    let id = resolved_id.as_str();
    let (mut r, mut reason) = locked(&tx, id).await?;
    let validated = if let Some((p, mode)) = proof {
        Some((deferred::validate(&tx, i, p, &r, mode).await?, mode))
    } else if !r["detail"]["ssh"].is_null() || i["id"] != r["integration_id"] {
        return Err(missing());
    } else {
        None
    };
    let actor = format!("integration:{}", text(i, "client_id"));
    let grouped = group::active(&r);
    let host = proof.map(|(p, _)| text(p, "system")).unwrap_or_default();
    if !r["consumed_at"].is_null()
        || (grouped
            && r["detail"]["ssh"]["spent"]
                .as_array()
                .is_some_and(|s| s.iter().any(|x| x == host)))
    {
        tx.record(id, Event::Replay).await?;
        tx.commit().await?;
    } else if matches!(text(&r, "status"), "approved" | "pending") {
        if reason.is_none()
            && let Some(d) = r["approved_by_device_id"].as_str()
        {
            let device_sql = match validated {
                Some((_, deferred::RedeemKind::BrokerConsent)) => LIVE_PHONE_DEVICE,
                _ => LIVE_DEVICE,
            };
            reason = match tx.query_opt(device_sql, &[&d, &approver(&r)]).await? {
                None => Some("device_revoked"),
                Some(row) => match row.get::<_, Option<DateTime<Utc>>>(0) {
                    Some(enrolled)
                        if r["decided_at"].is_null() || date(&r["decided_at"])? < enrolled =>
                    {
                        Some("device_rekeyed")
                    }
                    _ => None,
                },
            };
        }
        let now = Utc::now();
        let expired = now >= date(&r["expires_at"])?;
        if expired || r["status"] == "approved" && reason.is_some() {
            let (status, action, factor, detail) = if expired {
                (
                    "timeout",
                    "auth.consume_expired",
                    text(&r, "factor"),
                    json!({}),
                )
            } else {
                (
                    "denied",
                    "auth.consume_revoked",
                    reason.unwrap(),
                    json!({"reason":reason}),
                )
            };
            r = tx.query_one(REVOKE, &[&status, &factor, &id]).await?.get(0);
            tx.record(id, Event::Transition).await?;
            audit(&tx, &actor, action, "auth_request", Some(id), detail).await?;
            tx.commit().await?;
            push::notify(g, id, 0);
        } else if r["status"] == "approved" {
            if grouped {
                let mut detail = r["detail"].clone();
                detail["ssh"]["spent"]
                    .as_array_mut()
                    .ok_or_else(deferred::refuse)?
                    .push(json!(host));
                tx.execute(
                    "update auth_requests set detail=$1 where id=$2",
                    &[&detail, &id],
                )
                .await?;
                audit(
                    &tx,
                    &actor,
                    "ssh.group_use",
                    "auth_request",
                    Some(id),
                    json!({"group":r["system"],"host":host,"consumed_at":now.to_rfc3339()}),
                )
                .await?;
                tx.commit().await?;
                return Ok(
                    json!({"id":id,"allowed":true,"consumed":true,"status":"approved","consumed_at":now.to_rfc3339(),
                     "generation":detail["ssh"]["generation"],"expires":date(&r["expires_at"])?.timestamp()}),
                );
            }
            tx.execute(
                "update auth_requests set consumed_at=$1 where id=$2",
                &[&now, &id],
            )
            .await?;
            tx.record(id, Event::Consumed).await?;
            audit(
                &tx,
                &actor,
                "auth.consume",
                "auth_request",
                Some(id),
                json!({"consumed_at":now.to_rfc3339()}),
            )
            .await?;
            tx.commit().await?;
            return Ok(match validated {
                Some((deferred::ValidatedRedeem::Destination { expires }, _)) => json!({
                    "id": id,
                    "allowed": true,
                    "consumed": true,
                    "status": "approved",
                    "consumed_at": now.to_rfc3339(),
                    "generation": r["detail"]["ssh"]["generation"],
                    "expires": expires
                }),
                Some((
                    deferred::ValidatedRedeem::Akc {
                        ephemeral_pubkey,
                        key_fp,
                        expires,
                    },
                    _,
                )) => json!({
                    "id": id,
                    "allowed": true,
                    "consumed": true,
                    "status": "approved",
                    "consumed_at": now.to_rfc3339(),
                    "generation": r["detail"]["ssh"]["generation"],
                    "expires": expires,
                    "key_fp": key_fp,
                    "ephemeral_pubkey": ephemeral_pubkey
                }),
                Some((
                    deferred::ValidatedRedeem::BrokerConsent {
                        login_user,
                        system,
                        expires,
                    },
                    _,
                )) => json!({
                    "id": id,
                    "allowed": true,
                    "consumed": true,
                    "status": "approved",
                    "consumed_at": now.to_rfc3339(),
                    "generation": r["detail"]["ssh"]["generation"],
                    "expires": expires,
                    "login_user": login_user,
                    "system": system
                }),
                None if external => external_data(&r),
                None => json!({
                    "id": id,
                    "allowed": true,
                    "consumed": true,
                    "status": "approved",
                    "consumed_at": now.to_rfc3339()
                }),
            });
        }
    }
    if external && r["status"] != "approved" {
        return Ok(external_data(&r));
    }
    Err(Error(
        StatusCode::CONFLICT,
        json!({"code":"auth_not_consumable","status":r["status"]}),
        None,
    ))
}
pub fn approver(r: &V) -> &str {
    r["approver_user_id"].as_str().unwrap_or(text(r, "user_id"))
}
async fn sweep(g: &App) -> Result<()> {
    let mut db = g.pool.get().await?;
    let mut tx = g.journal(&mut db).await?;
    let rows = tx.query(EXPIRE, &[]).await?;
    for row in &rows {
        tx.record(row.get(0), Event::Transition).await?
    }
    prune(&tx, g.window).await?;
    tx.commit().await?;
    for row in rows {
        if row.get::<_, bool>(1) {
            events::unanswered()
        }
        push::notify(g, row.get(0), 0)
    }
    Ok(())
}
pub async fn maintenance(g: App) {
    loop {
        if sweep(&g).await.is_err() {
            eprintln!("expiry sweep failed")
        }
        sleep(Duration::from_secs(1)).await
    }
}

const INTEGRATION: &str = "
    select to_json(i)::jsonb || jsonb_build_object('online_only', exists(select from
    provisioned_integrations where integration_id=i.id)) from integrations i where enabled and
    client_id=$1";

const REMEMBER_NONCE: &str = "
    insert into nonces(integration_id, nonce, created_at) values($1, $2, clock_timestamp()) on
    conflict do nothing";

const EXPIRE_POLL: &str = "
    update auth_requests as r set status='timeout', decided_at=coalesce(decided_at,
    clock_timestamp()) where id=$1 and consumed_at is null and status in ('pending', 'approved')
    and expires_at<=clock_timestamp() returning to_json(r)";

const CACHE_FACTORS: &str = "
    select totp_secret, totp_last_used_step, array(select code_hash::text from backup_codes
    where user_id=u.id and used_at is null) from users u where id=$1";

const CLAIM_TOTP: &str = "
    update users set totp_last_used_step=$1 where id=$2 and (totp_last_used_step is null or
    totp_last_used_step<$1)";

const CLAIM_BACKUP: &str = "
    update backup_codes set used_at=clock_timestamp() where user_id=$1 and code_hash=$2 and
    used_at is null";

const TRUSTED_SESSION: &str = "
    select r.approved_by_device_id from auth_requests r left join devices d on
    d.id=r.approved_by_device_id where r.user_id=$1 and coalesce(r.approver_user_id,
    r.user_id)=$2 and r.integration_id=$3 and r.system=$4 and r.source_ip is not distinct from
    $5 and r.pam_service=$6 and r.status='approved' and (r.factor in ('totp', 'backup_code') or
    (r.factor='push' and d.user_id=$2 and not d.revoked and d.public_key is not null)) and
    (r.factor<>'push' or d.enrolled_at is null or r.decided_at>=d.enrolled_at) and
    r.detail->'ssh' is null and r.consumed_at >= $7 order by r.consumed_at desc limit 1";

const DUPLICATE: &str = "
    select to_json(r) from auth_requests r where user_id=$1 and coalesce(approver_user_id,
    user_id)=$2 and integration_id=$3 and system=$4 and source_ip is not distinct from $5 and
    pam_service=$6 and detail->>'attempt_id'=$7 and status='pending' and
    expires_at>clock_timestamp() order by created_at desc limit 1 for update";

const INSERT_REQUEST: &str = "
    insert into auth_requests as r(id, user_id, approver_user_id, integration_id, username,
    system, pam_service, source_ip, status, factor, approved_by_device_id, fail_mode_effective,
    detail, expires_at, created_at, decided_at) values(gen_random_uuid()::text, $1, $2, $3, $4,
    $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) returning to_json(r)";

const LOCK_USERS: &str = "
    select u.locked, u.id=r.user_id from users u join auth_requests r on u.id in (r.user_id,
    r.approver_user_id) where r.id=$1 order by u.id for update of u";

const LIVE_DEVICE: &str = "
    select enrolled_at from devices where id=$1 and user_id=$2 and not revoked and public_key is not null
    for update";

const LIVE_PHONE_DEVICE: &str = "
    select enrolled_at from devices where id=$1 and user_id=$2 and kind='phone' and not revoked and public_key is not null
    for update";

const REVOKE: &str = "
    update auth_requests as r set status=$1, factor=$2, decided_at=coalesce(decided_at,
    clock_timestamp()) where id=$3 returning to_json(r)";

const EXPIRE: &str = "
    update auth_requests set status='timeout', decided_at=coalesce(decided_at,
    clock_timestamp()) where consumed_at is null and status in ('pending', 'approved') and
    expires_at<=clock_timestamp() returning id, approved_by_device_id is null and factor='push'";

const POLICY: &str =
    "select to_json(p) from policies p where enabled and subject_type=$1 and subject_key=$2";
