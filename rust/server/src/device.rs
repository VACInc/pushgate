use super::*;
use axum::extract::{
    Path, Query,
    ws::{Message, WebSocket, WebSocketUpgrade},
};
use data_encoding::BASE64;
use p256::{elliptic_curve::sec1::ToEncodedPoint, pkcs8::DecodePublicKey};
use ring::signature::{self, UnparsedPublicKey};

pub fn key(kind: &str, encoded: &str) -> Result<UnparsedPublicKey<Vec<u8>>> {
    let bad = || {
        err(422, "bad_public_key").msg(if kind == "ecdsa_p256" {
            "public_key must be base64 for an X.509 SubjectPublicKeyInfo DER P-256 public key"
        } else {
            "public_key must be base64 for a raw 32-byte Ed25519 public key"
        })
    };
    let raw = BASE64.decode(encoded.as_bytes()).map_err(|_| bad())?;
    match kind {
        "ed25519" if raw.len() == 32 => Ok(UnparsedPublicKey::new(&signature::ED25519, raw)),
        "ecdsa_p256" => {
            let pk = p256::PublicKey::from_public_key_der(&raw).map_err(|_| bad())?;
            Ok(UnparsedPublicKey::new(
                &signature::ECDSA_P256_SHA256_ASN1,
                pk.to_encoded_point(false).as_bytes().to_vec(),
            ))
        }
        _ => Err(bad()),
    }
}
fn verify(d: &V, sig: &str, msg: &str) -> Result<()> {
    if d["public_key"].is_null() {
        return Err(err(403, "device_not_enrolled"));
    }
    let bad = || err(403, "bad_device_signature");
    key(text(d, "key_type"), text(d, "public_key"))
        .map_err(|_| bad())?
        .verify(
            msg.as_bytes(),
            &BASE64.decode(sig.as_bytes()).map_err(|_| bad())?,
        )
        .map_err(|_| bad())
}
async fn device(tx: &Tx<'_>, id: &str) -> Result<V> {
    Ok(tx
        .query_opt(
            "select to_json(d) from devices d where id=$1 and not revoked for update",
            &[&id],
        )
        .await?
        .ok_or_else(|| err(404, "device_not_found"))?
        .get(0))
}
async fn remember(tx: &Tx<'_>, id: &str, n: &str) -> Result<()> {
    if n.is_empty() || n.len() > 128 || tx.execute(REMEMBER_NONCE, &[&id, &n]).await? != 1 {
        return Err(err(409, "replay").msg("nonce already used"));
    }
    Ok(())
}
pub async fn update(
    State(g): State<App>,
    Path(id): Path<String>,
    uri: Uri,
    body: Bytes,
) -> Result<Json<V>> {
    let p = parse(&body)?;
    let mut db = g.pool.get().await?;
    let tx = db.transaction().await?;
    let d = device(&tx, &id).await?;
    let token = p["push_token"].as_str();
    let action = if uri.path().ends_with("/enroll") {
        if !d["public_key"].is_null() {
            return Err(err(409, "enrollment_consumed"));
        }
        if !equal(
            text(&d, "enrollment_token_hash"),
            &hash(required(&p, "enrollment_token")?),
        ) {
            return Err(err(403, "bad_enrollment_token"));
        }
        if d["enrollment_expires_at"].is_null() || date(&d["enrollment_expires_at"])? <= Utc::now()
        {
            return Err(err(403, "enrollment_token_expired"));
        }
        let kind = p["key_type"].as_str().unwrap_or("ed25519");
        let public = required(&p, "public_key")?;
        key(kind, public)?;
        push::validate(token.unwrap_or(""))?;
        if tx.execute(ENROLL, &[&public, &kind, &token, &id]).await? != 1 {
            return Err(err(409, "enrollment_consumed"));
        }
        "device.enroll"
    } else {
        let ts = required(&p, "timestamp")?;
        let n = required(&p, "nonce")?;
        let token = token.ok_or_else(|| err(422, "invalid_payload"))?;
        g.clock(ts)?;
        verify(
            &d,
            required(&p, "signature")?,
            &format!("push_token.{id}.{ts}.{n}.{token}"),
        )?;
        push::validate(token)?;
        auth::prune(&tx, g.window).await?;
        remember(&tx, &id, n).await?;
        tx.execute(
            "update devices set push_token=$1 where id=$2",
            &[&token, &id],
        )
        .await?;
        "device.push_token.update"
    };
    audit(
        &tx,
        &format!("device:{id}"),
        action,
        "device",
        Some(&id),
        json!({}),
    )
    .await?;
    let v = admin::public(device(&tx, &id).await?);
    let notice = if action == "device.enroll" {
        registration::notice(&tx, &d, &v, &p).await?
    } else {
        None
    };
    tx.commit().await?;
    registration::send(&g, notice);
    Ok(data(v))
}
pub async fn received(
    State(g): State<App>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<V>> {
    let p = parse(&body)?;
    let did = required(&p, "device_id")?;
    let ts = p["timestamp"]
        .as_i64()
        .ok_or_else(|| err(422, "invalid_payload"))?
        .to_string();
    let nonce = required(&p, "nonce")?;
    if !(16..=128).contains(&nonce.len()) {
        return Err(err(422, "invalid_payload"));
    }
    let mut db = g.pool.get().await?;
    let mut tx = g.journal(&mut db).await?;
    let user: String = tx
        .query_opt(
            "select coalesce(approver_user_id,user_id) from auth_requests where id=$1",
            &[&id],
        )
        .await?
        .ok_or_else(missing)?
        .get(0);
    let d: V = tx
        .query_opt(
            "select to_json(d) from devices d where id=$1 and user_id=$2 and not revoked",
            &[&did, &user],
        )
        .await?
        .ok_or_else(|| err(403, "device_rejected"))?
        .get(0);
    g.clock(&ts)?;
    verify(
        &d,
        required(&p, "signature")?,
        &format!("received.{did}.{id}.{ts}.{nonce}"),
    )
    .map_err(|_| err(403, "bad_device_signature"))?;
    remember(&tx, did, nonce).await?;
    tx.record(&id, Event::Received(did)).await?;
    tx.commit().await?;
    Ok(data(json!({"received":true})))
}

pub async fn decision(
    State(g): State<App>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<V>> {
    let p = parse(&body)?;
    let did = required(&p, "device_id")?;
    let choice = required(&p, "decision")?;
    let bio = p
        .get("biometric_verified")
        .unwrap_or(&V::Bool(false))
        .as_bool()
        .ok_or_else(|| err(422, "invalid_payload"))?;
    if !matches!(choice, "approve" | "deny") {
        return Err(err(422, "invalid_payload"));
    }
    decide(&g, id, &p, did, choice, bio)
        .await
        .map_err(|e| e.metadata(json!({"decision_device":did})))
}

async fn decide(g: &App, id: String, p: &V, did: &str, choice: &str, bio: bool) -> Result<Json<V>> {
    let mut db = g.pool.get().await?;
    // Verify on a plain read first. Re-read under the usual locks below so
    // a concurrent rotation, revocation or lockout stays authoritative.
    let signed = format!("{id}.{choice}.{bio}");
    let signature = required(p, "signature")?;
    let before = db
        .query_opt(
            "select to_json(d) from auth_requests r left join devices d on d.id=$2
         and d.user_id=coalesce(r.approver_user_id,r.user_id) and not d.revoked where r.id=$1",
            &[&id, &did],
        )
        .await?
        .ok_or_else(missing)?;
    let current = before
        .get::<_, Option<V>>(0)
        .ok_or_else(|| err(403, "device_rejected"))?;
    verify(&current, signature, &signed)?;
    let mut tx = g.journal(&mut db).await?;
    let (r, locked) = auth::locked(&tx, &id).await?;
    let d = device(&tx, did).await.map_err(|e| {
        if e.0 == StatusCode::NOT_FOUND {
            err(403, "device_rejected")
        } else {
            e
        }
    })?;
    if d["user_id"] != auth::approver(&r) {
        return Err(err(403, "device_rejected"));
    }
    if r["detail"]["ssh"]["kind"] == "broker_consent" && d["kind"] != "phone" {
        return Err(err(403, "device_rejected").msg("phone device required"));
    }
    verify(&d, signature, &signed)?;
    if let Some(reason) = locked {
        return Err(err(
            403,
            if reason == "lockout" {
                "principal_locked"
            } else {
                "approver_locked"
            },
        ));
    }
    if r["status"] != "pending" {
        tx.record(&id, Event::Ignored).await?;
        tx.commit().await?;
        return Ok(data(
            json!({"id":id,"status":r["status"],"first_response_wins":true}),
        ));
    }
    if choice == "approve"
        && !bio
        && (d["require_biometric"] == true || r["detail"]["require_biometric"] != false)
    {
        return Err(
            err(403, "biometric_required").msg("approval requires biometric or device credential")
        );
    }
    let now = Utc::now();
    let status = if now >= date(&r["expires_at"])? {
        "timeout"
    } else if choice == "approve" {
        "approved"
    } else {
        "denied"
    };
    if status == "approved" && r["detail"]["ssh"]["members"].is_object() {
        let ttl = r["detail"]["session_ttl_seconds"]
            .as_i64()
            .filter(|t| (1..=43200).contains(t))
            .ok_or_else(|| err(403, "invalid_group"))?;
        let end = now + chrono::Duration::seconds(ttl);
        tx.execute(
            "update auth_requests set expires_at=$1 where id=$2",
            &[&end, &id],
        )
        .await?;
    }
    tx.execute(
        "update auth_requests set status=$1,decided_at=$2,approved_by_device_id=$3 where id=$4",
        &[&status, &now, &(status != "timeout").then_some(did), &id],
    )
    .await?;
    audit(
        &tx,
        &format!("device:{did}"),
        "auth.decision",
        "auth_request",
        Some(&id),
        json!({"decision":choice,"status":status,"biometric_verified":bio}),
    )
    .await?;
    tx.record(&id, Event::Transition).await?;
    tx.commit().await?;
    if status != "timeout" {
        events::answered()
    }
    push::notify(g, &id, 0);
    Ok(data(
        json!({"id":id,"status":status,"allowed":status=="approved"}),
    ))
}
pub async fn ws(
    State(g): State<App>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    upgrade: WebSocketUpgrade,
) -> Result<Response> {
    let mut db = g.pool.get().await?;
    let tx = db.transaction().await?;
    let d = device(&tx, &id).await?;
    let param = |k: &str| {
        q.get(k)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| err(403, "missing_device_signature"))
    };
    let ts = param("timestamp")?;
    let n = param("nonce")?;
    g.clock(ts)?;
    verify(&d, param("signature")?, &format!("ws.{id}.{ts}.{n}"))?;
    auth::prune(&tx, g.window).await?;
    remember(&tx, &id, n).await?;
    tx.commit().await?;
    Ok(upgrade.on_upgrade(move |socket| stream(g, d, socket)))
}
async fn send_if_current(g: &App, socket: &mut WebSocket, d: &V, value: V) -> Result<()> {
    let valid = g
        .pool
        .get()
        .await?
        .query_opt(
            "select 1 from devices where id=$1 and public_key=$2 and user_id=$3 and not revoked",
            &[&text(d, "id"), &text(d, "public_key"), &text(d, "user_id")],
        )
        .await?
        .is_some();
    if !valid {
        let _ = socket
            .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                code: 1008,
                reason: "".into(),
            })))
            .await;
        return Err(err(403, "device_rejected"));
    }
    if !matches!(
        tokio::time::timeout(
            Duration::from_secs(5),
            socket.send(Message::Text(value.to_string().into()))
        )
        .await,
        Ok(Ok(()))
    ) {
        return Err(err(408, "disconnected"));
    }
    Ok(())
}
async fn stream(g: App, d: V, mut socket: WebSocket) {
    let _ = reconcile(&g, &d, &mut socket).await;
}
async fn reconcile(g: &App, d: &V, socket: &mut WebSocket) -> Result<()> {
    let mut changed = g.change.subscribe();
    let mut seen = HashMap::<String, V>::new();
    let mut initial = true;
    let interval = env("WS_RECONCILE_SECONDS", "5")
        .parse::<f64>()
        .ok()
        .filter(|s| (0.1..=300.).contains(s))
        .unwrap_or(5.);
    let mut timer = tokio::time::interval(Duration::from_secs_f64(interval));
    timer.tick().await;
    loop {
        let ids = seen.keys().cloned().collect::<Vec<_>>();
        let mut cursor = String::new();
        loop {
            let db = g.pool.get().await?;
            let Some(cur) = db
                .query_opt(
                    CURRENT_DEVICE,
                    &[&text(d, "id"), &text(d, "public_key"), &text(d, "user_id")],
                )
                .await?
            else {
                let _ = socket
                    .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                        code: 1008,
                        reason: "".into(),
                    })))
                    .await;
                return Ok(());
            };
            let rows = db
                .query(
                    PENDING_PAGE,
                    &[&text(d, "user_id"), &ids, &cursor, &(d["kind"] == "phone")],
                )
                .await?;
            drop(db);
            let mut page = vec![];
            for row in &rows {
                let r: V = row.get(0);
                cursor = text(&r, "id").to_string();
                if r["status"] == "pending" {
                    if seen
                        .insert(cursor.clone(), r["expires_at"].clone())
                        .as_ref()
                        == Some(&r["expires_at"])
                    {
                        continue;
                    }
                } else {
                    seen.remove(&cursor);
                }
                let msg = push::event(g, &r, cur.get(0));
                if initial {
                    page.push(msg["data"].clone())
                } else {
                    send_if_current(g, socket, d, msg).await?;
                    if r["status"] == "pending" {
                        g.delivery(&cursor, Event::Socket(text(d, "id"))).await?;
                    }
                }
            }
            if initial {
                send_if_current(g, socket, d, json!({"type":"pending","data":page})).await?;
                for item in &page {
                    g.delivery(text(item, "id"), Event::Socket(text(d, "id")))
                        .await?;
                }
            }
            if rows.len() < 100 {
                break;
            }
        }
        initial = false;
        loop {
            tokio::select! {
                _=timer.tick()=>break,
                msg=socket.recv()=>if !matches!(msg,Some(Ok(Message::Ping(_)|Message::Pong(_)))){
                    let _=socket.send(Message::Close(Some(axum::extract::ws::CloseFrame{code:1008,reason:"".into()}))).await;
                    return Ok(());
                },
                notice=changed.recv()=>match notice {
                    Err(_) | Ok(events::Wake::Reconcile)=>break,
                    Ok(events::Wake::Security(device)) if d["id"]==device=>{
                        send_if_current(g,socket,d,json!({"type":"device_security_changed","data":{"id":device}})).await?;
                    }
                    Ok(events::Wake::Request{device,id,pending}) if d["id"]==device=>{
                        // Only the two identifiers cross the fan-out boundary.
                        // Rebuild the entire message even for a repeated wake.
                        let Some(row)=g.pool.get().await?.query_opt(MATERIALIZE,
                            &[&id,&text(d,"user_id"),&device,&pending]).await? else {continue};
                        let r:V=row.get(0);
                        send_if_current(g,socket,d,push::event(g,&r,row.get(1))).await?;
                        if r["status"]=="pending" {
                            g.delivery(&id,Event::Socket(&device)).await?;
                            seen.insert(id,r["expires_at"].clone());
                        } else {seen.remove(&id);}
                    }
                    _=>{}
                }
            }
        }
    }
}

const MATERIALIZE: &str = "
    select to_json(r),d.require_biometric from auth_requests r join devices d
    on d.user_id=coalesce(r.approver_user_id,r.user_id)
    where r.id=$1 and d.user_id=$2 and d.id=$3
    and (d.kind='phone' or coalesce(r.detail->'ssh'->>'kind', '')<>'broker_consent')
    and (r.status<>'pending' or ($4 and r.expires_at>clock_timestamp()))";

const REMEMBER_NONCE: &str = "
    insert into device_nonces(device_id, nonce, created_at) values($1, $2, clock_timestamp()) on
    conflict do nothing";

const ENROLL: &str = "
    update devices set public_key=$1, key_type=$2, push_token=$3, enrollment_token_hash=null,
    enrollment_expires_at=null, enrolled_at=clock_timestamp() where id=$4 and
    enrollment_expires_at>clock_timestamp()";

const CURRENT_DEVICE: &str = "
    select require_biometric from devices where id=$1 and public_key=$2 and not revoked and
    user_id=$3";

const PENDING_PAGE: &str = "
    select to_json(r) from auth_requests r where coalesce(approver_user_id, user_id)=$1 and
    ($4 or coalesce(r.detail->'ssh'->>'kind', '')<>'broker_consent') and
    ((status='pending' and expires_at>clock_timestamp()) or (status<>'pending' and
    id=any($2::text[]))) and id>$3 order by id limit 100";
