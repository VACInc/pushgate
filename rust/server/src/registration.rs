//! Registering an approval device: who may do it and who is told about it.
//! A device can approve logins once it holds a public key and is not revoked.
use super::*;

/// An alert that a new approval device exists, and the phones that get it.
/// Recipients are read in the transaction that registers the device.
pub struct Notice {
    event: V,
    targets: Vec<V>,
}

fn registers(before: &V, p: &V) -> bool {
    let key = &p["public_key"];
    (!key.is_null() && *key != before["public_key"])
        || (before["revoked"] == true && p["revoked"] == false)
}

/// Write scope alone cannot add a device that approves logins. Returns the
/// device as it was when this request registers one, null for a new device.
pub async fn authorize(tx: &Tx<'_>, auth: &V, m: &str, path: &[&str], p: &V) -> Result<Option<V>> {
    let before = match (m, path) {
        ("POST", ["devices"]) => (!p["public_key"].is_null()).then_some(V::Null),
        ("POST", ["devices", _, "rotation"]) => None,
        ("PATCH", ["devices", id]) => {
            let row = tx
                .query_opt(
                    "select to_json(d) from devices d where id=$1 for update",
                    &[id],
                )
                .await?;
            match row.map(|row| row.get(0)) {
                Some(before) if registers(&before, p) => Some(before),
                _ => return Ok(None),
            }
        }
        _ => return Ok(None),
    };
    if auth["permissions"]["admin"] != true {
        return Err(err(403, "admin_required"));
    }
    Ok(before)
}

// The phone that loses this record to a new key. A rotated record has no key
// but keeps its last endpoint. The same endpoint enrolling again is that phone.
fn replaced(before: &V, p: &V) -> Option<V> {
    let endpoint = text(before, "push_token");
    let active = before["revoked"] == false && !endpoint.is_empty();
    let moved = !before["public_key"].is_null() || before["push_token"] != p["push_token"];
    (active && moved).then(|| json!({"id":before["id"],"push_token":endpoint}))
}

pub async fn notice(tx: &Tx<'_>, before: &V, device: &V, p: &V) -> Result<Option<Notice>> {
    if device["public_key"].is_null() || device["revoked"] == true {
        return Ok(None);
    }
    let id = text(device, "id");
    let mut targets: Vec<V> = tx
        .query(TARGETS, &[&id])
        .await?
        .iter()
        .map(|row| row.get(0))
        .collect();
    targets.extend(replaced(before, p));
    let event = json!({"type":"device_registered","data":{
        "id":id,
        "name":device["name"],
        "kind":device["kind"],
        "push_title":"PushGate",
        "push_text":display::registration(text(device, "name"), id),
    }});
    Ok(Some(Notice { event, targets }))
}

/// Send the alert in the background so registration stands even if delivery fails.
pub fn send(g: &App, notice: Option<Notice>) {
    let Some(Notice { event, targets }) = notice else {
        return;
    };
    let g = g.clone();
    tokio::spawn(async move { push::alert(&g, &targets, &event).await });
}

const TARGETS: &str = "
    select json_build_object('id', id, 'push_token', push_token) from devices where id<>$1 and
    not revoked and public_key is not null order by created_at, id";
