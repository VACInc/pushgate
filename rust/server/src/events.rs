// PostgreSQL owns all decisions. Redis only wakes subscribers and mirrors pending state.
use super::*;
use futures_util::StreamExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::time::{sleep, timeout};
static MISSED: AtomicUsize = AtomicUsize::new(0);
pub fn answered() {
    MISSED.store(0, Ordering::Relaxed)
}
pub fn unanswered() {
    let count = MISSED.fetch_add(1, Ordering::Relaxed) + 1;
    eprintln!("push_unanswered streak={count}");
    if count >= 3 {
        eprintln!("push_channel_suspect streak={count}")
    }
}
#[derive(Clone)]
pub enum Wake {
    Reconcile,
    Security(String),
    Request {
        device: String,
        id: String,
        pending: bool,
    },
}

fn wake(g: &Gateway, device: &str, event: &V) {
    let wake = match text(event, "type") {
        "device_security_changed" => Wake::Security(device.into()),
        kind @ ("auth_request" | "auth_decided") => {
            let Some(id) = event["data"]["id"].as_str().filter(|s| s.len() <= 36) else {
                return;
            };
            Wake::Request {
                device: device.into(),
                id: id.into(),
                pending: kind == "auth_request",
            }
        }
        _ => return,
    };
    let _ = g.change.send(wake);
}

async fn subscribe(g: &App, client: &redis::Client) -> redis::RedisResult<()> {
    let mut sub = client.get_async_pubsub().await?;
    sub.psubscribe("duohome:device:*").await?;
    let _ = g.change.send(Wake::Reconcile);
    let mut messages = sub.on_message();
    while let Some(message) = messages.next().await {
        if let Some(device) = message.get_channel_name().strip_prefix("duohome:device:")
            && device.len() <= 36
            && let Ok(event) = serde_json::from_slice::<V>(message.get_payload_bytes())
        {
            wake(g, device, &event);
        }
    }
    Ok(())
}
pub async fn listen(g: App) {
    let Some(client) = &g.redis else { return };
    loop {
        let _ = subscribe(&g, client).await;
        sleep(Duration::from_secs(1)).await;
    }
}
async fn publish(g: &Gateway, pipe: &redis::Pipeline) -> bool {
    let Some(client) = &g.redis else {
        return false;
    };
    matches!(
        timeout(Duration::from_millis(500), async {
            let mut conn = client.get_multiplexed_async_connection().await?;
            pipe.query_async::<()>(&mut conn).await
        })
        .await,
        Ok(Ok(()))
    )
}

pub async fn security(g: &Gateway, device: &str) {
    let event = json!({"type":"device_security_changed","data":{"id":device}});
    let mut pipe = redis::pipe();
    pipe.cmd("PUBLISH")
        .arg(format!("duohome:device:{device}"))
        .arg(event.to_string())
        .ignore();
    if !publish(g, &pipe).await {
        wake(g, device, &event);
    }
}

pub async fn mirror(g: &App, r: &V, events: &[(V, V)], ttl: i64) {
    let mut pipe = redis::pipe();
    let key = format!("duohome:auth:{}", text(r, "id"));
    if r["status"] == "pending" {
        pipe.cmd("SETEX")
            .arg(key)
            .arg(ttl.max(1))
            .arg(r.to_string())
            .ignore();
    } else {
        pipe.cmd("DEL").arg(key).ignore();
    }
    for (d, e) in events {
        pipe.cmd("PUBLISH")
            .arg(format!("duohome:device:{}", text(d, "id")))
            .arg(e.to_string())
            .ignore();
    }
    if !publish(g, &pipe).await {
        for (d, event) in events {
            wake(g, text(d, "id"), event);
        }
    }
}
