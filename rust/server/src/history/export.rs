//! A transport receipt acknowledges a complete TCP write, not indexing at the sink.
use super::*;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

pub(super) struct Sink {
    host: String,
    port: u16,
    cooldown: chrono::Duration,
    node: String,
}

impl Sink {
    pub(super) fn load() -> Option<Self> {
        let host = env("AUDIT_GRAYLOG_HOST", "");
        if host.is_empty() {
            return None;
        }
        let node: String = env("SERVER_NAME", "pushgate")
            .chars()
            .take(64)
            .map(|c| {
                if c.is_ascii_alphanumeric() || "_.-".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        Some(Self {
            host,
            port: num("AUDIT_GRAYLOG_PORT", 5514, 1, 65535) as u16,
            cooldown: chrono::Duration::seconds(num("AUDIT_EXPORT_RETRY_SECONDS", 30, 1, 3600)),
            node: if node.is_empty() {
                "pushgate".into()
            } else {
                node
            },
        })
    }

    async fn send(&self, row: &tokio_postgres::Row) -> std::io::Result<()> {
        let mut payload: V = row.get(1);
        let fields = payload
            .as_object_mut()
            .ok_or(std::io::ErrorKind::InvalidData)?;
        fields.insert("audit_stream".into(), json!("pushgate_auth"));
        fields.insert("event_id".into(), json!(row.get::<_, &str>(0)));
        fields.insert("retention_until".into(), json!(iso(row.get(3))));
        let at = iso(row.get(2));
        let msg = format!(
            "<134>1 {at} {} pushgate - auth_history - {payload}",
            self.node
        );
        let mut stream = TcpStream::connect((self.host.as_str(), self.port)).await?;
        stream
            .write_all(format!("{} {msg}", msg.len()).as_bytes())
            .await
    }

    async fn flush(&self, pool: &Pool) -> Result<()> {
        let at = now();
        let mut db = pool.get().await?;
        let tx = db.transaction().await?;
        for row in tx.query(PENDING, &[&(at - self.cooldown)]).await? {
            let error = match tokio::time::timeout(Duration::from_secs(2), self.send(&row)).await {
                Ok(Ok(())) => None,
                Err(_) => Some("TimeoutError"),
                Ok(Err(e)) => Some(match e.kind() {
                    std::io::ErrorKind::ConnectionRefused => "ConnectionRefusedError",
                    std::io::ErrorKind::ConnectionReset => "ConnectionResetError",
                    std::io::ErrorKind::BrokenPipe => "BrokenPipeError",
                    _ => "OSError",
                }),
            };
            let status = if error.is_some() {
                "failed"
            } else {
                "transport_sent"
            };
            tx.execute(
                "insert into auth_export_receipts(id,event_id,status,error,created_at)
                        values(gen_random_uuid()::text,$1,$2,$3,$4)",
                &[&row.get::<_, &str>(0), &status, &error, &at],
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

pub async fn run(g: App) {
    let Some(sink) = &g.history.sink else {
        return;
    };
    loop {
        if sink.flush(&g.pool).await.is_err() {
            eprintln!("authentication history forwarding failed");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

const PENDING: &str = "
    select id,detail,created_at,retain_until from auth_events e where not exists (
        select from auth_export_receipts r where r.event_id=e.id
        and (r.status='transport_sent' or r.created_at>$1))
    order by created_at,id limit 20 for update skip locked";
