//! Authentication history shares the transaction that changes the request.
//! Normal startup verifies the release receipt. Only explicit migration writes it.
use super::*;
pub use export::run as forward;
pub use rejection::{Attempt, Rejection, reject};
pub(crate) use snapshot::{iso, set_context};
use snapshot::{now, snapshot};
mod export;
pub mod migrate;
mod rejection;
mod snapshot;

pub struct History {
    node: String,
    version: String,
    pub retention: i64,
    sink: Option<export::Sink>,
}

impl History {
    pub async fn load(pool: &Pool) -> anyhow::Result<Self> {
        let db = pool.get().await?;
        let row = db.query_one(
            "select num_nonnulls(to_regclass('auth_outcomes'),to_regclass('auth_events'),
             to_regclass('auth_export_receipts')), (select value from settings where key='audit_schema')",
            &[],
        ).await?;
        let tables: i32 = row.get(0);
        let marker: Option<V> = row.get(1);
        let sink = export::Sink::load();
        anyhow::ensure!(
            tables == 3 && marker.is_some_and(|m| m["version"] == 1),
            "authentication history requires the backup-verified release migration"
        );
        Ok(Self {
            node: env("SERVER_NAME", "pushgate"),
            version: env("SERVER_VERSION", "unknown"),
            retention: num("AUDIT_RETENTION_DAYS", 365, 365, 36500),
            sink,
        })
    }
}

pub enum Event<'a> {
    Transition,
    Duplicate,
    Ignored,
    Consumed,
    Replay,
    Push {
        device: &'a str,
        channel: &'static str,
        attempt: u64,
        status: &'static str,
        reason: Option<&'static str>,
    },
    Socket(&'a str),
    Received(&'a str),
}
impl Event<'_> {
    fn name<'a>(&self, r: &'a V) -> &'a str {
        match self {
            Self::Transition => text(r, "status"),
            Self::Duplicate => "duplicate_start",
            Self::Ignored => "decision_ignored",
            Self::Consumed => "consumed",
            Self::Replay => "consume_rejected",
            Self::Push { .. } => "push",
            Self::Socket(_) => "websocket_written",
            Self::Received(_) => "device_received",
        }
    }
    fn enrich(&self, v: &mut V) {
        match self {
            Self::Transition | Self::Consumed => {}
            Self::Duplicate => v["reason"] = json!("same_attempt"),
            Self::Ignored => v["reason"] = json!("already_decided"),
            Self::Replay => v["reason"] = json!("replay"),
            Self::Push {
                device,
                channel,
                attempt,
                status,
                reason,
            } => {
                v["device_id"] = json!(device);
                v["channel"] = json!(channel);
                v["delivery_status"] = json!(status);
                v["attempt"] = json!(attempt);
                v["reason"] = json!(reason);
            }
            Self::Socket(id) | Self::Received(id) => {
                let socket = matches!(self, Self::Socket(_));
                v["device_id"] = json!(id);
                v["channel"] = json!(if socket { "websocket" } else { "device" });
                v["delivery_status"] = json!(if socket { "socket_written" } else { "received" });
            }
        }
    }
}

pub struct Journal<'a> {
    tx: Tx<'a>,
    history: &'a History,
    notifications: Vec<(&'static str, V)>,
}
impl<'a> std::ops::Deref for Journal<'a> {
    type Target = Tx<'a>;
    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

impl Gateway {
    pub async fn journal<'a>(
        &'a self,
        db: &'a mut deadpool_postgres::Client,
    ) -> Result<Journal<'a>> {
        Ok(Journal {
            tx: db.transaction().await?,
            history: &self.history,
            notifications: vec![],
        })
    }
    pub async fn delivery(&self, id: &str, event: Event<'_>) -> Result<()> {
        let mut db = self.pool.get().await?;
        let mut tx = self.journal(&mut db).await?;
        tx.record(id, event).await?;
        tx.commit().await
    }
}

impl Journal<'_> {
    pub async fn commit(self) -> Result<()> {
        self.tx.commit().await?;
        for (kind, event) in self.notifications {
            transport::syslog(kind, event);
        }
        Ok(())
    }

    pub async fn record(&mut self, id: &str, event: Event<'_>) -> Result<()> {
        let transition = matches!(event, Event::Transition);
        let cfg = self.history;
        let row = self.tx.query_one(REQUEST, &[&id]).await?;
        let r: V = row.get(0);
        let at = now();
        let kind = event.name(&r);
        if transition && matches!(kind, "approved" | "denied" | "timeout") {
            first_outcome(&self.tx, cfg, &r, at).await?;
        }
        let mut record = snapshot(cfg, &r, kind, at)?;
        event.enrich(&mut record);
        if let Some(name) = row.get::<_, Option<&str>>(1) {
            record["device_name"] = json!(name);
            record["device_kind"] = json!(row.get::<_, Option<&str>>(2));
        }
        if let Some(result) = self
            .tx
            .query_opt(
                "select outcome,occurred_at from auth_outcomes where request_id=$1",
                &[&id],
            )
            .await?
        {
            record["outcome"] = json!(result.get::<_, &str>(0));
            record["outcome_at"] = json!(iso(result.get(1)));
        }
        self.tx
            .execute(APPEND_HISTORY_LOG, &[&id, &record, &at])
            .await?;
        self.append_event(cfg, id, kind, at, record).await?;
        if transition && flag("SYSLOG_ENABLED") {
            let v: V = self.tx.query_one(SYSLOG_FIELDS, &[&id]).await?.get(0);
            self.notifications.push(("auth", v));
        }
        Ok(())
    }

    async fn append_event(
        &mut self,
        cfg: &History,
        id: &str,
        kind: &str,
        at: DateTime<Utc>,
        mut record: V,
    ) -> Result<String> {
        let retain = at + chrono::Duration::days(cfg.retention);
        let eid: String = self
            .tx
            .query_one(
                "insert into auth_events(id, request_id, event, created_at, retain_until, detail)
             values(gen_random_uuid()::text,$1,$2,$3,$4,$5) returning id",
                &[&id, &kind, &at, &retain, &record],
            )
            .await?
            .get(0);
        if flag("SYSLOG_ENABLED") {
            record["event_id"] = json!(eid);
            self.notifications.push(("auth_history", record));
        }
        Ok(eid)
    }
}

// The first decision survives a later revocation or expiry. When a request
// crosses versions, its prior auth log may predate the outcome table.
async fn first_outcome(tx: &Tx<'_>, cfg: &History, r: &V, at: DateTime<Utc>) -> Result<()> {
    let id = text(r, "id");
    let prior = tx
        .query_opt(
            "select status, factor, approved_by_device_id, decided_at, created_at
         from auth_log_entries where auth_request_id=$1 and status in ('approved','denied')
         order by created_at,id limit 1",
            &[&id],
        )
        .await?;
    let mut occurred = at;
    let outcome = if let Some(row) = &prior {
        occurred = row
            .get::<_, Option<DateTime<Utc>>>(3)
            .unwrap_or_else(|| row.get(4));
        row.get::<_, &str>(0)
    } else if r["status"] == "timeout" {
        occurred = date(&r["expires_at"])?;
        "unanswered"
    } else {
        if !r["decided_at"].is_null() {
            occurred = date(&r["decided_at"])?;
        }
        text(r, "status")
    };
    let mut detail = snapshot(cfg, r, outcome, occurred)?;
    detail["decision"] = json!(outcome);
    if let Some(row) = &prior {
        let factor: &str = row.get(1);
        detail["reason"] = json!(if factor == "push" { outcome } else { factor });
        detail["device_id"] = json!(row.get::<_, Option<&str>>(2));
        detail["decided_at"] = json!(row.get::<_, Option<DateTime<Utc>>>(3).map(iso));
    }
    tx.execute(INSERT_OUTCOME, &[&id, &outcome, &occurred, &detail])
        .await?;
    Ok(())
}

const INSERT_OUTCOME: &str = "
    insert into auth_outcomes(request_id,outcome,occurred_at,detail)
    values($1,$2,$3,$4) on conflict (request_id) do nothing";

const REQUEST: &str = "
    select to_json(r),d.name,d.kind from auth_requests r
    left join devices d on d.id=r.approved_by_device_id where r.id=$1";

const APPEND_HISTORY_LOG: &str = "
    insert into auth_log_entries(id, auth_request_id, user_id, approver_user_id, integration_id,
    username, system, pam_service, source_ip, status, factor, fail_mode_effective, detail,
    created_at, decided_at, approved_by_device_id) select gen_random_uuid()::text, id, user_id,
    approver_user_id, integration_id, username, system, pam_service, source_ip, status, factor,
    fail_mode_effective, detail::jsonb || jsonb_build_object('audit',$2::jsonb), $3, decided_at,
    approved_by_device_id from auth_requests where id=$1";
