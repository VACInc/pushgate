//! Explicit, backup-verified PostgreSQL upgrade. Never called on normal startup.
use super::*;
use anyhow::{Context, ensure};
use ring::digest;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

fn regular(path: &Path) -> anyhow::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let info = file.metadata()?;
    ensure!(
        info.is_file() && info.len() > 0,
        "missing backup or receipt"
    );
    Ok(file)
}

fn verified_digest(path: &Path, database: &str) -> anyhow::Result<String> {
    let receipt: V = serde_json::from_reader(regular(path)?)?;
    let created = text(&receipt, "created_at").parse::<DateTime<Utc>>()?;
    let age = Utc::now() - created;
    ensure!(
        (chrono::Duration::zero()..=chrono::Duration::hours(4)).contains(&age),
        "backup receipt must be fresh"
    );
    ensure!(
        receipt["database"] == database && receipt["verified"] == true,
        "backup receipt does not match the target database"
    );
    let mut file = regular(&path.with_file_name("database.dump"))?;
    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        ctx.update(&buffer[..n]);
    }
    let actual = data_encoding::HEXLOWER.encode(ctx.finish().as_ref());
    ensure!(
        receipt["sha256"] == actual,
        "backup archive checksum differs"
    );
    Ok(actual)
}

pub async fn run(db: &mut deadpool_postgres::Client, path: &Path) -> anyhow::Result<()> {
    let name: String = db.query_one("select current_database()", &[]).await?.get(0);
    let checksum = verified_digest(path, &name).context("backup verification failed")?;
    let cfg = History {
        node: "migration".into(),
        version: "history".into(),
        retention: num("AUDIT_RETENTION_DAYS", 365, 365, 36500),
        sink: None,
    };
    let tx = db.transaction().await?;
    tx.batch_execute(include_str!("../../schema.sql"))
        .await
        .map_err(|e| anyhow::anyhow!("schema migration failed ({:?})", e.code()))?;
    let at = now();
    let retain = at + chrono::Duration::days(cfg.retention);
    let mut outcomes = 0;
    let mut imported = 0;
    // Keyset batches avoid holding the entire history in memory.
    let mut cursor = String::new();
    loop {
        let rows = tx.query(TERMINAL, &[&cursor]).await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let r: V = row.get(0);
            first_outcome(&tx, &cfg, &r, at)
                .await
                .map_err(|_| anyhow::anyhow!("outcome backfill failed"))?;
            cursor = text(&r, "id").to_owned();
            outcomes += 1;
        }
    }
    cursor.clear();
    loop {
        let rows = tx.query(HISTORICAL, &[&cursor]).await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            cursor = row.get(0);
            let r: V = row.get(1);
            let created: DateTime<Utc> = row.get(2);
            let event = format!("historical_{}", text(&r, "status"));
            let detail = snapshot(&cfg, &r, &event, created)
                .map_err(|_| anyhow::anyhow!("invalid historical timestamp"))?;
            imported += tx
                .execute(
                    INSERT_HISTORY,
                    &[&cursor, &text(&r, "id"), &event, &created, &retain, &detail],
                )
                .await?;
        }
    }
    let marker = json!({"version":1,"backup_sha256":checksum,"migrated_at":iso(at)});
    tx.execute(
        "insert into settings(key,value) values('audit_schema',$1)
        on conflict(key) do update set value=excluded.value",
        &[&marker],
    )
    .await?;
    tx.commit().await?;
    println!(
        "{}",
        json!({"historical_events":imported,"outcomes_checked":outcomes,"schema_version":1})
    );
    Ok(())
}

const TERMINAL: &str = "
    select to_json(r) from auth_requests r where r.id>$1
    and status in ('approved','denied','timeout')
    and not exists(select from auth_outcomes where request_id=r.id)
    order by r.id limit 256";

const INSERT_HISTORY: &str = "
    insert into auth_events(id, request_id, event, created_at, retain_until, detail)
    values($1,$2,$3,$4,$5,$6) on conflict (id) do nothing";

// Historical rows keep their original status, factor, device and timestamp.
// Using today's final state for every row would rewrite the decision history.
const HISTORICAL: &str = "
    select l.id,to_jsonb(r)||jsonb_build_object('status',l.status,'factor',l.factor,
        'decided_at',l.decided_at,'approved_by_device_id',l.approved_by_device_id),l.created_at
    from auth_log_entries l join auth_requests r on r.id=l.auth_request_id
    where l.id>$1 and not exists(select from auth_events e where e.id=l.id)
    order by l.id limit 256";
