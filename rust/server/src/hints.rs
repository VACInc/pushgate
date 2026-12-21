//! Short-lived broker display hints share the Python settings namespace.
//! Hints describe duration only. They never authorize a session.
use super::*;
use std::collections::BTreeSet;

pub struct Hints(BTreeSet<String>);

pub fn duration(v: &V) -> Option<u64> {
    v.as_u64().filter(|s| (1..=366 * 86400).contains(s))
}

fn valid_name(value: &V) -> Option<String> {
    value
        .as_str()
        .filter(|s| !s.trim().is_empty() && auth::text_fits(s, 128))
        .map(|s| s.trim().to_lowercase())
}

async fn live(tx: &Tx<'_>, now: i64) -> Result<Vec<(String, V)>> {
    let mut entries = Vec::new();
    for row in tx.query("select key,value from settings where starts_with(key,'session_hint:') order by key for update",&[]).await? {
        let key:String=row.get(0);
        let value:V=row.get(1);
        if value["expires_at"].as_i64().is_some_and(|ts|ts>now) {
            entries.push((key,value));
        } else {
            tx.execute("delete from settings where key=$1",&[&key]).await?;
        }
    }
    entries.sort_by_key(|(_, v)| v["created_at"].as_i64().unwrap_or(0));
    Ok(entries)
}

impl Hints {
    pub fn load() -> anyhow::Result<Self> {
        let mut ids = BTreeSet::new();
        for id in env("SESSION_HINT_CLIENT_IDS", "")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            anyhow::ensure!(
                id.chars().count() <= 128
                    && !id.chars().any(|c| c.is_whitespace() || c.is_control()),
                "invalid session hint client ID"
            );
            ids.insert(id.to_owned());
        }
        Ok(Self(ids))
    }

    pub async fn store(&self, g: &App, i: &V, p: &V) -> Result<V> {
        let client = text(i, "client_id");
        if !self.0.contains(client) {
            return Err(err(403, "session_hint_not_allowed"));
        }
        let user = valid_name(&p["username"]).ok_or_else(|| err(422, "invalid_username"))?;
        let systems = p["systems"]
            .as_array()
            .filter(|v| (1..=16).contains(&v.len()))
            .and_then(|v| v.iter().map(valid_name).collect::<Option<BTreeSet<_>>>())
            .ok_or_else(|| err(422, "invalid_systems"))?;
        let session = duration(&p["session_ttl_seconds"])
            .ok_or_else(|| err(422, "invalid_session_ttl_seconds"))?;
        let ttl = match p.get("ttl_seconds") {
            Some(v) => v
                .as_i64()
                .ok_or_else(|| err(422, "invalid_ttl_seconds"))?
                .clamp(15, 300),
            None => 120,
        };
        if !p["source_ip"].is_null()
            && !p["source_ip"]
                .as_str()
                .is_some_and(|s| auth::text_fits(s, 64))
        {
            return Err(err(422, "invalid_source_ip"));
        }
        let source = text(p, "source_ip");
        let resolved = match &g.names {
            Some(names) => names.display(source).await,
            None => None,
        };
        let name = resolved.as_deref().unwrap_or(source);
        let now = Utc::now().timestamp();
        let expires = now + ttl;
        let mut db = g.pool.get().await?;
        let tx = db.transaction().await?;
        let mut keep = Vec::new();
        for (key, v) in live(&tx, now).await? {
            let overlap = v["systems"].as_array().is_some_and(|list| {
                list.iter()
                    .filter_map(V::as_str)
                    .any(|s| systems.contains(s))
            });
            if v["username"] == user && overlap {
                tx.execute("delete from settings where key=$1", &[&key])
                    .await?;
            } else {
                keep.push(key);
            }
        }
        for key in keep.iter().take(keep.len().saturating_sub(63)) {
            tx.execute("delete from settings where key=$1", &[key])
                .await?;
        }
        let key = format!("session_hint:{}", pushgate_core::nonce());
        let value = json!({
            "username":user,"systems":systems,"source_ip":p["source_ip"],
            "source_name":(!name.is_empty()).then_some(name),"session_ttl_seconds":session,
            "created_at":now,"expires_at":expires,"client_id":client,
        });
        tx.execute(
            "insert into settings(key,value) values($1,$2)",
            &[&key, &value],
        )
        .await?;
        tx.commit().await?;
        Ok(
            json!({"ok":true,"session_ttl_seconds":session,"expires_at":history::iso(DateTime::from_timestamp(expires,0).unwrap())}),
        )
    }

    pub async fn take(
        &self,
        tx: &Tx<'_>,
        user: &str,
        system: &str,
        source: Option<&str>,
        name: Option<&str>,
    ) -> Result<Option<u64>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let system = system.to_lowercase();
        let user = user.to_lowercase();
        let sources = [source, name]
            .into_iter()
            .flatten()
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase)
            .collect::<Vec<_>>();
        let local = source.is_some_and(display::loopback);
        for (key, v) in live(tx, Utc::now().timestamp()).await?.into_iter().rev() {
            if v["username"] != user
                || !v["systems"]
                    .as_array()
                    .is_some_and(|s| s.iter().any(|item| item == &system))
            {
                continue;
            }
            let allowed = ["source_ip", "source_name"]
                .into_iter()
                .map(|field| text(&v, field))
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>();
            if !allowed.is_empty()
                && !allowed.iter().any(|s| {
                    sources.contains(&s.to_lowercase()) || local && s.eq_ignore_ascii_case(&system)
                })
            {
                continue;
            }
            tx.execute("delete from settings where key=$1", &[&key])
                .await?;
            if let Some(ttl) = duration(&v["session_ttl_seconds"]) {
                return Ok(Some(ttl));
            }
        }
        Ok(None)
    }
}
