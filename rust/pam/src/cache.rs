use crate::config::Config;
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use pushgate_core::{equal, hash, totp};
use serde_json::{Value as V, json};
use std::{
    fs::{DirBuilder, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

pub fn time(v: &V) -> Result<DateTime<Utc>> {
    Ok(v.as_str()
        .ok_or_else(|| anyhow::anyhow!("timestamp"))?
        .parse()?)
}
fn private(f: &File) -> Result<()> {
    let m = f.metadata()?;
    ensure!(
        m.is_file()
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.mode() & 0o077 == 0
            && m.size() <= 1048576,
        "unsafe cache"
    );
    Ok(())
}
fn hashes(v: &V) -> Result<Vec<String>> {
    if v.is_null() {
        return Ok(vec![]);
    }
    let items: Vec<String> = serde_json::from_value(v.clone())?;
    ensure!(items.iter().all(|s| !s.is_empty()), "invalid hash");
    Ok(items)
}
fn tombstones(v: &V) -> Result<V> {
    let mut map = v
        .get("backup_code_tombstones")
        .cloned()
        .unwrap_or(json!({}));
    for (k, t) in map
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("bad tombstone"))?
    {
        ensure!(!k.is_empty(), "empty key");
        time(t)?;
    }
    for h in hashes(&v["used_backup_code_hashes"])? {
        if map.get(&h).is_none() {
            time(&v["updated_at"])?;
            map[h] = v["updated_at"].clone()
        }
    }
    Ok(map)
}
fn apply(v: &mut V, map: V) -> Result<()> {
    let obj = map.as_object().unwrap();
    if v.get("backup_code_hashes").is_some() {
        v["backup_code_hashes"] = json!(
            hashes(&v["backup_code_hashes"])?
                .into_iter()
                .filter(|h| !obj.contains_key(h))
                .collect::<Vec<_>>()
        );
    }
    if obj.is_empty() {
        let v = v.as_object_mut().unwrap();
        v.remove("backup_code_tombstones");
        v.remove("used_backup_code_hashes");
    } else {
        v["used_backup_code_hashes"] = json!(obj.keys().collect::<Vec<_>>());
        v["backup_code_tombstones"] = map;
    }
    Ok(())
}

fn check_root(root: &Path) -> Result<()> {
    let m = root.symlink_metadata()?;
    ensure!(
        root.canonicalize()? == *root
            && m.is_dir()
            && m.uid() == rustix::process::geteuid().as_raw()
            && m.mode() & 0o077 == 0,
        "unsafe cache"
    );
    Ok(())
}

#[derive(PartialEq, Eq)]
pub enum Decision {
    Deny,
    Open,
    Code,
}

pub struct Cache<'a> {
    cfg: &'a Config,
    user: &'a str,
    path: PathBuf,
    binding: V,
}
impl<'a> Cache<'a> {
    pub fn new(cfg: &'a Config, user: &'a str) -> Result<Self> {
        let root = &cfg.cache;
        ensure!(root.is_absolute(), "relative cache");
        if root.try_exists()? {
            check_root(root)?;
        }
        let binding = json!({"server":cfg.server,"client_id":cfg.client,"username":user,"approver_username":cfg.approver,"system":cfg.system});
        Ok(Self {
            cfg,
            user,
            path: root.join(format!("{}.json", hash(user))),
            binding,
        })
    }
    fn lock(&self) -> Result<File> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.cfg.cache)?;
        check_root(&self.cfg.cache)?;
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(self.path.with_extension("lock"))?;
        private(&f)?;
        f.lock()?;
        Ok(f)
    }
    fn read(&self) -> Result<V> {
        let f = match OpenOptions::new()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .open(&self.path)
        {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(V::Null),
            r => r?,
        };
        private(&f)?;
        let v: V = serde_json::from_reader(f)?;
        ensure!(v["username"] == self.user, "wrong user");
        Ok(v)
    }
    fn save(&self, v: &V) -> Result<()> {
        let mut f = tempfile::NamedTempFile::new_in(&self.cfg.cache)?;
        f.write_all(&serde_json::to_vec(v)?)?;
        f.as_file().sync_all()?;
        f.persist(&self.path).map_err(|e| e.error)?;
        File::open(&self.cfg.cache)?.sync_all()?;
        Ok(())
    }
    pub fn accept(&self, mut new: V, spent: Option<&str>) -> Result<()> {
        ensure!(new["username"] == self.user, "wrong principal");
        let ts = time(&new["updated_at"])?;
        let _lock = self.lock()?;
        let old = self.read()?;
        let mut map = tombstones(&old)?;
        if !old.is_null()
            && ts <= time(old.get("server_snapshot_at").unwrap_or(&old["updated_at"]))?
        {
            new = old.clone();
        } else {
            let incoming = hashes(&new["backup_code_hashes"])?;
            map.as_object_mut()
                .unwrap()
                .retain(|k, _| incoming.contains(k));
            new["binding"] = self.binding.clone();
            new["server_snapshot_at"] = new["updated_at"].clone();
        }
        if let Some(c) = spent {
            map[hash(c)] = json!(Utc::now().to_rfc3339())
        }
        if let Some(last) = old["last_totp_counter"].as_i64() {
            new["last_totp_counter"] =
                json!(last.max(new["last_totp_counter"].as_i64().unwrap_or(-1)));
        }
        apply(&mut new, map)?;
        self.save(&new)
    }
    pub fn check(&self, code: Option<&str>, outage: bool) -> Result<bool> {
        Ok(self.decision(code, outage)? != Decision::Deny)
    }

    pub fn decision(&self, code: Option<&str>, outage: bool) -> Result<Decision> {
        // Snapshots are replaced atomically. Only an offline spend needs a
        // write lock. A read-only cache must still allow online approval.
        let _lock = if outage && code.is_some_and(|s| !s.is_empty()) {
            Some(self.lock()?)
        } else {
            None
        };
        let mut v = self.read()?;
        if v.is_null() || (self.cfg.pam && v["binding"] != self.binding) || self.cfg.max_age == 0 {
            return Ok(Decision::Deny);
        }
        let age = Utc::now() - time(&v["updated_at"])?;
        if age < chrono::Duration::seconds(-300)
            || age > chrono::Duration::seconds(self.cfg.max_age)
        {
            return Ok(Decision::Deny);
        }
        let fallback = if outage && v["fail_mode"] == "open" {
            Decision::Open
        } else {
            Decision::Deny
        };
        let mut spent = tombstones(&v)?;
        if let Some(c) = code.filter(|s| !s.is_empty()) {
            let last = if v["last_totp_counter"].is_null() {
                -1
            } else {
                serde_json::from_value(v["last_totp_counter"].clone())?
            };
            if let Some(step) = v["totp_secret"]
                .as_str()
                .and_then(|s| totp(s, c, Utc::now().timestamp(), last))
            {
                v["last_totp_counter"] = json!(step);
            } else {
                let h = hash(c);
                if spent.get(&h).is_some()
                    || !hashes(&v["backup_code_hashes"])?
                        .iter()
                        .any(|k| equal(k, &h))
                {
                    return Ok(fallback);
                }
                spent[h] = json!(Utc::now().to_rfc3339());
                apply(&mut v, spent)?;
            }
            if outage {
                self.save(&v)?
            }
            return Ok(Decision::Code);
        }
        Ok(fallback)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cfg(tmp: &tempfile::TempDir) -> Config {
        Config {
            cache: tmp.path().join("cache"),
            pam: true,
            fail_closed: false,
            require_signed_responses: false,
            server: "https://example.org".into(),
            client: "a".into(),
            secret: String::new(),
            max_age: 86400,
            timeout: 70,
            system: "lab".into(),
            approver: "person".into(),
        }
    }
    fn snapshot(step: i64) -> V {
        json!({"username":"me","fail_mode":"closed","backup_code_hashes":[hash("fixture")],"updated_at":(Utc::now()+chrono::Duration::seconds(step)).to_rfc3339()})
    }
    #[test]
    fn atomic_and_monotone() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = cfg(&tmp);
        let c = Cache::new(&cfg, "me").unwrap();
        c.accept(snapshot(0), None).unwrap();
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| c.check(Some("fixture"), true).unwrap()))
                .collect();
            assert_eq!(
                workers
                    .into_iter()
                    .map(|w| w.join().unwrap())
                    .filter(|v| *v)
                    .count(),
                1
            );
        });
        c.accept(snapshot(1), None).unwrap();
        assert!(!c.check(Some("fixture"), true).unwrap());
        let mut replacement = snapshot(2);
        replacement["backup_code_hashes"] = json!([]);
        c.accept(replacement, None).unwrap();
        c.accept(snapshot(1), None).unwrap();
        assert!(c.read().unwrap().get("backup_code_tombstones").is_none());
        assert!(!c.check(Some("fixture"), true).unwrap());
    }
    #[test]
    fn online_factor_replay() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = cfg(&tmp);
        let c = Cache::new(&cfg, "me").unwrap();
        let mut v = snapshot(1);
        v["last_totp_counter"] = json!(123);
        c.accept(v, Some("fixture")).unwrap();
        c.accept(snapshot(0), None).unwrap();
        c.accept(snapshot(2), None).unwrap();
        assert_eq!(c.read().unwrap()["last_totp_counter"], 123);
        assert!(!c.check(Some("fixture"), true).unwrap());
    }
    #[test]
    fn freshness_binding_and_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = cfg(&tmp);
        for (step, ok) in [(-86401, false), (0, true), (301, false)] {
            let c = Cache::new(&cfg, "me").unwrap();
            let mut v = snapshot(step);
            v["fail_mode"] = json!("open");
            c.accept(v, None).unwrap();
            assert_eq!(c.check(None, true).unwrap(), ok);
            if ok {
                cfg.client = "b".into();
                assert!(!Cache::new(&cfg, "me").unwrap().check(None, true).unwrap())
            }
        }
        let c = Cache::new(&cfg, "me").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&c.path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(c.read().is_err());
        let other = Cache::new(&cfg, "other").unwrap();
        std::os::unix::fs::symlink(&c.path, &other.path).unwrap();
        assert!(other.read().is_err());
    }
}
