use anyhow::{Result, ensure};
use reqwest::Url;
use std::{
    collections::HashMap,
    env, fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub struct Config {
    pub server: String,
    pub client: String,
    pub secret: String,
    pub cache: PathBuf,
    pub timeout: u64,
    pub max_age: i64,
    pub approver: String,
    pub system: String,
    pub pam: bool,
    pub fail_closed: bool,
    pub require_signed_responses: bool,
}
pub fn secure(path: &Path, file: bool) -> Result<()> {
    ensure!(path.is_absolute(), "absolute path required");
    for p in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let m = match fs::symlink_metadata(p) {
            Err(e) if !file && e.kind() == std::io::ErrorKind::NotFound => continue,
            r => r?,
        };
        ensure!(
            m.uid() == 0
                && if p == path && file {
                    m.is_file()
                } else {
                    m.is_dir()
                },
            "untrusted path"
        );
        ensure!(
            m.mode() & if p == path { 0o077 } else { 0o022 } == 0,
            "unsafe permissions"
        );
    }
    Ok(())
}
fn decode(v: &str) -> String {
    let v = v.trim();
    if v.len() >= 2
        && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')))
    {
        return serde_json::from_str(v).unwrap_or_else(|_| v[1..v.len() - 1].to_owned());
    }
    v.to_owned()
}
fn origin(s: &str) -> Result<()> {
    let url = Url::parse(s)?;
    let raw = s
        .split_once("://")
        .ok_or_else(|| anyhow::anyhow!("invalid scheme"))?
        .1;
    ensure!(
        !raw.contains(['@', '/', '?', '#', '\\', '%'])
            && !raw.chars().any(|c| c.is_control() || c.is_whitespace())
            && url.host().is_some()
            && url.port() != Some(0),
        "bad origin"
    );
    let host = url.host_str().unwrap().trim_end_matches('.');
    let local = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    ensure!(
        url.scheme() == "https" || (url.scheme() == "http" && local),
        "HTTPS required"
    );
    Ok(())
}
pub fn var(k: &str) -> Option<String> {
    env::var(k).ok().filter(|v| !v.is_empty())
}
pub fn load(user: &str) -> Result<Config> {
    let wrapper = var("PUSHGATE_PAM_LAUNCHER").as_deref() == Some("1");
    let pam = wrapper || var("PAM_TYPE").is_some();
    let default = "/etc/pushgate/pushgate.env";
    let legacy = "/etc/duohome/duohome.env";
    let mut path = if wrapper {
        var("PUSHGATE_PAM_CONFIG")
    } else if pam {
        None
    } else {
        var("PUSHGATE_CONFIG").or_else(|| var("DUOHOME_CONFIG"))
    }
    .unwrap_or_else(|| default.into());
    if path == default && !Path::new(default).try_exists()? && Path::new(legacy).try_exists()? {
        path = legacy.into()
    }
    if pam {
        secure(Path::new(&path), true)?
    }
    let mut values = HashMap::new();
    if pam || Path::new(&path).try_exists()? {
        for line in fs::read_to_string(path)?
            .trim_start_matches('\u{feff}')
            .lines()
            .map(str::trim)
            .filter(|s| !s.starts_with('#'))
        {
            let line = line
                .strip_prefix("export")
                .and_then(|s| s.strip_prefix(char::is_whitespace))
                .unwrap_or(line);
            if let Some((k, v)) = line.split_once('=') {
                values.insert(k.trim().to_string(), decode(v));
            }
        }
    }
    let get = |name: &str, d: &str| {
        ["PUSHGATE", "DUOHOME"]
            .into_iter()
            .find_map(|prefix| {
                let key = format!("{prefix}_{name}");
                if !pam && let Some(v) = var(&key) {
                    return Some(v);
                }
                values.get(&key).filter(|v| !v.is_empty()).cloned()
            })
            .unwrap_or_else(|| d.to_string())
    };
    let c = Config {
        server: get("SERVER", "http://127.0.0.1:8000")
            .trim_end_matches('/')
            .into(),
        client: get("CLIENT_ID", ""),
        secret: get("CLIENT_SECRET", ""),
        cache: get("CACHE_DIR", "/etc/pushgate/failmode.d").into(),
        timeout: get("TIMEOUT", "70").parse()?,
        max_age: get("CACHE_MAX_AGE", "86400").parse()?,
        approver: get("APPROVER_USERNAME", user),
        system: get("SYSTEM_NAME", rustix::system::uname().nodename().to_str()?),
        pam,
        fail_closed: get("FAIL_CLOSED_USERS", "")
            .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
            .filter(|s| !s.is_empty())
            .any(|s| s.to_lowercase() == user.trim().to_lowercase()),
        require_signed_responses: match get("REQUIRE_SIGNED_RESPONSES", "")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "0" | "false" | "no" | "off" => false,
            "1" | "true" | "yes" | "on" => true,
            _ => anyhow::bail!("invalid response signing setting"),
        },
    };
    origin(&c.server)?;
    ensure!(
        !c.client.is_empty()
            && !c.secret.is_empty()
            && (1..=600).contains(&c.timeout)
            && (0..=604800).contains(&c.max_age),
        "invalid config"
    );
    if pam {
        secure(&c.cache, false)?
    }
    Ok(c)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn origins() {
        for s in [
            "http://localhost:80",
            "http://127.0.0.1",
            "http://[::1]",
            "https://example.org",
        ] {
            origin(s).unwrap()
        }
        for s in [
            "https://@a",
            "https://x:0",
            "https://a:q",
            "https://a/#",
            "http://example.org",
            "file:///tmp",
            "https://a?x",
            "https://a\\b",
            "https://user@a",
        ] {
            assert!(origin(s).is_err())
        }
    }
    #[test]
    fn installer_quotes() {
        assert_eq!(decode(r#""\"abc\"""#), "\"abc\"");
        assert_eq!(decode("'abc'"), "abc");
    }
}
