//! Render stored approval metadata consistently for live push, retries and replay.
use super::*;
use regex::Regex;
use std::sync::LazyLock;

pub struct Display {
    users: HashMap<String, String>,
    compact: bool,
    actions: Vec<(String, Regex, String)>,
}

fn clean(s: &str) -> String {
    static CONTROL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\p{C}\p{Z}\s]+").unwrap());
    CONTROL.replace_all(s, " ").trim().to_owned()
}
/// The alert other approval devices get when one is registered.
pub fn registration(name: &str, id: &str) -> String {
    let name = clean(name);
    let name = if name.is_empty() { "unnamed" } else { &name };
    format!("New approval device registered: {name} ({id})")
}
fn machine(raw: &str, default: &str) -> String {
    let name = clean(raw).replace(' ', "_");
    let len = name.chars().count();
    if len == 0 {
        default.into()
    } else if len > 40 {
        format!("…{}", name.chars().skip(len - 39).collect::<String>())
    } else {
        name
    }
}
pub fn loopback(source: &str) -> bool {
    matches!(
        source.to_ascii_lowercase().as_str(),
        "::1" | "127.0.0.1" | "localhost" | "ip6-localhost"
    )
}
pub fn service(raw: &str, user: &str, dest: &str) -> String {
    let value = clean(raw);
    let s = value.to_ascii_lowercase();
    if s.is_empty() {
        return "access".into();
    }
    if matches!(s.as_str(), "ssh" | "ssh access" | "sshd") || s.eq_ignore_ascii_case(&clean(dest)) {
        return "SSH".into();
    }
    for label in ["SSH", "SSH extend"] {
        let prefix = format!("{label} as").to_ascii_lowercase();
        if s == label.to_ascii_lowercase() || s == prefix {
            return label.into();
        }
        if s.starts_with(&format!("{prefix} ")) {
            let account = &value[prefix.len() + 1..];
            return if account.eq_ignore_ascii_case(&clean(user)) {
                label.into()
            } else {
                format!("{label} as {account}")
            };
        }
    }
    value
}

fn interval(seconds: u64) -> String {
    if !seconds.is_multiple_of(60) {
        return format!("{seconds}s");
    }
    let (d, h, m) = (seconds / 86400, seconds / 3600 % 24, seconds / 60 % 60);
    let mut line = String::new();
    if d > 0 {
        line.push_str(&format!("{d}d"));
    }
    if h > 0 || d > 0 && m > 0 {
        line.push_str(&format!("{h}h"));
    }
    if m > 0 {
        line.push_str(&format!("{m}m"));
    }
    line
}

fn blocked(s: &str) -> bool {
    const WORDS: &str = "safe safely harmless benign routine readonly only approve approved allow allowed authorized authorised trusted verified ok okay urgent emergency no not never nothing dont cannot without test deny denied ignore pushgate";
    s.split([' ', '-', '_', '.']).any(|word| {
        WORDS
            .split_ascii_whitespace()
            .any(|bad| word.eq_ignore_ascii_case(bad))
    })
}

pub fn phrase(s: &str) -> Option<&str> {
    static PLAIN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[a-z0-9]+(?:[ -][a-z0-9]+)*$").unwrap());
    static SENSITIVE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"token|secret|passw|passphrase|apikey|api-key|bearer|cookie|credential|private|[0-9a-f]{12,}").unwrap()
    });
    (s.len() <= 24 && PLAIN.is_match(s) && !SENSITIVE.is_match(s) && !blocked(s)).then_some(s)
}

impl Display {
    pub fn load() -> anyhow::Result<Self> {
        let mut users = HashMap::new();
        for pair in env("DISPLAY_USERS", "")
            .split(',')
            .filter(|s| !s.trim().is_empty())
        {
            let (user, shown) = pair
                .split_once(':')
                .ok_or_else(|| anyhow::anyhow!("invalid display user"))?;
            let (user, shown) = (clean(user).to_lowercase(), clean(shown));
            anyhow::ensure!(
                !user.is_empty() && !shown.is_empty(),
                "invalid display user"
            );
            users.insert(user, shown);
        }
        let mut actions = Vec::new();
        let pins = env("DISPLAY_ACTIONS", "");
        if !pins.trim().is_empty() {
            for pin in serde_json::from_str::<Vec<V>>(&pins)
                .map_err(|_| anyhow::anyhow!("invalid display actions"))?
            {
                let [system, service, label] = ["system", "service", "text"].map(|k| text(&pin, k));
                anyhow::ensure!(
                    pin.as_object().is_some_and(|v| v.len() == 3)
                        && [(system, 128), (service, 64), (label, 48)]
                            .iter()
                            .all(|(v, n)| !v.is_empty()
                                && v.chars().count() <= *n
                                && clean(v) == *v),
                    "invalid display action"
                );
                let pattern = service
                    .split("<hex8>")
                    .map(regex::escape)
                    .collect::<Vec<_>>()
                    .join("[0-9a-f]{8}");
                actions.push((
                    system.into(),
                    Regex::new(&format!("^{pattern}$"))?,
                    label.into(),
                ));
            }
        }
        Ok(Self {
            users,
            actions,
            compact: flag("COMPACT_TEXT"),
        })
    }

    pub fn line(&self, r: &V, source: &str) -> String {
        if let Some(line) = r["detail"]["ssh"]["text"].as_str() {
            return line.to_owned();
        }
        let username = clean(text(r, "username"));
        let user = self
            .users
            .get(&username.to_lowercase())
            .map(String::as_str)
            .unwrap_or(if username.is_empty() {
                "Unknown user"
            } else {
                &username
            });
        let dest = text(r, "system");
        let raw = text(r, "pam_service");
        let svc = service(raw, &username, dest);
        let detail = &r["detail"];
        let ttl = hints::duration(&detail["session_ttl_seconds"]).map(interval);
        if self.compact {
            if detail["display_system_bound"] == true
                && let Some((_, _, line)) = self
                    .actions
                    .iter()
                    .find(|(name, pattern, _)| name == dest && pattern.is_match(raw))
            {
                return line.clone();
            }
            if let Some(line) = compact(
                user,
                source,
                dest,
                &svc,
                ttl.as_deref(),
                text(detail, "display_reason"),
            ) {
                return line;
            }
        }
        let duration = ttl.map(|s| format!(" ({s})")).unwrap_or_default();
        let src = machine(source, "unknown source");
        let dest = machine(dest, "unknown host");
        format!("{user} requests {svc}{duration} from {src} to {dest}")
    }
}

fn compact(
    user: &str,
    src: &str,
    dest: &str,
    service: &str,
    ttl: Option<&str>,
    reason: &str,
) -> Option<String> {
    static HOST: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[A-Za-z0-9:][A-Za-z0-9._:-]{0,39}$").unwrap());
    static SSH: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^SSH(?: extend)?(?: as [a-z_][a-z0-9_.-]{0,31})?$").unwrap());
    static WORD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[A-Za-z][A-Za-z0-9]*(?:[._-][A-Za-z0-9]+)*$").unwrap());
    static ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[a-fA-F0-9]{6,}").unwrap());
    let ssh = SSH.is_match(service);
    let sudo = service.eq_ignore_ascii_case("sudo");
    let plain =
        service.len() <= 16 && WORD.is_match(service) && !ID.is_match(service) && !blocked(service);
    if !(ssh || sudo || plain)
        || !HOST.is_match(dest)
        || if src.is_empty() {
            !sudo
        } else {
            !HOST.is_match(src)
        }
    {
        return None;
    }
    let duration = ttl.map(|s| format!(" {s}")).unwrap_or_default();
    let base = if src.is_empty() || loopback(src) || src.eq_ignore_ascii_case(dest) {
        format!("{user} {service}{duration} on {dest}")
    } else {
        format!("{user} {service}{duration} {src} → {dest}")
    };
    let length = base.chars().count();
    if length > 48 {
        return None;
    }
    if ssh
        && let Some(reason) = phrase(reason)
        && length + 3 + reason.len() <= 48
    {
        return Some(format!("{base} · {reason}"));
    }
    Some(base)
}
