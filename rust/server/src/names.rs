use super::*;
use hickory_resolver::{
    TokioAsyncResolver,
    config::{LookupIpStrategy, NameServerConfig, Protocol, ResolverConfig, ResolverOpts},
};
use std::collections::HashSet;
use tokio::time::{Instant, timeout};
#[derive(Default)]
struct Cache {
    entries: HashMap<IpAddr, (Option<String>, Instant)>,
    pending: HashSet<IpAddr>,
}
pub struct Names {
    suffix: String,
    resolver: TokioAsyncResolver,
    budget: Duration,
    positive: Duration,
    negative: Duration,
    cache: Mutex<Cache>,
}
fn short_name(name: &str, suffix: &str) -> Option<String> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let short = name.strip_suffix(suffix)?.strip_suffix('.')?;
    if short.len() > 63
        || short.split('.').any(|s| {
            s.is_empty()
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(short.into())
}
impl Names {
    pub async fn load() -> anyhow::Result<Option<Arc<Self>>> {
        let suffix = env("SOURCE_NAME_SUFFIX", "")
            .trim()
            .trim_matches('.')
            .to_lowercase();
        if suffix.is_empty()
            || matches!(
                env("SOURCE_NAME_LOOKUP", "true")
                    .to_ascii_lowercase()
                    .as_str(),
                "false" | "0" | "no" | "off"
            )
        {
            return Ok(None);
        }
        let mut config = ResolverConfig::new();
        let custom = env("SOURCE_NAME_RESOLVERS", "");
        for item in custom.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let address =
                if item.parse::<IpAddr>().is_ok() || !item.contains(':') || item.ends_with(']') {
                    (item.trim_matches(['[', ']']), 53)
                } else {
                    let (host, port) = item
                        .rsplit_once(':')
                        .ok_or_else(|| anyhow::anyhow!("bad resolver"))?;
                    (host.trim_matches(['[', ']']), port.parse()?)
                };
            anyhow::ensure!(address.1 != 0, "invalid resolver port");
            for addr in tokio::net::lookup_host(address).await? {
                config.add_name_server(NameServerConfig::new(addr, Protocol::Udp));
            }
        }
        if custom.trim().is_empty() {
            config = hickory_resolver::system_conf::read_system_conf()?.0
        }
        let mut opts = ResolverOpts::default();
        opts.attempts = 1;
        opts.cache_size = 0;
        opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        opts.timeout =
            Duration::from_millis(num("SOURCE_NAME_QUERY_TIMEOUT_MS", 1000, 50, 10000) as u64);
        Ok(Some(Arc::new(Self {
            suffix,
            resolver: TokioAsyncResolver::tokio(config, opts),
            budget: Duration::from_millis(num("SOURCE_NAME_TIMEOUT_MS", 300, 0, 5000) as u64),
            positive: Duration::from_secs(num("SOURCE_NAME_TTL_SECONDS", 3600, 1, 604800) as u64),
            negative: Duration::from_secs(
                num("SOURCE_NAME_NEGATIVE_TTL_SECONDS", 60, 1, 86400) as u64
            ),
            cache: Mutex::default(),
        })))
    }
    async fn resolve(&self, ip: IpAddr) -> anyhow::Result<Option<String>> {
        let names = self.resolver.reverse_lookup(ip).await?;
        let mut options: Vec<_> = names
            .iter()
            .filter_map(|ptr| short_name(&ptr.to_string(), &self.suffix))
            .collect();
        options.sort_by_key(|s| (s.len(), s.clone()));
        for short in options {
            let forward = self
                .resolver
                .lookup_ip(format!("{short}.{}.", self.suffix))
                .await?;
            if forward.iter().any(|v| v == ip) {
                return Ok(Some(short));
            }
        }
        Ok(None)
    }
    pub async fn display(self: &Arc<Self>, raw: &str) -> Option<String> {
        let ip = raw.trim().parse::<IpAddr>().ok()?.to_canonical();
        let stale = {
            let mut cache = self.cache.lock().unwrap();
            let old = cache.entries.get(&ip).cloned();
            if let Some((name, expiry)) = &old
                && *expiry > Instant::now()
            {
                return name.clone();
            }
            if cache.pending.len() >= 64 || !cache.pending.insert(ip) {
                return old.and_then(|x| x.0);
            }
            old.and_then(|x| x.0)
        };
        let this = self.clone();
        let task = tokio::spawn(async move {
            let result = this.resolve(ip).await;
            let mut cache = this.cache.lock().unwrap();
            cache.pending.remove(&ip);
            let success = result.is_ok();
            let name = result.unwrap_or_else(|_| cache.entries.get(&ip).and_then(|x| x.0.clone()));
            let ttl = if name.is_some() && success {
                this.positive
            } else {
                this.negative
            };
            if cache.entries.len() >= 4096
                && let Some(id) = cache
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.1)
                    .map(|(k, _)| *k)
            {
                cache.entries.remove(&id);
            }
            cache
                .entries
                .insert(ip, (name.clone(), Instant::now() + ttl));
            name
        });
        if stale.is_some() {
            return stale;
        }
        timeout(self.budget, task).await.ok()?.ok()?
    }
}
