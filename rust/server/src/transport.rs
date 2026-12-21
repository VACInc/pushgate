use super::*;
use deadpool_postgres::{ManagerConfig, RecyclingMethod};
use tokio_postgres_rustls::MakeRustlsConnect;
fn normalize_pg_url(raw: &str) -> String {
    let url = raw.replacen("postgresql+psycopg://", "postgresql://", 1);
    let Some((base, query)) = url.split_once('?') else {
        return url;
    };
    let mut out = String::with_capacity(url.len() + 8);
    out.push_str(base);
    out.push('?');
    for (idx, part) in query.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        if let Some(val) = part.strip_prefix("keepalives_count=") {
            out.push_str("keepalives_retries=");
            out.push_str(val);
        } else {
            out.push_str(part);
        }
    }
    out
}

pub async fn database(backup: Option<&std::path::Path>) -> anyhow::Result<Pool> {
    let db = normalize_pg_url(&env("DATABASE_URL", ""));
    let mut cfg = db
        .parse::<tokio_postgres::Config>()
        .map_err(|_| anyhow::anyhow!("invalid PostgreSQL settings"))?;
    if cfg.get_options().is_none() {
        cfg.options(format!(
            "-c statement_timeout={} -c lock_timeout={} -c timezone=UTC",
            num("DB_STATEMENT_TIMEOUT_MS", 15000, 0, 600000),
            num("DB_LOCK_TIMEOUT_MS", 5000, 0, 600000)
        ));
    }
    if cfg.get_connect_timeout().is_none() {
        cfg.connect_timeout(Duration::from_secs(5));
    }
    if cfg.get_keepalives_interval().is_none() {
        cfg.keepalives_interval(Duration::from_secs(3));
    }
    if cfg.get_keepalives_retries().is_none() {
        cfg.keepalives_retries(3);
    }
    if !db.contains("keepalives_idle=") {
        cfg.keepalives_idle(Duration::from_secs(10));
    }
    if cfg.get_tcp_user_timeout().is_none() {
        cfg.tcp_user_timeout(Duration::from_secs(15));
    }
    let options = ManagerConfig {
        recycling_method: RecyclingMethod::Verified,
    };
    // Unix sockets have no DNS name for a TLS handshake. NoTls still rejects sslmode=require.
    let mgr = if cfg
        .get_hosts()
        .iter()
        .all(|h| matches!(h, tokio_postgres::config::Host::Unix(_)))
    {
        Manager::from_config(cfg, tokio_postgres::NoTls, options)
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Manager::from_config(cfg, MakeRustlsConnect::new(tls), options)
    };
    let pool = Pool::builder(mgr)
        .max_size(16)
        .runtime(deadpool_postgres::Runtime::Tokio1)
        .wait_timeout(Some(Duration::from_secs(10)))
        .build()?;
    let mut db = pool
        .get()
        .await
        .map_err(|_| anyhow::anyhow!("database connection failed"))?;
    if let Some(path) = backup {
        history::migrate::run(&mut db, path).await?;
    }
    db.batch_execute(CHECK_SCHEMA)
        .await
        .map_err(|_| anyhow::anyhow!("existing PushGate schema required"))?;
    Ok(pool)
}

// The edge checks both liveness and the ability to use a writable primary.
// Serialize probes and briefly share either result across concurrent callers.
pub async fn ready(State(g): State<App>) -> Response {
    let mut last = g.readiness.lock().await;
    let ok = match *last {
        Some((at, ok)) if at.elapsed() < Duration::from_secs(1) => ok,
        _ => {
            let check = async {
                let db = g.pool.get().await?;
                let row = db.query_one("SHOW transaction_read_only", &[]).await?;
                Ok::<_, Error>(row.get::<_, &str>(0) == "off")
            };
            let ok = matches!(
                tokio::time::timeout(Duration::from_secs(3), check).await,
                Ok(Ok(true))
            );
            *last = Some((std::time::Instant::now(), ok));
            ok
        }
    };
    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let database = if ok { "ok" } else { "unavailable" };
    (
        status,
        Json(json!({"ok":ok,"service":env("SERVER_NAME","pushgate"),"database":database})),
    )
        .into_response()
}

pub async fn security_headers(uri: Uri, mut response: Response) -> Response {
    for (name, value) in [
        (
            "content-security-policy",
            "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; manifest-src 'self'",
        ),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        (
            "permissions-policy",
            "camera=(), geolocation=(), microphone=()",
        ),
        ("cross-origin-opener-policy", "same-origin"),
    ] {
        if name == "content-security-policy" && matches!(uri.path(), "/docs" | "/redoc") {
            continue;
        }
        response
            .headers_mut()
            .entry(name)
            .or_insert(axum::http::HeaderValue::from_static(value));
    }
    response
}

pub async fn body_limit(State(limit): State<usize>, req: Request, next: Next) -> Response {
    let oversized = req.headers().get("content-length").is_some_and(|h| {
        h.to_str()
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .is_none_or(|n| n > limit)
    });
    if !oversized {
        let response = next.run(req).await;
        if response.status() != StatusCode::PAYLOAD_TOO_LARGE {
            return response;
        }
    }
    let mut response = err(413, "body_too_large")
        .msg("request body is too large")
        .into_response();
    response
        .headers_mut()
        .insert("cache-control", "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert("connection", "close".parse().unwrap());
    response
}

pub struct Cors {
    origins: Vec<String>,
    pattern: Option<regex::Regex>,
}
impl Cors {
    pub fn load() -> anyhow::Result<Self> {
        let origins=env("CORS_ALLOW_ORIGINS","http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173").split(',').map(|s|s.trim().to_string()).filter(|s|!s.is_empty()).collect();
        let regex = env(
            "CORS_ALLOW_ORIGIN_REGEX",
            r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
        );
        let pattern = if regex.is_empty() {
            None
        } else {
            Some(regex::Regex::new(&format!("^(?:{regex})$"))?)
        };
        Ok(Self { origins, pattern })
    }
}
pub async fn cors(State(g): State<App>, r: Request, next: Next) -> Response {
    let Some(origin) = r.headers().get("origin").cloned() else {
        return next.run(r).await;
    };
    let name = origin.to_str().unwrap_or("");
    let allowed = g.cors.origins.iter().any(|s| s == name)
        || g.cors.pattern.as_ref().is_some_and(|re| re.is_match(name));
    let mut res = if r.method() == Method::OPTIONS
        && r.headers().contains_key("access-control-request-method")
    {
        let methods = "DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT";
        let mut res = if !allowed {
            (StatusCode::BAD_REQUEST, "Disallowed CORS origin").into_response()
        } else if !methods
            .split(", ")
            .any(|m| m == header(r.headers(), "access-control-request-method"))
        {
            (StatusCode::BAD_REQUEST, "Disallowed CORS method").into_response()
        } else {
            "OK".into_response()
        };
        let h = res.headers_mut();
        h.insert("access-control-allow-methods", methods.parse().unwrap());
        h.insert("access-control-max-age", 600.into());
        if let Some(headers) = r.headers().get("access-control-request-headers") {
            h.insert("access-control-allow-headers", headers.clone());
        }
        res
    } else {
        next.run(r).await
    };
    let h = res.headers_mut();
    h.insert("access-control-allow-credentials", "true".parse().unwrap());
    if allowed {
        h.insert("access-control-allow-origin", origin);
        h.append("vary", "Origin".parse().unwrap());
    }
    res
}
pub fn syslog(kind: &str, v: V) {
    if !flag("SYSLOG_ENABLED") {
        return;
    }
    let msg = format!("<134>{}: {kind} {v}", env("SERVER_NAME", "pushgate"));
    let target = (
        env("SYSLOG_HOST", "127.0.0.1"),
        num("SYSLOG_PORT", 514, 1, 65535) as u16,
    );
    tokio::spawn(async move {
        if let Ok(s) = tokio::net::UdpSocket::bind("0.0.0.0:0").await {
            let _ = s.send_to(msg.as_bytes(), target).await;
        }
    });
}

const CHECK_SCHEMA: &str = "
    select consumed_at from auth_requests limit 0; select enrollment_expires_at, key_type from
    devices limit 0; select systems from provisioner_scopes limit 0;";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_pg_url_maps_libpq_keepalives_count() {
        let raw = "postgresql+psycopg://pushgate:test@127.0.0.1:5432/pushgate?connect_timeout=3&keepalives=1&keepalives_idle=5&keepalives_interval=2&keepalives_count=3&tcp_user_timeout=10000";
        let norm = normalize_pg_url(raw);
        let cfg: tokio_postgres::Config = norm.parse().expect("edge libpq params must parse");
        assert_eq!(cfg.get_connect_timeout(), Some(&Duration::from_secs(3)));
        assert_eq!(cfg.get_keepalives_interval(), Some(Duration::from_secs(2)));
        assert_eq!(cfg.get_keepalives_retries(), Some(3));
        assert_eq!(
            cfg.get_tcp_user_timeout(),
            Some(&Duration::from_millis(10000))
        );
    }
}
