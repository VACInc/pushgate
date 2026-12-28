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

fn build_pool(
    url: &str,
    max_size: usize,
    wait_timeout: Duration,
    connect_timeout: Duration,
    statement_timeout_ms: i64,
    lock_timeout_ms: Option<i64>,
) -> anyhow::Result<Pool> {
    let db = normalize_pg_url(url);
    let mut cfg = db
        .parse::<tokio_postgres::Config>()
        .map_err(|_| anyhow::anyhow!("invalid PostgreSQL settings"))?;
    if cfg.get_options().is_none() {
        let opts = match lock_timeout_ms {
            Some(lock_ms) => format!(
                "-c statement_timeout={statement_timeout_ms} -c lock_timeout={lock_ms} -c timezone=UTC"
            ),
            None => format!("-c statement_timeout={statement_timeout_ms}"),
        };
        cfg.options(opts);
    }
    if cfg.get_connect_timeout().is_none() {
        cfg.connect_timeout(connect_timeout);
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
        .max_size(max_size)
        .runtime(deadpool_postgres::Runtime::Tokio1)
        .wait_timeout(Some(wait_timeout))
        // connect_timeout covers only the TCP connect. A router can accept that and never answer.
        .create_timeout(Some(wait_timeout))
        .recycle_timeout(Some(wait_timeout))
        .build()?;
    Ok(pool)
}

pub async fn database(backup: Option<&std::path::Path>) -> anyhow::Result<Pool> {
    let pool = build_pool(
        &env("DATABASE_URL", ""),
        16,
        Duration::from_secs(10),
        Duration::from_secs(5),
        num("DB_STATEMENT_TIMEOUT_MS", 15000, 0, 600000),
        Some(num("DB_LOCK_TIMEOUT_MS", 5000, 0, 600000)),
    )?;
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

struct ReadyzSidecar {
    app_url: String,
    http: reqwest::Client,
    pool: Option<Pool>,
    cached: tokio::sync::Mutex<Option<(std::time::Instant, bool, &'static str)>>,
}

impl ReadyzSidecar {
    async fn check(&self) -> (bool, &'static str) {
        let mut guard = self.cached.lock().await;
        if let Some((at, ok, why)) = *guard
            && at.elapsed() < Duration::from_secs(1)
        {
            return (ok, why);
        }
        let app_ok = matches!(
            self.http.get(&self.app_url).send().await,
            Ok(resp) if resp.status() == StatusCode::OK
        );
        let (ok, why) = if !app_ok {
            (false, "app /healthz failed")
        } else {
            let db_ok = match &self.pool {
                Some(pool) => {
                    let probe = async {
                        let client = pool.get().await.ok()?;
                        let row = client
                            .query_one("SELECT NOT pg_is_in_recovery()", &[])
                            .await
                            .ok()?;
                        row.try_get::<_, bool>(0).ok()
                    };
                    matches!(
                        tokio::time::timeout(Duration::from_millis(2500), probe).await,
                        Ok(Some(true))
                    )
                }
                None => false,
            };
            if db_ok {
                (true, "ready")
            } else {
                (false, "database not reachable/writable")
            }
        };
        *guard = Some((std::time::Instant::now(), ok, why));
        (ok, why)
    }
}

fn readyz_sidecar_router(state: Arc<ReadyzSidecar>) -> Router {
    Router::new()
        .route(
            "/readyz",
            get(|State(s): State<Arc<ReadyzSidecar>>| async move {
                let (ok, why) = s.check().await;
                let status = if ok {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                (status, [("content-type", "text/plain")], format!("{why}\n"))
            }),
        )
        .with_state(state)
}

pub async fn readyz_sidecar(ip: &str, ready_port: u16, app_port: u16) -> anyhow::Result<()> {
    let pool = build_pool(
        &env("DATABASE_URL", ""),
        1,
        Duration::from_secs(2),
        Duration::from_secs(2),
        2000,
        None,
    )?;
    let host = if ip.contains(':') && !ip.starts_with('[') {
        format!("[{ip}]")
    } else {
        ip.to_owned()
    };
    let state = Arc::new(ReadyzSidecar {
        app_url: format!("http://{host}:{app_port}/healthz"),
        http: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(1500))
            .build()?,
        pool: Some(pool),
        cached: tokio::sync::Mutex::new(None),
    });
    let listener = tokio::net::TcpListener::bind(format!("{host}:{ready_port}")).await?;
    axum::serve(listener, readyz_sidecar_router(state)).await?;
    Ok(())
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

    #[tokio::test]
    async fn a_database_that_accepts_and_never_answers_fails_in_time() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "postgresql://u@{}/d?sslmode=disable",
            silent.local_addr().unwrap()
        );
        let limit = Duration::from_millis(300);
        let pool = build_pool(&url, 1, limit, limit, 1000, None).unwrap();
        let hold = tokio::spawn(async move {
            let mut kept = Vec::new();
            while let Ok((socket, _)) = silent.accept().await {
                kept.push(socket);
            }
        });
        for _ in 0..2 {
            let got = tokio::time::timeout(Duration::from_secs(5), pool.get()).await;
            assert!(got.expect("the pool waited forever").is_err());
        }
        hold.abort();
    }

    #[tokio::test]
    async fn readyz_sidecar_reports_app_failure_and_db_failure() {
        let app_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app_addr = app_listener.local_addr().unwrap();
        let app_task = tokio::spawn(async move {
            let r = Router::new().route("/healthz", get(|| async { StatusCode::OK }));
            let _ = axum::serve(app_listener, r).await;
        });

        // 1. App healthy, no DB pool -> 503 database not reachable/writable
        let sidecar = Arc::new(ReadyzSidecar {
            app_url: format!("http://{app_addr}/healthz"),
            http: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_millis(500))
                .build()
                .unwrap(),
            pool: None,
            cached: tokio::sync::Mutex::new(None),
        });
        let ready_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ready_addr = ready_listener.local_addr().unwrap();
        let ready_task = tokio::spawn(async move {
            let _ = axum::serve(ready_listener, readyz_sidecar_router(sidecar)).await;
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let resp = client
            .get(format!("http://{ready_addr}/readyz"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.text().await.unwrap(),
            "database not reachable/writable\n"
        );

        let not_found = client
            .get(format!("http://{ready_addr}/other"))
            .send()
            .await
            .unwrap();
        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);

        ready_task.abort();
        app_task.abort();

        // 2. App down -> 503 app /healthz failed
        let dead_sidecar = Arc::new(ReadyzSidecar {
            app_url: "http://127.0.0.1:1/healthz".to_owned(),
            http: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_millis(200))
                .build()
                .unwrap(),
            pool: None,
            cached: tokio::sync::Mutex::new(None),
        });
        let (ok, why) = dead_sidecar.check().await;
        assert!(!ok);
        assert_eq!(why, "app /healthz failed");
    }
}
