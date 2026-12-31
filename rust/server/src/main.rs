#![forbid(unsafe_code)]
mod admin;
mod auth;
mod device;
mod display;
mod events;
mod hints;
mod history;
use history::Event;
mod names;
mod push;
mod registration;
mod transport;
use axum::response::Html;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use deadpool_postgres::{Manager, Pool, Transaction as Tx};
use pushgate_core::{equal, hash, sign};
use serde_json::{Value as V, json};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Debug)]
struct Error(StatusCode, V, Option<Box<V>>);
type Result<T> = std::result::Result<T, Error>;
fn err(status: u16, code: &str) -> Error {
    Error(
        StatusCode::from_u16(status).unwrap(),
        json!({"code":code}),
        None,
    )
}
impl Error {
    fn metadata(mut self, meta: V) -> Self {
        self.2 = Some(Box::new(meta));
        self
    }
    fn msg(mut self, msg: &str) -> Self {
        self.1["message"] = json!(msg);
        self
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let rejection = history::Rejection {
            code: text(&self.1, "code").to_owned(),
            meta: self.2.map(|v| *v).unwrap_or_else(|| json!({})),
        };
        let mut response = (self.0, Json(json!({"detail":self.1}))).into_response();
        response.extensions_mut().insert(rejection);
        response
    }
}
impl From<tokio_postgres::Error> for Error {
    fn from(e: tokio_postgres::Error) -> Self {
        eprintln!("postgres operation failed ({:?})", e.code());
        if e.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) {
            return err(409, "conflict");
        }
        if let Some(state) = e.code() {
            if state.code().starts_with("22") {
                return err(422, "invalid_request_data")
                    .msg("request contains a value the server cannot store");
            }
            if state == &tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE {
                return err(503, "database_busy").msg("Reconcile state before retrying creation");
            }
        }
        err(503, "database_unavailable").msg("database temporarily unavailable")
    }
}
impl From<deadpool_postgres::PoolError> for Error {
    fn from(_: deadpool_postgres::PoolError) -> Self {
        err(503, "database_unavailable")
    }
}
fn env(k: &str, d: &str) -> String {
    std::env::var(format!("PUSHGATE_{k}"))
        .or_else(|_| std::env::var(format!("DUOHOME_{k}")))
        .unwrap_or_else(|_| d.into())
}
fn num(k: &str, d: i64, lo: i64, hi: i64) -> i64 {
    env(k, &d.to_string())
        .parse()
        .ok()
        .filter(|n| *n >= lo && *n <= hi)
        .unwrap_or_else(|| panic!("invalid {k}"))
}
fn flag(k: &str) -> bool {
    match env(k, "false").to_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => true,
        "0" | "false" | "no" | "off" => false,
        _ => panic!("invalid {k}"),
    }
}
fn header<'a>(h: &'a HeaderMap, k: &str) -> &'a str {
    h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("")
}
fn text<'a>(v: &'a V, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn required<'a>(v: &'a V, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err(422, "invalid_payload"))
}
fn parse(body: &[u8]) -> Result<V> {
    if body.is_empty() {
        return Ok(json!({}));
    }
    let p: V = serde_json::from_slice(body)
        .map_err(|_| err(422, "invalid_json").msg("request body must be JSON"))?;
    if !p.is_object() {
        return Err(err(422, "invalid_json").msg("request body must be a JSON object"));
    }
    Ok(p)
}
fn date(v: &V) -> Result<DateTime<Utc>> {
    v.as_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| err(503, "invalid_timestamp"))
}
fn data(v: V) -> Json<V> {
    Json(json!({"data":v}))
}
fn missing() -> Error {
    err(404, "not_found")
}

type App = Arc<Gateway>;
struct Gateway {
    pool: Pool,
    history: history::History,
    hints: hints::Hints,
    display: display::Display,
    readiness: tokio::sync::Mutex<Option<(std::time::Instant, bool)>>,
    redis: Option<redis::Client>,
    cors: transport::Cors,
    names: Option<Arc<names::Names>>,
    window: i64,
    offline_window: chrono::Duration,
    offline_limit: i64,
    limit: u32,
    period: i64,
    proxy: String,
    defaults: V,
    buckets: Mutex<HashMap<IpAddr, (i64, u32)>>,
    http: reqwest::Client,
    change: tokio::sync::broadcast::Sender<events::Wake>,
}
impl Gateway {
    fn clock(&self, ts: &str) -> Result<()> {
        let t = ts
            .parse::<i64>()
            .map_err(|_| err(401, "bad_timestamp").msg("timestamp must be unix seconds"))?;
        // The release uses Python's UTC datetime range (years 1 through 9999).
        if !(-62_135_596_800..=253_402_300_799).contains(&t) {
            return Err(err(401, "bad_timestamp").msg("timestamp must be unix seconds"));
        }
        if Utc::now()
            .timestamp_micros()
            .abs_diff(t.saturating_mul(1000000))
            > (self.window * 1000000) as u64
        {
            return Err(err(401, "clock_skew").msg("signed request outside clock-skew window"));
        }
        Ok(())
    }
    fn bucket(&self, key: IpAddr, now: i64) -> (i64, u32) {
        let mut b = self.buckets.lock().unwrap();
        if b.len() >= 1024 && !b.contains_key(&key) {
            let oldest = *b.iter().min_by_key(|(_, v)| v.0).unwrap().0;
            b.remove(&oldest);
        }
        let v = b.entry(key).or_default();
        if now >= v.0 {
            *v = (now + self.period, 0)
        }
        v.1 = v.1.saturating_add(1);
        *v
    }
}
async fn rate(
    State(g): State<App>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    r: Request,
    next: Next,
) -> Response {
    let path = r.uri().path();
    if matches!(path, "/healthz" | "/readyz") {
        return next.run(r).await;
    }
    let attempt = history::Attempt::begin(path, addr.ip());
    let sensitive = ["/api/admin/", "/api/v1/auth/", "/api/v1/authentik/"]
        .iter()
        .any(|p| path.starts_with(p));
    let h = r.headers();
    let mut ip = addr.ip();
    if !g.proxy.is_empty()
        && equal(&g.proxy, header(h, "x-pushgate-proxy-secret"))
        && let Some(x) = header(h, "x-forwarded-for")
            .rsplit(',')
            .next()
            .and_then(|s| s.trim().parse().ok())
    {
        ip = x
    }
    let now = Utc::now().timestamp();
    let (reset, count) = g.bucket(ip, now);
    let mut resp = if count > g.limit {
        let mut res = err(429, "rate_limited")
            .msg("rate limit exceeded")
            .into_response();
        res.headers_mut()
            .insert("retry-after", (reset - now).max(1).into());
        res
    } else {
        next.run(r).await
    };
    if let Some(attempt) = attempt
        && resp.status().is_client_error()
        && resp.status() != StatusCode::PAYLOAD_TOO_LARGE
    {
        let mut rejection = resp
            .extensions_mut()
            .remove::<history::Rejection>()
            .unwrap_or_else(|| history::Rejection {
                code: match resp.status() {
                    StatusCode::NOT_FOUND => "not_found",
                    StatusCode::METHOD_NOT_ALLOWED => "method_not_allowed",
                    _ => "validation_failed",
                }
                .into(),
                meta: json!({}),
            });
        if rejection.code == "invalid_payload" {
            rejection.code = "validation_failed".into();
        }
        let expose = !matches!(
            rejection.code.as_str(),
            "rate_limited" | "validation_failed"
        );
        match history::reject(&g, attempt, rejection).await {
            Ok(id) if expose => {
                resp.headers_mut()
                    .insert("x-pushgate-audit-id", id.parse().expect("UUID"));
            }
            Ok(_) => {}
            Err(_) => eprintln!("authentication rejection history write failed"),
        }
    }
    let h = resp.headers_mut();
    if sensitive {
        h.insert("cache-control", "no-store".parse().unwrap());
    }
    h.insert("x-ratelimit-limit", g.limit.into());
    h.insert(
        "x-ratelimit-remaining",
        g.limit.saturating_sub(count).into(),
    );
    h.insert("x-ratelimit-reset", reset.into());
    resp
}
async fn audit(
    tx: &Tx<'_>,
    actor: &str,
    action: &str,
    kind: &str,
    id: Option<&str>,
    detail: V,
) -> Result<()> {
    tx.execute(APPEND_AUDIT, &[&actor, &action, &kind, &id, &detail])
        .await?;
    transport::syslog(
        "audit",
        json!({"actor":actor,"action":action,"resource_type":kind,"resource_id":id,"detail":detail}),
    );
    Ok(())
}
#[tokio::main(worker_threads = 4)]
async fn main() -> anyhow::Result<()> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if let [flag, ip, ready_port, app_port] = args.as_slice()
        && flag == "--readyz-sidecar"
    {
        let ip = ip
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("invalid bind ip"))?;
        let ready_port: u16 = ready_port
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("invalid ready port"))?
            .parse()?;
        let app_port: u16 = app_port
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("invalid app port"))?
            .parse()?;
        return transport::readyz_sidecar(ip, ready_port, app_port).await;
    }
    let backup = match args.as_slice() {
        [] => None,
        [m, b, path] if m == "--migrate" && b == "--backup" => Some(std::path::Path::new(path)),
        _ => anyhow::bail!(
            "usage: pushgate-server [--migrate --backup MANIFEST | --readyz-sidecar IP READY_PORT APP_PORT]"
        ),
    };
    let pool = transport::database(backup).await?;
    if backup.is_some() {
        return Ok(());
    }
    let bootstrap = env("BOOTSTRAP_TOKEN", "");
    assert!(
        bootstrap.is_empty() || (bootstrap.len() >= 32 && bootstrap.trim() == bootstrap),
        "invalid bootstrap token"
    );
    let proxy = env("TRUSTED_PROXY_AUTH_SECRET", "");
    assert!(
        proxy.len() >= 16 || (!flag("TRUSTED_PROXY_AUTH_ENABLED") && proxy.is_empty()),
        "invalid proxy config"
    );
    let mode = env("GLOBAL_FAIL_MODE", "closed");
    assert!(matches!(mode.as_str(), "closed" | "open"));
    let defaults = json!({"global_fail_mode":mode,"auth_ttl_seconds":num("AUTH_TTL_SECONDS",60,1,600),"push_retry_count":num("PUSH_RETRY_COUNT",1,0,10),"require_biometric":flag("REQUIRE_BIOMETRIC"),"trusted_session_window_seconds":num("TRUSTED_SESSION_WINDOW_SECONDS",0,0,2592000)});
    let redis_url = env("REDIS_URL", "");
    let redis = if redis_url.is_empty() {
        None
    } else {
        Some(
            redis::Client::open(redis_url)
                .map_err(|_| anyhow::anyhow!("invalid Redis settings"))?,
        )
    };
    let g = Arc::new(Gateway {
        redis,
        history: history::History::load(&pool).await?,
        hints: hints::Hints::load()?,
        display: display::Display::load()?,
        pool,
        readiness: Default::default(),
        cors: transport::Cors::load()?,
        names: names::Names::load().await?,
        proxy,
        defaults,
        window: num("HMAC_WINDOW_SECONDS", 300, 1, 3600),
        offline_window: chrono::Duration::seconds(num(
            "OFFLINE_CODE_FAILURE_WINDOW_SECONDS",
            900,
            60,
            86400,
        )),
        offline_limit: num("OFFLINE_CODE_MAX_FAILURES", 10, 1, 1000),
        limit: num("RATE_LIMIT_PER_MINUTE", 600, 1, 100000) as u32,
        period: num("RATE_LIMIT_WINDOW_SECONDS", 60, 1, 3600),
        buckets: Mutex::default(),
        http: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()?,
        change: tokio::sync::broadcast::channel(256).0,
    });
    admin::initialize(&g)
        .await
        .map_err(|_| anyhow::anyhow!("role initialization failed"))?;
    let spec = Bytes::from_static(include_bytes!("../openapi.json"));
    let mut app = Router::new()
        .route(
            "/docs",
            get(|| async { Html(include_str!("../docs/swagger.html")) }),
        )
        .route(
            "/docs/oauth2-redirect",
            get(|| async { Html(include_str!("../docs/oauth.html")) }),
        )
        .route(
            "/redoc",
            get(|| async { Html(include_str!("../docs/redoc.html")) }),
        )
        .route(
            "/openapi.json",
            get(move || async move { ([("content-type", "application/json")], spec) }),
        )
        .route(
            "/healthz",
            get(|| async { Json(json!({"ok":true,"service":env("SERVER_NAME","pushgate")})) }),
        )
        .route("/readyz", get(transport::ready))
        .route("/api/v1/auth/ssh", post(auth::signed))
        .route("/api/v1/auth/ssh/redeem", post(auth::signed))
        .route("/api/v1/auth/ssh/broker-redeem", post(auth::signed))
        .route("/api/v1/auth/ssh/revoke", post(auth::signed))
        .route("/api/v1/auth/session-hint", post(auth::signed))
        .route("/api/v1/auth/preflight", post(auth::signed))
        .route("/api/v1/auth/requests", post(auth::signed))
        .route("/api/v1/authentik/verify", post(auth::signed))
        .route("/api/v1/auth/requests/{id}", get(auth::signed))
        .route("/api/v1/auth/requests/{id}/consume", post(auth::signed))
        .route(
            "/api/v1/auth/requests/{id}/decision",
            post(device::decision),
        )
        .route(
            "/api/v1/auth/requests/{id}/received",
            post(device::received),
        )
        .route("/api/v1/devices/{id}/enroll", post(device::update))
        .route("/api/v1/devices/{id}/push-token", post(device::update))
        .route("/api/v1/devices/{id}/ws", get(device::ws))
        .route("/api/admin/{*rest}", axum::routing::any(admin::route));
    let web = env("STATIC_DIR", "");
    if !web.is_empty() {
        app = app.fallback_service(tower_http::services::ServeDir::new(web));
    }
    let max_body = num("MAX_REQUEST_BODY_BYTES", 1_048_576, 1024, 67_108_864) as usize;
    let app = app
        .layer(axum::extract::DefaultBodyLimit::max(max_body))
        .layer(middleware::from_fn_with_state(g.clone(), transport::cors))
        .layer(middleware::from_fn_with_state(g.clone(), rate))
        .layer(middleware::from_fn_with_state(
            max_body,
            transport::body_limit,
        ))
        .layer(middleware::map_response(transport::security_headers))
        .with_state(g.clone());
    let listener = tokio::net::TcpListener::bind(env("LISTEN", "127.0.0.1:8000")).await?;
    tokio::spawn(events::listen(g.clone()));
    tokio::spawn(history::forward(g.clone()));
    tokio::spawn(auth::maintenance(g));
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

const APPEND_AUDIT: &str = "
    insert into audit_logs(id, actor, action, resource_type, resource_id, detail, created_at)
    values(gen_random_uuid()::text, $1, $2, $3, $4, $5, clock_timestamp())";

const SYSLOG_FIELDS: &str = "
    select json_build_object('id', id, 'username', username, 'approver_username',
    coalesce(detail->>'approver_username', username), 'system', system, 'pam_service',
    pam_service, 'source_ip', source_ip, 'source_name', coalesce(detail->>'source_name',
    source_ip), 'status', status, 'factor', factor) from auth_requests where id=$1";
