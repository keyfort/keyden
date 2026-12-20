//! keyden-server — the broker daemon.
//!
//! Phase A: config, loud policy loading, audit log, graceful shutdown,
//! request IDs. Data plane (`/v1/token`, `/v1/inject`, `/v1/proxy`)
//! lands in sprints 2–8 per ARCHITECTURE.md §10.

use axum::{
    extract::{Request, State},
    http::HeaderValue,
    middleware::{self, Next},
    response::Response,
    routing::get,
    Json, Router,
};
use keyden_core::{audit::AuditEvent, audit_log::AuditLog, policy};
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

/// Validated server configuration. Every field has a safe default;
/// invalid values fail at startup, not at request time.
#[derive(Debug, Clone)]
struct Config {
    bind: SocketAddr,
    policy_dir: PathBuf,
    audit_log: PathBuf,
}

impl Config {
    fn from_env() -> anyhow::Result<Self> {
        let port: u16 = std::env::var("KEYDEN_PORT")
            .ok()
            .map(|p| {
                p.parse()
                    .map_err(|_| anyhow::anyhow!("KEYDEN_PORT '{}' is not a valid port", p))
            })
            .transpose()?
            .unwrap_or(8400);
        let host = std::env::var("KEYDEN_BIND").unwrap_or_else(|_| "127.0.0.1".into());
        let bind: SocketAddr = format!("{host}:{port}")
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid KEYDEN_BIND/PORT: {e}"))?;
        Ok(Self {
            bind,
            policy_dir: std::env::var("KEYDEN_POLICY_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("policies")),
            audit_log: std::env::var("KEYDEN_AUDIT_LOG")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("audit.jsonl")),
        })
    }
}

struct AppState {
    config: Config,
    policies: Vec<policy::PolicyFile>,
    audit: Mutex<AuditLog>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let config = Config::from_env()?;

    // Load policies at startup — fail closed AND loud: unreadable or
    // invalid policy means we do not start, and we say exactly why.
    let policies = policy::load_policies(&config.policy_dir).map_err(|e| {
        anyhow::anyhow!(
            "cannot load policies from {}: {e}",
            config.policy_dir.display()
        )
    })?;
    let lint_errors = policy::lint(&policies);
    if !lint_errors.is_empty() {
        for e in &lint_errors {
            tracing::error!("policy lint: {}", e);
        }
        anyhow::bail!(
            "refusing to start: {} policy lint error(s)",
            lint_errors.len()
        );
    }
    if policies.is_empty() {
        anyhow::bail!(
            "refusing to start: no policy files in {} — default-deny would block everything",
            config.policy_dir.display()
        );
    }
    tracing::info!(
        "loaded {} policy file(s) from {}",
        policies.len(),
        config.policy_dir.display()
    );

    let audit = AuditLog::open(&config.audit_log).map_err(|e| {
        anyhow::anyhow!("cannot open audit log {}: {e}", config.audit_log.display())
    })?;
    tracing::info!("audit log: {}", config.audit_log.display());

    let state = Arc::new(AppState {
        config: config.clone(),
        policies,
        audit: Mutex::new(audit),
    });

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/v1/policy/status", get(policy_status))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            request_id_middleware,
        ))
        .with_state(state);

    tracing::info!("keyden-server listening on {}", config.bind);
    let listener = tokio::net::TcpListener::bind(config.bind).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    tracing::info!("shutdown complete");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.ok();
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}

/// Attach a request ID to every request, audit it, and echo it back.
async fn request_id_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());
    req.extensions_mut().insert(request_id.clone());

    let mut event = AuditEvent::new("http.request");
    event.request_id = Some(request_id.clone());
    event
        .extra
        .insert("method".into(), req.method().to_string());
    event
        .extra
        .insert("path".into(), req.uri().path().to_string());
    let _ = state.audit.lock().await.append(event);

    let mut resp = next.run(req).await;
    if let Ok(v) = HeaderValue::from_str(&request_id) {
        resp.headers_mut().insert("x-request-id", v);
    }
    resp
}

async fn healthz() -> &'static str {
    "ok"
}

async fn readyz(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(json!({
        "status": "ready",
        "policies": state.policies.len(),
        "audit_log": state.config.audit_log.display().to_string(),
    }))
}

async fn metrics() -> &'static str {
    // Sprint 9+: real Prometheus exposition.
    "# keyden placeholder metrics\n"
}

async fn policy_status(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(json!({
        "policy_dir": state.config.policy_dir.display().to_string(),
        "files_loaded": state.policies.len(),
        "file_names": state.policies.iter().map(|f| f.name.clone()).collect::<Vec<_>>(),
    }))
}
