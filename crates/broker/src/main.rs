//! keyden-server — the broker daemon.
//!
//! Sprint 1–2: health/readiness/metrics endpoints + policy loading.
//! Data plane (`/v1/token`, `/v1/inject`, `/v1/proxy`) lands in
//! sprints 3–8 per ARCHITECTURE.md §10.

use axum::{routing::get, Json, Router};
use keyden_core::policy;
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

struct AppState {
    policy_dir: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let policy_dir = std::env::var("KEYDEN_POLICY_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("policies"));

    // Load policies at startup — fail closed: invalid policy = no start.
    let policies = policy::load_policies(&policy_dir).unwrap_or_default();
    let lint_errors = policy::lint(&policies);
    if !lint_errors.is_empty() {
        for e in &lint_errors {
            tracing::error!("policy lint: {}", e);
        }
        anyhow::bail!("refusing to start: policy lint failed");
    }
    tracing::info!(
        "loaded {} policy file(s) from {}",
        policies.len(),
        policy_dir.display()
    );

    let state = Arc::new(AppState { policy_dir });

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/v1/policy/status", get(policy_status))
        .with_state(state);

    let port: u16 = std::env::var("KEYDEN_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8400);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));

    tracing::info!("keyden-server listening on {}", addr);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn healthz() -> &'static str {
    "ok"
}

async fn readyz() -> Json<serde_json::Value> {
    // Sprint 2+: check connectors reachable, signing keys present.
    Json(json!({"status": "ready"}))
}

async fn metrics() -> &'static str {
    // Sprint 9+: real Prometheus exposition.
    "# keyden placeholder metrics\n"
}

async fn policy_status(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
) -> Json<serde_json::Value> {
    let files = policy::load_policies(&state.policy_dir).unwrap_or_default();
    Json(json!({
        "policy_dir": state.policy_dir.display().to_string(),
        "files_loaded": files.len(),
        "file_names": files.iter().map(|f| f.name.clone()).collect::<Vec<_>>(),
    }))
}
