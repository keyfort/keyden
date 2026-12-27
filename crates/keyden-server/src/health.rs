//! Liveness, readiness, metrics, and policy status.

use crate::state::AppState;
use axum::{extract::State, Json};
use keyden_types::Principal;
use serde_json::json;
use std::sync::Arc;

pub(crate) async fn healthz() -> &'static str {
    "ok"
}

pub(crate) async fn readyz(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(json!({
        "status": "ready",
        "policies": state.policies.read().unwrap().len(),
        "services": state.services.read().unwrap().names().len(),
        "mtls": state.config.tls_enabled(),
        // The console offers `keyden ui` instead of a token form.
        "local": state.local_auth.enabled(),
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

pub(crate) async fn whoami(
    axum::extract::Extension(principal): axum::extract::Extension<Principal>,
) -> Json<serde_json::Value> {
    Json(json!({
        "id": principal.id,
        "type": format!("{:?}", principal.principal_type),
        "attributes": principal.attributes,
    }))
}

pub(crate) async fn metrics(State(state): State<Arc<AppState>>) -> String {
    let pending = state
        .approvals
        .lock()
        .await
        .list(Some(keyden_core::approvals::ApprovalStatus::Pending))
        .len() as u64;
    state.metrics.render(pending)
}

pub(crate) async fn policy_status(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let policies = state.policies.read().unwrap();
    Json(json!({
        "policy_dir": state.config.policy_dir.display().to_string(),
        "files_loaded": policies.len(),
        "file_names": policies.iter().map(|f| f.name.clone()).collect::<Vec<_>>(),
    }))
}
