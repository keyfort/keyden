//! `GET /admin/v1/stats` — operational gateway, approval, and MCP telemetry.
//!
//! Feeds both operators (`keyden` CLI / dashboards) and the embedded Web UI
//! (Milestone 2). Protected by `AdminPermission::AuditRead`. Never exposes
//! secret material, raw request payloads, or credential templates.

use crate::error::ApiError;
use crate::state::AppState;
use axum::{extract::State, http::HeaderMap, Extension, Json};
use keyden_core::{approvals::ApprovalStatus, rbac::AdminPermission};
use keyden_types::RequestContext;
use serde_json::json;
use std::sync::Arc;

/// `GET /admin/v1/stats` — Stripe-style typed operational summary.
pub async fn admin_stats(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<crate::authn::CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::AuditRead,
    )
    .await?;

    let (pending, approved, denied, expired) = {
        let store = state.approvals.lock().await;
        let all = store.list(None);
        let mut pending = 0u64;
        let mut approved = 0u64;
        let mut denied = 0u64;
        let mut expired = 0u64;
        for a in all {
            match a.status {
                ApprovalStatus::Pending => pending += 1,
                ApprovalStatus::Approved => approved += 1,
                ApprovalStatus::Denied => denied += 1,
                ApprovalStatus::Expired => expired += 1,
            }
        }
        (pending, approved, denied, expired)
    };

    let disabled_principals = state.disabled.lock().await.list().len();
    let live_sessions = state.sessions.lock().unwrap().live_count();
    let services_count = state.services.read().unwrap().names().len();
    let mcp_services_count = state.services.read().unwrap().mcp_count();
    let policy_files_count = state.policies.read().unwrap().len();
    let connectors: Vec<&str> = state.connectors.iter().map(|c| c.name()).collect();
    let mcp_active_sessions = state.mcp.active_sessions();
    let mcp_pinned_tools = state.mcp.total_pinned_tools();
    let metrics_snap = state.metrics.snapshot();

    let mean_approval_latency_secs = if metrics_snap.approval_latency_count > 0 {
        Some(
            (metrics_snap.approval_latency_sum_ms as f64 / 1000.0)
                / metrics_snap.approval_latency_count as f64,
        )
    } else {
        None
    };

    let mean_proxy_latency_ms = if metrics_snap.proxy_count > 0 {
        Some(metrics_snap.proxy_sum_ms as f64 / metrics_snap.proxy_count as f64)
    } else {
        None
    };

    Ok(Json(json!({
        "object": "stats",
        "approvals": {
            "pending": pending,
            "approved": approved,
            "denied": denied,
            "expired": expired,
            "requested_total": metrics_snap.approvals_requested_total,
            "decided_approved_total": metrics_snap.approvals_decided_approved_total,
            "decided_denied_total": metrics_snap.approvals_decided_denied_total,
            "expired_total": metrics_snap.approvals_expired_total,
            "mean_latency_secs": mean_approval_latency_secs,
        },
        "requests": {
            "allow_total": metrics_snap.secret_allow_total,
            "deny_total": metrics_snap.secret_deny_total,
            "require_approval_total": metrics_snap.secret_approval_total,
            "proxy_count": metrics_snap.proxy_count,
            "mean_proxy_latency_ms": mean_proxy_latency_ms,
        },
        "mcp": {
            "services": mcp_services_count,
            "requests_total": metrics_snap.mcp_requests_total,
            "tools_filtered_total": metrics_snap.mcp_tools_filtered_total,
            "schema_drift_total": metrics_snap.mcp_schema_drift_total,
            "active_sessions": mcp_active_sessions,
            "tofu_pinned_tools": mcp_pinned_tools,
        },
        "inventory": {
            "services": services_count,
            "policy_files": policy_files_count,
            "connectors": connectors,
            "disabled_principals": disabled_principals,
            "live_sessions": live_sessions,
        },
    })))
}
