//! Audit events and signed receipts for proxied calls.

use crate::error::{api_error, ApiError};
use crate::services::gateway::{ActionEnvelope, ExecutionPermit};
use crate::services::registry::Service;
use crate::state::AppState;
use axum::http::StatusCode;
use keyden_core::{
    audit::AuditEvent,
    policy::{self},
    token::GrantScope,
};
use keyden_types::RequestContext;
use serde_json::json;
use std::sync::Arc;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_proxy_audit_and_receipt(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    grant: Option<&GrantScope>,
    env: &ActionEnvelope<'_>,
    permit: &ExecutionPermit,
    upstream_status: reqwest::StatusCode,
    elapsed: u64,
    extra_fields: &[(&str, String)],
) -> Option<String> {
    let decision_label = if permit.bound_record.is_some() {
        "approval"
    } else if permit.grant_used {
        "grant"
    } else {
        "allow"
    };

    let mut event = AuditEvent::new("secret.proxy");
    event.request_id = Some(ctx.request_id.clone());
    event.principal_id = Some(ctx.principal.id.clone());
    event.principal_type = Some(format!("{:?}", ctx.principal.principal_type));
    event.secret_ref = Some(env.service.secret_ref.as_full_with_version());
    event.delivery_mode = Some("proxy".into());
    event.upstream = Some(format!(
        "{}://{}:{}",
        env.service.scheme, env.service.host, env.service.port
    ));
    event.decision = Some(decision_label.into());
    event.matched_rule = permit.decision.matched_rule.clone();
    event.policy_file = permit.decision.policy_file.clone();
    if let Some(ref b) = permit.bound_record {
        event.approval_id = Some(b.approval_id.clone());
    }
    event
        .extra
        .insert("service".into(), env.service_name.to_string());
    event
        .extra
        .insert("method".into(), env.audit_method.to_string());
    event
        .extra
        .insert("path".into(), env.audit_path.to_string());
    event
        .extra
        .insert("request_hash".into(), env.request_hash.clone());
    event
        .extra
        .insert("status".into(), upstream_status.as_u16().to_string());
    event.extra.insert("latency_ms".into(), elapsed.to_string());
    for (k, v) in extra_fields {
        event.extra.insert((*k).to_string(), v.clone());
    }
    if permit.grant_used {
        event.extra.insert("grant".into(), "true".into());
        if let Some(g) = grant {
            event.extra.insert(
                "grant_kind".into(),
                match g.kind {
                    keyden_core::token::GrantKind::Approval => "approval",
                    keyden_core::token::GrantKind::Breakglass => "breakglass",
                }
                .into(),
            );
        }
    }
    if let Some(ip) = ctx.source_ip {
        event.extra.insert("source_ip".into(), ip.to_string());
    }
    let sealed = crate::audit::record_audit(state, event).await;

    let receipt_approvals = permit
        .bound_record
        .as_ref()
        .map(|b| vec![b.receipt_entry.clone()])
        .unwrap_or_default();
    crate::receipt::issue(
        state,
        crate::receipt::ReceiptInput {
            service: Some(env.service_name),
            secret_ref: &env.service.secret_ref.as_full(),
            method: env.audit_method,
            upstream: &format!(
                "{}://{}:{}{}",
                env.service.scheme, env.service.host, env.service.port, env.audit_path
            ),
            query_sha256: env
                .raw_query
                .map(|q| crate::receipt::sha256_hex(q.as_bytes())),
            request_hash: env.request_hash.clone(),
            body_sha256: env.body_sha256.clone(),
            principal: &ctx.principal,
            decision: decision_label,
            matched_rule: permit.decision.matched_rule.as_deref(),
            policy_file: permit.decision.policy_file.as_deref(),
            approvals: receipt_approvals,
            grant_kind: if permit.grant_used {
                grant.map(|g| match g.kind {
                    keyden_core::token::GrantKind::Approval => "approval",
                    keyden_core::token::GrantKind::Breakglass => "breakglass",
                })
            } else {
                None
            },
            audit_hash: sealed
                .as_ref()
                .and_then(|e| e.hash.clone())
                .unwrap_or_default(),
            upstream_status: upstream_status.as_u16(),
            latency_ms: elapsed,
        },
    )
}

/// Sign a receipt for a DENIED action — tamper-proof evidence that
/// this exact call was blocked by policy (incident response).
/// `upstream_status` is 0 (no upstream call happened); `audit_hash`
/// links to the `secret.proxy.denied` audit event when available.
#[allow(clippy::too_many_arguments)]
pub(crate) fn deny_receipt(
    state: &Arc<AppState>,
    service_name: &str,
    service: &Service,
    method: &str,
    full_path: &str,
    raw_query: Option<&str>,
    request_hash: &str,
    body_sha256: &str,
    ctx: &RequestContext,
    decision: &policy::Decision,
    decision_label: &str,
    audit_hash: &str,
) -> Option<String> {
    crate::receipt::issue(
        state,
        crate::receipt::ReceiptInput {
            service: Some(service_name),
            secret_ref: &service.secret_ref.as_full(),
            method,
            upstream: &format!(
                "{}://{}:{}{}",
                service.scheme, service.host, service.port, full_path
            ),
            query_sha256: raw_query.map(|q| crate::receipt::sha256_hex(q.as_bytes())),
            request_hash: request_hash.to_string(),
            body_sha256: body_sha256.to_string(),
            principal: &ctx.principal,
            decision: decision_label,
            matched_rule: decision.matched_rule.as_deref(),
            policy_file: decision.policy_file.as_deref(),
            approvals: Vec::new(),
            grant_kind: None,
            audit_hash: audit_hash.to_string(),
            upstream_status: 0,
            latency_ms: 0,
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn quota_exceeded_error(
    state: &Arc<AppState>,
    service_name: &str,
    service: &Service,
    method: &str,
    full_path: &str,
    raw_query: Option<&str>,
    request_hash: &str,
    body_sha256: &str,
    ctx: &RequestContext,
    decision: &policy::Decision,
    quota: &policy::ActionQuota,
    retry_after: u64,
) -> ApiError {
    let mut event = AuditEvent::new("rate_limit.exceeded");
    event.request_id = Some(ctx.request_id.clone());
    event.principal_id = Some(ctx.principal.id.clone());
    event.secret_ref = Some(service.secret_ref.as_full_with_version());
    event.decision = Some("quota_exceeded".into());
    event.matched_rule = decision.matched_rule.clone();
    event.policy_file = decision.policy_file.clone();
    event
        .extra
        .insert("action_quota".into(), quota.pattern.clone());
    let sealed = crate::audit::record_audit(state, event).await;
    let receipt = deny_receipt(
        state,
        service_name,
        service,
        method,
        full_path,
        raw_query,
        request_hash,
        body_sha256,
        ctx,
        decision,
        "quota_exceeded",
        sealed
            .as_ref()
            .and_then(|e| e.hash.as_deref())
            .unwrap_or(""),
    );
    api_error(
        &ctx.request_id,
        StatusCode::TOO_MANY_REQUESTS,
        "RATE_LIMITED",
        format!(
            "action quota exceeded: '{}' allows {} per {}s",
            quota.pattern, quota.max, quota.window_secs
        ),
    )
    .retry_after(retry_after)
    .with_details(json!({ "receipt": receipt }))
}
