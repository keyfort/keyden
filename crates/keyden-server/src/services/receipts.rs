//! Audit events and signed receipts for calls to services.

use crate::access::audit_decision;
use crate::error::{api_error, ApiError};
use crate::services::call::{Action, Call, Permit};
use crate::services::gateway::UpstreamExchange;
use axum::http::StatusCode;
use keyden_core::{audit::AuditEvent, policy, token::GrantKind};
use serde_json::json;

fn grant_kind(kind: GrantKind) -> &'static str {
    match kind {
        GrantKind::Approval => "approval",
        GrantKind::Breakglass => "breakglass",
    }
}

/// Record a call that was sent, and sign a receipt for it.
pub(crate) async fn record_call(
    call: Call<'_>,
    action: &Action,
    permit: &Permit,
    exchange: &UpstreamExchange,
    extra: &[(&str, String)],
) -> Option<String> {
    let Call { ctx, service, .. } = call;
    let status = exchange.status.as_u16();
    let grant = call
        .grant
        .filter(|_| permit.grant_used)
        .map(|g| grant_kind(g.kind));

    let mut event = AuditEvent::new("secret.proxy");
    event.request_id = Some(ctx.request_id.clone());
    event.principal_id = Some(ctx.principal.id.clone());
    event.principal_type = Some(format!("{:?}", ctx.principal.principal_type));
    event.secret_ref = Some(service.secret_ref.as_full_with_version());
    event.delivery_mode = Some("proxy".into());
    event.upstream = Some(format!(
        "{}://{}:{}",
        service.scheme, service.host, service.port
    ));
    event.decision = Some(permit.label().into());
    event.matched_rule = permit.decision.matched_rule.clone();
    event.policy_file = permit.decision.policy_file.clone();
    event.approval_id = permit.approval.as_ref().map(|a| a.approval_id.clone());
    let mut fields = vec![
        ("service", call.service_name.to_string()),
        ("method", action.method.clone()),
        ("path", action.path.clone()),
        ("request_hash", action.request_hash.clone()),
        ("status", status.to_string()),
        ("latency_ms", exchange.elapsed_ms.to_string()),
    ];
    fields.extend(extra.iter().cloned());
    if let Some(kind) = grant {
        fields.push(("grant", "true".into()));
        fields.push(("grant_kind", kind.into()));
    }
    if let Some(ip) = ctx.source_ip {
        fields.push(("source_ip", ip.to_string()));
    }
    event
        .extra
        .extend(fields.into_iter().map(|(k, v)| (k.to_string(), v)));
    let sealed = crate::audit::record_audit(call.state, event).await;

    issue(
        call,
        action,
        &permit.decision,
        permit.label(),
        sealed.as_ref(),
        Sent {
            status,
            latency_ms: exchange.elapsed_ms,
            approvals: permit
                .approval
                .iter()
                .map(|a| a.receipt_entry.clone())
                .collect(),
            grant_kind: grant,
        },
    )
}

/// Record a refused call. The receipt is evidence that it was blocked and
/// never sent, so its upstream status is 0.
pub(crate) async fn refuse(
    call: Call<'_>,
    action: &Action,
    decision: &policy::Decision,
    label: &str,
) -> ApiError {
    let sealed = audit_decision(
        call.state,
        call.ctx,
        "secret.proxy.denied",
        &call.service.secret_ref,
        decision,
    )
    .await;
    let receipt = issue(
        call,
        action,
        decision,
        label,
        sealed.as_ref(),
        Sent::default(),
    );
    api_error(
        &call.ctx.request_id,
        StatusCode::FORBIDDEN,
        "PERMISSION_DENIED",
        decision.reason.clone(),
    )
    .with_details(json!({ "receipt": receipt }))
}

pub(crate) async fn quota_exceeded(
    call: Call<'_>,
    action: &Action,
    decision: &policy::Decision,
    quota: &policy::ActionQuota,
    retry_after: u64,
) -> ApiError {
    let ctx = call.ctx;
    let mut event = AuditEvent::new("rate_limit.exceeded");
    event.request_id = Some(ctx.request_id.clone());
    event.principal_id = Some(ctx.principal.id.clone());
    event.secret_ref = Some(call.service.secret_ref.as_full_with_version());
    event.decision = Some("quota_exceeded".into());
    event.matched_rule = decision.matched_rule.clone();
    event.policy_file = decision.policy_file.clone();
    event
        .extra
        .insert("action_quota".into(), quota.pattern.clone());
    let sealed = crate::audit::record_audit(call.state, event).await;
    let receipt = issue(
        call,
        action,
        decision,
        "quota_exceeded",
        sealed.as_ref(),
        Sent::default(),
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

/// Receipt fields that only a call that was sent has.
#[derive(Default)]
struct Sent {
    status: u16,
    latency_ms: u64,
    approvals: Vec<serde_json::Value>,
    grant_kind: Option<&'static str>,
}

fn issue(
    call: Call<'_>,
    action: &Action,
    decision: &policy::Decision,
    label: &str,
    sealed: Option<&AuditEvent>,
    sent: Sent,
) -> Option<String> {
    let service = call.service;
    crate::receipt::issue(
        call.state,
        crate::receipt::ReceiptInput {
            service: Some(call.service_name),
            secret_ref: &service.secret_ref.as_full(),
            method: &action.method,
            upstream: &format!(
                "{}://{}:{}{}",
                service.scheme, service.host, service.port, action.path
            ),
            query_sha256: call.query.map(|q| crate::receipt::sha256_hex(q.as_bytes())),
            request_hash: action.request_hash.clone(),
            body_sha256: action.body_sha256.clone(),
            principal: &call.ctx.principal,
            decision: label,
            matched_rule: decision.matched_rule.as_deref(),
            policy_file: decision.policy_file.as_deref(),
            approvals: sent.approvals,
            grant_kind: sent.grant_kind,
            audit_hash: sealed.and_then(|e| e.hash.clone()).unwrap_or_default(),
            upstream_status: sent.status,
            latency_ms: sent.latency_ms,
        },
    )
}
