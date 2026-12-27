//! Shared access checks: kill switch, policy gate, and grant scope.

use crate::audit::record_audit;
use crate::error::{api_error, ApiError};
use crate::state::AppState;
use axum::http::StatusCode;
use keyden_connectors::ConnectorError;
use keyden_core::{
    audit::AuditEvent,
    policy,
    policy::Delivery,
    token::{GrantKind, GrantScope},
};
use keyden_types::{Operation, Principal, RequestContext, SecretRef};
use std::sync::Arc;

/// Pre-policy gate (API.md §2.6/§3): disabled principals and revoked
/// secret refs are denied before policy evaluation — revocation beats
/// every rule including grants. Denies are audited and fire the
/// `access.denied` webhook exactly like policy denies.
pub(crate) async fn ensure_principal_active(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    secret_ref: Option<&SecretRef>,
) -> Result<(), ApiError> {
    if state.disabled.lock().await.contains(&ctx.principal.id) {
        let reason = format!("principal '{}' is disabled", ctx.principal.id);
        match secret_ref {
            Some(r) => {
                let decision = policy::Decision::deny(reason.clone());
                audit_decision(state, ctx, "access.denied", r, &decision).await;
            }
            None => {
                let mut ev = AuditEvent::new("access.denied");
                ev.request_id = Some(ctx.request_id.clone());
                ev.principal_id = Some(ctx.principal.id.clone());
                ev.decision = Some("deny".into());
                ev.extra.insert("reason".into(), reason.clone());
                record_audit(state, ev).await;
            }
        }
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PRINCIPAL_DISABLED",
            reason,
        ));
    }
    if let Some(r) = secret_ref {
        if state
            .revocations
            .lock()
            .unwrap()
            .is_secret_revoked(&r.as_full())
        {
            let reason = format!("secret_ref '{}' is revoked", r.as_full());
            let decision = policy::Decision::deny(reason.clone());
            audit_decision(state, ctx, "access.denied", r, &decision).await;
            return Err(api_error(
                &ctx.request_id,
                StatusCode::FORBIDDEN,
                "SECRET_REVOKED",
                reason,
            ));
        }
    }
    Ok(())
}

/// Short label for metrics/audit: allow|deny|require_approval.
pub(crate) fn decision_label(k: &policy::DecisionKind) -> &'static str {
    match k {
        policy::DecisionKind::Allow => "allow",
        policy::DecisionKind::Deny => "deny",
        policy::DecisionKind::RequireApproval => "require_approval",
    }
}

/// Map a policy Decision to an HTTP error, or `None` to proceed.
pub(crate) fn decision_gate(d: &policy::Decision, request_id: &str) -> Option<ApiError> {
    match d.kind {
        policy::DecisionKind::Allow => None,
        policy::DecisionKind::RequireApproval => Some(api_error(
            request_id,
            StatusCode::FORBIDDEN,
            "APPROVAL_REQUIRED",
            format!("{} — request a grant via POST /v1/approvals", d.reason),
        )),
        policy::DecisionKind::Deny => Some(api_error(
            request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            d.reason.clone(),
        )),
    }
}

/// Evaluate policy, upgrading `require_approval` to allow when a
/// verified grant token covers this exact secret_ref + delivery.
/// Deny rules are absolute — a grant never overrides them.
/// Secret-scoped approval grants CANNOT bypass `approval_binding: exact_request`
/// rules (only dual-approved break-glass or a matching single-use bound
/// approval satisfies those).
/// Returns `(decision, grant_used)`.
pub(crate) fn decision_with_grant(
    policies: &[policy::PolicyFile],
    principal: &Principal,
    secret_ref: &SecretRef,
    operation: Operation,
    delivery: Option<Delivery>,
    eval: &policy::EvalContext,
    grant: Option<&GrantScope>,
) -> (policy::Decision, bool) {
    let d = policy::evaluate(policies, principal, secret_ref, operation, delivery, eval);
    if d.kind == policy::DecisionKind::RequireApproval {
        let exact_bound = policy::matching_rule(
            policies,
            principal,
            secret_ref,
            operation,
            delivery,
            eval,
            policy::Effect::RequireApproval,
        )
        .is_some_and(|r| r.access.is_exact_request_binding());
        if let (Some(g), Some(del)) = (grant, delivery) {
            let allowed_grant = !exact_bound || g.kind == GrantKind::Breakglass;
            if allowed_grant && g.covers(&secret_ref.as_full(), del.as_str()) {
                return (
                    policy::Decision {
                        kind: policy::DecisionKind::Allow,
                        reason: format!("approved grant covers {}", secret_ref.as_full()),
                        matched_rule: d.matched_rule.clone(),
                        policy_file: d.policy_file.clone(),
                        action_quota: d.action_quota.clone(),
                    },
                    true,
                );
            }
        }
    }
    (d, false)
}

/// RFC 8705 check: a token carrying `cnf.x5t#S256` is only valid on a
/// connection whose client-cert thumbprint matches. Tokens without
/// `cnf` are unaffected.
pub(crate) fn cnf_matches(v: &keyden_core::token::VerifiedToken, thumbprint: Option<&str>) -> bool {
    v.cnf_x5t_s256
        .as_deref()
        .is_none_or(|cnf| thumbprint == Some(cnf))
}

pub(crate) fn connector_err(e: ConnectorError, request_id: &str) -> ApiError {
    match e {
        ConnectorError::NotFound(m) => api_error(request_id, StatusCode::NOT_FOUND, "NOT_FOUND", m),
        ConnectorError::UnknownBackend(b) => api_error(
            request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("backend '{b}' not configured"),
        ),
        other => api_error(
            request_id,
            StatusCode::BAD_GATEWAY,
            "BACKEND_ERROR",
            other.to_string(),
        ),
    }
}

/// Audit a data-plane decision — records the access, never the value.
/// Policy denials also emit the opt-in `access.denied` webhook
/// (API.md §4) for anomaly detection.
/// Returns the sealed audit event so callers can link receipts to
/// the hash chain (`audit_hash`).
pub(crate) async fn audit_decision(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    event_type: &str,
    secret_ref: &SecretRef,
    decision: &policy::Decision,
) -> Option<keyden_core::audit::AuditEvent> {
    let mut event = keyden_core::audit::AuditEvent::new(event_type);
    event.request_id = Some(ctx.request_id.clone());
    event.principal_id = Some(ctx.principal.id.clone());
    event.principal_type = Some(format!("{:?}", ctx.principal.principal_type));
    event
        .extra
        .insert("secret_ref".into(), secret_ref.as_full_with_version());
    event
        .extra
        .insert("decision".into(), format!("{:?}", decision.kind));
    if let Some(r) = &decision.matched_rule {
        event.extra.insert("matched_rule".into(), r.clone());
    }
    if let Some(f) = &decision.policy_file {
        event.extra.insert("policy_file".into(), f.clone());
    }
    if let Some(ip) = ctx.source_ip {
        event.extra.insert("source_ip".into(), ip.to_string());
    }
    let sealed = record_audit(state, event).await;

    if decision.kind == policy::DecisionKind::Deny {
        crate::notify::emit(
            state,
            "access.denied",
            serde_json::json!({
                "principal": { "id": ctx.principal.id, "type": format!("{:?}", ctx.principal.principal_type) },
                "secret_ref": secret_ref.as_full_with_version(),
                "reason": decision.reason.as_str(),
                "request_id": ctx.request_id.as_str(),
                "matched_rule": decision.matched_rule.as_deref(),
            }),
        )
        .await;
    }
    sealed
}
