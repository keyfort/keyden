//! Audit log writes.

use crate::state::AppState;
use crate::webhooks;
use keyden_core::{audit::AuditEvent, policy};
use keyden_types::{RequestContext, SecretRef};
use serde_json::json;
use std::sync::Arc;

/// Append a sealed audit event to the JSONL chain and fan it out to
/// configured export sinks (issue #18). Returns the sealed event
/// (carrying its chain hash for `X-Keyden-Receipt` linkage). JSONL
/// failure is logged loudly; the exporter path is best-effort on top
/// of the durable record.
pub(crate) async fn record_audit(state: &AppState, event: AuditEvent) -> Option<AuditEvent> {
    let sealed = {
        let mut log = state.audit.lock().await;
        match log.append(event) {
            Ok(ev) => Some(ev),
            Err(e) => {
                tracing::error!("audit log append failed: {e}");
                None
            }
        }
    };
    if let (Some(ev), Some(exp)) = (&sealed, &state.audit_exporter) {
        exp.submit(ev.clone());
    }
    sealed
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
) -> Option<AuditEvent> {
    let mut event = AuditEvent::new(event_type);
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
        webhooks::emit(
            state,
            "access.denied",
            json!({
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
