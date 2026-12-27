//! `X-Keyden-Receipt`: an Ed25519-signed statement about one call.
//!
//! It says who called, what exactly was sent, which rule and which people
//! allowed it, what became of it, and where it is in the audit log. It holds
//! hashes and metadata, never a secret, a body, or a header value.
//! `keyden_core::receipt` defines the format.

use crate::services::call::{Action, Call};
use crate::state::AppState;
use keyden_core::audit::AuditEvent;
use keyden_core::policy;
use keyden_core::receipt::RECEIPT_FORMAT;
use serde_json::{json, Value};

pub use keyden_core::receipt::sha256_hex;

/// Response header carrying the compact JWS.
pub const RECEIPT_HEADER: &str = "x-keyden-receipt";

/// What the broker knows about a call beyond the request itself.
pub(crate) struct Receipt<'a> {
    pub(crate) decision: &'a policy::Decision,
    /// `allow`, `grant`, `approval`, or why it was refused.
    pub(crate) label: &'a str,
    /// Who approved it.
    pub(crate) approvals: Vec<Value>,
    /// `approval` or `breakglass` when a grant was used.
    pub(crate) grant_kind: Option<&'a str>,
    /// Audit entry from before the call was sent.
    pub(crate) started_hash: Option<&'a str>,
    /// Audit entry of the outcome or the refusal. `None` if it could not be
    /// written.
    pub(crate) event_hash: Option<&'a str>,
    pub(crate) upstream: Upstream,
}

pub(crate) struct Upstream {
    pub(crate) outcome: &'static str,
    pub(crate) status: Option<u16>,
    pub(crate) latency_ms: u64,
}

/// Sign a receipt. The call has already ended, so a failure cannot stop it.
/// The audit log then says that there is no receipt.
pub(crate) async fn issue(call: Call<'_>, action: &Action, receipt: Receipt<'_>) -> Option<String> {
    let principal = &call.ctx.principal;
    let mut request = json!(action.facts);
    request["request_hash"] = json!(action.request_hash);
    let claims = json!({
        "iss": "keyden",
        "aud": "keyden-receipt",
        "iat": keyden_core::audit::unix_now(),
        "jti": uuid::Uuid::now_v7().to_string(),
        "receipt": RECEIPT_FORMAT,
        "principal": {
            "id": principal.id,
            "type": format!("{:?}", principal.principal_type),
        },
        "service": call.service_name,
        "secret_ref": call.service.secret_ref.as_full(),
        "request": request,
        "policy": {
            "decision": receipt.label,
            "matched_rule": receipt.decision.matched_rule,
            "policy_file": receipt.decision.policy_file,
        },
        "approvals": receipt.approvals,
        "grant_kind": receipt.grant_kind,
        "audit": {
            "started_hash": receipt.started_hash,
            "event_hash": receipt.event_hash,
        },
        "upstream": {
            "outcome": receipt.upstream.outcome,
            "status": receipt.upstream.status,
        },
        "latency_ms": receipt.upstream.latency_ms,
    });
    let error = match call.state.tokens.sign_receipt(&claims) {
        Ok(jws) => return Some(jws),
        Err(e) => e.to_string(),
    };
    let mut event = AuditEvent::by(call.ctx, "receipt.failed");
    event
        .set("service", call.service_name)
        .set("request_hash", &action.request_hash)
        .set("reason", error);
    if let Some(hash) = receipt.event_hash.or(receipt.started_hash) {
        event.set("call_hash", hash);
    }
    record_failure(call.state, event).await;
    None
}

/// Say in the audit log that a call has no receipt.
pub(crate) async fn record_failure(state: &AppState, event: AuditEvent) {
    tracing::error!(reason = ?event.extra.get("reason"), "receipt signing failed");
    state.metrics.inc("keyden_receipts_failed_total", &[]);
    crate::audit::record_audit(state, event).await;
}
