//! `X-Keyden-Receipt` — Ed25519-signed action receipts (compact JWS).
//!
//! Every authorized proxied action (`/v1/proxy`, `/p/{service}/*`)
//! gets a receipt binding together: the authenticated principal, the
//! governing policy rule, the exact upstream request (method + URL +
//! body hash), any approval quorum that authorized it, the audit
//! chain hash of the access event, and the upstream status. A
//! compliance auditor verifies the signature offline against
//! `/.well-known/jwks.json` (`keyden receipt verify`) — proof that
//! this exact call was authorized, by whom, and that the record was
//! not edited after the fact.
//!
//! Receipts never contain secret material or request/response bodies —
//! only hashes and metadata.

use crate::state::AppState;
use keyden_types::Principal;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Response header carrying the compact-serialized receipt JWS.
pub const RECEIPT_HEADER: &str = "x-keyden-receipt";

/// Receipt schema version — bump when claims change shape.
const RECEIPT_TYPE: &str = "keyden-action-v1";

/// Everything needed to sign one action receipt. All string fields
/// are metadata/hashes — NEVER secret material or bodies.
pub struct ReceiptInput<'a> {
    /// Service alias for `/p/{service}` calls (`stripe`, `github`, …).
    pub service: Option<&'a str>,
    /// `backend/path` secret ref that was used (no version pin).
    pub secret_ref: &'a str,
    /// HTTP method actually sent upstream.
    pub method: &'a str,
    /// Upstream URL as `scheme://host:port/path` — NO query string and
    /// NO credential query parameter (both would risk leaking the
    /// injected secret or caller-supplied secrets).
    pub upstream: &'a str,
    /// sha256 hex of the raw query string, when present.
    pub query_sha256: Option<String>,
    /// `action_request_hash` over method+host+path+query+body — the
    /// value `exact_request` approvals are bound to.
    pub request_hash: String,
    /// sha256 hex of the request body.
    pub body_sha256: String,
    pub principal: &'a Principal,
    /// `allow` | `grant` | `approval`.
    pub decision: &'a str,
    pub matched_rule: Option<&'a str>,
    pub policy_file: Option<&'a str>,
    /// Approver identities for live-approval decisions:
    /// `[{"approval_id","approver_ids":[...],"decisions":[...]}]`.
    pub approvals: Vec<Value>,
    /// `approval` | `breakglass` when a grant token was used.
    pub grant_kind: Option<&'a str>,
    /// Hash of the sealed audit event for this access — links the
    /// receipt into the hash-chained audit log.
    pub audit_hash: String,
    pub upstream_status: u16,
    pub latency_ms: u64,
}

/// Sign a receipt for one authorized action. Returns `None` on
/// signing failure — receipts are proof, not a gate, so a signing
/// error degrades to "no receipt header" rather than failing the
/// proxied request (the access is still audited either way).
pub fn issue(state: &AppState, input: ReceiptInput<'_>) -> Option<String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let payload = json!({
        "iss": "keyden",
        "aud": "keyden-receipt",
        "iat": now,
        "jti": uuid::Uuid::now_v7().to_string(),
        "receipt": RECEIPT_TYPE,
        "principal": {
            "id": input.principal.id,
            "type": format!("{:?}", input.principal.principal_type),
        },
        "service": input.service,
        "secret_ref": input.secret_ref,
        "request": {
            "method": input.method,
            "upstream": input.upstream,
            "query_sha256": input.query_sha256,
            "request_hash": input.request_hash,
            "body_sha256": input.body_sha256,
        },
        "policy": {
            "decision": input.decision,
            "matched_rule": input.matched_rule,
            "policy_file": input.policy_file,
        },
        "approvals": input.approvals,
        "grant_kind": input.grant_kind,
        "audit": { "event_hash": input.audit_hash },
        "upstream": { "status": input.upstream_status },
        "latency_ms": input.latency_ms,
    });
    match state.tokens.sign_receipt(&payload) {
        Ok(jws) => Some(jws),
        Err(e) => {
            tracing::warn!("receipt signing failed: {e}");
            None
        }
    }
}

/// sha256 hex of arbitrary bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// The hash an `exact_request` approval is bound to:
/// `sha256(method \n host \n path \n query \n sha256(body))`.
/// Method is uppercased; `query` is the raw query string without `?`
/// (`None` and `""` hash identically).
pub fn action_request_hash(
    method: &str,
    host: &str,
    path: &str,
    query: Option<&str>,
    body: &[u8],
) -> String {
    let mut h = Sha256::new();
    h.update(method.to_ascii_uppercase().as_bytes());
    h.update(b"\n");
    h.update(host.as_bytes());
    h.update(b"\n");
    h.update(path.as_bytes());
    h.update(b"\n");
    h.update(query.unwrap_or("").as_bytes());
    h.update(b"\n");
    h.update(sha256_hex(body).as_bytes());
    hex::encode(h.finalize())
}
