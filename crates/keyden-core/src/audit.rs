//! Append-only, hash-chained audit log.
//!
//! Each event's hash covers its payload plus the previous event's hash,
//! so deleting or reordering events breaks verification. Canonical
//! serialization: serde_json with sorted keys (BTreeMap-backed structs).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use time::OffsetDateTime;

/// Written before a call to a service is sent.
pub const CALL_STARTED: &str = "secret.proxy.started";
/// Written when that call ends. `extra` links it to the first entry.
pub const CALL_ENDED: &str = "secret.proxy";
/// `extra` key in [`CALL_ENDED`]: the hash of its [`CALL_STARTED`] entry.
pub const STARTED_HASH: &str = "started_hash";
/// `extra` key in [`CALL_ENDED`]: `answered`, `not_sent`, or `unknown`.
pub const OUTCOME: &str = "outcome";

/// Canonical JSON serialization for hashing — deterministic key order.
pub fn canonical_json<T: Serialize>(v: &T) -> serde_json::Result<String> {
    // serde_json preserves struct field order; BTreeMap sorts map keys.
    // For full canonicalization across arbitrary JSON we rely on our
    // event struct using only structs + BTreeMap.
    serde_json::to_string(v)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts: String,
    pub event: String,
    #[serde(default)]
    pub principal_id: Option<String>,
    #[serde(default)]
    pub principal_type: Option<String>,
    #[serde(default)]
    pub secret_ref: Option<String>, // path only — NEVER a value
    #[serde(default)]
    pub decision: Option<String>,
    #[serde(default)]
    pub matched_rule: Option<String>,
    #[serde(default)]
    pub policy_file: Option<String>,
    #[serde(default)]
    pub delivery_mode: Option<String>,
    #[serde(default)]
    pub upstream: Option<String>,
    #[serde(default)]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
    /// Hash of this event's canonical form including `prev_hash`.
    /// Computed by `seal`, verified by `verify`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    /// Hash of the previous sealed event — the chain link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<String>,
}

impl AuditEvent {
    /// An event caused by the caller of `ctx`.
    #[must_use]
    pub fn by(ctx: &keyden_types::RequestContext, event: impl Into<String>) -> Self {
        let mut ev = Self::new(event);
        ev.request_id = Some(ctx.request_id.clone());
        ev.principal_id = Some(ctx.principal.id.clone());
        ev.principal_type = Some(format!("{:?}", ctx.principal.principal_type));
        ev
    }

    /// Attach a detail. Never a secret value.
    pub fn set(&mut self, name: &str, value: impl Into<String>) -> &mut Self {
        self.extra.insert(name.to_string(), value.into());
        self
    }

    /// Turn a [`CALL_STARTED`] entry into the entry for its end.
    #[must_use]
    pub fn ended(mut self, started_hash: &str) -> Self {
        self.event = CALL_ENDED.into();
        self.hash = None;
        self.prev_hash = None;
        self.set(STARTED_HASH, started_hash);
        self
    }

    /// Say that nobody knows what the API did, and why.
    #[must_use]
    pub fn unknown(mut self, reason: &str) -> Self {
        self.ts = rfc3339_now();
        self.set(OUTCOME, "unknown").set("reason", reason);
        self
    }

    pub fn new(event: impl Into<String>) -> Self {
        Self {
            ts: OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
            event: event.into(),
            principal_id: None,
            principal_type: None,
            secret_ref: None,
            decision: None,
            matched_rule: None,
            policy_file: None,
            delivery_mode: None,
            upstream: None,
            approval_id: None,
            request_id: None,
            extra: BTreeMap::new(),
            hash: None,
            prev_hash: None,
        }
    }
}

/// Current unix timestamp (seconds).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Current time as RFC 3339.
pub fn rfc3339_now() -> String {
    OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// Compute the chain hash for an event given the previous hash.
pub fn event_hash(event: &AuditEvent, prev_hash: Option<&str>) -> String {
    // Hash canonical JSON of all fields except hash/prev_hash themselves,
    // plus prev_hash.
    #[derive(Serialize)]
    struct Hashed<'a> {
        ts: &'a str,
        event: &'a str,
        principal_id: &'a Option<String>,
        principal_type: &'a Option<String>,
        secret_ref: &'a Option<String>,
        decision: &'a Option<String>,
        matched_rule: &'a Option<String>,
        policy_file: &'a Option<String>,
        delivery_mode: &'a Option<String>,
        upstream: &'a Option<String>,
        approval_id: &'a Option<String>,
        request_id: &'a Option<String>,
        extra: &'a BTreeMap<String, String>,
        prev_hash: Option<&'a str>,
    }
    let h = Hashed {
        ts: &event.ts,
        event: &event.event,
        principal_id: &event.principal_id,
        principal_type: &event.principal_type,
        secret_ref: &event.secret_ref,
        decision: &event.decision,
        matched_rule: &event.matched_rule,
        policy_file: &event.policy_file,
        delivery_mode: &event.delivery_mode,
        upstream: &event.upstream,
        approval_id: &event.approval_id,
        request_id: &event.request_id,
        extra: &event.extra,
        prev_hash,
    };
    let json = canonical_json(&h).expect("audit event serialization is infallible");
    let mut hasher = Sha256::new();
    hasher.update(json.as_bytes());
    hex::encode(hasher.finalize())
}

/// Verify an ordered sequence of sealed events. Returns the index of the
/// first bad event, or None if the chain is intact.
pub fn verify_chain(events: &[AuditEvent]) -> Option<usize> {
    let mut prev: Option<String> = None;
    for (i, ev) in events.iter().enumerate() {
        let expected = event_hash(ev, prev.as_deref());
        if ev.hash.as_deref() != Some(expected.as_str()) {
            return Some(i);
        }
        prev = ev.hash.clone();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_links() {
        let mut e1 = AuditEvent::new("access.request");
        e1.prev_hash = None;
        e1.hash = Some(event_hash(&e1, None));
        let mut e2 = AuditEvent::new("access.allow");
        e2.prev_hash = e1.hash.clone();
        e2.hash = Some(event_hash(&e2, e1.hash.as_deref()));

        let events = vec![e1, e2];
        assert_eq!(verify_chain(&events), None);

        // Tamper with event 1's payload → chain breaks at index 0.
        let mut tampered = events.clone();
        tampered[0].decision = Some("deny".into());
        assert_eq!(verify_chain(&tampered), Some(0));
    }
}
