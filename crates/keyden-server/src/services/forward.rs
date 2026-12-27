//! Which parts of an agent's request reach the API.
//!
//! One list decides what is dropped, what is refused, and what an approval
//! covers, so the three cannot drift apart.

use crate::services::credential::HOP_BY_HOP;
use axum::http::{HeaderMap, HeaderName};
use keyden_core::payload::Payload;
use std::collections::BTreeMap;

pub(crate) const MAX_BODY_BYTES: usize = 1024 * 1024;
pub(crate) const ALLOWED_METHODS: &[&str] =
    &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

/// Headers that make some APIs act on another method or path than the one
/// policy judged.
const OVERRIDES: &[&str] = &[
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "x-original-method",
    "x-original-url",
    "x-rewrite-url",
    "x-override-url",
];

/// Never forwarded: framing, anything that belongs to Keyden, and the
/// caller's own credential, which the broker replaces.
fn is_dropped(name: &str) -> bool {
    HOP_BY_HOP.contains(&name)
        || name.starts_with("x-keyden-")
        || matches!(
            name,
            "host"
                | "content-length"
                | "accept-encoding"
                | "authorization"
                | "prefer"
                | "x-admin-token"
        )
}

/// Headers that differ between identical requests: tracing, client
/// details, and caching. An approval does not cover them, because a retry
/// would otherwise need a new one. `Idempotency-Key` is here for the same
/// reason, and an approval is used only once anyway.
fn is_incidental(name: &str) -> bool {
    name.starts_with("accept")
        || name.starts_with("sec-")
        || name.starts_with("x-stainless-")
        || name.starts_with("x-stripe-client-")
        || matches!(
            name,
            "user-agent"
                | "idempotency-key"
                | "traceparent"
                | "tracestate"
                | "baggage"
                | "sentry-trace"
                | "x-request-id"
                | "cache-control"
                | "pragma"
                | "origin"
                | "referer"
                | "date"
                | "dnt"
                | "priority"
        )
}

/// Refuse a request that asks the API to treat it as a different one.
pub(crate) fn refuse_overrides(
    headers: &HeaderMap,
    raw_query: Option<&str>,
    payload: &Payload,
) -> Result<(), String> {
    if let Some(name) = OVERRIDES.iter().find(|n| headers.contains_key(**n)) {
        return Err(format!(
            "the {name} header is not allowed: send the real method and path"
        ));
    }
    let in_query = raw_query.is_some_and(|q| {
        q.split('&').filter_map(|p| p.split('=').next()).any(|k| {
            k.eq_ignore_ascii_case("_method") || k.to_ascii_lowercase().contains("%5fmethod")
        })
    });
    let in_body = matches!(payload, Payload::Fields(v) if v.get("_method").is_some());
    if in_query || in_body {
        return Err("_method is not allowed: send the real method".to_string());
    }
    Ok(())
}

/// The caller's headers as they will be sent. `injected` names win.
pub(crate) fn forwarded<'a>(
    headers: &'a HeaderMap,
    injected: &'a [String],
) -> impl Iterator<Item = (&'a HeaderName, &'a axum::http::HeaderValue)> {
    headers
        .iter()
        .filter(move |(k, _)| !is_dropped(k.as_str()) && !injected.iter().any(|i| i == k.as_str()))
}

/// Headers an approval covers, for the approver to read.
pub(crate) fn bound_headers(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in forwarded(headers, &[]) {
        if is_incidental(k.as_str()) {
            continue;
        }
        let value = match v.to_str() {
            Ok(s) => s.to_string(),
            Err(_) => format!("0x{}", hex::encode(v.as_bytes())),
        };
        out.entry(k.as_str().to_string())
            .and_modify(|all| {
                all.push_str(", ");
                all.push_str(&value);
            })
            .or_insert(value);
    }
    out
}

/// Extend a request hash to cover [`bound_headers`].
pub(crate) fn bind_headers(request_hash: String, headers: &BTreeMap<String, String>) -> String {
    if headers.is_empty() {
        return request_hash;
    }
    let mut text = request_hash;
    for (k, v) in headers {
        // Values cannot contain a newline, so this is unambiguous.
        text.push_str(&format!("\n{k}:{v}"));
    }
    crate::receipt::sha256_hex(text.as_bytes())
}
