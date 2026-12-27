//! Request id, authentication, rate limiting, and request audit.

use crate::audit::record_audit;
use crate::authn::{resolve_principal, CallerAuth};
use crate::error::api_error;
use crate::limits::REQUESTS_PER_MINUTE;
use crate::state::AppState;
use crate::tls::{CertThumbprint, MtlsConnectInfo};
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderValue, StatusCode},
    middleware::Next,
    response::IntoResponse,
    response::Response,
};
use keyden_core::audit::AuditEvent;
use keyden_types::RequestContext;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing::Instrument;

/// Per-request tracing span (method/path/status/elapsed) around the
/// auth + rate-limit middleware.
pub(crate) async fn request_id_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let span = tracing::info_span!(
        "http_request",
        method = %req.method(),
        path = %req.uri().path(),
        status = tracing::field::Empty,
        elapsed_ms = tracing::field::Empty,
    );
    let start = std::time::Instant::now();
    let resp = request_id_middleware_inner(State(state), req, next)
        .instrument(span.clone())
        .await;
    span.record("status", resp.status().as_u16());
    span.record("elapsed_ms", start.elapsed().as_millis() as u64);
    resp
}

/// Failed sign-ins answered and audited per address each minute.
const AUTH_FAILURES_PER_MINUTE: u32 = 60;

type Peer = Option<(SocketAddr, Option<keyden_types::Principal>, Option<String>)>;

fn source_ip(peer: &Peer, req: &Request) -> String {
    peer.as_ref()
        .map(|(a, _, _)| a.ip())
        .or_else(|| {
            req.extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|c| c.0.ip())
        })
        .map_or_else(|| "unknown".into(), |ip| ip.to_string())
}

/// A web page can point its own domain at 127.0.0.1 and then read a local
/// server's answers. Its requests still carry that domain in `Host`.
fn host_is_expected(state: &AppState, req: &Request) -> bool {
    if !state.config.bind.ip().is_loopback() {
        return true;
    }
    let Some(host) = req
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().host())
    else {
        return false;
    };
    let name = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => host.split(':').next().unwrap_or(""),
    }
    .to_ascii_lowercase();
    name == "localhost"
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
        || state.config.allowed_hosts.contains(&name)
}

/// Paths that need no credential: probes, the public key set used to
/// verify receipts, and the console's static files. Every API call the
/// console makes is still authenticated. Metrics name services, so they
/// are open only when nothing off this machine can reach them.
fn is_public(path: &str, loopback: bool) -> bool {
    matches!(
        path,
        "/healthz" | "/readyz" | "/v1/broker/proof" | "/.well-known/jwks.json" | "/ui"
    ) || path.starts_with("/ui/")
        || (loopback && path == "/metrics")
}

/// Attach a request ID, authenticate the caller (see `authn`), enforce per-principal rate limits, audit,
/// and echo the ID + rate-limit headers back.
pub(crate) async fn request_id_middleware_inner(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    // Collapse `/p/{service}/...` to `/p/{service}` so arbitrary
    // upstream paths never explode Prometheus label cardinality.
    let metric_path = {
        let p = req.uri().path();
        if let Some(rest) = p.strip_prefix("/p/") {
            let svc = rest.split('/').next().unwrap_or("");
            if svc.is_empty() {
                "/p".to_string()
            } else {
                format!("/p/{svc}")
            }
        } else if p == "/ui" || p.starts_with("/ui/") {
            "/ui".to_string()
        } else {
            p.to_string()
        }
    };
    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        // It goes into the audit log, so keep it short and plain.
        .filter(|v| {
            (1..=64).contains(&v.len())
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
        .map(str::to_string)
        .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());
    req.extensions_mut().insert(request_id.clone());

    if !host_is_expected(&state, &req) {
        return api_error(
            &request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            "unexpected Host header; add it to KEYDEN_ALLOWED_HOSTS if a proxy sends it",
        )
        .into_response();
    }

    // Identity inputs: mTLS connect info (TLS mode) or plaintext
    // ConnectInfo<SocketAddr> (dev mode).
    let peer = req
        .extensions()
        .get::<ConnectInfo<MtlsConnectInfo>>()
        .map(|c| (c.0.addr, c.0.principal.clone(), c.0.cert_thumbprint.clone()));
    // Expose the peer cert thumbprint to handlers (e.g. /v1/token
    // issues sender-constrained JWTs over mTLS connections).
    req.extensions_mut().insert(
        peer.as_ref()
            .and_then(|(_, _, t)| t.clone())
            .map(CertThumbprint),
    );

    if is_public(req.uri().path(), state.config.bind.ip().is_loopback()) {
        let mut resp = next.run(req).await;
        state.metrics.http_request(&metric_path, resp.status());
        if let Ok(v) = HeaderValue::from_str(&request_id) {
            resp.headers_mut().insert("x-request-id", v);
        }
        return resp;
    }

    // Unauthenticated bootstrap: OIDC token exchanges (GitHub Actions,
    // generic OIDC issuers). The caller has no keyden identity yet —
    // the provider signature is the credential — so principal
    // resolution is skipped and the request is rate-limited by source
    // IP instead.
    if req.uri().path() == "/v1/token/github"
        || req.uri().path() == "/v1/token/oidc"
        || req.uri().path() == "/v1/console/login"
        || req.uri().path() == "/slack/interactions"
        || req.uri().path() == "/oauth/start"
        || req.uri().path() == "/oauth/callback"
    {
        let ip = source_ip(&peer, &req);
        let rate_key = format!("ip:{ip}");
        let hit =
            state
                .rate
                .lock()
                .await
                .hit(&rate_key, REQUESTS_PER_MINUTE, Duration::from_secs(60));
        let (remaining, reset) = match hit {
            Ok(v) => v,
            Err(retry_after) => {
                let mut event = AuditEvent::new("rate_limit.exceeded");
                event.request_id = Some(request_id.clone());
                event
                    .extra
                    .insert("scope".into(), "oidc_bootstrap_ip".into());
                event.extra.insert("remote".into(), ip);
                record_audit(&state, event).await;
                let mut resp = api_error(
                    &request_id,
                    StatusCode::TOO_MANY_REQUESTS,
                    "RATE_LIMITED",
                    "request rate limit exceeded",
                )
                .retry_after(retry_after)
                .into_response();
                let h = resp.headers_mut();
                h.insert(
                    "retry-after",
                    HeaderValue::from_str(&retry_after.to_string()).unwrap(),
                );
                if let Ok(v) = HeaderValue::from_str(&request_id) {
                    h.insert("x-request-id", v);
                }
                return resp;
            }
        };
        let mut resp = next.run(req).await;
        state.metrics.http_request(&metric_path, resp.status());
        let h = resp.headers_mut();
        if let Ok(v) = HeaderValue::from_str(&request_id) {
            h.insert("x-request-id", v);
        }
        h.insert(
            "ratelimit-limit",
            HeaderValue::from_str(&REQUESTS_PER_MINUTE.to_string()).unwrap(),
        );
        h.insert(
            "ratelimit-remaining",
            HeaderValue::from_str(&remaining.to_string()).unwrap(),
        );
        h.insert(
            "ratelimit-reset",
            HeaderValue::from_str(&reset.to_string()).unwrap(),
        );
        return resp;
    }

    let (principal, grant, auth_method, session_scope) = match resolve_principal(
        &state,
        &peer,
        req.headers(),
        req.method(),
        req.uri().path(),
        &request_id,
    ) {
        Ok(v) => v,
        Err(e) => {
            let ip = source_ip(&peer, &req);
            // Guessing is hopeless, but someone trying should be visible,
            // and must not be able to fill the disk with audit events.
            let within_limit = state
                .rate
                .lock()
                .await
                .hit(
                    &format!("auth-failed:{ip}"),
                    AUTH_FAILURES_PER_MINUTE,
                    Duration::from_secs(60),
                )
                .is_ok();
            // A request with no credential at all is not an attempt.
            let attempted = ["authorization", "x-keyden-token"]
                .iter()
                .any(|h| req.headers().contains_key(*h));
            let mut resp = if within_limit && !attempted {
                e.into_response()
            } else if within_limit {
                let mut event = AuditEvent::new("auth.failed");
                event.request_id = Some(request_id.clone());
                event.extra.insert("remote".into(), ip);
                event.extra.insert("path".into(), metric_path.clone());
                event.extra.insert("code".into(), e.code.to_string());
                record_audit(&state, event).await;
                e.into_response()
            } else {
                api_error(
                    &request_id,
                    StatusCode::TOO_MANY_REQUESTS,
                    "RATE_LIMITED",
                    "too many failed sign-ins from this address",
                )
                .retry_after(60)
                .into_response()
            };
            if let Ok(v) = HeaderValue::from_str(&request_id) {
                resp.headers_mut().insert("x-request-id", v);
            }
            return resp;
        }
    };

    // Per-principal request rate limit (API.md §9).
    let rate_key = format!("req:{}", principal.id);
    let (remaining, reset) =
        match state
            .rate
            .lock()
            .await
            .hit(&rate_key, REQUESTS_PER_MINUTE, Duration::from_secs(60))
        {
            Ok(v) => v,
            Err(retry_after) => {
                let mut event = AuditEvent::new("rate_limit.exceeded");
                event.request_id = Some(request_id.clone());
                event.principal_id = Some(principal.id.clone());
                event
                    .extra
                    .insert("scope".into(), "requests_per_minute".into());
                record_audit(&state, event).await;
                let mut resp = api_error(
                    &request_id,
                    StatusCode::TOO_MANY_REQUESTS,
                    "RATE_LIMITED",
                    "request rate limit exceeded",
                )
                .retry_after(retry_after)
                .into_response();
                let h = resp.headers_mut();
                h.insert(
                    "retry-after",
                    HeaderValue::from_str(&retry_after.to_string()).unwrap(),
                );
                if let Ok(v) = HeaderValue::from_str(&request_id) {
                    h.insert("x-request-id", v);
                }
                return resp;
            }
        };

    // Source IP: mTLS peer addr, else plaintext ConnectInfo<SocketAddr>.
    let source_ip = peer.as_ref().map(|(a, _, _)| a.ip()).or_else(|| {
        req.extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip())
    });
    let ctx = RequestContext {
        request_id: request_id.clone(),
        principal: principal.clone(),
        source_ip,
        timestamp: std::time::SystemTime::now(),
    };
    req.extensions_mut().insert(CallerAuth {
        method: auth_method,
        has_grant: grant.is_some(),
    });
    req.extensions_mut().insert(ctx);
    req.extensions_mut().insert(principal.clone());
    req.extensions_mut().insert(grant);
    req.extensions_mut().insert(session_scope.clone());

    let mut event = AuditEvent::new("http.request");
    event.request_id = Some(request_id.clone());
    event.principal_id = Some(principal.id.clone());
    event.principal_type = Some(format!("{:?}", principal.principal_type));
    event
        .extra
        .insert("method".into(), req.method().to_string());
    event
        .extra
        .insert("path".into(), req.uri().path().to_string());
    if let Some(scope) = &session_scope {
        event.extra.insert("session_id".into(), scope.id.clone());
    }
    if let Some((addr, _, _)) = peer {
        event.extra.insert("remote".into(), addr.to_string());
    }
    // No record, no access. Otherwise filling the disk would be a way to
    // act without a trace.
    //
    // The console and `keyden watch` poll. Recording the operator reading
    // their own broker every second would bury everything else.
    let operator_read = auth_method == crate::authn::AuthMethod::LocalOperator
        && req.method() == axum::http::Method::GET
        && req.uri().path().starts_with("/admin/v1/");
    if !operator_read && record_audit(&state, event).await.is_none() {
        return api_error(
            &request_id,
            StatusCode::SERVICE_UNAVAILABLE,
            "AUDIT_UNAVAILABLE",
            "the audit log cannot be written, so nothing is allowed until it can",
        )
        .into_response();
    }

    let mut resp = next.run(req).await;
    state.metrics.http_request(&metric_path, resp.status());
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&request_id) {
        h.insert("x-request-id", v);
    }
    h.insert(
        "ratelimit-limit",
        HeaderValue::from_str(&REQUESTS_PER_MINUTE.to_string()).unwrap(),
    );
    h.insert(
        "ratelimit-remaining",
        HeaderValue::from_str(&remaining.to_string()).unwrap(),
    );
    h.insert(
        "ratelimit-reset",
        HeaderValue::from_str(&reset.to_string()).unwrap(),
    );
    resp
}
