//! Request id, authentication, rate limiting, and request audit.

use crate::audit::record_audit;
use crate::authn::{resolve_principal, AuthMethod, CallerAuth};
use crate::error::{api_error, forbidden, rate_limited, ApiError};
use crate::limits::REQUESTS_PER_MINUTE;
use crate::state::AppState;
use crate::tls::{CertThumbprint, MtlsConnectInfo};
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderValue, Method, StatusCode},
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
    let resp = handle(state, req, next).instrument(span.clone()).await;
    span.record("status", resp.status().as_u16());
    span.record("elapsed_ms", start.elapsed().as_millis() as u64);
    resp
}

/// Failed sign-ins answered and audited per address each minute.
const AUTH_FAILURES_PER_MINUTE: u32 = 60;

type Peer = Option<(SocketAddr, Option<keyden_types::Principal>, Option<String>)>;

/// The connection's address: from the TLS listener, or plain HTTP.
fn source_addr(peer: &Peer, req: &Request) -> Option<SocketAddr> {
    let plain = || req.extensions().get::<ConnectInfo<SocketAddr>>();
    peer.as_ref()
        .map(|(addr, _, _)| *addr)
        .or_else(|| plain().map(|c| c.0))
}

fn source_ip(peer: &Peer, req: &Request) -> String {
    source_addr(peer, req).map_or_else(|| "unknown".into(), |a| a.ip().to_string())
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

/// Give the request an id, admit it, and label the response.
async fn handle(state: Arc<AppState>, mut req: Request, next: Next) -> Response {
    let request_id = request_id(&req);
    req.extensions_mut().insert(request_id.clone());
    let mut resp = admit(&state, req, next, &request_id)
        .await
        .unwrap_or_else(IntoResponse::into_response);
    if let Ok(v) = HeaderValue::from_str(&request_id) {
        resp.headers_mut().insert("x-request-id", v);
    }
    resp
}

/// Check the caller step by step, then run the handler.
async fn admit(
    state: &Arc<AppState>,
    mut req: Request,
    next: Next,
    request_id: &str,
) -> Result<Response, ApiError> {
    if !host_is_expected(state, &req) {
        return Err(forbidden(
            request_id,
            "unexpected Host header; add it to KEYDEN_ALLOWED_HOSTS if a proxy sends it",
        ));
    }

    // Set by the TLS listener. Plain HTTP only has the address.
    let peer: Peer = req
        .extensions()
        .get::<ConnectInfo<MtlsConnectInfo>>()
        .map(|c| (c.0.addr, c.0.principal.clone(), c.0.cert_thumbprint.clone()));
    // `/v1/token` binds the tokens it issues to this certificate.
    let thumbprint = peer.as_ref().and_then(|(_, _, t)| t.clone());
    req.extensions_mut().insert(thumbprint.map(CertThumbprint));

    if is_public(req.uri().path(), state.config.bind.ip().is_loopback()) {
        return Ok(run(state, req, next).await);
    }
    if is_sign_in(req.uri().path()) {
        let ip = source_ip(&peer, &req);
        let mut event = AuditEvent::new("rate_limit.exceeded");
        event.request_id = Some(request_id.to_string());
        event.set("scope", "oidc_bootstrap_ip").set("remote", &ip);
        let budget = spend(state, &format!("ip:{ip}"), request_id, event).await?;
        return Ok(budget.label(run(state, req, next).await));
    }

    let caller = resolve_principal(
        state,
        &peer,
        req.headers(),
        req.method(),
        req.uri().path(),
        request_id,
    );
    let (principal, grant, method, session) = match caller {
        Ok(caller) => caller,
        Err(e) => {
            let ip = source_ip(&peer, &req);
            let event = failed_attempt(&req, request_id, &ip, &e);
            return Err(sign_in_failed(state, &ip, request_id, event, e).await);
        }
    };
    let ctx = RequestContext {
        request_id: request_id.to_string(),
        principal,
        source_ip: source_addr(&peer, &req).map(|a| a.ip()),
        timestamp: std::time::SystemTime::now(),
    };

    let mut event = AuditEvent::by(&ctx, "rate_limit.exceeded");
    event.set("scope", "requests_per_minute");
    let key = format!("req:{}", ctx.principal.id);
    let budget = spend(state, &key, request_id, event).await?;

    // No record, no access. Otherwise filling the disk would be a way to
    // act without a trace.
    if let Some(event) = request_event(&ctx, &peer, &req, method, session.as_ref()) {
        if record_audit(state, event).await.is_none() {
            return Err(api_error(
                request_id,
                StatusCode::SERVICE_UNAVAILABLE,
                "AUDIT_UNAVAILABLE",
                "the audit log cannot be written, so nothing is allowed until it can",
            ));
        }
    }

    let extensions = req.extensions_mut();
    extensions.insert(CallerAuth {
        method,
        has_grant: grant.is_some(),
    });
    extensions.insert(ctx.principal.clone());
    extensions.insert(ctx);
    extensions.insert(grant);
    extensions.insert(session);
    Ok(budget.label(run(state, req, next).await))
}

async fn run(state: &AppState, req: Request, next: Next) -> Response {
    let route = metric_label(req.uri().path());
    let resp = next.run(req).await;
    state.metrics.http_request(&route, resp.status());
    resp
}

/// One label per service, so that request paths cannot grow the metrics
/// without limit.
fn metric_label(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("/p/") {
        return match rest.split('/').next() {
            Some(service) if !service.is_empty() => format!("/p/{service}"),
            _ => "/p".to_string(),
        };
    }
    if path == "/ui" || path.starts_with("/ui/") {
        return "/ui".to_string();
    }
    path.to_string()
}

/// The caller's `X-Request-Id`, or a new one. It goes into the audit log,
/// so it has to be short and plain.
fn request_id(req: &Request) -> String {
    req.headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .filter(|v| {
            (1..=64).contains(&v.len())
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
        .map_or_else(|| uuid::Uuid::now_v7().to_string(), str::to_string)
}

/// Endpoints that exchange something else for an identity. There is no
/// caller to limit yet, so the address is limited instead.
fn is_sign_in(path: &str) -> bool {
    matches!(
        path,
        "/v1/token/github"
            | "/v1/token/oidc"
            | "/v1/console/login"
            | "/slack/interactions"
            | "/oauth/start"
            | "/oauth/callback"
    )
}

/// What is left of this minute's requests.
struct Budget {
    remaining: u32,
    reset: u64,
}

impl Budget {
    fn label(&self, mut resp: Response) -> Response {
        let headers = resp.headers_mut();
        headers.insert("ratelimit-limit", REQUESTS_PER_MINUTE.into());
        headers.insert("ratelimit-remaining", self.remaining.into());
        headers.insert("ratelimit-reset", self.reset.into());
        resp
    }
}

/// Count one request against `key`, recording `event` if it is too many.
async fn spend(
    state: &AppState,
    key: &str,
    request_id: &str,
    event: AuditEvent,
) -> Result<Budget, ApiError> {
    let hit = state
        .rate
        .lock()
        .await
        .hit(key, REQUESTS_PER_MINUTE, Duration::from_secs(60));
    match hit {
        Ok((remaining, reset)) => Ok(Budget { remaining, reset }),
        Err(retry_after) => {
            record_audit(state, event).await;
            Err(rate_limited(request_id, "request rate limit exceeded").retry_after(retry_after))
        }
    }
}

/// The event for a wrong credential. A request with none at all is not an
/// attempt.
fn failed_attempt(
    req: &Request,
    request_id: &str,
    ip: &str,
    error: &ApiError,
) -> Option<AuditEvent> {
    ["authorization", "x-keyden-token"]
        .iter()
        .find(|h| req.headers().contains_key(**h))?;
    let mut event = AuditEvent::new("auth.failed");
    event.request_id = Some(request_id.to_string());
    event
        .set("remote", ip)
        .set("path", metric_label(req.uri().path()))
        .set("code", error.code);
    Some(event)
}

/// Guessing a credential is hopeless, but someone trying should be visible
/// and must not be able to fill the disk with audit events.
async fn sign_in_failed(
    state: &AppState,
    ip: &str,
    request_id: &str,
    attempt: Option<AuditEvent>,
    error: ApiError,
) -> ApiError {
    let hit = state.rate.lock().await.hit(
        &format!("auth-failed:{ip}"),
        AUTH_FAILURES_PER_MINUTE,
        Duration::from_secs(60),
    );
    if hit.is_err() {
        return rate_limited(request_id, "too many failed sign-ins from this address")
            .retry_after(60);
    }
    if let Some(event) = attempt {
        record_audit(state, event).await;
    }
    error
}

fn request_event(
    ctx: &RequestContext,
    peer: &Peer,
    req: &Request,
    method: AuthMethod,
    session: Option<&crate::sessions_api::SessionScope>,
) -> Option<AuditEvent> {
    let path = req.uri().path();
    // The console and `keyden watch` poll. Recording the operator reading
    // their own broker every second would bury everything else.
    if method == AuthMethod::LocalOperator
        && req.method() == Method::GET
        && path.starts_with("/admin/v1/")
    {
        return None;
    }
    let mut event = AuditEvent::by(ctx, "http.request");
    event.set("method", req.method().as_str()).set("path", path);
    if let Some(session) = session {
        event.set("session_id", &session.id);
    }
    if let Some((addr, _, _)) = peer {
        event.set("remote", addr.to_string());
    }
    Some(event)
}
