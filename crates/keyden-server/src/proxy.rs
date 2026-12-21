//! POST /v1/proxy — broker attaches the credential and forwards
//! upstream (API.md §2.3, Mode B). The caller never sees the secret.
//!
//! Security properties:
//! - Policy-gated like inject (`read` + `delivery: proxy`), approval
//!   grants upgrade `require_approval` for the scoped secret_ref.
//! - Egress allowlist: the governing rule's `access.upstreams` globs
//!   must match the upstream host (empty = unrestricted).
//! - http/https only; redirects are NOT followed (a redirect could
//!   carry the credential to an attacker host).
//! - Request/response bodies capped at 1MB; upstream timeout 30s
//!   (KEYDEN_PROXY_TIMEOUT_SECS).
//! - The secret and credential-bearing headers are never logged;
//!   audit records refs, host, method, status, latency only.

use crate::{api_error, audit_decision, decision_with_grant, ApiError, AppState};
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use keyden_connectors::ConnectorError;
use keyden_core::{
    policy::{self, Action, Delivery, EvalContext},
    token::GrantScope,
};
use keyden_types::{Operation, RequestContext, SecretRef};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

pub(crate) const MAX_BODY_BYTES: usize = 1024 * 1024;
pub(crate) const ALLOWED_METHODS: &[&str] =
    &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
/// Hop-by-hop headers never forwarded in either direction (RFC 9110 §7.6.1).
pub(crate) const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Deserialize)]
pub struct ProxyRequest {
    secret_ref: String,
    upstream: Upstream,
    /// HTTP method — allowlisted below.
    #[serde(default = "default_method")]
    method: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    /// Raw request body (UTF-8). ≤1MB.
    body: Option<String>,
}

fn default_method() -> String {
    "GET".to_string()
}

#[derive(Deserialize)]
pub struct Upstream {
    scheme: String,
    host: String,
    port: Option<u16>,
    #[serde(default)]
    path: Option<String>,
    credential: Credential,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum Credential {
    /// `{ "type": "header", "name": "Authorization", "template": "Bearer {secret}" }`
    Header {
        name: String,
        template: Option<String>,
    },
    /// `{ "type": "query", "name": "api_key", "template": "{secret}" }`
    Query {
        name: String,
        template: Option<String>,
    },
    /// HTTP Basic from a JSON secret `{"username","password"}`.
    Basic,
}

/// POST /v1/proxy
pub async fn proxy(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<RequestContext>,
    axum::extract::Extension(grant): axum::extract::Extension<Option<GrantScope>>,
    headers: HeaderMap,
    Json(body): Json<ProxyRequest>,
) -> Result<Response, ApiError> {
    crate::require_idempotency_key(&headers, &ctx.request_id)?;

    // ---- Validate request shape ----
    let secret_ref = SecretRef::parse(&body.secret_ref).map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            e.to_string(),
        )
    })?;
    let method = body.method.to_ascii_uppercase();
    if !ALLOWED_METHODS.contains(&method.as_str()) {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            format!("method '{method}' not allowed"),
        ));
    }
    if !["http", "https"].contains(&body.upstream.scheme.as_str()) {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "upstream scheme must be http or https",
        ));
    }
    crate::ensure_principal_active(&state, &ctx, Some(&secret_ref)).await?;
    if body.upstream.host.is_empty()
        || body
            .upstream
            .host
            .bytes()
            .any(|b| b <= 0x20 || matches!(b, b'/' | b'@' | b':' | b'?' | b'#' | b'\\'))
    {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "invalid upstream host",
        ));
    }
    let port = body
        .upstream
        .port
        .unwrap_or(if body.upstream.scheme == "https" {
            443
        } else {
            80
        });
    if let Some(b) = &body.body {
        if b.len() > MAX_BODY_BYTES {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::PAYLOAD_TOO_LARGE,
                "VALIDATION",
                "request body exceeds 1MB",
            ));
        }
    }

    // Split optional query string and canonicalize the path before
    // policy evaluation so traversal sequences (`..`, `%2e%2e`, `%2f`)
    // can never bypass `access.actions` globs.
    let raw_target = body.upstream.path.as_deref().unwrap_or("/");
    if !raw_target.starts_with('/') {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "upstream path must start with '/'",
        ));
    }
    let (raw_path, raw_query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, if q.is_empty() { None } else { Some(q) }),
        None => (raw_target, None),
    };
    let clean_path = policy::canonicalize_action_path(raw_path)
        .map_err(|msg| api_error(&ctx.request_id, StatusCode::BAD_REQUEST, "VALIDATION", msg))?;

    // ---- Policy: read + proxy delivery; grant upgrades approval ----
    // The RwLock guard must not live across `.await` — compute the
    // decision and the egress verdict inside one scope.
    // The upstream method+host+path form the `access.actions` context —
    // capability rules can distinguish e.g. GET customers from
    // POST refunds even through the JSON envelope.
    let action = Action {
        method: method.clone(),
        host: body.upstream.host.clone(),
        path: clean_path.clone(),
    };
    let (decision, grant_used, permitted, egress_permitted) = {
        let policies = state.policies.read().unwrap();
        let (decision, grant_used) = decision_with_grant(
            &policies,
            &ctx.principal,
            &secret_ref,
            Operation::Read,
            Some(Delivery::Proxy),
            &EvalContext {
                source_ip: ctx.source_ip,
                timestamp: ctx.timestamp,
                action: Some(action.clone()),
            },
            grant.as_ref(),
        );

        // ---- Egress allowlist from the governing rule ----
        // Allow path → allow-rule upstreams; grant path → the
        // require_approval rule that was satisfied by the grant.
        let governing_effect = if grant_used {
            policy::Effect::RequireApproval
        } else {
            policy::Effect::Allow
        };
        let allowlist = policy::governing_upstreams(
            &policies,
            &ctx.principal,
            &secret_ref,
            Operation::Read,
            Some(Delivery::Proxy),
            &EvalContext {
                source_ip: ctx.source_ip,
                timestamp: ctx.timestamp,
                action: Some(action),
            },
            governing_effect,
        );
        let permitted =
            allowlist.is_none_or(|list| policy::upstream_allowed(list, &body.upstream.host, port));
        // Global egress allowlist (policy file `egress.allow`) —
        // applies to every proxied upstream regardless of rules.
        let egress_permitted = policy::global_egress_allowlist(&policies)
            .is_none_or(|list| policy::upstream_allowed(&list, &body.upstream.host, port));
        (decision, grant_used, permitted, egress_permitted)
    };
    state
        .metrics
        .secret_request("proxy", crate::decision_label(&decision.kind));
    if let Some(err) = crate::decision_gate(&decision, &ctx.request_id) {
        audit_decision(&state, &ctx, "secret.proxy.denied", &secret_ref, &decision).await;
        return Err(err);
    }
    if !permitted {
        let mut d = decision.clone();
        d.kind = policy::DecisionKind::Deny;
        d.reason = format!(
            "upstream '{}:{}' not permitted by policy upstreams",
            body.upstream.host, port
        );
        audit_decision(&state, &ctx, "secret.proxy.denied", &secret_ref, &d).await;
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            d.reason,
        ));
    }
    if !egress_permitted {
        let mut d = decision.clone();
        d.kind = policy::DecisionKind::Deny;
        d.reason = format!(
            "upstream '{}:{}' blocked by global egress policy",
            body.upstream.host, port
        );
        audit_decision(&state, &ctx, "secret.proxy.denied", &secret_ref, &d).await;
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            d.reason,
        ));
    }

    // ---- Fetch secret (never logged) ----
    let connector = state.connectors.get(&secret_ref.backend).ok_or_else(|| {
        api_error(
            &ctx.request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("backend '{}' not configured", secret_ref.backend),
        )
    })?;
    let value = connector
        .fetch(&ctx, &secret_ref)
        .await
        .map_err(|e| match e {
            ConnectorError::NotFound(m) => {
                api_error(&ctx.request_id, StatusCode::NOT_FOUND, "NOT_FOUND", m)
            }
            ConnectorError::UnknownBackend(b) => api_error(
                &ctx.request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("backend '{b}' not configured"),
            ),
            other => api_error(
                &ctx.request_id,
                StatusCode::BAD_GATEWAY,
                "BACKEND_ERROR",
                other.to_string(),
            ),
        })?;

    // ---- Render credential ----
    let credential_headers = render_credential(&body.upstream.credential, &value)
        .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_REQUEST, "VALIDATION", e))?;

    // ---- Build + send upstream request ----
    let url = build_url(
        &body.upstream,
        port,
        &clean_path,
        raw_query,
        &credential_headers.query_param,
    )
    .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_REQUEST, "VALIDATION", e))?;

    let mut req = state
        .proxy_client
        .request(
            reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| {
                api_error(
                    &ctx.request_id,
                    StatusCode::BAD_REQUEST,
                    "VALIDATION",
                    "bad method",
                )
            })?,
            url,
        )
        .timeout(std::time::Duration::from_secs(
            std::env::var("KEYDEN_PROXY_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(30),
        ));
    let injected_headers: Vec<String> = credential_headers
        .headers
        .iter()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    for (k, v) in &body.headers {
        let name = k.to_ascii_lowercase();
        // Never let the caller smuggle credential headers, broker
        // control headers, or hop-by-hop framing.
        if HOP_BY_HOP.contains(&name.as_str())
            || matches!(
                name.as_str(),
                "host"
                    | "content-length"
                    | "authorization"
                    | "x-keyden-receipt"
                    | "x-keyden-approval-id"
                    | "x-admin-token"
            )
            || injected_headers.iter().any(|h| h == &name)
        {
            continue;
        }
        if let (Ok(n), Ok(v)) = (
            reqwest::header::HeaderName::from_bytes(name.as_bytes()),
            reqwest::header::HeaderValue::from_str(v),
        ) {
            req = req.header(n, v);
        }
    }
    for (k, v) in &credential_headers.headers {
        req = req.header(k.as_str(), v.as_str());
    }
    if let Some(b) = &body.body {
        req = req.body(b.clone());
    }

    let started = Instant::now();
    let upstream_resp = req.send().await.map_err(|e| {
        let is_timeout = e.is_timeout();
        api_error(
            &ctx.request_id,
            if is_timeout {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            },
            if is_timeout {
                "UPSTREAM_TIMEOUT"
            } else {
                "BACKEND_ERROR"
            },
            format!("upstream request failed: {e}"),
        )
    })?;

    // ---- Read response, capped at 1MB ----
    // Scrub credential material: an upstream that echoes the injected
    // secret must never hand it back to the agent.
    let needles = scrub_needles(&value, &credential_headers);
    let status = upstream_resp.status().as_u16();
    let mut resp_headers = Vec::new();
    for (k, v) in upstream_resp.headers() {
        if HOP_BY_HOP.contains(&k.as_str()) {
            continue;
        }
        if let Ok(s) = v.to_str() {
            resp_headers.push((k.as_str().to_string(), scrub_response_header(s, &needles)));
        }
    }
    let mut bytes = Vec::new();
    let mut resp = upstream_resp;
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                bytes.extend_from_slice(&chunk);
                if bytes.len() > MAX_BODY_BYTES {
                    return Err(api_error(
                        &ctx.request_id,
                        StatusCode::BAD_GATEWAY,
                        "BACKEND_ERROR",
                        "upstream response exceeds 1MB",
                    ));
                }
            }
            Ok(None) => break,
            Err(e) => {
                return Err(api_error(
                    &ctx.request_id,
                    StatusCode::BAD_GATEWAY,
                    "BACKEND_ERROR",
                    format!("upstream response read failed: {e}"),
                ))
            }
        }
    }
    if scrub_response_body(&mut bytes, &needles) {
        // Body changed length — the upstream Content-Length is now wrong.
        resp_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
    }
    let elapsed = started.elapsed().as_millis() as u64;
    state.metrics.observe_proxy(elapsed);

    // ---- Audit: refs and metadata only — never body or credentials ----
    let mut event = keyden_core::audit::AuditEvent::new("secret.proxy");
    event.request_id = Some(ctx.request_id.clone());
    event.principal_id = Some(ctx.principal.id.clone());
    event.principal_type = Some(format!("{:?}", ctx.principal.principal_type));
    event
        .extra
        .insert("secret_ref".into(), secret_ref.as_full_with_version());
    event.extra.insert(
        "upstream".into(),
        format!("{}://{}:{}", body.upstream.scheme, body.upstream.host, port),
    );
    event.extra.insert("method".into(), method.clone());
    event.extra.insert("status".into(), status.to_string());
    event.extra.insert("latency_ms".into(), elapsed.to_string());
    if grant_used {
        event.extra.insert("grant".into(), "true".into());
        if let Some(g) = grant.as_ref() {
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
    let sealed = crate::record_audit(&state, event).await;
    audit_decision(&state, &ctx, "secret.proxy", &secret_ref, &decision).await;

    // ---- Signed action receipt (X-Keyden-Receipt) ----
    let body_bytes = body.body.as_deref().unwrap_or("").as_bytes();
    let request_hash = crate::receipt::action_request_hash(
        &method,
        &body.upstream.host,
        &clean_path,
        raw_query,
        body_bytes,
    );
    let receipt = crate::receipt::issue(
        &state,
        crate::receipt::ReceiptInput {
            service: None,
            secret_ref: &secret_ref.as_full(),
            method: &method,
            upstream: &format!(
                "{}://{}:{}{}",
                body.upstream.scheme, body.upstream.host, port, clean_path
            ),
            query_sha256: raw_query.map(|q| crate::receipt::sha256_hex(q.as_bytes())),
            request_hash,
            body_sha256: crate::receipt::sha256_hex(body_bytes),
            principal: &ctx.principal,
            decision: if grant_used { "grant" } else { "allow" },
            matched_rule: decision.matched_rule.as_deref(),
            policy_file: decision.policy_file.as_deref(),
            approvals: Vec::new(),
            grant_kind: grant.as_ref().map(|g| match g.kind {
                keyden_core::token::GrantKind::Approval => "approval",
                keyden_core::token::GrantKind::Breakglass => "breakglass",
            }),
            audit_hash: sealed
                .as_ref()
                .and_then(|e| e.hash.clone())
                .unwrap_or_default(),
            upstream_status: status,
            latency_ms: elapsed,
        },
    );

    // ---- Response envelope ----
    let mut out = serde_json::json!({
        "object": "proxy_response",
        "status_code": status,
        "headers": resp_headers.into_iter().collect::<BTreeMap<_,_>>(),
        "latency_ms": elapsed,
        "body": match std::str::from_utf8(&bytes) {
            Ok(s) => serde_json::json!(s),
            Err(_) => {
                use base64::Engine;
                serde_json::json!({
                    "_base64": base64::engine::general_purpose::STANDARD.encode(&bytes),
                })
            }
        },
    });
    if out["body"].get("_base64").is_some() {
        out["body"] = out["body"]["_base64"].clone();
        out["encoding"] = serde_json::json!("base64");
    }
    let mut resp = Json(out).into_response();
    if let Some(r) = receipt {
        if let Ok(v) = axum::http::HeaderValue::from_str(&r) {
            resp.headers_mut().insert(crate::receipt::RECEIPT_HEADER, v);
        }
    }
    Ok(resp)
}

pub(crate) struct RenderedCredential {
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) query_param: Option<(String, String)>,
}

/// Render `{secret}` templates against the fetched secret value.
/// The secret string is used verbatim; binary secrets are rejected
/// for header/query credentials (they can't be represented safely).
pub(crate) fn render_credential(
    cred: &Credential,
    value: &keyden_types::SecretValue,
) -> Result<RenderedCredential, String> {
    let secret_str = || -> Result<String, String> {
        value
            .expose_str()
            .map(str::to_string)
            .ok_or_else(|| "binary secrets cannot be used in proxy credentials".to_string())
    };
    let render = |template: &Option<String>| -> Result<String, String> {
        let t = template.clone().unwrap_or_else(|| "{secret}".to_string());
        let s = secret_str()?;
        if t.contains("{secret}") {
            Ok(t.replace("{secret}", &s))
        } else {
            Ok(s)
        }
    };

    match cred {
        Credential::Header { name, template } => Ok(RenderedCredential {
            headers: vec![(name.clone(), render(template)?)],
            query_param: None,
        }),
        Credential::Query { name, template } => Ok(RenderedCredential {
            headers: vec![],
            query_param: Some((name.clone(), render(template)?)),
        }),
        Credential::Basic => {
            let s = secret_str()?;
            let v: serde_json::Value = serde_json::from_str(&s)
                .map_err(|_| "basic credential requires a JSON secret".to_string())?;
            let user = v
                .get("username")
                .and_then(|u| u.as_str())
                .ok_or("basic credential: secret JSON missing 'username'")?;
            let pass = v
                .get("password")
                .and_then(|p| p.as_str())
                .ok_or("basic credential: secret JSON missing 'password'")?;
            use base64::Engine;
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
            Ok(RenderedCredential {
                headers: vec![("authorization".to_string(), format!("Basic {encoded}"))],
                query_param: None,
            })
        }
    }
}

/// Byte-slice variant of [`scrub_response_body`] — same leftmost,
/// longest-needle-first literal redaction. Returns `true` if modified.
fn scrub_vec(buf: &mut Vec<u8>, needles: &[Vec<u8>]) -> bool {
    let mut changed = false;
    for needle in needles {
        let mut out = Vec::with_capacity(buf.len());
        let mut i = 0;
        while i < buf.len() {
            if buf[i..].starts_with(needle) {
                out.extend_from_slice(b"[REDACTED]");
                i += needle.len();
                changed = true;
            } else {
                out.push(buf[i]);
                i += 1;
            }
        }
        *buf = out;
    }
    changed
}

/// Redact credential material from an upstream response body.
/// Needles are matched literally at byte level and replaced with
/// `[REDACTED]` — an upstream that echoes the injected secret (error
/// messages, reflection endpoints) must never hand it back to the
/// agent. Needles shorter than 8 bytes are ignored: scrubbing a tiny
/// string would corrupt legitimate content. Returns `true` if the
/// body was modified (callers must drop `Content-Length`).
pub(crate) fn scrub_response_body(body: &mut Vec<u8>, needles: &[String]) -> bool {
    let mut needles: Vec<Vec<u8>> = needles
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .filter(|n| n.len() >= 8)
        .collect();
    if needles.is_empty() {
        return false;
    }
    // Longer needles first so overlapping secrets redact cleanly.
    needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
    scrub_vec(body, &needles)
}

/// Maximum upstream response bytes streamed through `/p/{service}`.
/// Streaming removes the memory bound, but a runaway upstream is still
/// capped — 256 MiB comfortably covers large file downloads.
const MAX_STREAM_BODY: usize = 256 * 1024 * 1024;

/// One step of streaming credential scrub. Consumes provably-clean
/// bytes from the front of `pending` and returns them as output —
/// `None` means more upstream data is needed before anything can be
/// emitted safely. At `done` (EOF) the entire remainder is scrubbed
/// and returned (empty remainder yields `None` so the stream ends).
fn scrub_step(pending: &mut Vec<u8>, needles: &[Vec<u8>], done: bool) -> Option<Vec<u8>> {
    if pending.is_empty() {
        return None;
    }
    if done {
        let mut v = std::mem::take(pending);
        scrub_vec(&mut v, needles);
        return Some(v);
    }
    let max_needle = needles.iter().map(|n| n.len()).max().unwrap_or(0);
    if pending.len() < max_needle {
        return None;
    }
    // Bytes [0, limit) are decidable: any needle starting there is
    // fully contained in `pending`.
    let limit = (pending.len() + 1 - max_needle).min(pending.len());
    let mut hit: Option<(usize, usize)> = None;
    'outer: for i in 0..limit {
        for n in needles {
            if pending[i..].starts_with(n) {
                hit = Some((i, n.len()));
                break 'outer;
            }
        }
    }
    Some(match hit {
        Some((s, nlen)) => {
            let mut o = Vec::with_capacity(s + 9);
            o.extend_from_slice(&pending[..s]);
            o.extend_from_slice(b"[REDACTED]");
            pending.drain(..s + nlen);
            o
        }
        None => {
            let o = pending[..limit].to_vec();
            pending.drain(..limit);
            o
        }
    })
}

/// Wrap an upstream response body in a stream that redacts credential
/// needles *across chunk boundaries*. Only bytes proven needle-free are
/// emitted: the stream holds back `max_needle - 1` trailing bytes so a
/// secret split across two TCP chunks cannot slip through. Total input
/// is capped at [`MAX_STREAM_BODY`]; exceeding it yields an `Err` item
/// which aborts the response body mid-stream.
pub(crate) fn scrub_response_stream(
    resp: reqwest::Response,
    needles: Vec<String>,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> {
    let mut ns: Vec<Vec<u8>> = needles
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .filter(|n| n.len() >= 8)
        .collect();
    ns.sort_by_key(|n| std::cmp::Reverse(n.len()));
    let needles = std::sync::Arc::new(ns);

    futures_util::stream::unfold(
        (resp, Vec::<u8>::new(), false, 0usize),
        move |(mut resp, mut pending, mut done, mut seen)| {
            let needles = std::sync::Arc::clone(&needles);
            async move {
                loop {
                    if let Some(out) = scrub_step(&mut pending, &needles, done) {
                        return Some((Ok(Bytes::from(out)), (resp, pending, done, seen)));
                    }
                    if done {
                        return None;
                    }
                    match resp.chunk().await {
                        Ok(Some(c)) => {
                            seen += c.len();
                            if seen > MAX_STREAM_BODY {
                                pending.clear();
                                return Some((
                                    Err(std::io::Error::other("upstream response exceeds 256MB")),
                                    (resp, pending, true, seen),
                                ));
                            }
                            pending.extend_from_slice(&c);
                        }
                        Ok(None) => done = true,
                        Err(e) => {
                            pending.clear();
                            return Some((
                                Err(std::io::Error::other(e)),
                                (resp, pending, true, seen),
                            ));
                        }
                    }
                }
            }
        },
    )
}

/// Redact credential material from an upstream response header value.
pub(crate) fn scrub_response_header(value: &str, needles: &[String]) -> String {
    let mut v = value.to_string();
    for n in needles.iter().filter(|n| n.len() >= 8) {
        if v.contains(n.as_str()) {
            v = v.replace(n.as_str(), "[REDACTED]");
        }
    }
    v
}

/// Collect every string form of the injected credential for
/// response scrubbing: the raw secret plus each rendered header /
/// query-param value (e.g. `Bearer sk_…` as well as `sk_…`).
pub(crate) fn scrub_needles(
    value: &keyden_types::SecretValue,
    credential_headers: &RenderedCredential,
) -> Vec<String> {
    let mut needles = Vec::new();
    if let Some(s) = value.expose_str() {
        needles.push(s.to_string());
    }
    for (_, v) in &credential_headers.headers {
        needles.push(v.clone());
    }
    if let Some((_, v)) = &credential_headers.query_param {
        needles.push(v.clone());
    }
    needles
}

fn build_url(
    upstream: &Upstream,
    port: u16,
    clean_path: &str,
    raw_query: Option<&str>,
    query_param: &Option<(String, String)>,
) -> Result<reqwest::Url, String> {
    let mut url = reqwest::Url::parse(&format!(
        "{}://{}:{}{}",
        upstream.scheme, upstream.host, port, clean_path
    ))
    .map_err(|e| format!("invalid upstream URL: {e}"))?;
    if let Some(q) = raw_query {
        url.set_query(Some(q));
    }
    if let Some((name, value)) = query_param {
        let kept: Vec<(String, String)> = url
            .query_pairs()
            .filter(|(k, _)| k != name)
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        url.set_query(None);
        let mut qp = url.query_pairs_mut();
        for (k, v) in kept {
            qp.append_pair(&k, &v);
        }
        qp.append_pair(name, value);
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_response_body_redacts_secret_forms() {
        let needles = vec![
            "sk_live_1234567890abcdef".to_string(),
            "Bearer sk_live_1234567890abcdef".to_string(),
        ];
        let mut body = br#"{"error":"invalid key Bearer sk_live_1234567890abcdef","key":"sk_live_1234567890abcdef"}"#.to_vec();
        assert!(scrub_response_body(&mut body, &needles));
        let s = String::from_utf8(body).unwrap();
        assert!(!s.contains("sk_live"));
        assert_eq!(s.matches("[REDACTED]").count(), 2);
    }

    #[test]
    fn scrub_response_body_ignores_short_needles() {
        let needles = vec!["abc".to_string()];
        let mut body = b"abc abc abc".to_vec();
        assert!(!scrub_response_body(&mut body, &needles));
        assert_eq!(body, b"abc abc abc");
    }

    #[test]
    fn scrub_response_header_redacts() {
        let needles = vec!["sk_live_1234567890abcdef".to_string()];
        assert_eq!(
            scrub_response_header("key=sk_live_1234567890abcdef", &needles),
            "key=[REDACTED]"
        );
        assert_eq!(scrub_response_header("text/plain", &needles), "text/plain");
    }

    fn needles_b(needles: &[&str]) -> Vec<Vec<u8>> {
        needles.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    #[test]
    fn scrub_step_holds_back_until_needle_decidable() {
        let n = needles_b(&["sk_live_1234567890abcdef"]);
        // Pending shorter than the needle → nothing can be proven
        // clean, so nothing is emitted.
        let mut pending = b"prefix sk_live_12".to_vec();
        assert!(scrub_step(&mut pending, &n, false).is_none());
        // Once enough bytes are buffered, only the decidable prefix
        // is emitted — the partial-needle tail stays buffered.
        pending = b"0123456789abcdef0123 sk_live_12".to_vec();
        let out = scrub_step(&mut pending, &n, false).expect("should emit");
        assert!(!out.windows(8).any(|w| w == b"sk_live_"));
        assert!(pending.ends_with(b"sk_live_12"));
    }

    #[test]
    fn scrub_step_redacts_needle_split_across_chunks() {
        let n = needles_b(&["sk_live_1234567890abcdef"]);
        // Simulate two upstream chunks: "...sk_live_1234" then
        // "567890abcdef...". After both arrive the needle must redact.
        let mut pending = b"data sk_live_1234".to_vec();
        let _ = scrub_step(&mut pending, &n, false);
        pending.extend_from_slice(b"567890abcdef tail");
        let mut out = Vec::new();
        while let Some(chunk) = scrub_step(&mut pending, &n, false) {
            out.extend_from_slice(&chunk);
        }
        let mut tail = Vec::new();
        if let Some(last) = scrub_step(&mut pending, &n, true) {
            tail = last;
        }
        out.extend_from_slice(&tail);
        let s = String::from_utf8(out).unwrap();
        assert!(!s.contains("sk_live"));
        assert!(s.contains("[REDACTED]"));
        assert!(s.contains("data "));
        assert!(s.contains(" tail"));
    }

    #[test]
    fn scrub_step_clean_stream_passes_through() {
        let n = needles_b(&["sk_live_1234567890abcdef"]);
        // 28-byte body, 24-byte needle → first emit is 28+1-24 = 5 bytes.
        let mut pending = b"hello world, no secrets here".to_vec();
        let out = scrub_step(&mut pending, &n, false).unwrap();
        assert_eq!(out, b"hello");
        assert_eq!(pending.len(), 23);
        let last = scrub_step(&mut pending, &n, true).unwrap();
        assert_eq!(last, b" world, no secrets here");
        assert!(pending.is_empty());
        assert!(scrub_step(&mut pending, &n, true).is_none());
    }
}
