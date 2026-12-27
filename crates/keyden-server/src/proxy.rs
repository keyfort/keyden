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

use crate::access::decision_with_grant;
use crate::audit::audit_decision;
use crate::error::{api_error, ApiError};
use crate::state::AppState;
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
    /// `{ "type": "cookie" }` — secret is a JSON array of
    /// `{"name","value"}` pairs (rendered `Cookie: n=v; …`) or a raw
    /// cookie string used verbatim.
    Cookie,
    /// `{ "type": "headers" }` — secret is a JSON object map or array
    /// of `{"name","value"}` pairs; each entry becomes one header.
    Headers,
}

/// POST /v1/proxy
pub async fn proxy(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<RequestContext>,
    axum::extract::Extension(grant): axum::extract::Extension<Option<GrantScope>>,
    headers: HeaderMap,
    Json(body): Json<ProxyRequest>,
) -> Result<Response, ApiError> {
    crate::limits::require_idempotency_key(&headers, &ctx.request_id)?;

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
    crate::access::ensure_principal_active(&state, &ctx, Some(&secret_ref)).await?;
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
            &EvalContext::at(ctx.timestamp, ctx.source_ip).with_action(action.clone()),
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
            &EvalContext::at(ctx.timestamp, ctx.source_ip).with_action(action),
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
        .secret_request("proxy", crate::access::decision_label(&decision.kind));
    if let Some(err) = crate::access::decision_gate(&decision, &ctx.request_id) {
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
    if let Err(reason) =
        crate::egress::check_host_literal(&body.upstream.host, state.config.egress_policy())
    {
        let mut d = decision.clone();
        d.kind = policy::DecisionKind::Deny;
        d.reason = format!("upstream '{}' blocked: {reason}", body.upstream.host);
        audit_decision(&state, &ctx, "secret.proxy.denied", &secret_ref, &d).await;
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            d.reason,
        ));
    }

    // ---- Per-action quota (access.action_quotas) ----
    // Enforced identically to `/p/{service}/*` so callers cannot bypass
    // action quotas by switching to the JSON proxy envelope.
    if let Some(q) = &decision.action_quota {
        let key = crate::limits::action_quota_key(&ctx.principal.id, &decision, q);
        let window = std::time::Duration::from_secs(q.window_secs);
        if let Err(retry_after) = state.rate.lock().await.hit(&key, q.max, window) {
            let mut event = keyden_core::audit::AuditEvent::new("rate_limit.exceeded");
            event.request_id = Some(ctx.request_id.clone());
            event.principal_id = Some(ctx.principal.id.clone());
            event.secret_ref = Some(secret_ref.as_full_with_version());
            event.decision = Some("quota_exceeded".into());
            event.matched_rule = decision.matched_rule.clone();
            event.policy_file = decision.policy_file.clone();
            event.extra.insert("action_quota".into(), q.pattern.clone());
            crate::audit::record_audit(&state, event).await;
            return Err(api_error(
                &ctx.request_id,
                StatusCode::TOO_MANY_REQUESTS,
                "RATE_LIMITED",
                format!(
                    "action quota exceeded: '{}' allows {} per {}s",
                    q.pattern, q.max, q.window_secs
                ),
            )
            .retry_after(retry_after));
        }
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
        .timeout(state.config.proxy_timeout);
    let injected_headers: Vec<String> = credential_headers
        .headers
        .iter()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    for (k, v) in &body.headers {
        let name = k.to_ascii_lowercase();
        // Never let the caller smuggle credential headers, broker
        // control headers, hop-by-hop framing, or compression negotiation
        // (compressed responses would bypass literal secret scrubbing).
        if HOP_BY_HOP.contains(&name.as_str())
            || matches!(
                name.as_str(),
                "host"
                    | "content-length"
                    | "accept-encoding"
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
    // Force uncompressed upstream responses so literal credential
    // scrubbing can inspect every response byte reliably.
    req = req.header("accept-encoding", "identity");
    for (k, v) in &credential_headers.headers {
        req = try_inject_header(req, k, v)
            .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_GATEWAY, "BACKEND_ERROR", e))?;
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
    let needle_set = NeedleSet::from_strings(&scrub_needles(&value, &credential_headers));
    let status = upstream_resp.status().as_u16();
    let mut resp_headers = Vec::new();
    for (k, v) in upstream_resp.headers() {
        if HOP_BY_HOP.contains(&k.as_str()) {
            continue;
        }
        if let Ok(s) = v.to_str() {
            let scrubbed = needle_set.scrub_bytes(s.as_bytes());
            resp_headers.push((
                k.as_str().to_string(),
                String::from_utf8_lossy(&scrubbed).into_owned(),
            ));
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
    if needle_set.scrub_body(&mut bytes) {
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
    let sealed = crate::audit::record_audit(&state, event).await;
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
    /// Extra literal needles for response scrubbing — individual
    /// values inside structured `cookie`/`headers` secrets that the
    /// joined rendered header does not cover verbatim.
    pub(crate) extra_needles: Vec<String>,
    /// Raw OAuth access token that was injected, when this credential
    /// is an OAuth token set. Used to refresh once after an upstream 401.
    pub(crate) oauth_access_token: Option<String>,
}

impl RenderedCredential {
    fn simple(headers: Vec<(String, String)>, query_param: Option<(String, String)>) -> Self {
        Self {
            headers,
            query_param,
            extra_needles: Vec::new(),
            oauth_access_token: None,
        }
    }
}

/// Header names an injected credential may never claim: hop-by-hop
/// framing, request-shape headers the broker owns, and Keyden control
/// headers. Used to validate `headers`-type secret entries and
/// service `extra_headers`.
pub(crate) fn is_forbidden_inject_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    HOP_BY_HOP.contains(&n.as_str())
        || matches!(
            n.as_str(),
            "host"
                | "content-length"
                | "accept-encoding"
                | "x-keyden-receipt"
                | "x-keyden-approval-id"
                | "x-admin-token"
        )
        || n.starts_with("x-keyden-")
}

/// Validate an operator- or secret-supplied header name: a valid HTTP
/// field-name token that is not broker-reserved.
pub(crate) fn valid_inject_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
        && !is_forbidden_inject_name(name)
}

/// RFC 9110 §5.5 field-value: VCHAR / SP / HTAB / obs-text.
/// CR, LF, NUL, and other CTL octets are rejected so injected
/// credentials cannot split or smuggle headers (Envoy/nginx posture).
pub(crate) fn valid_inject_header_value(value: &str) -> bool {
    value.bytes().all(|b| {
        b == b'\t' || b == b' ' || (0x21..=0x7e).contains(&b) || (0x80..=0xff).contains(&b)
    })
}

/// Cookie names are RFC 6265 tokens. They are not HTTP header names,
/// so broker-reserved header names are allowed as cookie names.
fn valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn reject_duplicate_names(pairs: &[(String, String)], kind: &str) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for (name, _) in pairs {
        if !seen.insert(name.to_ascii_lowercase()) {
            return Err(format!("{kind} credential: duplicate name '{name}'"));
        }
    }
    Ok(())
}

fn parse_name_value_object(
    obj: &serde_json::Map<String, serde_json::Value>,
    kind: &str,
) -> Result<(String, String), String> {
    let name = obj
        .get("name")
        .and_then(|n| n.as_str())
        .ok_or_else(|| format!("{kind} pair missing 'name'"))?
        .to_string();
    let value = obj
        .get("value")
        .and_then(|n| n.as_str())
        .ok_or_else(|| format!("{kind} '{name}' pair missing 'value'"))?
        .to_string();
    Ok((name, value))
}

fn parse_pair_array(
    items: &[serde_json::Value],
    kind: &str,
) -> Result<Vec<(String, String)>, String> {
    let mut pairs = Vec::new();
    for item in items {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("{kind} pair entries must be objects"))?;
        pairs.push(parse_name_value_object(obj, kind)?);
    }
    Ok(pairs)
}

/// Parse a structured secret into `(header-name, value)` pairs.
/// Accepts a JSON object map `{"X-A":"v"}` or an array of
/// `{"name","value"}` objects (AgentKeys shape). Returns `None` when
/// the secret is not structured JSON.
fn parse_header_pairs(s: &str) -> Result<Option<Vec<(String, String)>>, String> {
    let trimmed = s.trim();
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        return Ok(None);
    }
    let v: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("structured secret is not valid JSON: {e}"))?;
    let mut pairs = Vec::new();
    match v {
        serde_json::Value::Object(map) => {
            for (k, val) in map {
                let value = val
                    .as_str()
                    .ok_or_else(|| format!("header '{k}' value must be a string"))?
                    .to_string();
                pairs.push((k, value));
            }
        }
        serde_json::Value::Array(items) => {
            pairs = parse_pair_array(&items, "header")?;
        }
        _ => return Ok(None),
    }
    if pairs.is_empty() {
        return Err("structured credential secret is empty".to_string());
    }
    for (name, value) in &pairs {
        if !valid_inject_header_name(name) {
            return Err(format!("invalid or reserved header name '{name}'"));
        }
        if !valid_inject_header_value(value) {
            return Err(format!("invalid header value for '{name}'"));
        }
    }
    reject_duplicate_names(&pairs, "headers")?;
    Ok(Some(pairs))
}

/// Cookie secrets follow AgentKeys paste-all plus structured pairs:
/// raw `sid=abc; theme=dark`, `{"name","value"}`, `{"pairs":[...]}`,
/// or a JSON array of `{name,value}`. A JSON object is never treated
/// as a cookie-name map — that would turn `{name,value}` into
/// `Cookie: name=…; value=…`.
fn parse_cookie_pairs(s: &str) -> Result<Option<Vec<(String, String)>>, String> {
    let trimmed = s.trim();
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        return Ok(None);
    }
    let v: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("cookie credential: secret is not valid JSON: {e}"))?;
    let pairs = match v {
        serde_json::Value::Array(items) => parse_pair_array(&items, "cookie")?,
        serde_json::Value::Object(map) => {
            if let Some(pairs) = map.get("pairs") {
                if map.len() != 1 {
                    return Err(
                        "cookie credential: {pairs:[…]} must not include other fields".to_string(),
                    );
                }
                let items = pairs.as_array().ok_or_else(|| {
                    "cookie credential: 'pairs' must be an array of {name,value}".to_string()
                })?;
                parse_pair_array(items, "cookie")?
            } else if map.len() == 2 && map.contains_key("name") && map.contains_key("value") {
                vec![parse_name_value_object(&map, "cookie")?]
            } else {
                return Err(
                    "cookie credential: JSON object must be {name,value} or {pairs:[…]}"
                        .to_string(),
                );
            }
        }
        _ => {
            return Err(
                "cookie credential: structured secret must be a JSON object or array".to_string(),
            )
        }
    };
    if pairs.is_empty() {
        return Err("cookie credential: structured secret is empty".to_string());
    }
    for (name, value) in &pairs {
        if !valid_cookie_name(name) {
            return Err(format!("invalid cookie name '{name}'"));
        }
        if value.contains(';') || !valid_inject_header_value(value) {
            return Err(format!("invalid cookie value for '{name}'"));
        }
    }
    reject_duplicate_names(&pairs, "cookie")?;
    Ok(Some(pairs))
}

fn require_inject_header_value(name: &str, value: &str) -> Result<(), String> {
    if !valid_inject_header_value(value) {
        return Err(format!("invalid header value for '{name}'"));
    }
    Ok(())
}

/// Attach an injected header, failing closed if the name or value is
/// not a legal HTTP field. Never includes the value in the error.
pub(crate) fn try_inject_header(
    req: reqwest::RequestBuilder,
    name: &str,
    value: &str,
) -> Result<reqwest::RequestBuilder, String> {
    let header_name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| format!("invalid injected header name '{name}'"))?;
    let mut header_value = reqwest::header::HeaderValue::from_str(value)
        .map_err(|_| format!("invalid injected header value for '{name}'"))?;
    header_value.set_sensitive(true);
    Ok(req.header(header_name, header_value))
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

    let rendered = match cred {
        Credential::Header { name, template } => {
            if !valid_inject_header_name(name) {
                return Err(format!("invalid or reserved header name '{name}'"));
            }
            let rendered = render(template)?;
            require_inject_header_value(name, &rendered)?;
            RenderedCredential::simple(vec![(name.clone(), rendered)], None)
        }
        Credential::Query { name, template } => {
            let rendered = render(template)?;
            if rendered.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err("invalid query credential value".to_string());
            }
            RenderedCredential::simple(vec![], Some((name.clone(), rendered)))
        }
        Credential::Cookie => {
            let s = secret_str()?;
            if let Some(pairs) = parse_cookie_pairs(&s)? {
                let joined = pairs
                    .iter()
                    .map(|(n, v)| format!("{n}={v}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                require_inject_header_value("cookie", &joined)?;
                let mut extra_needles: Vec<String> = pairs
                    .iter()
                    .map(|(_, v)| v.clone())
                    .filter(|v| !v.is_empty())
                    .collect();
                extra_needles.push(joined.clone());
                RenderedCredential {
                    headers: vec![("cookie".to_string(), joined)],
                    query_param: None,
                    extra_needles,
                    oauth_access_token: None,
                }
            } else {
                // Raw form: AgentKeys paste-all. The whole stored string
                // is the Cookie header value.
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return Err("cookie credential: secret is empty".to_string());
                }
                require_inject_header_value("cookie", trimmed)?;
                RenderedCredential::simple(vec![("cookie".to_string(), trimmed.to_string())], None)
            }
        }
        Credential::Headers => {
            let s = secret_str()?;
            let pairs = parse_header_pairs(&s)?.ok_or_else(|| {
                "headers credential: secret must be a JSON object or array of {name,value} pairs"
                    .to_string()
            })?;
            let mut extra_needles: Vec<String> = pairs
                .iter()
                .map(|(_, v)| v.clone())
                .filter(|v| !v.is_empty())
                .collect();
            extra_needles.extend(pairs.iter().map(|(n, v)| format!("{n}: {v}")));
            RenderedCredential {
                headers: pairs,
                query_param: None,
                extra_needles,
                oauth_access_token: None,
            }
        }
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
            if user.contains(':') {
                return Err("basic credential: username must not contain ':'".to_string());
            }
            use base64::Engine;
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
            let rendered = format!("Basic {encoded}");
            require_inject_header_value("authorization", &rendered)?;
            RenderedCredential::simple(vec![("authorization".to_string(), rendered)], None)
        }
    };
    Ok(rendered)
}

/// Compiled set of literal byte needles (each >= 8 bytes, sorted
/// longest-first) with an O(1) first-byte index so clean streaming
/// bytes never scan the needle list.
pub(crate) struct NeedleSet {
    needles: Vec<Vec<u8>>,
    first_byte: [bool; 256],
}

impl NeedleSet {
    pub(crate) fn from_strings(raw: &[String]) -> Self {
        let mut needles: Vec<Vec<u8>> = raw
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .filter(|n| n.len() >= 8)
            .collect();
        needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        needles.dedup();
        let mut first_byte = [false; 256];
        for n in &needles {
            first_byte[n[0] as usize] = true;
        }
        Self {
            needles,
            first_byte,
        }
    }

    fn is_empty(&self) -> bool {
        self.needles.is_empty()
    }

    /// Redact any credential needles in a single byte slice (such as an
    /// upstream response header value, UTF-8 or raw bytes). Borrows the
    /// input with zero allocations when no needle matches.
    pub(crate) fn scrub_bytes<'a>(&self, input: &'a [u8]) -> std::borrow::Cow<'a, [u8]> {
        if self.needles.is_empty() || input.is_empty() {
            return std::borrow::Cow::Borrowed(input);
        }
        let mut out: Vec<u8> = Vec::new();
        let mut emitted = 0usize;
        let mut i = 0usize;
        while i < input.len() {
            if !self.first_byte[input[i] as usize] {
                i += 1;
                continue;
            }
            let tail = &input[i..];
            if let Some(n) = self.needles.iter().find(|n| tail.starts_with(n)) {
                if out.is_empty() {
                    out.reserve(input.len());
                }
                out.extend_from_slice(&input[emitted..i]);
                out.extend_from_slice(b"[REDACTED]");
                i += n.len();
                emitted = i;
            } else {
                i += 1;
            }
        }
        if out.is_empty() {
            std::borrow::Cow::Borrowed(input)
        } else {
            out.extend_from_slice(&input[emitted..]);
            std::borrow::Cow::Owned(out)
        }
    }

    /// Redact credential material from a buffered body in place without
    /// cloning clean responses. Returns `true` iff at least one needle
    /// was replaced.
    pub(crate) fn scrub_body(&self, body: &mut Vec<u8>) -> bool {
        if self.is_empty() || body.is_empty() {
            return false;
        }
        if let Some((scrubbed, changed)) = self.scrub_step(body, true) {
            *body = scrubbed;
            changed
        } else {
            false
        }
    }

    /// Single-pass leftmost-longest redaction of `pending`.
    ///
    /// Returns `Some((emitted_bytes, redacted))` when bytes are ready to
    /// flush. When `done == false`, stops at the earliest position `i`
    /// where `pending[i..]` is a strict prefix of any needle (so a longer
    /// secret split across TCP chunks can never slip through or be
    /// partially exposed by a shorter overlapping needle). Clean chunks
    /// with no partial-needle suffix flush with **zero bytes held back**
    /// and **zero extra allocation**, keeping SSE / LLM streaming
    /// latency at zero.
    fn scrub_step(&self, pending: &mut Vec<u8>, done: bool) -> Option<(Vec<u8>, bool)> {
        if pending.is_empty() {
            return None;
        }
        if self.needles.is_empty() {
            return Some((std::mem::take(pending), false));
        }

        let mut out: Vec<u8> = Vec::new();
        let mut emitted = 0usize;
        let mut i = 0usize;

        while i < pending.len() {
            if !self.first_byte[pending[i] as usize] {
                i += 1;
                continue;
            }
            let tail = &pending[i..];
            if !done
                && self
                    .needles
                    .iter()
                    .any(|n| tail.len() < n.len() && n.starts_with(tail))
            {
                // `pending[i..]` could still grow into a full needle on
                // the next chunk — hold back from `i` onward.
                break;
            }
            if let Some(n) = self.needles.iter().find(|n| tail.starts_with(n)) {
                if out.is_empty() {
                    out.reserve(pending.len());
                }
                out.extend_from_slice(&pending[emitted..i]);
                out.extend_from_slice(b"[REDACTED]");
                i += n.len();
                emitted = i;
            } else {
                i += 1;
            }
        }

        let stop = i;
        if stop == 0 {
            return None;
        }
        if out.is_empty() {
            if stop == pending.len() {
                Some((std::mem::take(pending), false))
            } else {
                let emit = pending[..stop].to_vec();
                pending.drain(..stop);
                Some((emit, false))
            }
        } else {
            out.extend_from_slice(&pending[emitted..stop]);
            if stop == pending.len() {
                pending.clear();
            } else {
                pending.drain(..stop);
            }
            Some((out, true))
        }
    }
}

/// Redact credential material from a buffered upstream response body.
/// Needles are matched literally at byte level (leftmost, longest-first)
/// and replaced with `[REDACTED]`. Needles shorter than 8 bytes are
/// ignored. Returns `true` if the body was modified (callers must drop
/// `Content-Length`).
#[cfg(test)]
pub(crate) fn scrub_response_body(body: &mut Vec<u8>, needles: &[String]) -> bool {
    NeedleSet::from_strings(needles).scrub_body(body)
}

/// Maximum upstream response bytes streamed through `/p/{service}`.
/// Streaming removes the memory bound, but a runaway upstream is still
/// capped — 256 MiB comfortably covers large file downloads.
const MAX_STREAM_BODY: usize = 256 * 1024 * 1024;

/// Wrap an upstream response body in a stream that redacts credential
/// needles *across chunk boundaries*. Clean chunks (such as SSE LLM
/// tokens) flush with zero hold-back; only exact partial-needle
/// suffixes are buffered until resolved. Total input is capped at
/// [`MAX_STREAM_BODY`]; exceeding it yields an `Err` item which aborts
/// the response body mid-stream.
pub(crate) fn scrub_response_stream(
    resp: reqwest::Response,
    set: std::sync::Arc<NeedleSet>,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> {
    futures_util::stream::unfold(
        (resp, Vec::<u8>::new(), false, 0usize),
        move |(mut resp, mut pending, mut done, mut seen)| {
            let set = std::sync::Arc::clone(&set);
            async move {
                loop {
                    if let Some((out, _)) = set.scrub_step(&mut pending, done) {
                        return Some((Ok(Bytes::from(out)), (resp, pending, done, seen)));
                    }
                    if done {
                        return None;
                    }
                    match resp.chunk().await {
                        Ok(Some(c)) => {
                            seen = seen.saturating_add(c.len());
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

/// Redact credential material from an upstream response header value
/// (longest needle first so `Bearer <secret>` redacts cleanly instead
/// of leaving `Bearer [REDACTED]`).
#[cfg(test)]
pub(crate) fn scrub_response_header(value: &str, needles: &[String]) -> String {
    let scrubbed = NeedleSet::from_strings(needles).scrub_bytes(value.as_bytes());
    String::from_utf8_lossy(&scrubbed).into_owned()
}

/// Percent-encode a query parameter value the same way `url::form_urlencoded`
/// encodes it on the wire, so echoed query strings in upstream error
/// bodies are also scrubbed.
fn form_urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => {
                use std::fmt::Write;
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
    }
    out
}

/// Collect every string form of the injected credential for response
/// scrubbing: the raw secret, Basic-auth JSON password, each rendered
/// header value (plus the bare token after `Bearer ` / `Basic `), and
/// each query-param value (plus its form-urlencoded wire form).
pub(crate) fn scrub_needles(
    value: &keyden_types::SecretValue,
    credential_headers: &RenderedCredential,
) -> Vec<String> {
    let mut needles = Vec::new();
    if let Some(s) = value.expose_str() {
        needles.push(s.to_string());
        // If the secret is a Basic-auth JSON object, also scrub the raw
        // password field so an upstream echoing only the password cannot leak it.
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(s) {
            if let Some(pass) = map.get("password").and_then(|v| v.as_str()) {
                needles.push(pass.to_string());
            }
        }
    }
    for (_, v) in &credential_headers.headers {
        needles.push(v.clone());
        if let Some((scheme, rest)) = v.split_once(' ') {
            if scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("basic") {
                let tok = rest.trim();
                if !tok.is_empty() {
                    needles.push(tok.to_string());
                }
            }
        }
    }
    if let Some((_, v)) = &credential_headers.query_param {
        needles.push(v.clone());
        let encoded = form_urlencode(v);
        if encoded != *v {
            needles.push(encoded);
        }
    }
    needles.extend(credential_headers.extra_needles.iter().cloned());
    needles.sort();
    needles.dedup();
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
    fn scrub_response_header_redacts_longest_first() {
        let needles = vec![
            "sk_live_1234567890abcdef".to_string(),
            "Bearer sk_live_1234567890abcdef".to_string(),
        ];
        assert_eq!(
            scrub_response_header("Bearer sk_live_1234567890abcdef", &needles),
            "[REDACTED]"
        );
        assert_eq!(
            scrub_response_header("key=sk_live_1234567890abcdef", &needles),
            "key=[REDACTED]"
        );
        assert_eq!(scrub_response_header("text/plain", &needles), "text/plain");
    }

    fn needle_set(needles: &[&str]) -> NeedleSet {
        let v: Vec<String> = needles.iter().map(|s| (*s).to_string()).collect();
        NeedleSet::from_strings(&v)
    }

    #[test]
    fn scrub_step_flushes_clean_sse_chunks_with_zero_holdback() {
        let set = needle_set(&[
            "Bearer sk_live_1234567890abcdef",
            "sk_live_1234567890abcdef",
        ]);
        // Short SSE token (shorter than the needle!) with no needle prefix
        // must flush 100% immediately with zero bytes held back.
        let mut pending = b"data: {\"delta\":\"Hi\"}\n\n".to_vec();
        let (out, changed) = set
            .scrub_step(&mut pending, false)
            .expect("must flush immediately");
        assert!(!changed);
        assert_eq!(out, b"data: {\"delta\":\"Hi\"}\n\n");
        assert!(pending.is_empty());
    }

    #[test]
    fn scrub_step_holds_back_only_partial_needle_suffix() {
        let set = needle_set(&["sk_live_1234567890abcdef"]);
        let mut pending = b"prefix sk_live_12".to_vec();
        let (out, changed) = set
            .scrub_step(&mut pending, false)
            .expect("clean prefix emits");
        assert!(!changed);
        assert_eq!(out, b"prefix ");
        assert_eq!(pending, b"sk_live_12");
        // Entire pending is a partial needle → hold until resolved.
        assert!(set.scrub_step(&mut pending, false).is_none());
        // Turns out not to be a needle → flushes completely.
        pending.extend_from_slice(b"_not_it");
        let (out2, changed2) = set.scrub_step(&mut pending, false).expect("resolved clean");
        assert!(!changed2);
        assert_eq!(out2, b"sk_live_12_not_it");
        assert!(pending.is_empty());
    }

    #[test]
    fn scrub_step_redacts_needle_split_across_chunks() {
        let set = needle_set(&["sk_live_1234567890abcdef"]);
        let mut pending = b"data sk_live_1234".to_vec();
        let (mut out, changed) = set.scrub_step(&mut pending, false).unwrap();
        assert!(!changed);
        assert_eq!(out, b"data ");
        assert_eq!(pending, b"sk_live_1234");

        pending.extend_from_slice(b"567890abcdef tail");
        let mut saw_redaction = false;
        while let Some((chunk, c)) = set.scrub_step(&mut pending, false) {
            saw_redaction |= c;
            out.extend_from_slice(&chunk);
        }
        if let Some((last, c)) = set.scrub_step(&mut pending, true) {
            saw_redaction |= c;
            out.extend_from_slice(&last);
        }
        assert!(saw_redaction);
        let s = String::from_utf8(out).unwrap();
        assert_eq!(s, "data [REDACTED] tail");
    }

    #[test]
    fn scrub_step_handles_overlapping_needles_without_partial_leak() {
        // Overlapping needles: shorter needle is a suffix of the longer needle.
        // When chunk 1 ends inside the longer needle, the shorter needle MUST NOT
        // fire early and leak the leading prefix.
        let set = needle_set(&["sk_live_1234567890", "12345678"]);
        let mut pending = b"foo sk_live_12345678".to_vec();
        let (mut out, _) = set.scrub_step(&mut pending, false).unwrap();
        assert_eq!(out, b"foo ");
        assert_eq!(pending, b"sk_live_12345678");

        pending.extend_from_slice(b"90 bar");
        let (rest, changed) = set.scrub_step(&mut pending, false).unwrap();
        assert!(changed);
        out.extend_from_slice(&rest);
        assert!(pending.is_empty());
        assert_eq!(String::from_utf8(out).unwrap(), "foo [REDACTED] bar");
    }

    #[test]
    fn scrub_bytes_handles_non_utf8_headers_and_zero_copy_clean_headers() {
        let set = needle_set(&["sk_live_1234567890abcdef"]);
        let clean = b"application/json";
        assert!(matches!(
            set.scrub_bytes(clean),
            std::borrow::Cow::Borrowed(_)
        ));
        let mut raw = vec![0xff, 0xfe, b' '];
        raw.extend_from_slice(b"sk_live_1234567890abcdef");
        raw.push(0x80);
        let scrubbed = set.scrub_bytes(&raw);
        assert_eq!(&scrubbed[..3], &[0xff, 0xfe, b' ']);
        assert_eq!(&scrubbed[3..scrubbed.len() - 1], b"[REDACTED]");
        assert_eq!(*scrubbed.last().unwrap(), 0x80);
    }

    #[test]
    fn scrub_needles_extracts_basic_password_and_urlencoded_query() {
        let secret = keyden_types::SecretValue::new(
            r#"{"username":"svc","password":"super_secret_password_99"}"#.to_string(),
        );
        let rendered = render_credential(&Credential::Basic, &secret).unwrap();
        let needles = scrub_needles(&secret, &rendered);
        assert!(needles.iter().any(|n| n == "super_secret_password_99"));
        // Bare base64 token without "Basic " prefix is also included.
        assert!(needles
            .iter()
            .any(|n| !n.starts_with("Basic ") && n.contains("c3ZjOn")));

        let q_secret = keyden_types::SecretValue::new("sk_live+abc/def=123".to_string());
        let q_rendered = render_credential(
            &Credential::Query {
                name: "key".into(),
                template: None,
            },
            &q_secret,
        )
        .unwrap();
        let q_needles = scrub_needles(&q_secret, &q_rendered);
        assert!(q_needles.iter().any(|n| n == "sk_live%2Babc%2Fdef%3D123"));
    }

    #[test]
    fn render_cookie_structured_and_raw() {
        // Structured JSON pairs render "; "-joined under Cookie.
        let pairs = keyden_types::SecretValue::new_str(
            r#"[{"name":"sid","value":"abc"},{"name":"theme","value":"dark"}]"#,
        );
        let rendered = render_credential(&Credential::Cookie, &pairs).unwrap();
        assert_eq!(
            rendered.headers,
            vec![("cookie".to_string(), "sid=abc; theme=dark".to_string())]
        );

        // Raw string secret passes through verbatim.
        let raw = keyden_types::SecretValue::new_str("sid=abc; theme=dark");
        let rendered = render_credential(&Credential::Cookie, &raw).unwrap();
        assert_eq!(rendered.headers[0].1, "sid=abc; theme=dark");

        // Documented single-pair object — must not be read as a name map.
        let one = keyden_types::SecretValue::new_str(r#"{"name":"sid","value":"session_secret"}"#);
        let rendered = render_credential(&Credential::Cookie, &one).unwrap();
        assert_eq!(rendered.headers[0].1, "sid=session_secret");

        // Documented multi-cookie wrapper.
        let wrapped = keyden_types::SecretValue::new_str(
            r#"{"pairs":[{"name":"sid","value":"abc"},{"name":"theme","value":"dark"}]}"#,
        );
        let rendered = render_credential(&Credential::Cookie, &wrapped).unwrap();
        assert_eq!(rendered.headers[0].1, "sid=abc; theme=dark");
    }

    #[test]
    fn render_cookie_rejects_ambiguous_object_and_crlf() {
        let map = keyden_types::SecretValue::new_str(r#"{"sid":"abc","theme":"dark"}"#);
        assert!(render_credential(&Credential::Cookie, &map).is_err());

        let crlf = keyden_types::SecretValue::new_str("sid=abc\r\nX-Injected: 1");
        assert!(render_credential(&Credential::Cookie, &crlf).is_err());
    }

    #[test]
    fn render_headers_from_object_and_array() {
        let secret =
            keyden_types::SecretValue::new_str(r#"{"Authorization":"Bearer t","X-Tenant":"acme"}"#);
        let rendered = render_credential(&Credential::Headers, &secret).unwrap();
        let mut pairs: Vec<(&str, &str)> = rendered
            .headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        pairs.sort();
        assert_eq!(
            pairs,
            vec![("Authorization", "Bearer t"), ("X-Tenant", "acme")]
        );

        // Array form.
        let arr = keyden_types::SecretValue::new_str(
            r#"[{"name":"X-A","value":"1"},{"name":"X-B","value":"2"}]"#,
        );
        let rendered = render_credential(&Credential::Headers, &arr).unwrap();
        assert_eq!(rendered.headers.len(), 2);
    }

    #[test]
    fn render_headers_rejects_forbidden_names() {
        let secret = keyden_types::SecretValue::new_str(r#"{"Host":"evil.com"}"#);
        assert!(render_credential(&Credential::Headers, &secret).is_err());
        let secret2 = keyden_types::SecretValue::new_str(r#"{"Content-Length":"9"}"#);
        assert!(render_credential(&Credential::Headers, &secret2).is_err());
    }

    #[test]
    fn render_headers_rejects_crlf_values() {
        let secret =
            keyden_types::SecretValue::new_str("{\"X-Api-Key\":\"abc\\r\\nX-Injected: 1\"}");
        assert!(render_credential(&Credential::Headers, &secret).is_err());
        assert!(!valid_inject_header_value("ok\nno"));
        assert!(valid_inject_header_value("Bearer token_value"));
    }
}
