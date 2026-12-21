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
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use keyden_connectors::ConnectorError;
use keyden_core::{
    policy::{self, Delivery, EvalContext},
    token::GrantScope,
};
use keyden_types::{Operation, RequestContext, SecretRef};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

const MAX_BODY_BYTES: usize = 1024 * 1024;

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

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Credential {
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

const ALLOWED_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
/// Hop-by-hop headers never forwarded in either direction (RFC 9110 §7.6.1).
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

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
        || body.upstream.host.contains('/')
        || body.upstream.host.contains('@')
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

    // ---- Policy: read + proxy delivery; grant upgrades approval ----
    // The RwLock guard must not live across `.await` — compute the
    // decision and the egress verdict inside one scope.
    let (decision, grant_used, permitted) = {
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
            },
            governing_effect,
        );
        let permitted =
            allowlist.is_none_or(|list| policy::upstream_allowed(list, &body.upstream.host, port));
        (decision, grant_used, permitted)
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
    let url = build_url(&body.upstream, port, &credential_headers.query_param)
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
    for (k, v) in &body.headers {
        let name = k.to_ascii_lowercase();
        // Never let the caller smuggle credential headers or framing.
        if HOP_BY_HOP.contains(&name.as_str())
            || matches!(name.as_str(), "host" | "content-length" | "authorization")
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
    let status = upstream_resp.status().as_u16();
    let mut resp_headers = Vec::new();
    for (k, v) in upstream_resp.headers() {
        if HOP_BY_HOP.contains(&k.as_str()) {
            continue;
        }
        if let Ok(s) = v.to_str() {
            resp_headers.push((k.as_str().to_string(), s.to_string()));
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
    event.extra.insert("method".into(), method);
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
    let _ = state.audit.lock().await.append(event);
    audit_decision(&state, &ctx, "secret.proxy", &secret_ref, &decision).await;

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
    Ok(Json(out).into_response())
}

struct RenderedCredential {
    headers: Vec<(String, String)>,
    query_param: Option<(String, String)>,
}

/// Render `{secret}` templates against the fetched secret value.
/// The secret string is used verbatim; binary secrets are rejected
/// for header/query credentials (they can't be represented safely).
fn render_credential(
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

fn build_url(
    upstream: &Upstream,
    port: u16,
    query_param: &Option<(String, String)>,
) -> Result<reqwest::Url, String> {
    let path = upstream.path.as_deref().unwrap_or("/");
    if !path.starts_with('/') {
        return Err("upstream path must start with '/'".into());
    }
    let mut url = reqwest::Url::parse(&format!(
        "{}://{}:{}{}",
        upstream.scheme, upstream.host, port, path
    ))
    .map_err(|e| format!("invalid upstream URL: {e}"))?;
    if let Some((name, value)) = query_param {
        url.query_pairs_mut().append_pair(name, value);
    }
    Ok(url)
}
