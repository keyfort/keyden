//! The `/p/{service}` data path: authorize, inject, dispatch, stream.

use crate::access::decision_with_grant;
use crate::audit::audit_decision;
use crate::error::{api_error, ApiError};
use crate::services::approval::{consume_bound_approval, open_and_wait_bound_approval};
use crate::services::mcp::handle_mcp;
use crate::services::receipts::{
    deny_receipt, quota_exceeded_error, record_proxy_audit_and_receipt,
};
use crate::services::registry::{
    Service, ServiceCredential, ServiceProtocol, APPROVAL_ID_HEADER, DEFAULT_BOUND_TTL_SECS,
    MAX_BOUND_TTL_SECS, MAX_REQ_BODY,
};
use crate::state::AppState;
use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::Response,
    Extension, Json,
};
use keyden_connectors::ConnectorError;
use keyden_core::{
    policy::{self, Action, Delivery, EvalContext},
    token::GrantScope,
};
use keyden_types::{Operation, RequestContext};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(crate) struct ApprovalRuleMeta {
    pub(crate) exact_binding: bool,
    pub(crate) approvers: Vec<String>,
    pub(crate) min_approvals: u32,
    pub(crate) ttl_secs: u64,
}

pub(crate) struct BoundApprovalRecord {
    pub(crate) approval_id: String,
    pub(crate) receipt_entry: serde_json::Value,
}

/// Resolved, canonicalized action envelope fed into the shared
/// `authorize_action` kernel (used identically by `protocol: http` and
/// `protocol: mcp`).
pub(crate) struct ActionEnvelope<'a> {
    pub(crate) service_name: &'a str,
    pub(crate) service: &'a Service,
    /// Policy capability action (`GET host/v1/customers` or `MCP host/tools/refund_charge`).
    pub(crate) action: Action,
    /// Concrete HTTP method dispatched upstream (`GET`, `POST`, etc.).
    pub(crate) http_method: &'a str,
    /// Concrete HTTP path dispatched upstream (e.g., `/v1/refunds` or `/mcp`).
    pub(crate) http_path: &'a str,
    /// Optional raw query string.
    pub(crate) raw_query: Option<&'a str>,
    /// Body exactly as received, for the approver to read.
    pub(crate) raw_body: &'a [u8],
    /// Label stored in `BoundRequest.method` and audit `method` (`POST` or `MCP`).
    pub(crate) audit_method: &'a str,
    /// Label stored in `BoundRequest.path` and audit `path` (`/v1/refunds` or `/tools/refund_charge`).
    pub(crate) audit_path: &'a str,
    /// Tamper-proof request digest bound into `exact_request` approvals & receipts.
    pub(crate) request_hash: String,
    /// SHA-256 hex of raw request bytes (never raw plaintext).
    pub(crate) body_sha256: String,
    /// Optional parsed JSON payload for `when.body` predicates.
    pub(crate) predicate_body: Option<serde_json::Value>,
}

/// Type-state execution permit — **can only be constructed by
/// [`authorize_action`]** after kill-switch, policy, rule upstreams, global
/// egress allowlist, per-action quota, and (when required) single-use burned
/// approval have ALL passed. `send_upstream` requires a permit so no code path
/// can accidentally reach secret injection without full governance.
pub(crate) struct ExecutionPermit {
    pub(crate) decision: policy::Decision,
    pub(crate) grant_used: bool,
    pub(crate) bound_record: Option<BoundApprovalRecord>,
}

/// Type-state permit for safe MCP lifecycle / discovery calls (`initialize`,
/// `ping`, `tools/list`, `resources/list`, `prompts/list`, session `DELETE`/`GET`)
/// after kill-switch, inject rate limit, `has_mcp_service_access`, and global
/// egress allowlist have ALL passed.
pub(crate) struct McpLifecyclePermit {
    pub(crate) _private: (),
}

pub(crate) struct UpstreamExchange {
    pub(crate) status: reqwest::StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) raw_resp: reqwest::Response,
    pub(crate) needle_set: Arc<crate::proxy::NeedleSet>,
    pub(crate) elapsed_ms: u64,
}

/// `ANY /r/{host}/{*path}` — address form onto the same `/p` firewall.
/// Callers keep the vendor host in the URL; Keyden still reverse-proxies.
#[allow(clippy::too_many_arguments)]
pub async fn handle_address(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(grant): Extension<Option<GrantScope>>,
    Extension(session): Extension<Option<crate::sessions_api::SessionScope>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let rest = uri
        .path()
        .strip_prefix("/r/")
        .unwrap_or("")
        .trim_start_matches('/');
    let (host, remain) = match rest.split_once('/') {
        Some((h, p)) => (h, p),
        None => (rest, ""),
    };
    if host.is_empty() {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "address form requires /r/{host}/…",
        ));
    }
    let names = state.services.read().unwrap().names_for_host(host);
    let name = match names.as_slice() {
        [one] => one.clone(),
        [] => {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("no registered service for host '{host}'"),
            ));
        }
        _ => {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::CONFLICT,
                "CONFLICT",
                format!("host '{host}' maps to more than one service; call /p/{{service}}"),
            ));
        }
    };
    let new_path = if remain.is_empty() {
        format!("/p/{name}")
    } else {
        format!("/p/{name}/{remain}")
    };
    let rewritten = match uri.query() {
        Some(q) => format!("{new_path}?{q}"),
        None => new_path,
    };
    let new_uri: Uri = rewritten.parse().map_err(|_| {
        api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "invalid address-form path",
        )
    })?;
    handle(
        State(state),
        Extension(ctx),
        Extension(grant),
        Extension(session),
        method,
        new_uri,
        headers,
        body,
    )
    .await
}

#[derive(Debug, Deserialize)]
pub struct CheckRequest {
    pub service: String,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: Option<serde_json::Value>,
}

/// `POST /v1/check` — dry-run policy for one `/p` call. Does not fetch
/// or inject a secret.
pub async fn check(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(session): Extension<Option<crate::sessions_api::SessionScope>>,
    Json(body): Json<CheckRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(scope) = session.as_ref() {
        if !scope.allows(&body.service) {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::FORBIDDEN,
                "PERMISSION_DENIED",
                format!("session is not allowed to call service '{}'", body.service),
            ));
        }
    }
    let service = state
        .services
        .read()
        .unwrap()
        .get(&body.service)
        .ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("unknown service '{}'", body.service),
            )
        })?;
    let method = body.method.trim().to_ascii_uppercase();
    if !crate::proxy::ALLOWED_METHODS.contains(&method.as_str()) {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            format!("unsupported method '{method}'"),
        ));
    }
    let raw_path = if body.path.starts_with('/') {
        body.path.clone()
    } else {
        format!("/{}", body.path)
    };
    let clean = policy::canonicalize_action_path(&raw_path)
        .map_err(|msg| api_error(&ctx.request_id, StatusCode::BAD_REQUEST, "VALIDATION", msg))?;
    let full_path = if service.path_prefix.is_empty() {
        clean
    } else if clean == "/" {
        service.path_prefix.clone()
    } else {
        format!("{}{}", service.path_prefix, clean)
    };
    let body_bytes = body
        .body
        .as_ref()
        .map(|v| Bytes::from(v.to_string()))
        .unwrap_or_default();
    let action = Action {
        method: method.clone(),
        host: service.host.clone(),
        path: graphql_policy_path(&full_path, &body_bytes),
    };
    let mut eval = EvalContext::at(ctx.timestamp, ctx.source_ip).with_action(action.clone());
    eval.body = body.body.clone();
    let decision = {
        let policies = state.policies.read().unwrap();
        policy::evaluate(
            &policies,
            &ctx.principal,
            &service.secret_ref,
            Operation::Read,
            Some(Delivery::Proxy),
            &eval,
        )
    };
    let decision_str = match decision.kind {
        policy::DecisionKind::Allow => "allow",
        policy::DecisionKind::Deny => "deny",
        policy::DecisionKind::RequireApproval => "require_approval",
    };
    Ok(Json(json!({
        "object": "check",
        "decision": decision_str,
        "reason": decision.reason,
        "matched_rule": decision.matched_rule,
        "service": body.service,
        "action": {
            "method": action.method,
            "host": action.host,
            "path": action.path,
        },
    })))
}

/// `ANY /p/{*rest}` — resolve service alias and dispatch to the HTTP or MCP
/// firewall through the shared `ExecutionPermit` kernel.
#[allow(clippy::too_many_arguments)]
pub async fn handle(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(grant): Extension<Option<GrantScope>>,
    Extension(session): Extension<Option<crate::sessions_api::SessionScope>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    // ---- Validate method + body size ----
    let method_str = method.as_str().to_ascii_uppercase();
    if !crate::proxy::ALLOWED_METHODS.contains(&method_str.as_str()) {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::METHOD_NOT_ALLOWED,
            "VALIDATION",
            format!("method '{method_str}' not allowed"),
        ));
    }
    if body.len() > MAX_REQ_BODY {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::PAYLOAD_TOO_LARGE,
            "VALIDATION",
            "request body exceeds 1MB",
        ));
    }

    // ---- Resolve service alias ----
    let raw_uri_path = uri.path();
    let rel = raw_uri_path
        .strip_prefix("/p/")
        .unwrap_or(raw_uri_path)
        .trim_start_matches('/');
    let (service_name, rest) = match rel.split_once('/') {
        Some((s, r)) => (s, r),
        None => (rel, ""),
    };
    if service_name.is_empty() {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "unknown service",
        ));
    }
    if let Some(scope) = session.as_ref() {
        if !scope.allows(service_name) {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::FORBIDDEN,
                "PERMISSION_DENIED",
                format!("session is not allowed to call service '{service_name}'"),
            ));
        }
    }
    let service = state
        .services
        .read()
        .unwrap()
        .get(service_name)
        .ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("unknown service '{service_name}'"),
            )
        })?;

    // ---- Canonicalize path (fail closed on traversal/smuggling) ----
    let raw_rel = format!("/{rest}");
    let clean_rel = policy::canonicalize_action_path(&raw_rel)
        .map_err(|msg| api_error(&ctx.request_id, StatusCode::BAD_REQUEST, "VALIDATION", msg))?;
    let full_path = if service.path_prefix.is_empty() {
        clean_rel.clone()
    } else if clean_rel == "/" {
        service.path_prefix.clone()
    } else {
        format!("{}{}", service.path_prefix, clean_rel)
    };
    let raw_query = uri.query().filter(|q| !q.is_empty());

    match service.protocol {
        ServiceProtocol::Http => {
            handle_http(
                &state,
                &ctx,
                grant.as_ref(),
                service_name,
                &service,
                &method_str,
                &full_path,
                raw_query,
                &headers,
                &body,
            )
            .await
        }
        ServiceProtocol::Mcp => Ok(handle_mcp(
            &state,
            &ctx,
            grant.as_ref(),
            service_name,
            &service,
            &method_str,
            &full_path,
            raw_query,
            &headers,
            &body,
        )
        .await),
    }
}

/// Shared authorization kernel: evaluates kill-switch, rate limits, policy
/// (`access.actions` + `when.body`), rule upstreams, global egress, pre-approval
/// & post-approval `action_quotas`, and live/replay `exact_request` approvals.
pub(crate) async fn authorize_action(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    grant: Option<&GrantScope>,
    headers: &HeaderMap,
    env: &ActionEnvelope<'_>,
) -> Result<ExecutionPermit, ApiError> {
    // ---- Pre-policy kill switch + rate limit ----
    crate::access::ensure_principal_active(state, ctx, Some(&env.service.secret_ref)).await?;
    crate::data_plane::check_inject_limit(state, ctx).await?;

    // ---- Policy evaluation (secrets + delivery + actions + when.body + upstreams) ----
    let (decision, grant_used, permitted, egress_permitted, approval_meta) = {
        let mut eval =
            EvalContext::at(ctx.timestamp, ctx.source_ip).with_action(env.action.clone());
        eval.body = env.predicate_body.clone();
        let policies = state.policies.read().unwrap();
        let (decision, grant_used) = decision_with_grant(
            &policies,
            &ctx.principal,
            &env.service.secret_ref,
            Operation::Read,
            Some(Delivery::Proxy),
            &eval,
            grant,
        );
        let governing_effect = match decision.kind {
            policy::DecisionKind::Allow if grant_used => policy::Effect::RequireApproval,
            policy::DecisionKind::RequireApproval => policy::Effect::RequireApproval,
            _ => policy::Effect::Allow,
        };
        let allowlist = policy::governing_upstreams(
            &policies,
            &ctx.principal,
            &env.service.secret_ref,
            Operation::Read,
            Some(Delivery::Proxy),
            &eval,
            governing_effect,
        );
        let permitted = allowlist
            .is_none_or(|list| policy::upstream_allowed(list, &env.service.host, env.service.port));
        let egress_permitted = policy::global_egress_allowlist(&policies).is_none_or(|list| {
            policy::upstream_allowed(&list, &env.service.host, env.service.port)
        });

        let approval_meta = if decision.kind == policy::DecisionKind::RequireApproval {
            policy::matching_rule(
                &policies,
                &ctx.principal,
                &env.service.secret_ref,
                Operation::Read,
                Some(Delivery::Proxy),
                &eval,
                policy::Effect::RequireApproval,
            )
            .map(|r| ApprovalRuleMeta {
                exact_binding: r.access.is_exact_request_binding(),
                approvers: r.access.approvers.clone(),
                min_approvals: r.access.min_approvals.unwrap_or(1),
                ttl_secs: r
                    .access
                    .ttl
                    .as_deref()
                    .and_then(policy::parse_duration_secs)
                    .unwrap_or(DEFAULT_BOUND_TTL_SECS)
                    .min(MAX_BOUND_TTL_SECS),
            })
        } else {
            None
        };
        (
            decision,
            grant_used,
            permitted,
            egress_permitted,
            approval_meta,
        )
    };

    state
        .metrics
        .secret_request("proxy", crate::access::decision_label(&decision.kind));

    if decision.kind == policy::DecisionKind::Deny {
        let sealed = audit_decision(
            state,
            ctx,
            "secret.proxy.denied",
            &env.service.secret_ref,
            &decision,
        )
        .await;
        let receipt = deny_receipt(
            state,
            env.service_name,
            env.service,
            env.audit_method,
            env.audit_path,
            env.raw_query,
            &env.request_hash,
            &env.body_sha256,
            ctx,
            &decision,
            "deny",
            sealed
                .as_ref()
                .and_then(|e| e.hash.as_deref())
                .unwrap_or(""),
        );
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            decision.reason,
        )
        .with_details(json!({ "receipt": receipt })));
    }
    if !permitted {
        let mut d = decision.clone();
        d.kind = policy::DecisionKind::Deny;
        d.reason = format!(
            "upstream '{}:{}' not permitted by policy upstreams",
            env.service.host, env.service.port
        );
        let sealed = audit_decision(
            state,
            ctx,
            "secret.proxy.denied",
            &env.service.secret_ref,
            &d,
        )
        .await;
        let receipt = deny_receipt(
            state,
            env.service_name,
            env.service,
            env.audit_method,
            env.audit_path,
            env.raw_query,
            &env.request_hash,
            &env.body_sha256,
            ctx,
            &d,
            "deny_upstream",
            sealed
                .as_ref()
                .and_then(|e| e.hash.as_deref())
                .unwrap_or(""),
        );
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            d.reason,
        )
        .with_details(json!({ "receipt": receipt })));
    }
    if !egress_permitted {
        let mut d = decision.clone();
        d.kind = policy::DecisionKind::Deny;
        d.reason = format!(
            "upstream '{}:{}' blocked by global egress policy",
            env.service.host, env.service.port
        );
        let sealed = audit_decision(
            state,
            ctx,
            "secret.proxy.denied",
            &env.service.secret_ref,
            &d,
        )
        .await;
        let receipt = deny_receipt(
            state,
            env.service_name,
            env.service,
            env.audit_method,
            env.audit_path,
            env.raw_query,
            &env.request_hash,
            &env.body_sha256,
            ctx,
            &d,
            "deny_egress",
            sealed
                .as_ref()
                .and_then(|e| e.hash.as_deref())
                .unwrap_or(""),
        );
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            d.reason,
        )
        .with_details(json!({ "receipt": receipt })));
    }

    // ---- Pre-check per-action quota before live approvals ----
    if decision.kind == policy::DecisionKind::RequireApproval {
        if let Some(q) = &decision.action_quota {
            let key = crate::limits::action_quota_key(&ctx.principal.id, &decision, q);
            if let Err(retry_after) = state.rate.lock().await.check(&key, q.max) {
                return Err(quota_exceeded_error(
                    state,
                    env.service_name,
                    env.service,
                    env.audit_method,
                    env.audit_path,
                    env.raw_query,
                    &env.request_hash,
                    &env.body_sha256,
                    ctx,
                    &decision,
                    q,
                    retry_after,
                )
                .await);
            }
        }
    }

    // ---- Live approval-on-the-wire (`approval_binding: exact_request`) ----
    let mut bound_record: Option<BoundApprovalRecord> = None;
    if decision.kind == policy::DecisionKind::RequireApproval {
        let Some(meta) = approval_meta.filter(|m| m.exact_binding) else {
            audit_decision(
                state,
                ctx,
                "secret.proxy.denied",
                &env.service.secret_ref,
                &decision,
            )
            .await;
            return Err(api_error(
                &ctx.request_id,
                StatusCode::FORBIDDEN,
                "APPROVAL_REQUIRED",
                format!(
                    "{} — request a grant via POST /v1/approvals",
                    decision.reason
                ),
            ));
        };

        if let Some(provided_id) = headers
            .get(APPROVAL_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            bound_record = Some(
                consume_bound_approval(
                    state,
                    ctx,
                    &env.service.secret_ref,
                    &env.request_hash,
                    provided_id,
                )
                .await?,
            );
        } else {
            bound_record = Some(
                open_and_wait_bound_approval(
                    state,
                    ctx,
                    env.service_name,
                    env.service,
                    env.audit_method,
                    env.audit_path,
                    &env.request_hash,
                    &env.body_sha256,
                    env.raw_query,
                    env.raw_body,
                    headers,
                    meta,
                    &decision,
                )
                .await?,
            );
        }

        // Re-check kill switch + secret quarantine right before forwarding.
        crate::access::ensure_principal_active(state, ctx, Some(&env.service.secret_ref)).await?;
    }

    // ---- Per-action quota (access.action_quotas) ----
    if let Some(q) = &decision.action_quota {
        let key = crate::limits::action_quota_key(&ctx.principal.id, &decision, q);
        let window = Duration::from_secs(q.window_secs);
        if let Err(retry_after) = state.rate.lock().await.hit(&key, q.max, window) {
            return Err(quota_exceeded_error(
                state,
                env.service_name,
                env.service,
                env.audit_method,
                env.audit_path,
                env.raw_query,
                &env.request_hash,
                &env.body_sha256,
                ctx,
                &decision,
                q,
                retry_after,
            )
            .await);
        }
    }

    Ok(ExecutionPermit {
        decision,
        grant_used,
        bound_record,
    })
}

/// Shared upstream injector & header scrubber.
///
/// Only callable with a valid permit (`ExecutionPermit` or `McpLifecyclePermit`)
/// so no unapproved request can ever fetch secrets or reach the upstream pool.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_service_upstream(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    service: &Service,
    http_method: &str,
    http_path: &str,
    raw_query: Option<&str>,
    headers: &HeaderMap,
    body: &Bytes,
    credential_headers: &crate::proxy::RenderedCredential,
) -> Result<reqwest::Response, ApiError> {
    let url = build_service_url(
        service,
        http_path,
        raw_query,
        &credential_headers.query_param,
    )
    .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_REQUEST, "VALIDATION", e))?;

    let client = service
        .custom_client
        .as_ref()
        .unwrap_or(&state.proxy_client);
    let mut req = client.request(
        reqwest::Method::from_bytes(http_method.as_bytes()).map_err(|_| {
            api_error(
                &ctx.request_id,
                StatusCode::BAD_REQUEST,
                "VALIDATION",
                "bad method",
            )
        })?,
        url,
    );

    let mut injected: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (name, value) in &service.extra_headers {
        injected.insert(name.clone(), (name.clone(), value.clone()));
    }
    for (k, v) in &credential_headers.headers {
        injected.insert(k.to_ascii_lowercase(), (k.clone(), v.clone()));
    }
    let injected_headers: Vec<String> = injected.keys().cloned().collect();
    for (k, v) in headers {
        let name = k.as_str().to_ascii_lowercase();
        if crate::proxy::HOP_BY_HOP.contains(&name.as_str())
            || matches!(
                name.as_str(),
                "host"
                    | "content-length"
                    | "accept-encoding"
                    | "authorization"
                    | "prefer"
                    | "x-keyden-receipt"
                    | "x-keyden-approval-id"
                    | "x-admin-token"
            )
            || injected_headers.iter().any(|h| h == &name)
        {
            continue;
        }
        if let (Ok(n), Ok(val)) = (
            reqwest::header::HeaderName::from_bytes(name.as_bytes()),
            reqwest::header::HeaderValue::from_bytes(v.as_bytes()),
        ) {
            req = req.header(n, val);
        }
    }
    req = req.header("accept-encoding", "identity");
    for (name, value) in injected.values() {
        req = crate::proxy::try_inject_header(req, name, value)
            .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_GATEWAY, "BACKEND_ERROR", e))?;
    }
    if !body.is_empty() {
        req = req.body(body.clone());
    }

    req.send().await.map_err(|e| {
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
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_upstream_permitted(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    service: &Service,
    http_method: &str,
    http_path: &str,
    raw_query: Option<&str>,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<UpstreamExchange, ApiError> {
    // ---- Fetch secret + render credential (never logged) ----
    let connector = state
        .connectors
        .get(&service.secret_ref.backend)
        .ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("backend '{}' not configured", service.secret_ref.backend),
            )
        })?;
    // OAuth resolves and refreshes the token set itself. A missing
    // token set is "not connected", not a missing static secret.
    let (value, mut credential_headers) = match &service.credential {
        ServiceCredential::OAuth { .. } => {
            let rendered =
                crate::oauth::OAuthBroker::render_credential(&state.oauth, state, ctx, service)
                    .await?;
            (keyden_types::SecretValue::new_str(""), rendered)
        }
        other => {
            let value = connector
                .fetch(ctx, &service.secret_ref)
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
            let static_cred = other.as_proxy().expect("non-oauth credential");
            let rendered = crate::proxy::render_credential(&static_cred, &value).map_err(|e| {
                api_error(&ctx.request_id, StatusCode::BAD_GATEWAY, "BACKEND_ERROR", e)
            })?;
            (value, rendered)
        }
    };

    // ---- Build + send upstream request ----
    let started = Instant::now();
    let mut upstream_resp = dispatch_service_upstream(
        state,
        ctx,
        service,
        http_method,
        http_path,
        raw_query,
        headers,
        body,
        &credential_headers,
    )
    .await?;

    // Provider refused the access token before local expiry (revocation,
    // Salesforce-style session timeout). Refresh once and retry, matching
    // OneCLI `refresh.rs` `rejected` handling.
    if matches!(&service.credential, ServiceCredential::OAuth { .. })
        && upstream_resp.status() == reqwest::StatusCode::UNAUTHORIZED
    {
        if let Some(rejected) = credential_headers.oauth_access_token.clone() {
            match crate::oauth::OAuthBroker::refresh_rejected_and_render(
                &state.oauth,
                state,
                ctx,
                service,
                &rejected,
            )
            .await
            {
                Ok(rendered) => {
                    credential_headers = rendered;
                    upstream_resp = dispatch_service_upstream(
                        state,
                        ctx,
                        service,
                        http_method,
                        http_path,
                        raw_query,
                        headers,
                        body,
                        &credential_headers,
                    )
                    .await?;
                }
                Err(e) if e.code == "OAUTH_RECONNECT" => return Err(e),
                Err(_) => {}
            }
        }
    }

    // ---- Scrub response headers (zero-copy Arc<NeedleSet>) ----
    let needle_set = Arc::new(crate::proxy::NeedleSet::from_strings(
        &crate::proxy::scrub_needles(&value, &credential_headers),
    ));
    let upstream_status = upstream_resp.status();
    let mut resp_headers = HeaderMap::new();
    for (k, v) in upstream_resp.headers() {
        let name = k.as_str().to_ascii_lowercase();
        if crate::proxy::HOP_BY_HOP.contains(&name.as_str())
            || name == crate::receipt::RECEIPT_HEADER
            || name == "content-length"
        {
            continue;
        }
        let scrubbed = needle_set.scrub_bytes(v.as_bytes());
        if let (Ok(hn), Ok(hv)) = (
            axum::http::header::HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(&scrubbed),
        ) {
            resp_headers.append(hn, hv);
        }
    }
    let elapsed_ms = started.elapsed().as_millis() as u64;
    state.metrics.observe_proxy(elapsed_ms);

    Ok(UpstreamExchange {
        status: upstream_status,
        headers: resp_headers,
        raw_resp: upstream_resp,
        needle_set,
        elapsed_ms,
    })
}

/// Optional JSON parse for REST `when.body` predicates: only parses when
/// non-empty and either `Content-Type` contains `json` or the payload begins
/// with `{`. Non-JSON bodies cleanly return `None` (failing `when.body` closed).
pub(crate) fn parse_optional_json_body(
    headers: &HeaderMap,
    body: &Bytes,
) -> Option<serde_json::Value> {
    if body.is_empty() {
        return None;
    }
    let ct_is_json = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("json"));
    let looks_like_object = body
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|&b| b == b'{');
    if ct_is_json || looks_like_object {
        serde_json::from_slice::<serde_json::Value>(body).ok()
    } else {
        None
    }
}

/// Strip a trailing `:port` from a host. IPv6 literals are left intact.
pub(crate) fn host_without_port(host: &str) -> String {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some((name, port)) = host.rsplit_once(':') {
        if !name.is_empty()
            && !name.contains(':')
            && !port.is_empty()
            && port.chars().all(|c| c.is_ascii_digit())
        {
            return name.to_string();
        }
    }
    host
}

pub(crate) fn is_graphql_path(path: &str) -> bool {
    path.split('/')
        .any(|segment| segment.eq_ignore_ascii_case("graphql"))
}

pub(crate) fn graphql_policy_path(full_path: &str, body: &[u8]) -> String {
    if !is_graphql_path(full_path) {
        return full_path.to_string();
    }
    keyden_core::graphql::policy_path(full_path, body)
        .unwrap_or_else(|| format!("{}/mutation", full_path.trim_end_matches('/')))
}

/// HTTP/REST `/p/{service}/*` data-plane handler (`protocol: http`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_http(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    grant: Option<&GrantScope>,
    service_name: &str,
    service: &Service,
    method_str: &str,
    full_path: &str,
    raw_query: Option<&str>,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<Response, ApiError> {
    let env = ActionEnvelope {
        service_name,
        service,
        action: Action {
            method: method_str.to_string(),
            host: service.host.clone(),
            path: graphql_policy_path(full_path, body),
        },
        http_method: method_str,
        http_path: full_path,
        raw_query,
        raw_body: body,
        audit_method: method_str,
        audit_path: full_path,
        request_hash: crate::receipt::action_request_hash(
            method_str,
            &service.host,
            full_path,
            raw_query,
            body,
        ),
        body_sha256: crate::receipt::sha256_hex(body),
        predicate_body: parse_optional_json_body(headers, body),
    };

    let permit = authorize_action(state, ctx, grant, headers, &env).await?;
    let mut exchange = send_upstream_permitted(
        state,
        ctx,
        service,
        env.http_method,
        env.http_path,
        env.raw_query,
        headers,
        body,
    )
    .await?;

    let resp_stream = crate::proxy::scrub_response_stream(exchange.raw_resp, exchange.needle_set);
    let receipt = record_proxy_audit_and_receipt(
        state,
        ctx,
        grant,
        &env,
        &permit,
        exchange.status,
        exchange.elapsed_ms,
        &[],
    )
    .await;
    if let Some(r) = receipt {
        if let Ok(v) = HeaderValue::from_str(&r) {
            exchange.headers.insert(crate::receipt::RECEIPT_HEADER, v);
        }
    }

    let mut builder = Response::builder()
        .status(StatusCode::from_u16(exchange.status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY));
    if let Some(h) = builder.headers_mut() {
        *h = exchange.headers;
    }
    builder.body(Body::from_stream(resp_stream)).map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            format!("response build failed: {e}"),
        )
    })
}

/// Read an upstream response body up to `max_bytes` (used only for MCP
/// `*/list` responses that Keyden inspects and filters per item).
pub(crate) async fn read_bounded_response(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("upstream stream error: {e}"))?
    {
        if out.len() + chunk.len() > max_bytes {
            return Err(format!(
                "MCP discovery response exceeds {max_bytes} byte limit"
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub(crate) fn build_service_url(
    service: &Service,
    full_path: &str,
    raw_query: Option<&str>,
    query_param: &Option<(String, String)>,
) -> Result<reqwest::Url, String> {
    let mut url = reqwest::Url::parse(&format!(
        "{}://{}:{}{}",
        service.scheme, service.host, service.port, full_path
    ))
    .map_err(|e| format!("invalid upstream URL: {e}"))?;
    if let Some(q) = raw_query {
        url.set_query(Some(q));
    }
    if let Some((name, value)) = query_param {
        // Strip any caller-supplied query param matching the injected
        // credential parameter name so the caller cannot smuggle one.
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
