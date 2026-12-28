//! The `/p/{service}` data path: authorize, inject, dispatch, stream.

use crate::access::decision_with_grant;
use crate::authn::CallerAuth;
use crate::error::{
    api_error, backend_failed, conflict, forbidden, internal, invalid, not_found, ApiError,
};
use crate::services::approval::{consume_bound_approval, request_approval};
use crate::services::call::{Action, Approved, Call, Permit};
use crate::services::credential::{
    render_credential, try_inject_header, RenderedCredential, HOP_BY_HOP,
};
use crate::services::forward;
use crate::services::git::{self, as_basic_login, handle_git};
use crate::services::mcp::handle_mcp;
use crate::services::receipts::{
    perform, quota_exceeded, record_refusal, refuse, InFlight, Outcome,
};
use crate::services::registry::{
    Service, ServiceCredential, ServiceProtocol, APPROVAL_ID_HEADER, DEFAULT_BOUND_TTL_SECS,
    MAX_BOUND_TTL_SECS,
};
use crate::services::scrub;
use crate::state::AppState;
use axum::{
    body::{Body, Bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
    Extension, Json,
};
use keyden_connectors::ConnectorError;
use keyden_core::payload::Payload;
use keyden_core::session::AgentName;
use keyden_core::{
    policy::{self, Delivery, EvalContext},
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

pub(crate) struct UpstreamExchange {
    pub(crate) status: reqwest::StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) raw_resp: reqwest::Response,
    pub(crate) needle_set: Arc<scrub::NeedleSet>,
    pub(crate) max_reply: usize,
    pub(crate) elapsed_ms: u64,
}

/// `ANY /r/{host}/{*path}` — address form onto the same `/p` firewall.
/// Callers keep the vendor host in the URL; Keyden still reverse-proxies.
pub async fn handle_address(
    state: State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    grant: Extension<Option<GrantScope>>,
    session: Extension<Option<crate::sessions_api::SessionScope>>,
    mut request: Request,
) -> Result<Response, ApiError> {
    let uri = request.uri();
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
        return Err(not_found(
            &ctx.request_id,
            "address form requires /r/{host}/…",
        ));
    }
    let names = state.services.read().unwrap().names_for_host(host);
    let name = match names.as_slice() {
        [one] => one.clone(),
        [] => {
            return Err(not_found(
                &ctx.request_id,
                format!("no registered service for host '{host}'"),
            ));
        }
        _ => {
            return Err(conflict(
                &ctx.request_id,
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
    *request.uri_mut() = rewritten
        .parse()
        .map_err(|_| invalid(&ctx.request_id, "invalid address-form path"))?;
    handle(state, Extension(ctx), grant, session, request).await
}

#[derive(Debug, Deserialize)]
pub struct CheckRequest {
    pub service: String,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: Option<serde_json::Value>,
    /// Answer for this agent. A session answers for its own.
    #[serde(default)]
    pub agent: Option<AgentName>,
}

/// `POST /v1/check` — dry-run policy for one `/p` call. Does not fetch
/// or inject a secret.
pub async fn check(
    State(state): State<Arc<AppState>>,
    Extension(mut ctx): Extension<RequestContext>,
    Extension(caller): Extension<CallerAuth>,
    Extension(session): Extension<Option<crate::sessions_api::SessionScope>>,
    Json(body): Json<CheckRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    crate::sessions_api::allow_agent_name(&ctx.request_id, caller, body.agent.as_ref())?;
    if let Some(agent) = &body.agent {
        ctx.principal = agent.started_by(&ctx.principal);
    }
    if let Some(scope) = session.as_ref() {
        if !scope.allows(&body.service) {
            return Err(forbidden(
                &ctx.request_id,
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
            not_found(
                &ctx.request_id,
                format!("unknown service '{}'", body.service),
            )
        })?;
    let method = body.method.trim().to_ascii_uppercase();
    // A git service is asked about what git would do: `GIT /push/acme/app/…`.
    let known = match service.protocol {
        ServiceProtocol::Git => method == git::METHOD,
        _ => forward::ALLOWED_METHODS.contains(&method.as_str()),
    };
    if !known {
        return Err(invalid(
            &ctx.request_id,
            format!("unsupported method '{method}'"),
        ));
    }
    let raw_path = if body.path.starts_with('/') {
        body.path.clone()
    } else {
        format!("/{}", body.path)
    };
    let clean =
        policy::canonicalize_action_path(&raw_path).map_err(|msg| invalid(&ctx.request_id, msg))?;
    let full_path = if service.path_prefix.is_empty() || service.protocol == ServiceProtocol::Git {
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
    let target = policy::Action {
        method: method.clone(),
        host: service.host.clone(),
        path: graphql_policy_path(&full_path, &body_bytes),
    };
    let payload = match body.body {
        Some(fields) => Payload::Fields(fields),
        None => Payload::Empty,
    };
    let headers = HeaderMap::new();
    let call = Call {
        state: &state,
        ctx: &ctx,
        grant: None,
        service_name: &body.service,
        service: &service,
        method: &method,
        path: &full_path,
        query: None,
        headers: &headers,
        body: &body_bytes,
    };
    let action = Action::new(call, target, (&method, &full_path), payload, None);
    let decision = preview(call, &action).await;
    let action = &action.target;
    Ok(Json(json!({
        "object": "check",
        "decision": crate::access::decision_label(&decision.kind),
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
pub async fn handle(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(grant): Extension<Option<GrantScope>>,
    Extension(session): Extension<Option<crate::sessions_api::SessionScope>>,
    request: Request,
) -> Result<Response, ApiError> {
    let (parts, body) = request.into_parts();
    let (method, uri, headers) = (parts.method, parts.uri, parts.headers);
    let method_str = method.as_str().to_ascii_uppercase();
    if !forward::ALLOWED_METHODS.contains(&method_str.as_str()) {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::METHOD_NOT_ALLOWED,
            "VALIDATION",
            format!("method '{method_str}' not allowed"),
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
        return Err(not_found(&ctx.request_id, "unknown service"));
    }
    if let Some(scope) = session.as_ref() {
        if !scope.allows(service_name) {
            return Err(forbidden(
                &ctx.request_id,
                format!("session is not allowed to call service '{service_name}'"),
            ));
        }
    }
    let service = state
        .services
        .read()
        .unwrap()
        .get(service_name)
        .ok_or_else(|| not_found(&ctx.request_id, format!("unknown service '{service_name}'")))?;

    // How much a request may hold depends on the service, so the body is read
    // only now.
    let limit = service.protocol.max_request();
    let body = axum::body::to_bytes(body, limit).await.map_err(|_| {
        api_error(
            &ctx.request_id,
            StatusCode::PAYLOAD_TOO_LARGE,
            "VALIDATION",
            format!(
                "the request could not be read, or is larger than {} MB",
                limit / (1024 * 1024)
            ),
        )
    })?;

    // ---- Canonicalize path (fail closed on traversal/smuggling) ----
    let raw_rel = format!("/{rest}");
    let clean_rel =
        policy::canonicalize_action_path(&raw_rel).map_err(|msg| invalid(&ctx.request_id, msg))?;
    let full_path = if service.path_prefix.is_empty() {
        clean_rel.clone()
    } else if clean_rel == "/" {
        service.path_prefix.clone()
    } else {
        format!("{}{}", service.path_prefix, clean_rel)
    };
    let raw_query = uri.query().filter(|q| !q.is_empty());

    forward::refuse_overrides(&headers, raw_query, &Payload::Empty)
        .map_err(|msg| invalid(&ctx.request_id, msg))?;

    let call = Call {
        state: &state,
        ctx: &ctx,
        grant: grant.as_ref(),
        service_name,
        service: &service,
        method: &method_str,
        path: &full_path,
        query: raw_query,
        headers: &headers,
        body: &body,
    };
    match service.protocol {
        ServiceProtocol::Http => handle_http(call).await,
        ServiceProtocol::Mcp => Ok(handle_mcp(call).await),
        ServiceProtocol::Git => handle_git(call).await,
    }
}

/// What policy says about one action.
struct Judgement {
    decision: policy::Decision,
    grant_used: bool,
    /// Why the upstream is not allowed, and the label for the receipt.
    blocked: Option<(&'static str, &'static str)>,
    /// The rule that asked for an approval.
    approval: Option<ApprovalRuleMeta>,
}

fn judge(call: Call<'_>, action: &Action) -> Judgement {
    let (who, service) = (&call.ctx.principal, call.service);
    let (secret, read, via) = (&service.secret_ref, Operation::Read, Some(Delivery::Proxy));
    let eval = EvalContext::at(call.ctx.timestamp, call.ctx.source_ip)
        .with_action(action.target.clone())
        .with_payload(action.payload.clone());
    let policies = call.state.policies.read().unwrap();
    let (decision, grant_used) =
        decision_with_grant(&policies, who, secret, read, via, &eval, call.grant);

    let needs_approval = decision.kind == policy::DecisionKind::RequireApproval;
    // A grant stands in for the approval, so its rule's limits still apply.
    let effect = if needs_approval || grant_used {
        policy::Effect::RequireApproval
    } else {
        policy::Effect::Allow
    };
    let reaches = |list: &[String]| policy::upstream_allowed(list, &service.host, service.port);
    let rule_allows = policy::governing_upstreams(&policies, who, secret, read, via, &eval, effect)
        .is_none_or(reaches);
    let egress_allows =
        policy::global_egress_allowlist(&policies).is_none_or(|list| reaches(&list));
    let blocked = if !rule_allows {
        Some(("not permitted by policy upstreams", "deny_upstream"))
    } else if !egress_allows {
        Some(("blocked by global egress policy", "deny_egress"))
    } else {
        None
    };

    let approval = needs_approval
        .then(|| policy::matching_rule(&policies, who, secret, read, via, &eval, effect))
        .flatten()
        .map(|rule| ApprovalRuleMeta::new(&rule.access));
    Judgement {
        decision,
        grant_used,
        blocked,
        approval,
    }
}

impl ApprovalRuleMeta {
    fn new(access: &policy::Access) -> Self {
        let ttl = access.ttl.as_deref().and_then(policy::parse_duration_secs);
        Self {
            exact_binding: access.is_exact_request_binding(),
            approvers: access.approvers.clone(),
            min_approvals: access.min_approvals.unwrap_or(1),
            ttl_secs: ttl
                .unwrap_or(DEFAULT_BOUND_TTL_SECS)
                .min(MAX_BOUND_TTL_SECS),
        }
    }
}

/// What `authorize` would decide, without recording, spending, or asking
/// anything.
async fn preview(call: Call<'_>, action: &Action) -> policy::Decision {
    let (state, service) = (call.state, call.service);
    if let Some((_, reason)) =
        crate::access::inactive(state, call.ctx, Some(&service.secret_ref)).await
    {
        return policy::Decision::deny(reason);
    }
    let Judgement {
        decision, blocked, ..
    } = judge(call, action);
    if decision.kind == policy::DecisionKind::Deny {
        return decision;
    }
    if let Some((why, _)) = blocked {
        return blocked_decision(service, why, decision);
    }
    if let Some(quota) = &decision.action_quota {
        let key = crate::limits::action_quota_key(&call.ctx.principal.id, &decision, quota);
        if state.quotas.lock().await.check(&key, quota.max).is_err() {
            let reason = format!(
                "over the limit for '{}': {} per {}s",
                quota.pattern, quota.max, quota.window_secs
            );
            return policy::Decision {
                kind: policy::DecisionKind::Deny,
                reason,
                ..decision
            };
        }
    }
    decision
}

/// The refusal for a call whose host is not allowed.
fn blocked_decision(service: &Service, why: &str, decision: policy::Decision) -> policy::Decision {
    policy::Decision {
        kind: policy::DecisionKind::Deny,
        reason: format!("upstream '{}:{}' {why}", service.host, service.port),
        ..decision
    }
}

/// Decide one call: kill switch, policy, allowed upstreams, quotas, and
/// any approval of this exact request.
pub(crate) async fn authorize(call: Call<'_>, action: &Action) -> Result<Permit, ApiError> {
    let (state, service) = (call.state, call.service);
    let still_active =
        || crate::access::ensure_principal_active(state, call.ctx, Some(&service.secret_ref));
    still_active().await?;

    let Judgement {
        decision,
        grant_used,
        blocked,
        approval: rule,
    } = judge(call, action);
    // A call that may not reach its host counts as refused, whatever the
    // rules say about it.
    let counted = match blocked {
        Some(_) => "deny",
        None => crate::access::decision_label(&decision.kind),
    };
    state.metrics.secret_request("proxy", counted);
    if decision.kind == policy::DecisionKind::Deny {
        return Err(refuse(call, action, &decision, "deny").await);
    }
    if let Some((why, label)) = blocked {
        let decision = blocked_decision(service, why, decision);
        return Err(refuse(call, action, &decision, label).await);
    }

    let mut approval = None;
    if decision.kind == policy::DecisionKind::RequireApproval {
        // Do not ask a person about a call that is over its quota anyway.
        check_quota(call, action, &decision, false).await?;
        approval = Some(approved(call, action, rule, &decision).await?);
        // The caller may have been disabled while someone decided.
        still_active().await?;
    }
    check_quota(call, action, &decision, true).await?;
    Ok(Permit {
        decision,
        grant_used,
        approval,
    })
}

/// Use the approval the caller names, or ask for one and wait.
async fn approved(
    call: Call<'_>,
    action: &Action,
    rule: Option<ApprovalRuleMeta>,
    decision: &policy::Decision,
) -> Result<Approved, ApiError> {
    let Some(rule) = rule.filter(|r| r.exact_binding) else {
        record_refusal(call, action, decision).await;
        return Err(api_error(
            &call.ctx.request_id,
            StatusCode::FORBIDDEN,
            "APPROVAL_REQUIRED",
            format!(
                "{} — request a grant via POST /v1/approvals",
                decision.reason
            ),
        ));
    };
    let named = call
        .headers
        .get(APPROVAL_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|id| !id.is_empty());
    match named {
        Some(id) => consume_bound_approval(call, &action.request_hash, id).await,
        None => request_approval(call, action, rule, decision).await,
    }
}

/// Enforce the rule's quota for this action, counting the call if `spend`.
async fn check_quota(
    call: Call<'_>,
    action: &Action,
    decision: &policy::Decision,
    spend: bool,
) -> Result<(), ApiError> {
    let Some(quota) = &decision.action_quota else {
        return Ok(());
    };
    let key = crate::limits::action_quota_key(&call.ctx.principal.id, decision, quota);
    let result = {
        let mut quotas = call.state.quotas.lock().await;
        if spend {
            let window = Duration::from_secs(quota.window_secs);
            quotas.hit(&key, quota.max, window).map_err(|e| {
                internal(
                    &call.ctx.request_id,
                    format!("cannot record a quota, so the call was not sent: {e}"),
                )
            })?
        } else {
            quotas.check(&key, quota.max)
        }
    };
    match result {
        Ok(()) => Ok(()),
        Err(retry_after) => Err(quota_exceeded(call, action, decision, quota, retry_after).await),
    }
}

/// Build and send the request with the credential attached.
async fn dispatch(
    call: Call<'_>,
    credential: &RenderedCredential,
) -> Result<reqwest::Response, SendError> {
    let Call {
        state,
        ctx,
        service,
        headers,
        body,
        ..
    } = call;
    let url = build_service_url(service, call.path, call.query, &credential.query_param)
        .map_err(|e| invalid(&ctx.request_id, e))?;

    let client = service
        .custom_client
        .as_ref()
        .unwrap_or(&state.proxy_client);
    let mut req = client.request(
        reqwest::Method::from_bytes(call.method.as_bytes())
            .map_err(|_| invalid(&ctx.request_id, "bad method"))?,
        url,
    );

    let mut injected: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (name, value) in &service.extra_headers {
        injected.insert(name.clone(), (name.clone(), value.clone()));
    }
    for (k, v) in &credential.headers {
        injected.insert(k.to_ascii_lowercase(), (k.clone(), v.clone()));
    }
    let injected_names: Vec<String> = injected.keys().cloned().collect();
    for (name, value) in forward::forwarded(headers, &injected_names) {
        req = req.header(name.clone(), value.clone());
    }
    req = req.header("accept-encoding", "identity");
    for (name, value) in injected.values() {
        req =
            try_inject_header(req, name, value).map_err(|e| backend_failed(&ctx.request_id, e))?;
    }
    if !body.is_empty() {
        req = req.body(body.clone());
    }

    req.send().await.map_err(|e| {
        let is_timeout = e.is_timeout();
        // Without a connection nothing left this machine. After that, the
        // API may have acted even though no answer came.
        let outcome = if e.is_connect() || e.is_builder() {
            Outcome::NotSent
        } else {
            Outcome::Unknown
        };
        let error = api_error(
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
            // The URL can hold a query credential, so it stays out.
            format!("upstream request failed: {}", e.without_url()),
        );
        SendError { error, outcome }
    })
}

/// Why a call got no usable answer, and what became of it.
pub(crate) struct SendError {
    pub(crate) error: ApiError,
    pub(crate) outcome: Outcome,
}

/// Everything that can fail before the request goes out.
impl From<ApiError> for SendError {
    fn from(error: ApiError) -> Self {
        Self {
            error,
            outcome: Outcome::NotSent,
        }
    }
}

/// Fetch the credential and send the call. The record is unused here on
/// purpose: needing one, which needs a permit, is what stops an unauthorized
/// or unrecorded call from compiling.
pub(crate) async fn send(
    call: Call<'_>,
    _record: &InFlight,
) -> Result<UpstreamExchange, SendError> {
    let Call {
        state,
        ctx,
        service,
        ..
    } = call;
    // ---- Fetch secret + render credential (never logged) ----
    let connector = state
        .connectors
        .get(&service.secret_ref.backend)
        .ok_or_else(|| {
            not_found(
                &ctx.request_id,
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
                    ConnectorError::NotFound(m) => not_found(&ctx.request_id, m),
                    ConnectorError::UnknownBackend(b) => {
                        not_found(&ctx.request_id, format!("backend '{b}' not configured"))
                    }
                    other => backend_failed(&ctx.request_id, other.to_string()),
                })?;
            let rendered =
                render_credential(other, &value).map_err(|e| backend_failed(&ctx.request_id, e))?;
            (value, rendered)
        }
    };

    let is_git = service.protocol == ServiceProtocol::Git;
    if is_git {
        as_basic_login(&mut credential_headers).map_err(|e| backend_failed(&ctx.request_id, e))?;
    }

    // ---- Build + send upstream request ----
    let started = Instant::now();
    let mut upstream_resp = dispatch(call, &credential_headers).await?;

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
                    if is_git {
                        as_basic_login(&mut credential_headers)
                            .map_err(|e| backend_failed(&ctx.request_id, e))?;
                    }
                    upstream_resp = dispatch(call, &credential_headers).await.map_err(|e| {
                        // The first attempt did reach the API, which refused it.
                        let outcome = match e.outcome {
                            Outcome::NotSent => Outcome::Answered(401),
                            other => other,
                        };
                        SendError { outcome, ..e }
                    })?;
                }
                Err(error) if error.code == "OAUTH_RECONNECT" => {
                    return Err(SendError {
                        error,
                        outcome: Outcome::Answered(401),
                    })
                }
                Err(_) => {}
            }
        }
    }

    // ---- Scrub response headers (zero-copy Arc<NeedleSet>) ----
    let needle_set = Arc::new(scrub::NeedleSet::from_strings(&scrub::scrub_needles(
        &value,
        &credential_headers,
    )));
    let upstream_status = upstream_resp.status();
    let mut resp_headers = HeaderMap::new();
    for (k, v) in upstream_resp.headers() {
        let name = k.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&name.as_str())
            // Only Keyden speaks for Keyden.
            || name.starts_with("x-keyden-")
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
        max_reply: service.protocol.max_reply(),
        elapsed_ms,
    })
}

impl UpstreamExchange {
    /// Pass the API's answer on, with the credential removed.
    pub(crate) fn stream(self, receipt: Option<String>) -> Response {
        let body = Body::from_stream(scrub::scrub_response_stream(
            self.raw_resp,
            self.needle_set,
            self.max_reply,
        ));
        respond(self.status, self.headers, receipt, body)
    }
}

pub(crate) fn respond(
    status: reqwest::StatusCode,
    headers: HeaderMap,
    receipt: Option<String>,
    body: Body,
) -> Response {
    let mut response = Response::new(body);
    *response.status_mut() =
        StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    *response.headers_mut() = headers;
    if let Some(value) = receipt.and_then(|r| HeaderValue::from_str(&r).ok()) {
        response
            .headers_mut()
            .insert(crate::receipt::RECEIPT_HEADER, value);
    }
    response
}

/// Name the approval that let a call through.
pub(crate) fn with_approval(mut response: Response, approval: Option<HeaderValue>) -> Response {
    if let Some(id) = approval {
        response.headers_mut().insert(APPROVAL_ID_HEADER, id);
    }
    response
}

/// Read a body for policy, refusing anything the API might read
/// differently.
fn read_payload(
    ctx: &RequestContext,
    headers: &HeaderMap,
    raw_query: Option<&str>,
    body: &[u8],
) -> Result<Payload, ApiError> {
    let bad = |message: String| invalid(&ctx.request_id, message);
    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let payload = Payload::parse(content_type, body).map_err(|e| bad(e.to_string()))?;
    forward::refuse_overrides(headers, raw_query, &payload).map_err(bad)?;
    Ok(payload)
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

/// A call to a REST or GraphQL service.
async fn handle_http(call: Call<'_>) -> Result<Response, ApiError> {
    let payload = read_payload(call.ctx, call.headers, call.query, call.body)?;
    let target = policy::Action {
        method: call.method.to_string(),
        host: call.service.host.clone(),
        path: graphql_policy_path(call.path, call.body),
    };
    let action = Action::new(call, target, (call.method, call.path), payload, None);

    let permit = authorize(call, &action).await?;
    let approval = permit.approval_header();
    let (exchange, record) = perform(call, &action, permit).await?;
    let receipt = record.answered(call, &action, &exchange, &[]).await;
    Ok(with_approval(exchange.stream(receipt), approval))
}

/// Read an upstream response body up to `max_bytes` (used only for MCP
/// `*/list` responses that Keyden inspects and filters per item).
pub(crate) async fn read_bounded_response(
    resp: &mut reqwest::Response,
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
            .filter(|(k, _)| !k.eq_ignore_ascii_case(name))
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
