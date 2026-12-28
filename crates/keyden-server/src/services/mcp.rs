//! Calls to an MCP server, over Streamable HTTP.
//!
//! Opening a session and listing tools need access to the service. Using a
//! tool goes through the same authorization as any other call. Lists are
//! filtered, so an agent only sees what it may use.

use crate::error::ApiError;
use crate::mcp_gateway::{
    api_error_to_mcp_response, extract_mcp_headers, filter_discovery_response, mcp_error_response,
    MAX_DISCOVERY_RESP_BYTES, MCP_SESSION_ID_HEADER,
};
use crate::services::call::{Action, Call, McpContent, Permit};
use crate::services::gateway::{
    authorize, read_bounded_response, respond, with_approval, UpstreamExchange,
};
use crate::services::receipts::{perform, refuse};
use axum::{body::Body, response::Response};
use keyden_core::mcp::{self, ListKind, McpError, McpErrorCode, McpMethodKind, McpRequest};
use keyden_core::payload::Payload;
use keyden_core::policy::{self, EvalContext};
use serde_json::Value;

/// Why a call got no answer from the MCP server.
enum Refusal {
    Protocol(McpError),
    Denied(ApiError),
    /// It was allowed, but sending it failed.
    Failed(ApiError),
}

impl From<McpError> for Refusal {
    fn from(e: McpError) -> Self {
        Self::Protocol(e)
    }
}

pub(crate) async fn handle_mcp(call: Call<'_>) -> Response {
    // Policy judges the message, not the path, so there is only one path.
    if call.path != "/" && call.path != call.service.path_prefix {
        let message = format!("call the MCP server at /p/{}", call.service_name);
        let error = McpError::new(McpErrorCode::InvalidRequest, message, None);
        return finish(call, "invalid", None, Err(error.into()));
    }
    // GET opens the server's event stream and DELETE ends the session.
    if matches!(call.method, "GET" | "DELETE") {
        let result = session_call(call).await;
        return finish(call, call.method, None, result);
    }
    if call.method != "POST" {
        let message = format!(
            "MCP Streamable HTTP only permits POST, GET, and DELETE (got {})",
            call.method
        );
        let error = McpError::new(McpErrorCode::InvalidRequest, message, None);
        return mcp_error_response(&call.ctx.request_id, error, None, None, None);
    }
    match mcp::parse_request(call.body) {
        Ok(request) => {
            let result = message(call, &request).await;
            finish(call, &request.method, request.id, result)
        }
        Err(e) => finish(call, "invalid", None, Err(e.into())),
    }
}

/// Count the outcome and turn a refusal into a JSON-RPC error.
fn finish(
    call: Call<'_>,
    method: &str,
    rpc_id: Option<Value>,
    result: Result<Response, Refusal>,
) -> Response {
    let count = |outcome| call.state.metrics.mcp_request(method, outcome);
    match result {
        Ok(response) => {
            count("allow");
            response
        }
        Err(Refusal::Failed(e)) => api_error_to_mcp_response(e, rpc_id),
        Err(Refusal::Denied(e)) => {
            count("deny");
            api_error_to_mcp_response(e, rpc_id)
        }
        Err(Refusal::Protocol(e)) => {
            count("deny");
            mcp_error_response(&call.ctx.request_id, e, None, None, None)
        }
    }
}

async fn session_call(call: Call<'_>) -> Result<Response, Refusal> {
    let session = extract_mcp_headers(call.headers).mcp_session_id;
    if let Some(id) = session {
        mcp::validate_session_id(id)
            .map_err(|reason| McpError::new(McpErrorCode::InvalidRequest, reason, None))?;
    }
    check_session_owner(call, session, None)?;

    let action = lifecycle_action(call, call.method, None);
    let permit = authorize_lifecycle(call, &action, call.method)
        .await
        .map_err(Refusal::Denied)?;
    let (exchange, record) = perform(call, &action, permit)
        .await
        .map_err(Refusal::Failed)?;
    if let Some(id) = session.filter(|_| call.method == "DELETE") {
        let mut sessions = call.state.mcp.sessions.lock().unwrap();
        sessions.remove(call.service_name, id);
    }
    let extra = [("protocol", "mcp".to_string())];
    let receipt = record.answered(call, &action, &exchange, &extra).await;
    Ok(exchange.stream(receipt))
}

async fn message(call: Call<'_>, request: &McpRequest) -> Result<Response, Refusal> {
    let headers = extract_mcp_headers(call.headers);
    // The headers must describe the body, or a proxy in between could be
    // shown a different call.
    mcp::validate_headers(request, headers)?;
    check_session_owner(call, headers.mcp_session_id, request.id.clone())?;

    match request.kind {
        McpMethodKind::Lifecycle => lifecycle(call, request, None).await,
        McpMethodKind::Discovery(list) => lifecycle(call, request, Some(list)).await,
        McpMethodKind::Invocation { .. } | McpMethodKind::CustomRpc(_) => {
            invoke(call, request).await
        }
    }
}

/// A session belongs to the caller that opened it.
fn check_session_owner(
    call: Call<'_>,
    session: Option<&str>,
    rpc_id: Option<Value>,
) -> Result<(), McpError> {
    let Some(session) = session else {
        return Ok(());
    };
    let mut sessions = call.state.mcp.sessions.lock().unwrap();
    sessions
        .verify_or_bind(call.service_name, session, &call.ctx.principal.id)
        .map_err(|reason| McpError::new(McpErrorCode::PermissionDenied, reason, rpc_id))
}

/// Remember who owns a session the server just opened.
fn claim_session(call: Call<'_>, exchange: &UpstreamExchange) {
    let opened = exchange.headers.get(MCP_SESSION_ID_HEADER);
    if let Some(id) = opened.and_then(|v| v.to_str().ok()) {
        let mut sessions = call.state.mcp.sessions.lock().unwrap();
        sessions.bind_from_upstream(call.service_name, id, &call.ctx.principal.id);
    }
}

/// `initialize`, `ping`, and the `*/list` calls.
async fn lifecycle(
    call: Call<'_>,
    request: &McpRequest,
    list: Option<ListKind>,
) -> Result<Response, Refusal> {
    let action = lifecycle_action(call, &request.method, Some(&request.params));
    let permit = authorize_lifecycle(call, &action, &request.method)
        .await
        .map_err(Refusal::Denied)?;
    let (mut exchange, record) = perform(call, &action, permit)
        .await
        .map_err(Refusal::Failed)?;
    claim_session(call, &exchange);

    let mut extra = vec![
        ("mcp_method", request.method.clone()),
        ("protocol", "mcp".to_string()),
    ];
    let Some(list) = list else {
        let receipt = record.answered(call, &action, &exchange, &extra).await;
        return Ok(exchange.stream(receipt));
    };

    let raw = match read_bounded_response(&mut exchange.raw_resp, MAX_DISCOVERY_RESP_BYTES).await {
        Ok(raw) => raw,
        Err(e) => {
            record.answered(call, &action, &exchange, &extra).await;
            return Err(McpError::new(McpErrorCode::InvalidRequest, e, request.id.clone()).into());
        }
    };
    // Remove the credential before anything else looks at the reply.
    let clean = exchange.needle_set.scrub_bytes(&raw);
    let is_sse = exchange
        .headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t.to_ascii_lowercase().contains("text/event-stream"));
    let report = filter_discovery_response(call, list, is_sse, &clean).await;

    extra.push(("mcp_items_kept", report.kept.to_string()));
    extra.push(("mcp_items_filtered", report.filtered_policy.to_string()));
    if report.withheld {
        extra.push(("mcp_list_withheld", "true".into()));
    }
    if report.filtered_drift > 0 {
        extra.push(("mcp_items_drift_blocked", report.filtered_drift.to_string()));
    }
    let receipt = record.answered(call, &action, &exchange, &extra).await;
    let body = Body::from(report.body);
    Ok(respond(exchange.status, exchange.headers, receipt, body))
}

/// `tools/call`, `resources/read`, `prompts/get`, and methods Keyden does
/// not know.
async fn invoke(call: Call<'_>, request: &McpRequest) -> Result<Response, Refusal> {
    let service = call.service;
    let target = request
        .to_action(&service.host)?
        .expect("only session and discovery calls have no action");
    let schema = pinned_schema(call, request)?;
    let path = target.path.clone();
    let content = McpContent {
        params: &request.params,
        tool_schema: schema.clone(),
    };
    let payload = Payload::Fields(request.predicate_body());
    let action = Action::new(call, target, ("MCP", &path), payload, Some(content));

    let permit = authorize(call, &action).await.map_err(Refusal::Denied)?;
    let approval = permit.approval_header();
    let (exchange, record) = perform(call, &action, permit)
        .await
        .map_err(Refusal::Failed)?;
    claim_session(call, &exchange);

    let mut extra = vec![
        ("protocol", "mcp".to_string()),
        ("mcp_method", request.method.clone()),
    ];
    if let Some(target) = request.target_name() {
        extra.push(("mcp_target", target.to_string()));
    }
    if let Some(digest) = schema {
        extra.push(("tool_schema_sha256", digest));
    }
    let receipt = record.answered(call, &action, &exchange, &extra).await;
    Ok(with_approval(exchange.stream(receipt), approval))
}

/// The known digest of the tool's definition. An approval covers it, so a
/// tool that changes needs a new one.
fn pinned_schema(call: Call<'_>, request: &McpRequest) -> Result<Option<String>, McpError> {
    let Some(tool) = request.tool_name() else {
        return Ok(None);
    };
    let config = &call.service.mcp;
    let resolved = call.state.mcp.read_pins(|pins| {
        pins.resolve_call_pin(
            call.service_name,
            tool,
            config.pin_schemas,
            &config.pinned_tools,
            request.id.as_ref(),
        )
    });
    resolved.inspect_err(|_| {
        call.state.metrics.inc("keyden_mcp_schema_drift_total", &[]);
    })
}

/// Describe a session or discovery call, which touches no tool.
fn lifecycle_action(call: Call<'_>, mcp_method: &str, params: Option<&Value>) -> Action {
    let path = format!("/lifecycle/{mcp_method}");
    let target = policy::Action {
        method: "MCP".into(),
        host: call.service.host.clone(),
        path: path.clone(),
    };
    let content = params.map(|params| McpContent {
        params,
        tool_schema: None,
    });
    Action::new(call, target, ("MCP", &path), Payload::Empty, content)
}

/// Allow a session or discovery call when the caller may use anything on
/// this service.
async fn authorize_lifecycle(
    call: Call<'_>,
    action: &Action,
    mcp_method: &str,
) -> Result<Permit, ApiError> {
    let (ctx, service) = (call.ctx, call.service);
    crate::access::ensure_principal_active(call.state, ctx, Some(&service.secret_ref)).await?;

    let (has_access, egress_permitted) = {
        let eval = EvalContext::at(ctx.timestamp, ctx.source_ip);
        let policies = call.state.policies.read().unwrap();
        let has_access = policy::has_mcp_service_access(
            &policies,
            &ctx.principal,
            &service.secret_ref,
            &service.host,
            service.port,
            &eval,
        );
        let egress_permitted = policy::global_egress_allowlist(&policies)
            .is_none_or(|list| policy::upstream_allowed(&list, &service.host, service.port));
        (has_access, egress_permitted)
    };
    let refused = if !egress_permitted {
        let (host, port) = (&service.host, service.port);
        Some((
            "deny_egress",
            format!("upstream '{host}:{port}' blocked by global egress policy"),
        ))
    } else if !has_access {
        let (who, name) = (&ctx.principal.id, call.service_name);
        Some((
            "deny",
            format!("principal '{who}' has no MCP access on service '{name}' for '{mcp_method}'"),
        ))
    } else {
        None
    };
    if let Some((label, reason)) = refused {
        return Err(refuse(call, action, &policy::Decision::deny(reason), label).await);
    }
    Ok(Permit {
        decision: policy::Decision {
            kind: policy::DecisionKind::Allow,
            ..policy::Decision::deny("session and discovery calls")
        },
        grant_used: false,
        approval: None,
    })
}
