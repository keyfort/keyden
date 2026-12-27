//! MCP request handling on `/p/{service}`.

use crate::audit::audit_decision;
use crate::error::{api_error, ApiError};
use crate::services::gateway::{
    authorize_action, read_bounded_response, send_upstream_permitted, ActionEnvelope,
    McpLifecyclePermit,
};
use crate::services::receipts::{deny_receipt, record_proxy_audit_and_receipt};
use crate::services::registry::Service;
use crate::state::AppState;
use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use keyden_core::{
    audit::AuditEvent,
    policy::{self, EvalContext},
    token::GrantScope,
};
use keyden_types::RequestContext;
use serde_json::json;
use std::sync::Arc;

/// MCP Streamable HTTP (`2025-03-26` .. `2026-07-28`) data-plane handler
/// (`protocol: mcp`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_mcp(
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
) -> Response {
    use crate::mcp_gateway::{
        self, api_error_to_mcp_response, mcp_error_response, MAX_DISCOVERY_RESP_BYTES,
        MCP_SESSION_ID_HEADER,
    };
    use keyden_core::mcp::{self, McpError, McpErrorCode, McpMethodKind};

    let mcp_hdrs = mcp_gateway::extract_mcp_headers(headers);

    // ---- Streamable HTTP GET (optional SSE stream) & DELETE (session teardown) ----
    if method_str == "GET" || method_str == "DELETE" {
        if let Some(sid) = mcp_hdrs.mcp_session_id {
            if let Err(reason) = mcp::validate_session_id(sid) {
                return mcp_error_response(
                    &ctx.request_id,
                    McpError::new(McpErrorCode::InvalidRequest, reason, None),
                    None,
                    None,
                    None,
                );
            }
            if let Err(reason) = state.mcp.sessions.lock().unwrap().verify_or_bind(
                service_name,
                sid,
                &ctx.principal.id,
            ) {
                state.metrics.mcp_request(method_str, "deny");
                return mcp_error_response(
                    &ctx.request_id,
                    McpError::new(McpErrorCode::PermissionDenied, reason, None),
                    None,
                    None,
                    None,
                );
            }
        }
        let Ok(_life_permit) = authorize_mcp_lifecycle(
            state,
            ctx,
            service_name,
            service,
            method_str,
            full_path,
            raw_query,
            body,
        )
        .await
        else {
            state.metrics.mcp_request(method_str, "deny");
            return mcp_error_response(
                &ctx.request_id,
                McpError::new(
                    McpErrorCode::PermissionDenied,
                    format!(
                        "principal '{}' has no MCP access on service '{service_name}'",
                        ctx.principal.id
                    ),
                    None,
                ),
                None,
                None,
                None,
            );
        };
        let exchange = match send_upstream_permitted(
            state, ctx, service, method_str, full_path, raw_query, headers, body,
        )
        .await
        {
            Ok(ex) => ex,
            Err(e) => return api_error_to_mcp_response(e, None),
        };
        if method_str == "DELETE" {
            if let Some(sid) = mcp_hdrs.mcp_session_id {
                state.mcp.sessions.lock().unwrap().remove(service_name, sid);
            }
        }
        state.metrics.mcp_request(method_str, "allow");
        let resp_stream =
            crate::proxy::scrub_response_stream(exchange.raw_resp, exchange.needle_set);
        let mut builder = Response::builder().status(
            StatusCode::from_u16(exchange.status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
        );
        if let Some(h) = builder.headers_mut() {
            *h = exchange.headers;
        }
        return builder
            .body(Body::from_stream(resp_stream))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    if method_str != "POST" {
        return mcp_error_response(
            &ctx.request_id,
            McpError::new(
                McpErrorCode::InvalidRequest,
                format!(
                    "MCP Streamable HTTP only permits POST, GET, and DELETE (got {method_str})"
                ),
                None,
            ),
            None,
            None,
            None,
        );
    }

    // ---- 1. Parse single JSON-RPC 2.0 request (rejects batches `[...]`) ----
    let mcp_req = match mcp::parse_request(body) {
        Ok(r) => r,
        Err(e) => {
            state.metrics.mcp_request("invalid", "deny");
            return mcp_error_response(&ctx.request_id, e, None, None, None);
        }
    };

    // ---- 2. SEP-2243 header↔body anti-smuggling & session charset checks ----
    if let Err(e) = mcp::validate_headers(&mcp_req, mcp_hdrs) {
        state.metrics.mcp_request(&mcp_req.method, "deny");
        return mcp_error_response(&ctx.request_id, e, None, None, None);
    }

    // ---- 3. Session↔Principal isolation (stops cross-principal session hijacking) ----
    if let Some(sid) = mcp_hdrs.mcp_session_id {
        if let Err(reason) =
            state
                .mcp
                .sessions
                .lock()
                .unwrap()
                .verify_or_bind(service_name, sid, &ctx.principal.id)
        {
            state.metrics.mcp_request(&mcp_req.method, "deny");
            return mcp_error_response(
                &ctx.request_id,
                McpError::new(McpErrorCode::PermissionDenied, reason, mcp_req.id.clone()),
                None,
                None,
                None,
            );
        }
    }

    let body_sha256 = crate::receipt::sha256_hex(body);

    match &mcp_req.kind {
        // ---- 4A. Safe lifecycle & discovery lists (`initialize`, `ping`, `*/list`) ----
        McpMethodKind::Lifecycle | McpMethodKind::Discovery(_) => {
            let list_kind = match mcp_req.kind {
                McpMethodKind::Discovery(k) => Some(k),
                _ => None,
            };
            let _life_permit = match authorize_mcp_lifecycle(
                state,
                ctx,
                service_name,
                service,
                &mcp_req.method,
                full_path,
                raw_query,
                body,
            )
            .await
            {
                Ok(p) => p,
                Err(err) => {
                    state.metrics.mcp_request(&mcp_req.method, "deny");
                    return api_error_to_mcp_response(err, mcp_req.id.clone());
                }
            };

            let mut exchange = match send_upstream_permitted(
                state, ctx, service, "POST", full_path, raw_query, headers, body,
            )
            .await
            {
                Ok(ex) => ex,
                Err(err) => return api_error_to_mcp_response(err, mcp_req.id.clone()),
            };

            // Bind any upstream-issued Mcp-Session-Id to the authenticated principal.
            if let Some(up_sid) = exchange
                .headers
                .get(MCP_SESSION_ID_HEADER)
                .and_then(|v| v.to_str().ok())
            {
                state.mcp.sessions.lock().unwrap().bind_from_upstream(
                    service_name,
                    up_sid,
                    &ctx.principal.id,
                );
            }

            state.metrics.mcp_request(&mcp_req.method, "allow");

            let request_hash = mcp::mcp_request_hash(
                &service.host,
                &format!("/lifecycle/{}", mcp_req.method),
                &mcp_req.params,
                None,
            );
            let mut extra = vec![
                ("mcp_method", mcp_req.method.clone()),
                ("protocol", "mcp".to_string()),
            ];

            if let Some(lk) = list_kind {
                // Buffer discovery response up to 4 MiB, scrub credentials FIRST,
                // then filter out denied tools/resources/prompts + check schema pins.
                let raw_bytes = match read_bounded_response(
                    exchange.raw_resp,
                    MAX_DISCOVERY_RESP_BYTES,
                )
                .await
                {
                    Ok(b) => b,
                    Err(msg) => {
                        return mcp_error_response(
                            &ctx.request_id,
                            McpError::new(McpErrorCode::InvalidRequest, msg, mcp_req.id.clone()),
                            None,
                            None,
                            None,
                        );
                    }
                };
                let scrubbed = exchange.needle_set.scrub_bytes(&raw_bytes);
                let is_sse = exchange
                    .headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

                let report = mcp_gateway::filter_discovery_response(
                    state,
                    ctx,
                    service_name,
                    &service.host,
                    &service.secret_ref,
                    &service.mcp,
                    lk,
                    is_sse,
                    &scrubbed,
                )
                .await;
                extra.push(("mcp_items_kept", report.kept.to_string()));
                extra.push(("mcp_items_filtered", report.filtered_policy.to_string()));
                if report.filtered_drift > 0 {
                    extra.push(("mcp_items_drift_blocked", report.filtered_drift.to_string()));
                }

                let receipt = record_mcp_lifecycle_audit_and_receipt(
                    state,
                    ctx,
                    service_name,
                    service,
                    &mcp_req.method,
                    raw_query,
                    request_hash,
                    body_sha256,
                    exchange.status,
                    exchange.elapsed_ms,
                    &extra,
                )
                .await;
                if let Some(r) = receipt {
                    if let Ok(v) = HeaderValue::from_str(&r) {
                        exchange.headers.insert(crate::receipt::RECEIPT_HEADER, v);
                    }
                }
                let mut builder = Response::builder().status(
                    StatusCode::from_u16(exchange.status.as_u16())
                        .unwrap_or(StatusCode::BAD_GATEWAY),
                );
                if let Some(h) = builder.headers_mut() {
                    *h = exchange.headers;
                }
                return builder
                    .body(Body::from(report.body))
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            }

            let receipt = record_mcp_lifecycle_audit_and_receipt(
                state,
                ctx,
                service_name,
                service,
                &mcp_req.method,
                raw_query,
                request_hash,
                body_sha256,
                exchange.status,
                exchange.elapsed_ms,
                &extra,
            )
            .await;
            if let Some(r) = receipt {
                if let Ok(v) = HeaderValue::from_str(&r) {
                    exchange.headers.insert(crate::receipt::RECEIPT_HEADER, v);
                }
            }
            let resp_stream =
                crate::proxy::scrub_response_stream(exchange.raw_resp, exchange.needle_set);
            let mut builder = Response::builder().status(
                StatusCode::from_u16(exchange.status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            );
            if let Some(h) = builder.headers_mut() {
                *h = exchange.headers;
            }
            builder
                .body(Body::from_stream(resp_stream))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }

        // ---- 4B. Governed invocations (`tools/call`, `resources/read`, `prompts/get`, custom RPC) ----
        McpMethodKind::Invocation { .. } | McpMethodKind::CustomRpc(_) => {
            let action = match mcp_req.to_action(&service.host) {
                Ok(Some(a)) => a,
                Ok(None) => unreachable!(),
                Err(e) => {
                    state.metrics.mcp_request(&mcp_req.method, "deny");
                    return mcp_error_response(&ctx.request_id, e, None, None, None);
                }
            };

            // Pre-call tool schema pin check (blocks unpinned tools in `strict` mode
            // and binds known digest into canonical `exact_request` hash).
            let schema_digest = if let Some(tool_name) = mcp_req.tool_name() {
                match state.mcp.pins.lock().unwrap().resolve_call_pin(
                    service_name,
                    tool_name,
                    service.mcp.pin_schemas,
                    &service.mcp.pinned_tools,
                    mcp_req.id.as_ref(),
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        state.metrics.inc("keyden_mcp_schema_drift_total", &[]);
                        state.metrics.mcp_request(&mcp_req.method, "deny");
                        return mcp_error_response(&ctx.request_id, e, None, None, None);
                    }
                }
            } else {
                None
            };

            let request_hash = mcp::mcp_request_hash(
                &service.host,
                &action.path,
                &mcp_req.params,
                schema_digest.as_deref(),
            );
            let audit_path = action.path.clone();
            let env = ActionEnvelope {
                service_name,
                service,
                action,
                http_method: "POST",
                http_path: full_path,
                raw_query,
                raw_body: body,
                audit_method: "MCP",
                audit_path: &audit_path,
                request_hash,
                body_sha256,
                predicate_body: Some(mcp_req.predicate_body()),
            };

            let permit = match authorize_action(state, ctx, grant, headers, &env).await {
                Ok(p) => p,
                Err(err) => {
                    state.metrics.mcp_request(&mcp_req.method, "deny");
                    return api_error_to_mcp_response(err, mcp_req.id.clone());
                }
            };

            let mut exchange = match send_upstream_permitted(
                state,
                ctx,
                service,
                env.http_method,
                env.http_path,
                env.raw_query,
                headers,
                body,
            )
            .await
            {
                Ok(ex) => ex,
                Err(err) => return api_error_to_mcp_response(err, mcp_req.id.clone()),
            };

            if let Some(up_sid) = exchange
                .headers
                .get(MCP_SESSION_ID_HEADER)
                .and_then(|v| v.to_str().ok())
            {
                state.mcp.sessions.lock().unwrap().bind_from_upstream(
                    service_name,
                    up_sid,
                    &ctx.principal.id,
                );
            }

            state.metrics.mcp_request(&mcp_req.method, "allow");

            let mut extra = vec![
                ("protocol", "mcp".to_string()),
                ("mcp_method", mcp_req.method.clone()),
            ];
            if let Some(target) = mcp_req.target_name() {
                extra.push(("mcp_target", target.to_string()));
            }
            if let Some(d) = schema_digest {
                extra.push(("tool_schema_sha256", d));
            }

            let resp_stream =
                crate::proxy::scrub_response_stream(exchange.raw_resp, exchange.needle_set);
            let receipt = record_proxy_audit_and_receipt(
                state,
                ctx,
                grant,
                &env,
                &permit,
                exchange.status,
                exchange.elapsed_ms,
                &extra,
            )
            .await;
            if let Some(r) = receipt {
                if let Ok(v) = HeaderValue::from_str(&r) {
                    exchange.headers.insert(crate::receipt::RECEIPT_HEADER, v);
                }
            }

            let mut builder = Response::builder().status(
                StatusCode::from_u16(exchange.status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            );
            if let Some(h) = builder.headers_mut() {
                *h = exchange.headers;
            }
            builder
                .body(Body::from_stream(resp_stream))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
    }
}

/// Gatekeeper for MCP lifecycle & discovery methods (`initialize`, `ping`,
/// `tools/list`, `resources/list`, `prompts/list`, session `GET`/`DELETE`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn authorize_mcp_lifecycle(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    service_name: &str,
    service: &Service,
    mcp_method: &str,
    full_path: &str,
    raw_query: Option<&str>,
    body: &Bytes,
) -> Result<McpLifecyclePermit, ApiError> {
    crate::access::ensure_principal_active(state, ctx, Some(&service.secret_ref)).await?;
    crate::data_plane::check_inject_limit(state, ctx).await?;

    let (has_access, egress_permitted) = {
        let eval = EvalContext::at(ctx.timestamp, ctx.source_ip);
        let policies = state.policies.read().unwrap();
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

    if !has_access || !egress_permitted {
        let reason = if !egress_permitted {
            format!(
                "upstream '{}:{}' blocked by global egress policy",
                service.host, service.port
            )
        } else {
            format!(
                "principal '{}' has no MCP access on service '{service_name}' for '{mcp_method}'",
                ctx.principal.id
            )
        };
        let decision = policy::Decision::deny(reason.clone());
        let sealed = audit_decision(
            state,
            ctx,
            "secret.proxy.denied",
            &service.secret_ref,
            &decision,
        )
        .await;
        let request_hash =
            crate::receipt::action_request_hash("MCP", &service.host, full_path, raw_query, body);
        let body_sha256 = crate::receipt::sha256_hex(body);
        let receipt = deny_receipt(
            state,
            service_name,
            service,
            "MCP",
            &format!("/lifecycle/{mcp_method}"),
            raw_query,
            &request_hash,
            &body_sha256,
            ctx,
            &decision,
            if !egress_permitted {
                "deny_egress"
            } else {
                "deny"
            },
            sealed
                .as_ref()
                .and_then(|e| e.hash.as_deref())
                .unwrap_or(""),
        );
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            reason,
        )
        .with_details(json!({ "receipt": receipt })));
    }

    Ok(McpLifecyclePermit { _private: () })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_mcp_lifecycle_audit_and_receipt(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    service_name: &str,
    service: &Service,
    mcp_method: &str,
    raw_query: Option<&str>,
    request_hash: String,
    body_sha256: String,
    upstream_status: reqwest::StatusCode,
    elapsed: u64,
    extra_fields: &[(&str, String)],
) -> Option<String> {
    let audit_path = format!("/lifecycle/{mcp_method}");
    let mut event = AuditEvent::new("secret.proxy");
    event.request_id = Some(ctx.request_id.clone());
    event.principal_id = Some(ctx.principal.id.clone());
    event.principal_type = Some(format!("{:?}", ctx.principal.principal_type));
    event.secret_ref = Some(service.secret_ref.as_full_with_version());
    event.delivery_mode = Some("proxy".into());
    event.upstream = Some(format!(
        "{}://{}:{}",
        service.scheme, service.host, service.port
    ));
    event.decision = Some("allow".into());
    event
        .extra
        .insert("service".into(), service_name.to_string());
    event.extra.insert("method".into(), "MCP".to_string());
    event.extra.insert("path".into(), audit_path.clone());
    event
        .extra
        .insert("request_hash".into(), request_hash.clone());
    event
        .extra
        .insert("status".into(), upstream_status.as_u16().to_string());
    event.extra.insert("latency_ms".into(), elapsed.to_string());
    for (k, v) in extra_fields {
        event.extra.insert((*k).to_string(), v.clone());
    }
    if let Some(ip) = ctx.source_ip {
        event.extra.insert("source_ip".into(), ip.to_string());
    }
    let sealed = crate::audit::record_audit(state, event).await;

    crate::receipt::issue(
        state,
        crate::receipt::ReceiptInput {
            service: Some(service_name),
            secret_ref: &service.secret_ref.as_full(),
            method: "MCP",
            upstream: &format!(
                "{}://{}:{}{}",
                service.scheme, service.host, service.port, audit_path
            ),
            query_sha256: raw_query.map(|q| crate::receipt::sha256_hex(q.as_bytes())),
            request_hash,
            body_sha256,
            principal: &ctx.principal,
            decision: "allow",
            matched_rule: None,
            policy_file: None,
            approvals: vec![],
            grant_kind: None,
            audit_hash: sealed
                .as_ref()
                .and_then(|e| e.hash.clone())
                .unwrap_or_default(),
            upstream_status: upstream_status.as_u16(),
            latency_ms: elapsed,
        },
    )
}

// ---------- Exact-request approval helpers ----------
