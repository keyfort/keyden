//! MCP request handling on `/p/{service}`.

use crate::error::ApiError;
use crate::services::call::{Action, Call, Permit};
use crate::services::forward;
use crate::services::gateway::{authorize, read_bounded_response, respond, send};
use crate::services::receipts::{record_call, refuse};
use axum::{body::Body, response::Response};
use keyden_core::payload::Payload;
use keyden_core::policy::{self, EvalContext};

/// MCP Streamable HTTP (`2025-03-26` .. `2026-07-28`) data-plane handler
/// (`protocol: mcp`).
pub(crate) async fn handle_mcp(call: Call<'_>) -> Response {
    let Call {
        state,
        ctx,
        service_name,
        service,
        method: method_str,
        headers,
        body,
        ..
    } = call;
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
        let action = lifecycle_action(call, method_str, None);
        let Ok(permit) = authorize_lifecycle(call, &action, method_str).await else {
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
        let exchange = match send(call, &permit).await {
            Ok(ex) => ex,
            Err(e) => return api_error_to_mcp_response(e, None),
        };
        if method_str == "DELETE" {
            if let Some(sid) = mcp_hdrs.mcp_session_id {
                state.mcp.sessions.lock().unwrap().remove(service_name, sid);
            }
        }
        state.metrics.mcp_request(method_str, "allow");
        let receipt = record_call(
            call,
            &action,
            &permit,
            &exchange,
            &[("protocol", "mcp".to_string())],
        )
        .await;
        return exchange.stream(receipt);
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

    match &mcp_req.kind {
        // ---- 4A. Safe lifecycle & discovery lists (`initialize`, `ping`, `*/list`) ----
        McpMethodKind::Lifecycle | McpMethodKind::Discovery(_) => {
            let list_kind = match mcp_req.kind {
                McpMethodKind::Discovery(k) => Some(k),
                _ => None,
            };
            let action = lifecycle_action(call, &mcp_req.method, Some(&mcp_req.params));
            let permit = match authorize_lifecycle(call, &action, &mcp_req.method).await {
                Ok(p) => p,
                Err(err) => {
                    state.metrics.mcp_request(&mcp_req.method, "deny");
                    return api_error_to_mcp_response(err, mcp_req.id.clone());
                }
            };

            let mut exchange = match send(call, &permit).await {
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

            let mut extra = vec![
                ("mcp_method", mcp_req.method.clone()),
                ("protocol", "mcp".to_string()),
            ];

            if let Some(lk) = list_kind {
                // Buffer discovery response up to 4 MiB, scrub credentials FIRST,
                // then filter out denied tools/resources/prompts + check schema pins.
                let raw_bytes =
                    match read_bounded_response(&mut exchange.raw_resp, MAX_DISCOVERY_RESP_BYTES)
                        .await
                    {
                        Ok(b) => b,
                        Err(msg) => {
                            return mcp_error_response(
                                &ctx.request_id,
                                McpError::new(
                                    McpErrorCode::InvalidRequest,
                                    msg,
                                    mcp_req.id.clone(),
                                ),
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

                let report =
                    mcp_gateway::filter_discovery_response(call, lk, is_sse, &scrubbed).await;
                extra.push(("mcp_items_kept", report.kept.to_string()));
                extra.push(("mcp_items_filtered", report.filtered_policy.to_string()));
                if report.filtered_drift > 0 {
                    extra.push(("mcp_items_drift_blocked", report.filtered_drift.to_string()));
                }

                let receipt = record_call(call, &action, &permit, &exchange, &extra).await;
                return respond(
                    exchange.status,
                    exchange.headers,
                    receipt,
                    Body::from(report.body),
                );
            }

            let receipt = record_call(call, &action, &permit, &exchange, &extra).await;
            exchange.stream(receipt)
        }

        // ---- 4B. Governed invocations (`tools/call`, `resources/read`, `prompts/get`, custom RPC) ----
        McpMethodKind::Invocation { .. } | McpMethodKind::CustomRpc(_) => {
            let target = match mcp_req.to_action(&service.host) {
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
                &target.path,
                &mcp_req.params,
                schema_digest.as_deref(),
            );
            let bound_headers = forward::bound_headers(headers);
            let request_hash = forward::bind_headers(request_hash, &bound_headers);
            let action = Action {
                method: "MCP".into(),
                path: target.path.clone(),
                target,
                request_hash,
                body_sha256: crate::receipt::sha256_hex(body),
                payload: Payload::Fields(mcp_req.predicate_body()),
                headers: bound_headers,
            };

            let permit = match authorize(call, &action).await {
                Ok(p) => p,
                Err(err) => {
                    state.metrics.mcp_request(&mcp_req.method, "deny");
                    return api_error_to_mcp_response(err, mcp_req.id.clone());
                }
            };

            let exchange = match send(call, &permit).await {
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

            let receipt = record_call(call, &action, &permit, &exchange, &extra).await;
            exchange.stream(receipt)
        }
    }
}

/// Describe a session or discovery call, which touches no tool.
fn lifecycle_action(
    call: Call<'_>,
    mcp_method: &str,
    params: Option<&serde_json::Value>,
) -> Action {
    let path = format!("/lifecycle/{mcp_method}");
    let host = &call.service.host;
    let request_hash = match params {
        Some(params) => keyden_core::mcp::mcp_request_hash(host, &path, params, None),
        None => crate::receipt::action_request_hash("MCP", host, &path, call.query, call.body),
    };
    Action {
        target: policy::Action {
            method: "MCP".into(),
            host: host.clone(),
            path: path.clone(),
        },
        method: "MCP".into(),
        path,
        request_hash,
        body_sha256: crate::receipt::sha256_hex(call.body),
        payload: Payload::Empty,
        headers: Default::default(),
    }
}

/// Allow a session or discovery call when the caller may use anything on
/// this service. What it lists is filtered afterwards.
async fn authorize_lifecycle(
    call: Call<'_>,
    action: &Action,
    mcp_method: &str,
) -> Result<Permit, ApiError> {
    let Call {
        state,
        ctx,
        service_name,
        service,
        ..
    } = call;
    crate::access::ensure_principal_active(state, ctx, Some(&service.secret_ref)).await?;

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
        let label = if egress_permitted {
            "deny"
        } else {
            "deny_egress"
        };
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
