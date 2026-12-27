//! `/v1/inject` and `/v1/list`.

use crate::access::audit_decision;
use crate::access::{
    connector_err, decision_gate, decision_label, decision_with_grant, ensure_principal_active,
};
use crate::audit::record_audit;
use crate::error::{api_error, ApiError};
use crate::limits::{require_idempotency_key, StoredResponse, INJECTS_PER_HOUR};
use crate::notify;
use crate::state::AppState;
use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    response::Response,
    Json,
};
use keyden_core::{
    audit::AuditEvent,
    policy,
    policy::{Delivery, EvalContext},
    token::{GrantKind, GrantScope},
};
use keyden_types::{Operation, RequestContext, SecretRef};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

#[derive(Deserialize)]
pub(crate) struct InjectRequest {
    pub(crate) secret_ref: String,
    /// "json" (default) | "raw" | "env"
    pub(crate) format: Option<String>,
}

/// Per-endpoint fetch rate limit (API.md §9: 1000 injects/hour).
pub(crate) async fn check_inject_limit(
    state: &AppState,
    ctx: &RequestContext,
) -> Result<(), ApiError> {
    let key = format!("inj:{}", ctx.principal.id);
    match state
        .rate
        .lock()
        .await
        .hit(&key, INJECTS_PER_HOUR, Duration::from_secs(3600))
    {
        Ok(_) => Ok(()),
        Err(retry_after) => {
            let mut event = AuditEvent::new("rate_limit.exceeded");
            event.request_id = Some(ctx.request_id.clone());
            event.principal_id = Some(ctx.principal.id.clone());
            event
                .extra
                .insert("scope".into(), "injects_per_hour".into());
            record_audit(state, event).await;
            Err(api_error(
                &ctx.request_id,
                StatusCode::TOO_MANY_REQUESTS,
                "RATE_LIMITED",
                "inject rate limit exceeded",
            )
            .retry_after(retry_after))
        }
    }
}

/// Build a replayed idempotent response: stored status+body plus the
/// `Idempotent-Replayed: true` header (API.md §1).
pub(crate) fn replayed_response(stored: &StoredResponse) -> Response {
    let mut resp = (
        StatusCode::from_u16(stored.status).unwrap_or(StatusCode::OK),
        Json(stored.body.clone()),
    )
        .into_response();
    resp.headers_mut()
        .insert("idempotent-replayed", HeaderValue::from_static("true"));
    resp
}

/// POST /v1/inject — fetch a secret and return it to the caller.
/// The caller decides what to do with it (env, file, in-process);
/// the broker's job ends at authorized, audited delivery.
///
/// `Idempotency-Key` is required (API.md §2.2) but the response is
/// deliberately NOT cached — secret material must never be stored
/// broker-side, so retries re-run policy + fetch (freshly audited).
pub(crate) async fn inject(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<RequestContext>,
    axum::extract::Extension(grant): axum::extract::Extension<Option<GrantScope>>,
    headers: HeaderMap,
    Json(body): Json<InjectRequest>,
) -> Result<Response, ApiError> {
    let _idempotency_key = require_idempotency_key(&headers, &ctx.request_id)?;
    let secret_ref = SecretRef::parse(&body.secret_ref).map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            e.to_string(),
        )
    })?;
    let format = body.format.as_deref().unwrap_or("json");
    if !["json", "raw", "env"].contains(&format) {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            format!("unknown format '{format}' — expected json|raw|env"),
        ));
    }
    ensure_principal_active(&state, &ctx, Some(&secret_ref)).await?;

    let (decision, grant_used) = {
        let policies = state.policies.read().unwrap();
        decision_with_grant(
            &policies,
            &ctx.principal,
            &secret_ref,
            Operation::Read,
            Some(Delivery::Inject),
            &EvalContext::at(ctx.timestamp, ctx.source_ip),
            grant.as_ref(),
        )
    };
    state
        .metrics
        .secret_request("inject", decision_label(&decision.kind));
    if grant_used {
        // Break-glass uses get their own hyper-audited event name
        // (API.md §10); approval grants stay `access.grant_used`.
        let kind = grant.as_ref().map(|g| g.kind);
        let mut ev = AuditEvent::new(match kind {
            Some(GrantKind::Breakglass) => "access.breakglass",
            _ => "access.grant_used",
        });
        ev.request_id = Some(ctx.request_id.clone());
        ev.principal_id = Some(ctx.principal.id.clone());
        ev.extra
            .insert("secret_ref".into(), secret_ref.as_full_with_version());
        ev.extra.insert("delivery".into(), "inject".into());
        if let Some(k) = kind {
            ev.extra.insert(
                "grant_kind".into(),
                match k {
                    GrantKind::Approval => "approval",
                    GrantKind::Breakglass => "breakglass",
                }
                .into(),
            );
        }
        record_audit(&state, ev).await;
        if kind == Some(GrantKind::Breakglass) {
            notify::emit(
                &state,
                "access.breakglass",
                json!({
                    "principal": { "id": ctx.principal.id, "type": format!("{:?}", ctx.principal.principal_type) },
                    "secret_ref": secret_ref.as_full_with_version(),
                    "delivery": "inject",
                    "request_id": ctx.request_id.as_str(),
                }),
            )
            .await;
        }
    }
    if let Some(err) = decision_gate(&decision, &ctx.request_id) {
        audit_decision(&state, &ctx, "secret.inject.denied", &secret_ref, &decision).await;
        return Err(err);
    }

    check_inject_limit(&state, &ctx).await?;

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
        .map_err(|e| connector_err(e, &ctx.request_id))?;

    let payload = format_secret_value(&value, format, &secret_ref)
        .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_REQUEST, "VALIDATION", e))?;

    audit_decision(&state, &ctx, "secret.inject", &secret_ref, &decision).await;
    tracing::info!(
        request_id = %ctx.request_id,
        secret = %secret_ref.as_full_with_version(),
        rule = decision.matched_rule.as_deref().unwrap_or("-"),
        "secret injected"
    );

    let mut resp = Json(json!({
        "object": "secret_value",
        "ref": secret_ref.as_full_with_version(),
        "fetched_at": time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
        "value": payload,
    }))
    .into_response();
    let h = resp.headers_mut();
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    h.insert("x-broker-secret", HeaderValue::from_static("ephemeral"));
    Ok(resp)
}

#[derive(Deserialize)]
pub(crate) struct ListRequest {
    /// `backend/path/prefix` — backend is everything before the first `/`.
    pub(crate) prefix: String,
    /// Page size (default 25, max 100) — API.md §1 cursor pagination.
    pub(crate) limit: Option<u32>,
    /// Cursor: return entries after this secret name.
    pub(crate) starting_after: Option<String>,
}

/// POST /v1/list — secret metadata under a prefix. NEVER returns
/// values. Cursor-paginated: `limit` + `starting_after` (secret name).
pub(crate) async fn list_secrets(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<RequestContext>,
    headers: HeaderMap,
    Json(body): Json<ListRequest>,
) -> Result<Response, ApiError> {
    let idem_key = require_idempotency_key(&headers, &ctx.request_id)?;

    // Idempotent replay: metadata-only responses are safe to cache.
    if let Some(stored) = state
        .idempotency
        .lock()
        .await
        .get(&ctx.principal.id, &idem_key)
    {
        return Ok(replayed_response(&stored));
    }

    let (backend, path) = body.prefix.split_once('/').ok_or_else(|| {
        api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "prefix must be 'backend/path'",
        )
    })?;
    if backend.is_empty() || path.is_empty() {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "empty backend or path",
        ));
    }
    let secret_ref = SecretRef {
        backend: backend.to_string(),
        path: path.to_string(),
        version: None,
    };
    ensure_principal_active(&state, &ctx, Some(&secret_ref)).await?;

    let decision = {
        let policies = state.policies.read().unwrap();
        policy::evaluate(
            &policies,
            &ctx.principal,
            &secret_ref,
            Operation::List,
            None,
            &EvalContext::at(ctx.timestamp, ctx.source_ip),
        )
    };
    state
        .metrics
        .secret_request("list", decision_label(&decision.kind));
    if let Some(err) = decision_gate(&decision, &ctx.request_id) {
        audit_decision(&state, &ctx, "secret.list.denied", &secret_ref, &decision).await;
        return Err(err);
    }

    let connector = state.connectors.get(backend).ok_or_else(|| {
        api_error(
            &ctx.request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("backend '{backend}' not configured"),
        )
    })?;
    let mut metas = connector
        .list(&ctx, path)
        .await
        .map_err(|e| connector_err(e, &ctx.request_id))?;
    // Stable ordering is required for cursor pagination.
    metas.sort_by(|a, b| a.name.cmp(&b.name));

    let limit = body.limit.unwrap_or(25).clamp(1, 100) as usize;
    let items: Vec<_> = metas
        .into_iter()
        .filter(|m| {
            body.starting_after
                .as_ref()
                .is_none_or(|cursor| m.name.as_str() > cursor.as_str())
        })
        .collect();
    let has_more = items.len() > limit;
    let page: Vec<_> = items.into_iter().take(limit).collect();
    let next_cursor = if has_more {
        page.last().map(|m| m.name.clone())
    } else {
        None
    };

    audit_decision(&state, &ctx, "secret.list", &secret_ref, &decision).await;
    let body_json = json!({
        "object": "list",
        "data": page.iter().map(|m| json!({
            "name": m.name,
            "tags": m.tags,
            "last_rotated_at": m.last_rotated_at,
        })).collect::<Vec<_>>(),
        "has_more": has_more,
        "next_cursor": next_cursor,
    });
    state
        .idempotency
        .lock()
        .await
        .insert(&ctx.principal.id, &idem_key, 200, body_json.clone());
    Ok(Json(body_json).into_response())
}

/// Serialize a fetched secret into the requested response format.
/// NEVER logs the value.
pub(crate) fn format_secret_value(
    value: &keyden_types::SecretValue,
    format: &str,
    secret_ref: &SecretRef,
) -> Result<serde_json::Value, String> {
    let bytes = value.expose();
    match format {
        "raw" => Ok(encode_value(bytes)),
        "json" => {
            // Prefer structured JSON when the secret is a JSON object;
            // otherwise fall back to the raw encoding.
            match serde_json::from_slice::<serde_json::Value>(bytes) {
                Ok(v) if v.is_object() || v.is_array() => Ok(v),
                _ => Ok(encode_value(bytes)),
            }
        }
        "env" => {
            let v: serde_json::Value = serde_json::from_slice(bytes)
                .map_err(|_| "format 'env' requires a JSON object secret".to_string())?;
            let obj = v
                .as_object()
                .ok_or_else(|| "format 'env' requires a JSON object secret".to_string())?;
            let mut lines = String::new();
            for (k, val) in obj {
                let s = val
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| val.to_string());
                lines.push_str(&format!("{k}={s}\n"));
            }
            if lines.is_empty() {
                return Err("format 'env': secret object is empty".into());
            }
            let _ = secret_ref;
            Ok(json!({"env": lines.trim_end()}))
        }
        _ => unreachable!("format validated earlier"),
    }
}

/// UTF-8 string when possible, base64 + encoding marker for binary.
pub(crate) fn encode_value(bytes: &[u8]) -> serde_json::Value {
    match std::str::from_utf8(bytes) {
        Ok(s) => json!({"value": s}),
        Err(_) => {
            use base64::Engine;
            json!({
                "value": base64::engine::general_purpose::STANDARD.encode(bytes),
                "encoding": "base64",
            })
        }
    }
}
