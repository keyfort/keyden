//! Agent session HTTP API (RFC-0003).
//!
//! `POST /v1/sessions` mints a short-lived `kd_sess_` token for `/p`.
//! Session tokens cannot create sessions, inject secrets, or reach admin.
//! They may describe themselves, list their services, and end themselves.

use crate::authn::CallerAuth;
use crate::error::{api_error, ApiError};
use crate::state::AppState;
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use keyden_core::{
    audit::AuditEvent,
    session::{Session, SessionError, DEFAULT_TTL_SECS, MAX_TTL_SECS},
};
use keyden_types::RequestContext;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

const DEFAULT_LIST_LIMIT: usize = 50;
const MAX_LIST_LIMIT: usize = 100;

/// Session bound to the current request, when the caller authenticated
/// with a `kd_sess_` token.
#[derive(Debug, Clone)]
pub struct SessionScope {
    pub id: String,
    pub services: Vec<String>,
}

impl SessionScope {
    #[must_use]
    pub fn allows(&self, service: &str) -> bool {
        self.services.iter().any(|s| s == service)
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateSessionRequest {
    /// Service aliases this session may call. Empty/omitted = every
    /// service registered at create time.
    #[serde(default)]
    pub services: Vec<String>,
    /// Lifetime such as `30m` or `1h`. Default 1h, cap 8h.
    pub ttl: Option<String>,
    pub ttl_seconds: Option<u64>,
    pub label: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PatchSessionRequest {
    pub label: Option<String>,
    /// Remaining lifetime from now, such as `15m`.
    pub ttl: Option<String>,
    pub ttl_seconds: Option<u64>,
    /// Absolute unix end time. Must stay within 8h of create.
    pub expires_at: Option<u64>,
}

fn session_json(session: &Session) -> serde_json::Value {
    json!({
        "object": "session",
        "id": session.id,
        "principal": session.principal.id,
        "services": session.services,
        "label": session.label,
        "principal_type": session.principal.principal_type.as_str(),
        "created_at": session.created_at,
        "expires_at": session.expires_at,
        "ended_at": session.ended_at,
        "paused_at": session.paused_at,
        "last_used_at": session.last_used_at,
        "request_count": session.request_count,
        "status": session.status(now_secs()),
    })
}

#[derive(Debug, Deserialize)]
pub struct ListSessionsQuery {
    pub status: Option<String>,
    pub q: Option<String>,
    pub principal_id: Option<String>,
    pub service: Option<String>,
    pub limit: Option<usize>,
    pub starting_after: Option<String>,
}

fn session_matches(session: &Session, q: &ListSessionsQuery) -> bool {
    if let Some(status) = q.status.as_deref().filter(|s| !s.is_empty() && *s != "all") {
        let current = session.status(now_secs());
        let matched = if status == "live" {
            current == "active" || current == "paused"
        } else {
            current == status
        };
        if !matched {
            return false;
        }
    }
    if let Some(principal) = q.principal_id.as_deref().filter(|s| !s.is_empty()) {
        if session.principal.id != principal {
            return false;
        }
    }
    if let Some(service) = q.service.as_deref().filter(|s| !s.is_empty()) {
        if !session.allows_service(service) {
            return false;
        }
    }
    if let Some(needle) = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let needle = needle.to_ascii_lowercase();
        let hay = format!(
            "{} {} {} {}",
            session.id,
            session.principal.id,
            session.label.as_deref().unwrap_or(""),
            session.services.join(" ")
        )
        .to_ascii_lowercase();
        if !hay.contains(&needle) {
            return false;
        }
    }
    true
}

fn list_sessions_json(
    state: &AppState,
    request_id: &str,
    filter: impl Fn(&Session) -> bool,
    query: &ListSessionsQuery,
) -> Result<serde_json::Value, ApiError> {
    let limit = query
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT);
    let sessions = state.sessions.lock().unwrap().list();
    let mut matched: Vec<Session> = sessions
        .into_iter()
        .filter(|s| filter(s) && session_matches(s, query))
        .collect();
    if let Some(cursor) = query.starting_after.as_deref().filter(|s| !s.is_empty()) {
        let pos = matched.iter().position(|s| s.id == cursor).ok_or_else(|| {
            api_error(
                request_id,
                StatusCode::BAD_REQUEST,
                "VALIDATION",
                "unknown starting_after cursor",
            )
        })?;
        matched = matched.into_iter().skip(pos + 1).collect();
    }
    let has_more = matched.len() > limit;
    let page: Vec<Session> = matched.into_iter().take(limit).collect();
    let next_cursor = if has_more {
        page.last().map(|s| s.id.clone())
    } else {
        None
    };
    let data: Vec<serde_json::Value> = page.iter().map(session_json).collect();
    Ok(json!({
        "object": "list",
        "data": data,
        "has_more": has_more,
        "next_cursor": next_cursor,
    }))
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn map_session_error(request_id: &str, err: SessionError) -> ApiError {
    match err {
        SessionError::Invalid | SessionError::Ended => api_error(
            request_id,
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
            err.to_string(),
        ),
        SessionError::Paused => api_error(
            request_id,
            StatusCode::UNAUTHORIZED,
            "SESSION_PAUSED",
            err.to_string(),
        ),
        SessionError::Expired => api_error(
            request_id,
            StatusCode::UNAUTHORIZED,
            "TOKEN_EXPIRED",
            err.to_string(),
        ),
        SessionError::NotFound(id) => api_error(
            request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("session not found: {id}"),
        ),
        SessionError::Full => api_error(
            request_id,
            StatusCode::SERVICE_UNAVAILABLE,
            "UNAVAILABLE",
            err.to_string(),
        ),
        SessionError::Validation(m) => {
            api_error(request_id, StatusCode::BAD_REQUEST, "VALIDATION", m)
        }
    }
}

fn reject_session_caller(request_id: &str, caller: CallerAuth) -> Result<(), ApiError> {
    if caller.method == crate::authn::AuthMethod::Session {
        return Err(api_error(
            request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            "session tokens cannot manage sessions",
        ));
    }
    Ok(())
}

fn parse_ttl_value(
    ttl: Option<&str>,
    ttl_seconds: Option<u64>,
    default: Option<u64>,
    request_id: &str,
) -> Result<u64, ApiError> {
    let ttl = if let Some(secs) = ttl_seconds {
        secs
    } else if let Some(raw) = ttl {
        keyden_core::policy::parse_duration_secs(raw).ok_or_else(|| {
            api_error(
                request_id,
                StatusCode::BAD_REQUEST,
                "VALIDATION",
                "ttl must look like 30m, 1h, 2h",
            )
        })?
    } else if let Some(default) = default {
        default
    } else {
        return Err(api_error(
            request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "ttl or ttl_seconds is required",
        ));
    };
    if ttl == 0 || ttl > MAX_TTL_SECS {
        return Err(api_error(
            request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            format!("ttl must be between 1s and {MAX_TTL_SECS}s"),
        ));
    }
    Ok(ttl)
}

fn parse_ttl(body: &CreateSessionRequest, request_id: &str) -> Result<u64, ApiError> {
    parse_ttl_value(
        body.ttl.as_deref(),
        body.ttl_seconds,
        Some(DEFAULT_TTL_SECS),
        request_id,
    )
}

fn require_own_session(
    state: &AppState,
    request_id: &str,
    principal_id: &str,
    id: &str,
) -> Result<Session, ApiError> {
    let session = state.sessions.lock().unwrap().get(id).ok_or_else(|| {
        api_error(
            request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("session not found: {id}"),
        )
    })?;
    if session.principal.id != principal_id {
        return Err(api_error(
            request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("session not found: {id}"),
        ));
    }
    Ok(session)
}

fn patch_expires_at(body: &PatchSessionRequest, request_id: &str) -> Result<Option<u64>, ApiError> {
    let ttl_set = body.ttl.is_some() || body.ttl_seconds.is_some();
    if body.expires_at.is_some() && ttl_set {
        return Err(api_error(
            request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "send expires_at or ttl, not both",
        ));
    }
    if let Some(expires_at) = body.expires_at {
        return Ok(Some(expires_at));
    }
    if ttl_set {
        let ttl = parse_ttl_value(body.ttl.as_deref(), body.ttl_seconds, None, request_id)?;
        return Ok(Some(now_secs().saturating_add(ttl)));
    }
    Ok(None)
}

async fn audit_session(
    state: &AppState,
    event: &str,
    request_id: &str,
    principal_id: &str,
    session_id: &str,
    extra: &[(&str, String)],
) {
    let mut ev = AuditEvent::new(event);
    ev.request_id = Some(request_id.to_string());
    ev.principal_id = Some(principal_id.to_string());
    ev.extra.insert("session_id".into(), session_id.to_string());
    for (key, value) in extra {
        ev.extra.insert((*key).into(), value.clone());
    }
    crate::audit::record_audit(state, ev).await;
}

fn apply_patch(
    state: &AppState,
    request_id: &str,
    id: &str,
    body: &PatchSessionRequest,
) -> Result<Session, ApiError> {
    if body.label.is_none()
        && body.ttl.is_none()
        && body.ttl_seconds.is_none()
        && body.expires_at.is_none()
    {
        return Err(api_error(
            request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "patch must include label, ttl, or expires_at",
        ));
    }
    let expires_at = patch_expires_at(body, request_id)?;
    let mut store = state.sessions.lock().unwrap();
    let mut session = if let Some(label) = body.label.clone() {
        store
            .rename(id, Some(label))
            .map_err(|e| map_session_error(request_id, e))?
    } else {
        store.get(id).ok_or_else(|| {
            api_error(
                request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("session not found: {id}"),
            )
        })?
    };
    if let Some(expires_at) = expires_at {
        session = store
            .set_expires_at(id, expires_at)
            .map_err(|e| map_session_error(request_id, e))?;
    }
    Ok(session)
}

/// `POST /v1/sessions` — mint a session for the authenticated starter.
pub async fn create_session(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller): Extension<CallerAuth>,
    headers: HeaderMap,
    Json(body): Json<CreateSessionRequest>,
) -> Result<Response, ApiError> {
    reject_session_caller(&ctx.request_id, caller)?;
    crate::access::ensure_principal_active(&state, &ctx, None).await?;
    let idem_key = crate::limits::require_idempotency_key(&headers, &ctx.request_id)?;
    // Token is shown once and is secret material, so the create response
    // is never cached. Reserve the key before minting so two concurrent
    // creates cannot both succeed.
    {
        let mut store = state.idempotency.lock().await;
        if store.get(&ctx.principal.id, &idem_key).is_some() {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::CONFLICT,
                "CONFLICT",
                "session token is shown once; this Idempotency-Key was already used",
            ));
        }
        store.insert(
            &ctx.principal.id,
            &idem_key,
            StatusCode::CONFLICT.as_u16(),
            json!({ "token_shown": true }),
        );
    }
    let ttl = match parse_ttl(&body, &ctx.request_id) {
        Ok(ttl) => ttl,
        Err(err) => {
            state
                .idempotency
                .lock()
                .await
                .remove(&ctx.principal.id, &idem_key);
            return Err(err);
        }
    };

    let registered: Vec<String> = state
        .services
        .read()
        .unwrap()
        .names()
        .into_iter()
        .map(str::to_string)
        .collect();
    if registered.is_empty() {
        state
            .idempotency
            .lock()
            .await
            .remove(&ctx.principal.id, &idem_key);
        return Err(api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "no /p services are configured",
        ));
    }
    let services = if body.services.is_empty() {
        registered
    } else {
        let mut out = Vec::new();
        for name in &body.services {
            if !registered.iter().any(|s| s == name) {
                state
                    .idempotency
                    .lock()
                    .await
                    .remove(&ctx.principal.id, &idem_key);
                return Err(api_error(
                    &ctx.request_id,
                    StatusCode::BAD_REQUEST,
                    "VALIDATION",
                    format!("unknown service '{name}'"),
                ));
            }
            if !out.iter().any(|s| s == name) {
                out.push(name.clone());
            }
        }
        out
    };

    let created = state.sessions.lock().unwrap().create(
        ctx.principal.clone(),
        services.clone(),
        ttl,
        body.label.clone(),
    );
    let created = match created {
        Ok(created) => created,
        Err(err) => {
            state
                .idempotency
                .lock()
                .await
                .remove(&ctx.principal.id, &idem_key);
            return Err(map_session_error(&ctx.request_id, err));
        }
    };

    let run_plan = state.services.read().unwrap().run_plan(&services);

    audit_session(
        &state,
        "session.created",
        &ctx.request_id,
        &ctx.principal.id,
        &created.session.id,
        &[
            ("services", services.join(",")),
            ("ttl_seconds", ttl.to_string()),
        ],
    )
    .await;

    let mut response = session_json(&created.session);
    response["token"] = json!(created.token_str());
    response["token_type"] = json!("Session");
    response["run_plan"] = json!(run_plan);

    let mut replay_marker = session_json(&created.session);
    replay_marker["token_shown"] = json!(true);
    state.idempotency.lock().await.insert(
        &ctx.principal.id,
        &idem_key,
        StatusCode::CREATED.as_u16(),
        replay_marker,
    );

    Ok((StatusCode::CREATED, Json(response)).into_response())
}

/// `GET /v1/sessions` — list sessions started by the caller. No tokens.
pub async fn list_own_sessions(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller): Extension<CallerAuth>,
    Query(query): Query<ListSessionsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_session_caller(&ctx.request_id, caller)?;
    crate::access::ensure_principal_active(&state, &ctx, None).await?;
    Ok(Json(list_sessions_json(
        &state,
        &ctx.request_id,
        |s| s.principal.id == ctx.principal.id,
        &query,
    )?))
}

/// `GET /v1/sessions/{id}` — describe one session owned by the caller.
pub async fn get_own_session(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller): Extension<CallerAuth>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_session_caller(&ctx.request_id, caller)?;
    crate::access::ensure_principal_active(&state, &ctx, None).await?;
    let session = require_own_session(&state, &ctx.request_id, &ctx.principal.id, &id)?;
    Ok(Json(session_json(&session)))
}

fn require_session_scope(
    request_id: &str,
    scope: Option<SessionScope>,
    action: &str,
) -> Result<SessionScope, ApiError> {
    scope.ok_or_else(|| {
        api_error(
            request_id,
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
            format!("{action} requires a session token"),
        )
    })
}

fn load_scope_session(
    state: &AppState,
    request_id: &str,
    scope: &SessionScope,
) -> Result<Session, ApiError> {
    state
        .sessions
        .lock()
        .unwrap()
        .get(&scope.id)
        .ok_or_else(|| {
            api_error(
                request_id,
                StatusCode::UNAUTHORIZED,
                "UNAUTHENTICATED",
                "session has ended",
            )
        })
}

/// `GET /v1/sessions/me` — describe the calling session. No token.
pub async fn session_me(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(scope): Extension<Option<SessionScope>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let scope = require_session_scope(&ctx.request_id, scope, "GET /v1/sessions/me")?;
    let session = load_scope_session(&state, &ctx.request_id, &scope)?;
    Ok(Json(session_json(&session)))
}

/// `GET /v1/sessions/me/services` — services this session may still call.
pub async fn session_me_services(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(scope): Extension<Option<SessionScope>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let scope = require_session_scope(&ctx.request_id, scope, "GET /v1/sessions/me/services")?;
    let session = load_scope_session(&state, &ctx.request_id, &scope)?;
    let data: Vec<serde_json::Value> = session
        .services
        .iter()
        .map(|name| {
            json!({
                "object": "session_service",
                "name": name,
                "mount": format!("/p/{name}"),
            })
        })
        .collect();
    Ok(Json(json!({
        "object": "list",
        "data": data,
        "has_more": false,
    })))
}

/// `DELETE /v1/sessions/me` — the calling session ends itself.
pub async fn session_me_end(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(scope): Extension<Option<SessionScope>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let scope = require_session_scope(&ctx.request_id, scope, "DELETE /v1/sessions/me")?;
    let ended = state
        .sessions
        .lock()
        .unwrap()
        .end(&scope.id)
        .map_err(|e| map_session_error(&ctx.request_id, e))?;
    audit_session(
        &state,
        "session.ended",
        &ctx.request_id,
        &ctx.principal.id,
        &ended.id,
        &[("ended_by", "session".into())],
    )
    .await;
    Ok(Json(session_json(&ended)))
}

/// `DELETE /v1/sessions/{id}` — end a session. Starter or same principal.
pub async fn end_session(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller): Extension<CallerAuth>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_session_caller(&ctx.request_id, caller)?;
    crate::access::ensure_principal_active(&state, &ctx, None).await?;
    require_own_session(&state, &ctx.request_id, &ctx.principal.id, &id)?;
    let ended = state
        .sessions
        .lock()
        .unwrap()
        .end(&id)
        .map_err(|e| map_session_error(&ctx.request_id, e))?;

    audit_session(
        &state,
        "session.ended",
        &ctx.request_id,
        &ctx.principal.id,
        &ended.id,
        &[],
    )
    .await;

    Ok(Json(session_json(&ended)))
}

/// `PATCH /v1/sessions/{id}` — rename or change the end of an owned session.
pub async fn patch_own_session(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller): Extension<CallerAuth>,
    Path(id): Path<String>,
    Json(body): Json<PatchSessionRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_session_caller(&ctx.request_id, caller)?;
    crate::access::ensure_principal_active(&state, &ctx, None).await?;
    require_own_session(&state, &ctx.request_id, &ctx.principal.id, &id)?;
    let session = apply_patch(&state, &ctx.request_id, &id, &body)?;
    audit_session(
        &state,
        "session.updated",
        &ctx.request_id,
        &ctx.principal.id,
        &session.id,
        &[],
    )
    .await;
    Ok(Json(session_json(&session)))
}

async fn own_pause_resume(
    state: Arc<AppState>,
    ctx: RequestContext,
    caller: CallerAuth,
    id: String,
    pause: bool,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_session_caller(&ctx.request_id, caller)?;
    crate::access::ensure_principal_active(&state, &ctx, None).await?;
    require_own_session(&state, &ctx.request_id, &ctx.principal.id, &id)?;
    let session = {
        let mut store = state.sessions.lock().unwrap();
        if pause {
            store.pause(&id)
        } else {
            store.resume(&id)
        }
    }
    .map_err(|e| map_session_error(&ctx.request_id, e))?;
    audit_session(
        &state,
        if pause {
            "session.paused"
        } else {
            "session.resumed"
        },
        &ctx.request_id,
        &ctx.principal.id,
        &session.id,
        &[],
    )
    .await;
    Ok(Json(session_json(&session)))
}

/// `POST /v1/sessions/{id}/pause`
pub async fn pause_own_session(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller): Extension<CallerAuth>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    own_pause_resume(state, ctx, caller, id, true).await
}

/// `POST /v1/sessions/{id}/resume`
pub async fn resume_own_session(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller): Extension<CallerAuth>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    own_pause_resume(state, ctx, caller, id, false).await
}

/// `DELETE /v1/sessions/{id}/services/{service}` — drop one service.
pub async fn remove_own_service(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller): Extension<CallerAuth>,
    Path((id, service)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    reject_session_caller(&ctx.request_id, caller)?;
    crate::access::ensure_principal_active(&state, &ctx, None).await?;
    require_own_session(&state, &ctx.request_id, &ctx.principal.id, &id)?;
    let session = state
        .sessions
        .lock()
        .unwrap()
        .remove_service(&id, &service)
        .map_err(|e| map_session_error(&ctx.request_id, e))?;
    audit_session(
        &state,
        "session.service_removed",
        &ctx.request_id,
        &ctx.principal.id,
        &session.id,
        &[("service", service)],
    )
    .await;
    Ok(Json(session_json(&session)))
}

/// `GET /admin/v1/sessions` — operator list of agent sessions.
pub async fn admin_list_sessions(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<CallerAuth>,
    headers: HeaderMap,
    Query(query): Query<ListSessionsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        keyden_core::rbac::AdminPermission::SessionsRead,
    )
    .await?;
    Ok(Json(list_sessions_json(
        &state,
        &ctx.request_id,
        |_| true,
        &query,
    )?))
}

/// `GET /admin/v1/sessions/{id}` — operator session detail. No token.
pub async fn admin_get_session(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<CallerAuth>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        keyden_core::rbac::AdminPermission::SessionsRead,
    )
    .await?;
    let session = state.sessions.lock().unwrap().get(&id).ok_or_else(|| {
        api_error(
            &ctx.request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("session not found: {id}"),
        )
    })?;
    Ok(Json(session_json(&session)))
}

/// `DELETE /admin/v1/sessions/{id}` — operator kill switch for one session.
pub async fn admin_end_session(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<CallerAuth>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let grant = crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        keyden_core::rbac::AdminPermission::SessionsWrite,
    )
    .await?;
    let ended = state
        .sessions
        .lock()
        .unwrap()
        .end(&id)
        .map_err(|e| map_session_error(&ctx.request_id, e))?;

    audit_session(
        &state,
        "session.ended",
        &ctx.request_id,
        &ended.principal.id,
        &ended.id,
        &[("ended_by", grant.auth_mode.to_string())],
    )
    .await;

    Ok(Json(session_json(&ended)))
}

async fn require_sessions_write(
    state: &AppState,
    ctx: &RequestContext,
    caller_auth: CallerAuth,
    headers: &HeaderMap,
) -> Result<crate::approvals_api::AdminGrant, ApiError> {
    crate::approvals_api::require_admin(
        state,
        ctx,
        caller_auth,
        headers,
        keyden_core::rbac::AdminPermission::SessionsWrite,
    )
    .await
}

/// `PATCH /admin/v1/sessions/{id}` — operator rename or change end.
pub async fn admin_patch_session(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<CallerAuth>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<PatchSessionRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let grant = require_sessions_write(&state, &ctx, caller_auth, &headers).await?;
    if state.sessions.lock().unwrap().get(&id).is_none() {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("session not found: {id}"),
        ));
    }
    let session = apply_patch(&state, &ctx.request_id, &id, &body)?;
    audit_session(
        &state,
        "session.updated",
        &ctx.request_id,
        &session.principal.id,
        &session.id,
        &[("updated_by", grant.auth_mode.to_string())],
    )
    .await;
    Ok(Json(session_json(&session)))
}

async fn admin_pause_resume(
    state: Arc<AppState>,
    ctx: RequestContext,
    caller_auth: CallerAuth,
    headers: HeaderMap,
    id: String,
    pause: bool,
) -> Result<Json<serde_json::Value>, ApiError> {
    let grant = require_sessions_write(&state, &ctx, caller_auth, &headers).await?;
    let session = {
        let mut store = state.sessions.lock().unwrap();
        if pause {
            store.pause(&id)
        } else {
            store.resume(&id)
        }
    }
    .map_err(|e| map_session_error(&ctx.request_id, e))?;
    audit_session(
        &state,
        if pause {
            "session.paused"
        } else {
            "session.resumed"
        },
        &ctx.request_id,
        &session.principal.id,
        &session.id,
        &[(
            if pause { "paused_by" } else { "resumed_by" },
            grant.auth_mode.to_string(),
        )],
    )
    .await;
    Ok(Json(session_json(&session)))
}

/// `POST /admin/v1/sessions/{id}/pause`
pub async fn admin_pause_session(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<CallerAuth>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    admin_pause_resume(state, ctx, caller_auth, headers, id, true).await
}

/// `POST /admin/v1/sessions/{id}/resume`
pub async fn admin_resume_session(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<CallerAuth>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    admin_pause_resume(state, ctx, caller_auth, headers, id, false).await
}

/// `DELETE /admin/v1/sessions/{id}/services/{service}`
pub async fn admin_remove_service(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<CallerAuth>,
    headers: HeaderMap,
    Path((id, service)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let grant = require_sessions_write(&state, &ctx, caller_auth, &headers).await?;
    let session = state
        .sessions
        .lock()
        .unwrap()
        .remove_service(&id, &service)
        .map_err(|e| map_session_error(&ctx.request_id, e))?;
    audit_session(
        &state,
        "session.service_removed",
        &ctx.request_id,
        &session.principal.id,
        &session.id,
        &[
            ("service", service),
            ("removed_by", grant.auth_mode.to_string()),
        ],
    )
    .await;
    Ok(Json(session_json(&session)))
}

/// Used by identity resolution. Looks up a live session token.
pub fn resolve_session_token(
    state: &AppState,
    token: &str,
) -> Result<(keyden_types::Principal, SessionScope), SessionError> {
    let session = state.sessions.lock().unwrap().lookup_token(token)?;
    Ok((
        session.principal.clone(),
        SessionScope {
            id: session.id,
            services: session.services,
        },
    ))
}

/// True when this request may be authenticated with a session token.
#[must_use]
pub fn session_token_allowed_on(method: &Method, path: &str) -> bool {
    if path.starts_with("/p/") || path.starts_with("/r/") {
        return true;
    }
    matches!(
        (method.as_str(), path),
        ("GET" | "HEAD", "/v1/sessions/me")
            | ("GET" | "HEAD", "/v1/sessions/me/services")
            | ("DELETE", "/v1/sessions/me")
            | ("POST", "/v1/check")
    )
}
