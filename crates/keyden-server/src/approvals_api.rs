//! Approval workflow endpoints (API.md §2.5, §3).
//!
//! - `POST /v1/approvals` — requester files a grant request; policy
//!   must evaluate to `require_approval` for the requested delivery
//!   modes (modes already `allow`ed are reported, `deny` rejects).
//! - `GET  /v1/approvals/{id}` — requester or listed approver polls
//!   status; approved requests return the scoped grant token.
//! - `POST /v1/approvals/{id}/use` — requester exchanges an approved
//!   request for its grant token.
//! - `GET  /admin/v1/approvals` — pending queue (admin token).
//! - `POST /admin/v1/approvals/{id}/decision` — approver votes;
//!   M-of-N quorum mints the grant JWT (≤ rule ttl, ≤1h hard cap).
//!
//! Admin auth: `X-Admin-Token` header compared against
//! `KEYDEN_ADMIN_TOKEN` — dev-grade until the OIDC control plane
//! lands. The *approver identity* is always the authenticated
//! principal (mTLS cert or verified JWT), never a request field.

use crate::error::{api_error, ApiError};
use crate::state::AppState;
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use keyden_core::{
    approvals::{unix_now, Approval, ApprovalError, ApprovalStatus},
    policy::{self, Delivery, EvalContext},
};
use keyden_types::{Operation, Principal, RequestContext, SecretRef};
use serde::Deserialize;
use std::sync::Arc;

const MAX_GRANT_TTL_SECS: u64 = 3600;
/// Approval requests per principal per 24h (API.md §9 — prevents a
/// runaway agent from flooding human approvers).
const APPROVALS_PER_DAY: u32 = 20;

pub(crate) fn rfc3339(unix_secs: u64) -> String {
    time::OffsetDateTime::from_unix_timestamp(unix_secs as i64)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

/// Enforce the per-principal daily approval creation limit.
pub(crate) async fn check_approval_limit(
    state: &AppState,
    ctx: &RequestContext,
) -> Result<(), ApiError> {
    let key = format!("apr:{}", ctx.principal.id);
    match state.rate.lock().await.hit(
        &key,
        APPROVALS_PER_DAY,
        std::time::Duration::from_secs(86_400),
    ) {
        Ok(_) => Ok(()),
        Err(retry_after) => {
            let mut event = keyden_core::audit::AuditEvent::new("rate_limit.exceeded");
            event.request_id = Some(ctx.request_id.clone());
            event.principal_id = Some(ctx.principal.id.clone());
            event
                .extra
                .insert("scope".into(), "approvals_per_day".into());
            crate::audit::record_audit(state, event).await;
            Err(api_error(
                &ctx.request_id,
                StatusCode::TOO_MANY_REQUESTS,
                "RATE_LIMITED",
                "approval request rate limit exceeded (20/day)",
            )
            .retry_after(retry_after))
        }
    }
}

fn approval_json(a: &Approval, viewer: &Principal) -> serde_json::Value {
    let is_requester = viewer.id == a.requester.id;
    let mut v = serde_json::json!({
        "object": "approval",
        "id": a.id,
        "secret_ref": a.secret_ref,
        "status": a.effective_status(unix_now()).as_str(),
        "approval_binding": if a.is_bound() { "exact_request" } else { "secret" },
        "justification": a.justification,
        "delivery_modes": a.delivery_modes,
        "grant_ttl_secs": a.grant_ttl_secs,
        "created_at": rfc3339(a.created_at),
        "expires_at": rfc3339(a.expires_at),
        "decisions": a.decisions.iter().map(|d| serde_json::json!({
            "approver_id": d.approver_id,
            "decision": d.decision,
            "note": d.note,
            "break_glass": d.break_glass,
            "at": rfc3339(d.at),
        })).collect::<Vec<_>>(),
        "requester": {
            "id": a.requester.id,
            "type": format!("{:?}", a.requester.principal_type),
        },
    });
    if let Some(t) = &a.decided_at {
        v["decided_at"] = serde_json::json!(rfc3339(*t));
    }
    if let Some(hash) = &a.request_hash {
        v["request_hash"] = serde_json::json!(hash);
    }
    if let Some(bound) = &a.bound_request {
        v["bound_request"] = serde_json::json!(bound);
        if a.effective_status(unix_now()) != ApprovalStatus::Pending {
            v["bound_request"]
                .as_object_mut()
                .map(|bound| bound.remove("body"));
        }
    }
    if a.max_uses > 0 {
        v["max_uses"] = serde_json::json!(a.max_uses);
        v["uses"] = serde_json::json!(a.uses);
    }
    // Grant tokens are credentials — only the requester sees them.
    if is_requester {
        if let Some(tok) = &a.grant_token {
            v["grant_token"] = serde_json::json!(tok);
        }
    }
    v
}

// ---------- POST /v1/approvals ----------

#[derive(Deserialize)]
pub struct ApprovalRequest {
    secret_ref: String,
    #[serde(default)]
    justification: String,
    /// Requested grant TTL seconds (default 1h, capped by rule+hard max).
    ttl_seconds: Option<u64>,
    /// Delivery modes to approve (`inject`/`proxy`); default both.
    delivery_modes: Option<Vec<String>>,
}

pub async fn request_approval(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<RequestContext>,
    headers: HeaderMap,
    Json(body): Json<ApprovalRequest>,
) -> Result<Response, ApiError> {
    crate::limits::require_idempotency_key(&headers, &ctx.request_id)?;

    let secret_ref = SecretRef::parse(&body.secret_ref).map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            e.to_string(),
        )
    })?;
    let modes: Vec<Delivery> = match &body.delivery_modes {
        Some(v) if !v.is_empty() => v
            .iter()
            .map(|m| {
                Delivery::parse(m).ok_or_else(|| {
                    api_error(
                        &ctx.request_id,
                        StatusCode::BAD_REQUEST,
                        "VALIDATION",
                        format!("unknown delivery mode '{m}'"),
                    )
                })
            })
            .collect::<Result<_, _>>()?,
        _ => vec![Delivery::Inject, Delivery::Proxy],
    };
    if body.justification.trim().is_empty() {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "justification is required",
        ));
    }

    // Every requested mode must evaluate to require_approval — modes
    // that are already allowed need no grant, denied modes reject.
    let eval = EvalContext::at(ctx.timestamp, ctx.source_ip);
    // Approver metadata unions across modes: any listed approver may
    // vote, quorum is the strictest rule's, TTL cap is the tightest.
    // The RwLock guard must not live across `.await` — the whole scan
    // runs inside one scope; a deny is recorded and handled after.
    let mut denied: Option<policy::Decision> = None;
    let mut requires_exact_request = false;
    let (approvable, approvers, min_approvals, ttl_cap) = {
        let policies = state.policies.read().unwrap();
        let mut approvable: Vec<Delivery> = Vec::new();
        let mut approvers: Vec<String> = Vec::new();
        let mut min_approvals = 1u32;
        let mut ttl_cap: Option<u64> = None;
        for d in &modes {
            let decision = policy::evaluate(
                &policies,
                &ctx.principal,
                &secret_ref,
                Operation::Read,
                Some(*d),
                &eval,
            );
            match decision.kind {
                policy::DecisionKind::RequireApproval => {
                    approvable.push(*d);
                    if let Some(rule) = policy::matching_rule(
                        &policies,
                        &ctx.principal,
                        &secret_ref,
                        Operation::Read,
                        Some(*d),
                        &eval,
                        policy::Effect::RequireApproval,
                    ) {
                        if rule.access.is_exact_request_binding() {
                            requires_exact_request = true;
                        }
                        for a in &rule.access.approvers {
                            if !approvers.contains(a) {
                                approvers.push(a.clone());
                            }
                        }
                        min_approvals = min_approvals.max(rule.access.min_approvals.unwrap_or(1));
                        if let Some(cap) = rule
                            .access
                            .ttl
                            .as_deref()
                            .and_then(policy::parse_duration_secs)
                        {
                            ttl_cap = Some(ttl_cap.map_or(cap, |c| c.min(cap)));
                        }
                    }
                }
                policy::DecisionKind::Allow => {}
                policy::DecisionKind::Deny => {
                    denied = Some(decision);
                    break;
                }
            }
        }
        (approvable, approvers, min_approvals, ttl_cap)
    };
    if let Some(decision) = denied {
        audit_decision_denied(&state, &ctx, "approval.request.denied", &secret_ref).await;
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            format!(
                "{} — cannot request approval for a denied access",
                decision.reason
            ),
        ));
    }
    if requires_exact_request {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "policy requires approval_binding: exact_request — invoke the action through /p/{service}/*",
        ));
    }

    if approvable.is_empty() {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::CONFLICT,
            "NO_APPROVAL_NEEDED",
            "policy already allows this access for all requested delivery modes",
        ));
    }
    if approvers.is_empty() {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            "matched approval rule has no approvers (lint should have caught this)",
        ));
    }

    check_approval_limit(&state, &ctx).await?;

    let requested_ttl = body.ttl_seconds.unwrap_or(MAX_GRANT_TTL_SECS);
    let grant_ttl = [
        requested_ttl,
        ttl_cap.unwrap_or(u64::MAX),
        MAX_GRANT_TTL_SECS,
    ]
    .into_iter()
    .min()
    .unwrap_or(MAX_GRANT_TTL_SECS);

    let approval = Approval::new(
        ctx.principal.clone(),
        secret_ref.as_full(),
        body.justification.trim().to_string(),
        approvable.iter().map(|d| d.as_str().to_string()).collect(),
        approvers,
        min_approvals,
        grant_ttl,
    );
    let id = approval.id.clone();
    state.approvals.lock().await.insert(approval).map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            format!("cannot persist approval: {e}"),
        )
    })?;

    state.metrics.inc("keyden_approvals_requested_total", &[]);

    let expires_at = unix_now() + keyden_core::approvals::PENDING_TTL.as_secs();
    let mut event = keyden_core::audit::AuditEvent::new("approval.requested");
    event.request_id = Some(ctx.request_id.clone());
    event.principal_id = Some(ctx.principal.id.clone());
    event.extra.insert("approval_id".into(), id.clone());
    event
        .extra
        .insert("secret_ref".into(), secret_ref.as_full_with_version());
    crate::audit::record_audit(&state, event).await;

    crate::webhooks::emit(
        &state,
        "approval.requested",
        serde_json::json!({
            "approval_id": id,
            "secret_ref": secret_ref.as_full(),
            "justification": body.justification.trim(),
            "requester": { "id": ctx.principal.id, "type": format!("{:?}", ctx.principal.principal_type) },
            "delivery_modes": approvable.iter().map(|d| d.as_str()).collect::<Vec<_>>(),
            "expires_at": rfc3339(expires_at),
        }),
    )
    .await;

    tracing::info!(
        request_id = %ctx.request_id,
        approval = %id,
        secret = %secret_ref.as_full(),
        "approval requested"
    );

    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "object": "approval",
            "id": id,
            "status": "pending",
            "expires_at": rfc3339(expires_at),
            "poll_url": format!("/v1/approvals/{id}"),
        })),
    )
        .into_response())
}

// ---------- GET /v1/approvals/{id} ----------

pub async fn get_approval(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<RequestContext>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut store = state.approvals.lock().await;
    store
        .expire_if_needed(&id)
        .map_err(store_err(&ctx.request_id))?;
    let approval = store.get(&id).ok_or_else(|| {
        api_error(
            &ctx.request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "approval not found",
        )
    })?;
    // Requester or a listed approver may view; everyone else gets 404
    // (don't leak existence).
    let allowed = approval.requester.id == ctx.principal.id
        || approval
            .approvers
            .iter()
            .any(|p| keyden_core::approvals::approver_matches(p, &ctx.principal));
    if !allowed {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "approval not found",
        ));
    }
    Ok(Json(approval_json(approval, &ctx.principal)))
}

// ---------- POST /v1/approvals/{id}/use ----------

pub async fn use_approval(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<RequestContext>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    crate::limits::require_idempotency_key(&headers, &ctx.request_id)?;
    let mut store = state.approvals.lock().await;
    store
        .expire_if_needed(&id)
        .map_err(store_err(&ctx.request_id))?;
    let approval = store.get(&id).ok_or_else(|| {
        api_error(
            &ctx.request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "approval not found",
        )
    })?;
    if approval.requester.id != ctx.principal.id {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "approval not found",
        ));
    }
    if approval.is_bound() {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "exact_request approvals are single-use and cannot be exchanged for reusable grant tokens — replay the exact request with X-Keyden-Approval-Id",
        ));
    }
    if approval.status != ApprovalStatus::Approved {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::CONFLICT,
            "APPROVAL_NOT_GRANTED",
            format!("approval status is '{}'", approval.status.as_str()),
        ));
    }
    let grant_expires = approval
        .decided_at
        .unwrap_or(approval.created_at)
        .saturating_add(approval.grant_ttl_secs);
    Ok(Json(serde_json::json!({
        "object": "grant",
        "grant_token": approval.grant_token,
        "secret_ref": approval.secret_ref,
        "delivery_modes": approval.delivery_modes,
        "expires_at": rfc3339(grant_expires),
    })))
}

// ---------- Admin plane ----------

/// Audit metadata describing how an `/admin/v1/*` request was authorized.
#[derive(Debug, Clone)]
pub(crate) struct AdminGrant {
    /// `"rbac"` (per-operator OIDC/mTLS RBAC) or `"static_token"` (`X-Admin-Token`).
    pub auth_mode: &'static str,
    /// Name of the matching RBAC binding when `auth_mode == "rbac"`.
    pub binding: Option<String>,
}

impl AdminGrant {
    pub(crate) fn annotate_audit(&self, ev: &mut keyden_core::audit::AuditEvent) {
        ev.extra.insert("admin_auth".into(), self.auth_mode.into());
        if let Some(ref b) = self.binding {
            ev.extra.insert("rbac_binding".into(), b.clone());
        }
    }
}

/// Authorize an `/admin/v1/*` call via either:
///   1. Per-operator RBAC (`KEYDEN_ADMIN_RBAC_FILE`) over a
///      cryptographically verified identity (`mTLS` client cert or
///      non-grant OIDC/broker `Bearer` JWT) with least-privilege
///      [`keyden_core::rbac::AdminPermission`] enforcement, OR
///   2. Legacy static `X-Admin-Token` (`KEYDEN_ADMIN_TOKEN`), constant-time
///      compared.
///
/// Security invariants:
/// - If neither RBAC nor `KEYDEN_ADMIN_TOKEN` is configured, fail closed (`403 ADMIN_DISABLED`).
/// - If `X-Admin-Token` is explicitly supplied and wrong, reject immediately (`401`).
/// - Plaintext local-dev fallback principals (`DevFallback`) NEVER satisfy RBAC.
/// - Scoped data-plane grant tokens (`has_grant == true`) NEVER satisfy RBAC.
/// - Disabled (kill-switched) principals lose RBAC access immediately (`403 PRINCIPAL_DISABLED`).
/// - Denied RBAC checks emit an `admin.denied` audit event in the hash chain.
pub(crate) async fn require_admin(
    state: &AppState,
    ctx: &RequestContext,
    caller_auth: crate::authn::CallerAuth,
    headers: &HeaderMap,
    permission: keyden_core::rbac::AdminPermission,
) -> Result<AdminGrant, ApiError> {
    let rbac_configured = !state.admin_rbac.read().unwrap().is_empty();
    let static_token = state.config.admin_token.as_deref();

    // A local operator holds every permission: this is their own broker.
    // An explicit but wrong X-Admin-Token is still rejected below.
    let local_operator = caller_auth.method == crate::authn::AuthMethod::LocalOperator;

    if !rbac_configured && static_token.is_none() && !local_operator {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "ADMIN_DISABLED",
            "admin plane not configured (set KEYDEN_ADMIN_RBAC_FILE or KEYDEN_ADMIN_TOKEN)",
        ));
    }

    // If the caller explicitly sent X-Admin-Token, validate it strictly
    // (never silently fall through on a bad static token).
    if let Some(raw_token) = headers.get("x-admin-token") {
        let provided = raw_token.to_str().unwrap_or("");
        match static_token {
            Some(expected) if ct_eq(expected.as_bytes(), provided.as_bytes()) => {
                return Ok(AdminGrant {
                    auth_mode: "static_token",
                    binding: None,
                });
            }
            _ => {
                return Err(api_error(
                    &ctx.request_id,
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHENTICATED",
                    "invalid admin token",
                ));
            }
        }
    }

    if local_operator {
        return Ok(AdminGrant {
            auth_mode: "local_operator",
            binding: None,
        });
    }

    if !rbac_configured {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
            "invalid admin token",
        ));
    }

    if caller_auth.method == crate::authn::AuthMethod::DevFallback {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
            "admin RBAC requires mTLS client certificate or Bearer token authentication",
        ));
    }

    if caller_auth.has_grant {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            "scoped grant tokens cannot access admin endpoints; authenticate with an identity token or mTLS",
        ));
    }

    // Kill-switched operators lose admin access immediately.
    if state.disabled.lock().await.contains(&ctx.principal.id) {
        let mut ev = keyden_core::audit::AuditEvent::new("admin.denied");
        ev.request_id = Some(ctx.request_id.clone());
        ev.principal_id = Some(ctx.principal.id.clone());
        ev.principal_type = Some(format!("{:?}", ctx.principal.principal_type));
        ev.decision = Some("deny".into());
        ev.extra
            .insert("permission".into(), permission.as_str().into());
        ev.extra
            .insert("auth_method".into(), caller_auth.method.as_str().into());
        ev.extra
            .insert("reason".into(), "principal_disabled".into());
        crate::audit::record_audit(state, ev).await;
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PRINCIPAL_DISABLED",
            format!("principal '{}' is disabled", ctx.principal.id),
        ));
    }

    let auth_ctx = keyden_core::rbac::AdminAuthContext {
        auth_method: caller_auth.method.as_str(),
        now_unix: unix_now(),
    };
    let decision = {
        let rbac = state.admin_rbac.read().unwrap();
        match rbac.authorize(&ctx.principal, auth_ctx, permission) {
            keyden_core::rbac::RbacDecision::Allowed { binding } => Ok(binding.to_string()),
            keyden_core::rbac::RbacDecision::ExplicitDeny { binding } => {
                Err(("explicit_deny", Some(binding.to_string())))
            }
            keyden_core::rbac::RbacDecision::NoMatch => Err(("lacks_permission", None)),
        }
    };

    match decision {
        Ok(binding) => Ok(AdminGrant {
            auth_mode: "rbac",
            binding: Some(binding),
        }),
        Err((reason, denied_by)) => {
            let mut ev = keyden_core::audit::AuditEvent::new("admin.denied");
            ev.request_id = Some(ctx.request_id.clone());
            ev.principal_id = Some(ctx.principal.id.clone());
            ev.principal_type = Some(format!("{:?}", ctx.principal.principal_type));
            ev.decision = Some("deny".into());
            ev.extra
                .insert("permission".into(), permission.as_str().into());
            ev.extra
                .insert("auth_method".into(), caller_auth.method.as_str().into());
            ev.extra.insert("reason".into(), reason.into());
            if let Some(ref b) = denied_by {
                ev.extra.insert("rbac_binding".into(), b.clone());
            }
            crate::audit::record_audit(state, ev).await;
            Err(api_error(
                &ctx.request_id,
                StatusCode::FORBIDDEN,
                "PERMISSION_DENIED",
                format!(
                    "principal '{}' lacks admin permission '{}'",
                    ctx.principal.id,
                    permission.as_str()
                ),
            ))
        }
    }
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Deserialize)]
pub struct ListQuery {
    status: Option<String>,
}

fn parse_status(request_id: &str, raw: Option<&str>) -> Result<Option<ApprovalStatus>, ApiError> {
    match raw {
        Some("pending") => Ok(Some(ApprovalStatus::Pending)),
        Some("approved") => Ok(Some(ApprovalStatus::Approved)),
        Some("denied") => Ok(Some(ApprovalStatus::Denied)),
        Some("expired") => Ok(Some(ApprovalStatus::Expired)),
        Some(other) => Err(api_error(
            request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            format!("unknown status '{other}'"),
        )),
        None => Ok(None),
    }
}

/// GET /v1/approvals?status=... — the caller's own approval requests,
/// newest first. Viewers are always the requester, so grant tokens on
/// approved requests are included (they're the caller's credentials).
pub async fn list_my_approvals(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<RequestContext>,
    Query(q): Query<ListQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let status = parse_status(&ctx.request_id, q.status.as_deref())?;
    let store = state.approvals.lock().await;
    let items: Vec<serde_json::Value> = store
        .list(status)
        .into_iter()
        .filter(|a| a.requester.id == ctx.principal.id)
        .map(|a| approval_json(a, &ctx.principal))
        .collect();
    Ok(Json(serde_json::json!({
        "object": "list",
        "data": items,
        "has_more": false,
    })))
}

/// GET /admin/v1/approvals?status=pending — the approver queue.
/// Grant tokens are stripped: admins see metadata, not credentials.
pub async fn admin_list_approvals(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<crate::authn::CallerAuth>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        keyden_core::rbac::AdminPermission::ApprovalsRead,
    )
    .await?;
    let status = parse_status(&ctx.request_id, q.status.as_deref())?;
    let store = state.approvals.lock().await;
    let items: Vec<serde_json::Value> = store
        .list(status)
        .iter()
        .map(|a| {
            let mut v = approval_json(a, &ctx.principal);
            v.as_object_mut().map(|o| o.remove("grant_token"));
            v
        })
        .collect();
    Ok(Json(serde_json::json!({
        "object": "list",
        "data": items,
        "has_more": false,
    })))
}

#[derive(Deserialize)]
pub struct DecisionBody {
    /// "approved" | "denied"
    decision: String,
    note: Option<String>,
}

/// POST /admin/v1/approvals/{id}/decision — cast an approver vote.
/// The approver is the authenticated principal, authorized against
/// the request's approver list; quorum mints the grant JWT.
pub async fn admin_decision(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<crate::authn::CallerAuth>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<DecisionBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        keyden_core::rbac::AdminPermission::ApprovalsDecide,
    )
    .await?;
    let approve = match body.decision.as_str() {
        "approved" => true,
        "denied" => false,
        other => {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::BAD_REQUEST,
                "VALIDATION",
                format!("decision must be 'approved' or 'denied', got '{other}'"),
            ))
        }
    };
    decide_approval(&state, &ctx, id, approve, &body.decision, body.note).await
}

/// Shared approval-decision core used by the admin endpoint and the
/// Slack interactions endpoint. `ctx.principal` is recorded as the
/// approver; quorum handling (grant mint vs bound single-use) is
/// identical for both channels.
pub(crate) async fn decide_approval(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    id: String,
    approve: bool,
    decision: &str,
    note: Option<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut store = state.approvals.lock().await;
    store
        .expire_if_needed(&id)
        .map_err(store_err(&ctx.request_id))?;

    // Clone what we need, then mutate + persist.
    let (requester, secret_ref, deliveries, grant_ttl, is_bound, request_hash, created_at) = {
        let a = store.get(&id).ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "approval not found",
            )
        })?;
        (
            a.requester.clone(),
            a.secret_ref.clone(),
            a.delivery_modes.clone(),
            a.grant_ttl_secs,
            a.is_bound(),
            a.request_hash.clone(),
            a.created_at,
        )
    };

    let quorum_reached = {
        let a = store.get_mut(&id).unwrap();
        a.record_decision(&ctx.principal, approve, note.clone(), unix_now())
            .map_err(|e| match e {
                ApprovalError::NotFound(m) => {
                    api_error(&ctx.request_id, StatusCode::NOT_FOUND, "NOT_FOUND", m)
                }
                ApprovalError::NotPending(s) => api_error(
                    &ctx.request_id,
                    StatusCode::CONFLICT,
                    "APPROVAL_NOT_PENDING",
                    format!("approval is {s}"),
                ),
                ApprovalError::NotApprover(p) => api_error(
                    &ctx.request_id,
                    StatusCode::FORBIDDEN,
                    "PERMISSION_DENIED",
                    format!("principal '{p}' is not an authorized approver"),
                ),
                ApprovalError::SelfApproval => api_error(
                    &ctx.request_id,
                    StatusCode::FORBIDDEN,
                    "SELF_APPROVAL_DENIED",
                    "requesters cannot approve their own requests",
                ),
                ApprovalError::DuplicateDecision(p) => api_error(
                    &ctx.request_id,
                    StatusCode::CONFLICT,
                    "DUPLICATE_DECISION",
                    format!("'{p}' already decided"),
                ),
                other => api_error(
                    &ctx.request_id,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INTERNAL",
                    other.to_string(),
                ),
            })?
    };

    let mut event = keyden_core::audit::AuditEvent::new("approval.decided");
    event.request_id = Some(ctx.request_id.clone());
    event.principal_id = Some(ctx.principal.id.clone());
    event.extra.insert("approval_id".into(), id.clone());
    event.extra.insert("decision".into(), decision.to_string());
    crate::audit::record_audit(state, event).await;

    if !approve {
        let latency_ms = unix_now().saturating_sub(created_at).saturating_mul(1000);
        state
            .metrics
            .observe_approval_decision("denied", latency_ms);
    } else if quorum_reached {
        let latency_ms = unix_now().saturating_sub(created_at).saturating_mul(1000);
        state
            .metrics
            .observe_approval_decision("approved", latency_ms);
    }

    // Quorum reached → for secret-scoped approvals, mint a scoped
    // grant JWT. For `exact_request` bound approvals, NEVER mint a
    // reusable grant JWT — the waiting `/p/{service}/*` request (or a
    // single-use `X-Keyden-Approval-Id` replay) consumes it directly.
    if quorum_reached && !is_bound {
        let grant = state
            .tokens
            .issue_grant(&requester, &secret_ref, &deliveries, grant_ttl)
            .map_err(|e| {
                api_error(
                    &ctx.request_id,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INTERNAL",
                    format!("grant issuance failed: {e}"),
                )
            })?;
        {
            let a = store.get_mut(&id).unwrap();
            a.grant_token = Some(grant);
        }
        store.save().map_err(store_err(&ctx.request_id))?;

        let mut ev = keyden_core::audit::AuditEvent::new("approval.grant_issued");
        ev.request_id = Some(ctx.request_id.clone());
        ev.principal_id = Some(requester.id.clone());
        ev.extra.insert("approval_id".into(), id.clone());
        ev.extra.insert("secret_ref".into(), secret_ref.clone());
        ev.extra.insert("ttl_secs".into(), grant_ttl.to_string());
        crate::audit::record_audit(state, ev).await;
        tracing::info!(approval = %id, "approval grant issued");
    } else if quorum_reached && is_bound {
        store.save().map_err(store_err(&ctx.request_id))?;

        let mut ev = keyden_core::audit::AuditEvent::new("approval.bound_granted");
        ev.request_id = Some(ctx.request_id.clone());
        ev.principal_id = Some(requester.id.clone());
        ev.extra.insert("approval_id".into(), id.clone());
        ev.extra.insert("secret_ref".into(), secret_ref.clone());
        if let Some(h) = &request_hash {
            ev.extra.insert("request_hash".into(), h.clone());
        }
        ev.extra.insert("ttl_secs".into(), grant_ttl.to_string());
        crate::audit::record_audit(state, ev).await;
        tracing::info!(approval = %id, "bound single-use approval granted");
    } else {
        store.save().map_err(store_err(&ctx.request_id))?;
    }

    let (requester_view, out) = {
        let approval = store.get(&id).unwrap();
        // Requester-view JSON carries grant_token once minted (API.md §4:
        // the decided event includes it so the requester learns without
        // polling — the webhook endpoint is admin-registered/trusted).
        // Webhook payload. Bodies stay on this machine, so a decision that
        // leaves the approval pending must not carry one.
        let mut requester_view = approval_json(approval, &approval.requester);
        if let Some(bound) = requester_view["bound_request"].as_object_mut() {
            bound.remove("body");
        }
        let mut out = approval_json(approval, &ctx.principal);
        // Admin sees the token too — they minted the decision.
        out["grant_token"] = serde_json::json!(approval.grant_token);
        (requester_view, out)
    };
    // Release the store lock BEFORE notifying live-waiters and emitting
    // webhooks so any waiting `/p/{service}/*` request resumes immediately.
    drop(store);
    state.approval_notify.notify_waiters();

    crate::webhooks::emit(state, "approval.decided", requester_view).await;

    Ok(Json(out))
}

fn store_err(request_id: &str) -> impl Fn(ApprovalError) -> ApiError + '_ {
    move |e| {
        api_error(
            request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            format!("approval store error: {e}"),
        )
    }
}

async fn audit_decision_denied(
    state: &AppState,
    ctx: &RequestContext,
    event_type: &str,
    secret_ref: &SecretRef,
) {
    let mut event = keyden_core::audit::AuditEvent::new(event_type);
    event.request_id = Some(ctx.request_id.clone());
    event.principal_id = Some(ctx.principal.id.clone());
    event
        .extra
        .insert("secret_ref".into(), secret_ref.as_full_with_version());
    crate::audit::record_audit(state, event).await;
}
