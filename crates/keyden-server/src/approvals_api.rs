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

use crate::{api_error, ApiError, AppState};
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

fn rfc3339(unix_secs: u64) -> String {
    time::OffsetDateTime::from_unix_timestamp(unix_secs as i64)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

fn approval_json(a: &Approval, viewer: &Principal) -> serde_json::Value {
    let is_requester = viewer.id == a.requester.id;
    let mut v = serde_json::json!({
        "object": "approval",
        "id": a.id,
        "secret_ref": a.secret_ref,
        "status": a.effective_status(unix_now()).as_str(),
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
    crate::require_idempotency_key(&headers, &ctx.request_id)?;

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
    let eval = EvalContext {
        source_ip: ctx.source_ip,
        timestamp: ctx.timestamp,
    };
    // Approver metadata unions across modes: any listed approver may
    // vote, quorum is the strictest rule's, TTL cap is the tightest.
    // The RwLock guard must not live across `.await` — the whole scan
    // runs inside one scope; a deny is recorded and handled after.
    let mut denied: Option<policy::Decision> = None;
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

    let expires_at = unix_now() + keyden_core::approvals::PENDING_TTL.as_secs();
    let mut event = keyden_core::audit::AuditEvent::new("approval.requested");
    event.request_id = Some(ctx.request_id.clone());
    event.principal_id = Some(ctx.principal.id.clone());
    event.extra.insert("approval_id".into(), id.clone());
    event
        .extra
        .insert("secret_ref".into(), secret_ref.as_full_with_version());
    let _ = state.audit.lock().await.append(event);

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
    crate::require_idempotency_key(&headers, &ctx.request_id)?;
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

/// `X-Admin-Token` must equal `KEYDEN_ADMIN_TOKEN`. Constant-time
/// compare; unset env disables the admin plane entirely (fail closed).
pub(crate) fn require_admin(
    state: &AppState,
    headers: &HeaderMap,
    request_id: &str,
) -> Result<(), ApiError> {
    let expected = state.config.admin_token.as_deref().ok_or_else(|| {
        api_error(
            request_id,
            StatusCode::FORBIDDEN,
            "ADMIN_DISABLED",
            "admin plane not configured (set KEYDEN_ADMIN_TOKEN)",
        )
    })?;
    let provided = headers
        .get("x-admin-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct_eq(expected.as_bytes(), provided.as_bytes()) {
        return Err(api_error(
            request_id,
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
            "invalid admin token",
        ));
    }
    Ok(())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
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
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&state, &headers, &ctx.request_id)?;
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
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<DecisionBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&state, &headers, &ctx.request_id)?;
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

    let mut store = state.approvals.lock().await;
    store
        .expire_if_needed(&id)
        .map_err(store_err(&ctx.request_id))?;

    // Clone what we need, then mutate + persist.
    let (requester, secret_ref, deliveries, grant_ttl) = {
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
        )
    };

    let quorum_reached = {
        let a = store.get_mut(&id).unwrap();
        a.record_decision(&ctx.principal, approve, body.note.clone(), unix_now())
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
    event.extra.insert("decision".into(), body.decision.clone());
    let _ = state.audit.lock().await.append(event);

    // Quorum reached → mint the scoped grant JWT.
    if quorum_reached {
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
        let _ = state.audit.lock().await.append(ev);
        tracing::info!(approval = %id, "approval grant issued");
    } else {
        store.save().map_err(store_err(&ctx.request_id))?;
    }

    let approval = store.get(&id).unwrap();
    // Requester-view JSON carries grant_token once minted (API.md §4:
    // the decided event includes it so the requester learns without
    // polling — the webhook endpoint is admin-registered/trusted).
    let requester_view = approval_json(approval, &approval.requester);
    crate::webhooks::emit(&state, "approval.decided", requester_view).await;

    let mut out = approval_json(approval, &ctx.principal);
    // Admin sees the token too — they minted the decision.
    out["grant_token"] = serde_json::json!(approval.grant_token);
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
    let _ = state.audit.lock().await.append(event);
}
