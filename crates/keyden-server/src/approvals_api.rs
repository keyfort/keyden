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

use crate::authz::{perm, Admin};
use crate::clock::rfc3339;
use crate::error::{api_error, forbidden, internal, invalid, not_found, rate_limited, ApiError};
use crate::state::AppState;
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use keyden_core::audit::AuditEvent;
use keyden_core::session::is_or_belongs_to;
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

/// Enforce the per-principal daily approval creation limit.
pub(crate) async fn check_approval_limit(
    state: &AppState,
    ctx: &RequestContext,
) -> Result<(), ApiError> {
    let key = format!("apr:{}", ctx.principal.id);
    let day = std::time::Duration::from_secs(86_400);
    let counted = state
        .quotas
        .lock()
        .await
        .hit(&key, APPROVALS_PER_DAY, day)
        .map_err(|e| internal(&ctx.request_id, format!("cannot record a quota: {e}")))?;
    match counted {
        Ok(()) => Ok(()),
        Err(retry_after) => {
            let mut event = AuditEvent::by(ctx, "rate_limit.exceeded");
            event.set("scope", "approvals_per_day");
            crate::audit::record_audit(state, event).await;
            Err(rate_limited(
                &ctx.request_id,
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
                .map(|bound| (bound.remove("body"), bound.remove("headers")));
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

/// What policy asks for before this access can be granted.
struct Terms {
    /// Delivery modes that need a grant. Modes already allowed do not.
    deliveries: Vec<Delivery>,
    /// Anyone named by any matching rule may vote.
    approvers: Vec<String>,
    /// The strictest rule's quorum.
    min_approvals: u32,
    /// The shortest limit of any matching rule.
    ttl_cap: Option<u64>,
    exact_request: bool,
}

/// Work out the terms, or return the decision that denies the access.
fn terms(
    policies: &[policy::PolicyFile],
    ctx: &RequestContext,
    secret_ref: &SecretRef,
    modes: &[Delivery],
) -> Result<Terms, policy::Decision> {
    let eval = EvalContext::at(ctx.timestamp, ctx.source_ip);
    let mut terms = Terms {
        deliveries: Vec::new(),
        approvers: Vec::new(),
        min_approvals: 1,
        ttl_cap: None,
        exact_request: false,
    };
    for &mode in modes {
        let (who, read) = (&ctx.principal, Operation::Read);
        let decision = policy::evaluate(policies, who, secret_ref, read, Some(mode), &eval);
        match decision.kind {
            policy::DecisionKind::Allow => continue,
            policy::DecisionKind::Deny => return Err(decision),
            policy::DecisionKind::RequireApproval => terms.deliveries.push(mode),
        }
        let needs_approval = policy::Effect::RequireApproval;
        let Some(rule) = policy::matching_rule(
            policies,
            who,
            secret_ref,
            read,
            Some(mode),
            &eval,
            needs_approval,
        ) else {
            continue;
        };
        let access = &rule.access;
        terms.exact_request |= access.is_exact_request_binding();
        for approver in &access.approvers {
            if !terms.approvers.contains(approver) {
                terms.approvers.push(approver.clone());
            }
        }
        terms.min_approvals = terms.min_approvals.max(access.min_approvals.unwrap_or(1));
        let cap = access.ttl.as_deref().and_then(policy::parse_duration_secs);
        terms.ttl_cap = [terms.ttl_cap, cap].into_iter().flatten().min();
    }
    Ok(terms)
}

fn parse_deliveries(
    ctx: &RequestContext,
    modes: Option<&[String]>,
) -> Result<Vec<Delivery>, ApiError> {
    match modes {
        None | Some([]) => Ok(vec![Delivery::Inject, Delivery::Proxy]),
        Some(modes) => modes
            .iter()
            .map(|m| {
                Delivery::parse(m)
                    .ok_or_else(|| invalid(&ctx.request_id, format!("unknown delivery mode '{m}'")))
            })
            .collect(),
    }
}

pub async fn request_approval(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<RequestContext>,
    headers: HeaderMap,
    Json(body): Json<ApprovalRequest>,
) -> Result<Response, ApiError> {
    crate::limits::require_idempotency_key(&headers, &ctx.request_id)?;
    let secret_ref =
        SecretRef::parse(&body.secret_ref).map_err(|e| invalid(&ctx.request_id, e.to_string()))?;
    let modes = parse_deliveries(&ctx, body.delivery_modes.as_deref())?;
    let justification = body.justification.trim();
    if justification.is_empty() {
        return Err(invalid(&ctx.request_id, "justification is required"));
    }

    // The policy lock must not be held across an await.
    let found = terms(&state.policies.read().unwrap(), &ctx, &secret_ref, &modes);
    let terms = match found {
        Ok(terms) => terms,
        Err(decision) => {
            audit_decision_denied(&state, &ctx, "approval.request.denied", &secret_ref).await;
            return Err(forbidden(
                &ctx.request_id,
                format!(
                    "{} — cannot request approval for a denied access",
                    decision.reason
                ),
            ));
        }
    };
    if terms.exact_request {
        return Err(invalid(
            &ctx.request_id,
            "policy requires approval_binding: exact_request — invoke the action through /p/{service}/*",
        ));
    }
    if terms.deliveries.is_empty() {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::CONFLICT,
            "NO_APPROVAL_NEEDED",
            "policy already allows this access for all requested delivery modes",
        ));
    }
    if terms.approvers.is_empty() {
        return Err(internal(
            &ctx.request_id,
            "matched approval rule has no approvers (lint should have caught this)",
        ));
    }
    check_approval_limit(&state, &ctx).await?;

    let ttl = body
        .ttl_seconds
        .unwrap_or(MAX_GRANT_TTL_SECS)
        .min(terms.ttl_cap.unwrap_or(MAX_GRANT_TTL_SECS))
        .min(MAX_GRANT_TTL_SECS);
    let deliveries: Vec<String> = terms
        .deliveries
        .iter()
        .map(|d| d.as_str().to_string())
        .collect();
    let approval = Approval::new(
        ctx.principal.clone(),
        secret_ref.as_full(),
        justification.to_string(),
        deliveries.clone(),
        terms.approvers,
        terms.min_approvals,
        ttl,
    );
    let (id, expires_at) = (approval.id.clone(), rfc3339(approval.expires_at));
    state
        .approvals
        .lock()
        .await
        .insert(approval)
        .map_err(|e| internal(&ctx.request_id, format!("cannot persist approval: {e}")))?;
    state.metrics.inc("keyden_approvals_requested_total", &[]);

    let mut event = AuditEvent::by(&ctx, "approval.requested");
    event
        .set("approval_id", &id)
        .set("secret_ref", secret_ref.as_full_with_version());
    crate::audit::record_audit(&state, event).await;
    crate::notify::emit(
        &state,
        "approval.requested",
        serde_json::json!({
            "approval_id": id,
            "secret_ref": secret_ref.as_full(),
            "justification": justification,
            "requester": {
                "id": ctx.principal.id,
                "type": format!("{:?}", ctx.principal.principal_type),
            },
            "delivery_modes": deliveries,
            "expires_at": expires_at,
        }),
    )
    .await;

    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "object": "approval",
            "id": id,
            "status": "pending",
            "expires_at": expires_at,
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
    let approval = store
        .get(&id)
        .ok_or_else(|| not_found(&ctx.request_id, "approval not found"))?;
    // Requester or a listed approver may view; everyone else gets 404
    // (don't leak existence).
    let allowed = is_or_belongs_to(&approval.requester.id, &ctx.principal.id)
        || approval
            .approvers
            .iter()
            .any(|p| keyden_core::approvals::approver_matches(p, &ctx.principal));
    if !allowed {
        return Err(not_found(&ctx.request_id, "approval not found"));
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
    let approval = store
        .get(&id)
        .ok_or_else(|| not_found(&ctx.request_id, "approval not found"))?;
    if approval.requester.id != ctx.principal.id {
        return Err(not_found(&ctx.request_id, "approval not found"));
    }
    if approval.is_bound() {
        return Err(invalid(&ctx.request_id,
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
        Some(other) => Err(invalid(request_id, format!("unknown status '{other}'"))),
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
        .filter(|a| is_or_belongs_to(&a.requester.id, &ctx.principal.id))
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
    Admin { state, ctx, .. }: Admin<perm::ApprovalsRead>,
    Query(q): Query<ListQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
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
    Admin { state, ctx, .. }: Admin<perm::ApprovalsDecide>,
    Path(id): Path<String>,
    Json(body): Json<DecisionBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let approve = match body.decision.as_str() {
        "approved" => true,
        "denied" => false,
        other => {
            return Err(invalid(
                &ctx.request_id,
                format!("decision must be 'approved' or 'denied', got '{other}'"),
            ))
        }
    };
    decide_approval(&state, &ctx, id, approve, &body.decision, body.note).await
}

fn vote_error(request_id: &str, e: ApprovalError) -> ApiError {
    let conflict = |code, message| api_error(request_id, StatusCode::CONFLICT, code, message);
    match e {
        ApprovalError::NotFound(m) => not_found(request_id, m),
        ApprovalError::NotPending(s) => {
            conflict("APPROVAL_NOT_PENDING", format!("approval is {s}"))
        }
        ApprovalError::DuplicateDecision(who) => {
            conflict("DUPLICATE_DECISION", format!("'{who}' already decided"))
        }
        ApprovalError::NotApprover(who) => forbidden(
            request_id,
            format!("principal '{who}' is not an authorized approver"),
        ),
        ApprovalError::SelfApproval => api_error(
            request_id,
            StatusCode::FORBIDDEN,
            "SELF_APPROVAL_DENIED",
            "requesters cannot approve their own requests",
        ),
        other => internal(request_id, other.to_string()),
    }
}

/// Record a vote by `ctx.principal`, from the admin API or from Slack.
pub(crate) async fn decide_approval(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    id: String,
    approve: bool,
    decision: &str,
    note: Option<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let failed = store_err(&ctx.request_id);
    let mut store = state.approvals.lock().await;
    store.expire_if_needed(&id).map_err(&failed)?;
    let approval = store
        .get_mut(&id)
        .ok_or_else(|| not_found(&ctx.request_id, "approval not found"))?;
    let quorum = approval
        .record_decision(&ctx.principal, approve, note, unix_now())
        .map_err(|e| vote_error(&ctx.request_id, e))?;

    let mut event = AuditEvent::by(ctx, "approval.decided");
    event.set("approval_id", &id).set("decision", decision);
    crate::audit::record_audit(state, event).await;
    if !approve || quorum {
        let waited = unix_now().saturating_sub(approval.created_at);
        let outcome = if approve { "approved" } else { "denied" };
        state
            .metrics
            .observe_approval_decision(outcome, waited.saturating_mul(1000));
    }

    let mut granted = None;
    if quorum {
        // An approval of one exact request never becomes a token. The call
        // that is waiting uses it directly.
        let name = if approval.is_bound() {
            "approval.bound_granted"
        } else {
            let token = state
                .tokens
                .issue_grant(
                    &approval.requester,
                    &approval.secret_ref,
                    &approval.delivery_modes,
                    approval.grant_ttl_secs,
                )
                .map_err(|e| internal(&ctx.request_id, format!("grant issuance failed: {e}")))?;
            approval.grant_token = Some(token);
            "approval.grant_issued"
        };
        let mut event = AuditEvent::new(name);
        event.request_id = Some(ctx.request_id.clone());
        event.principal_id = Some(approval.requester.id.clone());
        event
            .set("approval_id", &id)
            .set("secret_ref", &approval.secret_ref)
            .set("ttl_secs", approval.grant_ttl_secs.to_string());
        if let Some(hash) = &approval.request_hash {
            event.set("request_hash", hash);
        }
        granted = Some(event);
    }
    store.save().map_err(&failed)?;
    if let Some(event) = granted {
        crate::audit::record_audit(state, event).await;
    }

    let approval = store
        .get(&id)
        .ok_or_else(|| not_found(&ctx.request_id, "approval not found"))?;
    // The webhook tells the requester, token included. The request itself
    // stays on this machine.
    let mut for_requester = approval_json(approval, &approval.requester);
    if let Some(bound) = for_requester["bound_request"].as_object_mut() {
        for content in ["body", "headers", "summary"] {
            bound.remove(content);
        }
    }
    let mut for_approver = approval_json(approval, &ctx.principal);
    for_approver["grant_token"] = serde_json::json!(approval.grant_token);
    // The waiting call needs this lock to continue.
    drop(store);
    state.approval_notify.notify_waiters();
    crate::notify::emit(state, "approval.decided", for_requester).await;
    Ok(Json(for_approver))
}

fn store_err(request_id: &str) -> impl Fn(ApprovalError) -> ApiError + '_ {
    move |e| internal(request_id, format!("approval store error: {e}"))
}

async fn audit_decision_denied(
    state: &AppState,
    ctx: &RequestContext,
    event_type: &str,
    secret_ref: &SecretRef,
) {
    let mut event = AuditEvent::by(ctx, event_type);
    event.set("secret_ref", secret_ref.as_full_with_version());
    crate::audit::record_audit(state, event).await;
}
