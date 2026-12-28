//! Live approvals bound to one exact request.

use crate::error::{api_error, internal, ApiError};
use crate::services::call::{Action, Approved, Call};
use crate::services::gateway::ApprovalRuleMeta;
use crate::services::receipts::record_refusal;
use crate::services::registry::{APPROVAL_ID_HEADER, DEFAULT_WAIT_SECS, MAX_WAIT_SECS, WAIT_POLL};
use axum::http::{HeaderMap, StatusCode};
use keyden_core::describe::{describe, Request};
use keyden_core::{
    approvals::{unix_now, Approval, ApprovalStatus, ApprovalStore, BodyPreview, BoundRequest},
    audit::AuditEvent,
    policy::{self},
};
use serde_json::json;
use std::time::{Duration, Instant};

pub(crate) fn approval_receipt_entry(a: &Approval) -> serde_json::Value {
    let approver_ids: Vec<&str> = a
        .decisions
        .iter()
        .filter(|d| d.decision == "approved")
        .map(|d| d.approver_id.as_str())
        .collect();
    json!({
        "approval_id": a.id,
        "approver_ids": approver_ids,
        "decisions": a.decisions.iter().map(|d| json!({
            "approver_id": d.approver_id,
            "decision": d.decision,
            "at": crate::clock::rfc3339(d.at),
            "break_glass": d.break_glass,
        })).collect::<Vec<_>>(),
    })
}

/// Use up an approved request. This happens once, and only for the caller,
/// secret, and request it was approved for.
fn consume(
    store: &mut ApprovalStore,
    call: Call<'_>,
    request_hash: &str,
    approval_id: &str,
) -> Result<Approved, ApiError> {
    let id = &call.ctx.request_id;
    let invalid = |reason: String| api_error(id, StatusCode::FORBIDDEN, "APPROVAL_INVALID", reason);
    let approval = store
        .get_mut(approval_id)
        .ok_or_else(|| invalid("approval not found".into()))?;
    approval
        .try_consume_bound(
            &call.ctx.principal.id,
            &call.service.secret_ref.as_full(),
            request_hash,
            unix_now(),
        )
        .map_err(|reason| invalid(reason.to_string()))?;
    let receipt_entry = approval_receipt_entry(approval);
    store
        .save()
        .map_err(|e| internal(id, format!("failed to persist approval consumption: {e}")))?;
    Ok(Approved {
        approval_id: approval_id.to_string(),
        receipt_entry,
    })
}

/// The caller sends the request again with `X-Keyden-Approval-Id`.
pub(crate) async fn consume_bound_approval(
    call: Call<'_>,
    request_hash: &str,
    approval_id: &str,
) -> Result<Approved, ApiError> {
    let mut store = call.state.approvals.lock().await;
    expire(&mut store, call, approval_id)?;
    consume(&mut store, call, request_hash, approval_id)
}

fn expire(store: &mut ApprovalStore, call: Call<'_>, approval_id: &str) -> Result<(), ApiError> {
    store
        .expire_if_needed(approval_id)
        .map(|_| ())
        .map_err(|e| internal(&call.ctx.request_id, format!("approval store error: {e}")))
}

/// Live pause-and-approve path: create a single-use bound approval,
/// notify approvers via webhook, and hold the request open until either
/// quorum is reached, an approver denies, the principal/secret is
/// revoked, or the wait deadline elapses.
pub(crate) async fn request_approval(
    call: Call<'_>,
    action: &Action,
    meta: ApprovalRuleMeta,
    decision: &policy::Decision,
) -> Result<Approved, ApiError> {
    let Call {
        state,
        ctx,
        service_name,
        service,
        headers,
        ..
    } = call;
    let request_hash = action.request_hash.as_str();
    if meta.approvers.is_empty() {
        return Err(internal(
            &ctx.request_id,
            "matched approval rule has no approvers (lint should have caught this)",
        ));
    }

    let bound = BoundRequest {
        method: action.method.clone(),
        host: service.host.clone(),
        path: match call.query {
            Some(q) if !q.is_empty() => format!("{}?{q}", action.path),
            _ => action.path.clone(),
        },
        body_sha256: action.facts.body_sha256.clone(),
        headers: action.headers.clone(),
        body: BodyPreview::new(
            call.body,
            headers
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
        ),
        summary: describe(Request {
            method: &action.method,
            host: &service.host,
            path: &action.path,
            query: call.query,
            headers: &action.headers,
            payload: &action.payload,
        }),
    };
    let justification = format!("{} /p/{service_name}{}", action.method, action.path);

    // Sending the same request again is how an agent asks what became of it.
    // If someone has approved it since, it goes ahead. If it is still
    // waiting, keep waiting for the same decision.
    let secret_ref = service.secret_ref.as_full();
    let pending = {
        let mut store = state.approvals.lock().await;
        let ready = store
            .list(Some(ApprovalStatus::Approved))
            .into_iter()
            .find(|a| {
                a.check_bound(&ctx.principal.id, &secret_ref, request_hash, unix_now())
                    .is_ok()
            })
            .map(|a| a.id.clone());
        if let Some(id) = ready {
            return consume(&mut store, call, request_hash, &id);
        }
        store
            .list(Some(ApprovalStatus::Pending))
            .into_iter()
            .find(|a| {
                a.requester.id == ctx.principal.id
                    && a.secret_ref == secret_ref
                    && a.request_hash.as_deref() == Some(request_hash)
            })
            .map(|a| a.id.clone())
    };
    if let Some(id) = pending {
        return wait_for_decision(call, action, &id, decision).await;
    }
    // Only a new request counts: retrying one costs approvers nothing.
    crate::approvals_api::check_approval_limit(state, ctx).await?;

    let approval = Approval::new(
        ctx.principal.clone(),
        service.secret_ref.as_full(),
        justification.clone(),
        Vec::new(),
        meta.approvers,
        meta.min_approvals,
        meta.ttl_secs,
    )
    .bound_to(request_hash.to_string(), bound.clone());
    // Webhooks and chat leave this machine, so they get the hash only.
    let mut identified = bound;
    identified.drop_content();
    let approval_id = approval.id.clone();
    let expires_at = approval.expires_at;

    state.approvals.lock().await.insert(approval).map_err(|e| {
        internal(
            &ctx.request_id,
            format!("cannot persist bound approval: {e}"),
        )
    })?;
    state.metrics.inc("keyden_approvals_requested_total", &[]);

    let mut ev = AuditEvent::by(ctx, "approval.requested");
    ev.secret_ref = Some(service.secret_ref.as_full());
    ev.approval_id = Some(approval_id.clone());
    ev.set("approval_binding", "exact_request");
    ev.set("request_hash", request_hash.to_string());
    ev.set("service", service_name)
        .set("method", &action.method)
        .set("path", &action.path);
    crate::audit::record_audit(state, ev).await;

    crate::notify::emit(
        state,
        "approval.requested",
        json!({
            "approval_id": approval_id,
            "approval_binding": "exact_request",
            "secret_ref": service.secret_ref.as_full(),
            "service": service_name,
            "request_hash": request_hash,
            "bound_request": identified,
            "justification": justification,
            "requester": {
                "id": ctx.principal.id,
                "type": format!("{:?}", ctx.principal.principal_type),
            },
            "expires_at": crate::clock::rfc3339(expires_at),
        }),
    )
    .await;

    wait_for_decision(call, action, &approval_id, decision).await
}

enum Progress {
    Approved(Approved),
    Denied,
    Expired,
    Pending,
}

async fn progress(
    call: Call<'_>,
    request_hash: &str,
    approval_id: &str,
) -> Result<Progress, ApiError> {
    let mut store = call.state.approvals.lock().await;
    expire(&mut store, call, approval_id)?;
    let status = store
        .get(approval_id)
        .map(|a| a.effective_status(unix_now()));
    Ok(match status {
        Some(ApprovalStatus::Approved) => {
            Progress::Approved(consume(&mut store, call, request_hash, approval_id)?)
        }
        Some(ApprovalStatus::Pending) => Progress::Pending,
        Some(ApprovalStatus::Expired) => Progress::Expired,
        Some(ApprovalStatus::Denied) | None => Progress::Denied,
    })
}

/// Hold the call until someone decides, the approval expires, the caller is
/// disabled, or the wait is over.
async fn wait_for_decision(
    call: Call<'_>,
    action: &Action,
    approval_id: &str,
    decision: &policy::Decision,
) -> Result<Approved, ApiError> {
    let state = call.state;
    let request_hash = action.request_hash.as_str();
    let wait_secs = parse_prefer_wait(call.headers)
        .or(call.service.approval_wait_secs)
        .unwrap_or(DEFAULT_WAIT_SECS)
        .min(MAX_WAIT_SECS);
    // Only so many calls can be held at once. The rest return right away.
    let slot = state.approval_wait_sem.clone().try_acquire_owned();
    if wait_secs > 0 && slot.is_ok() {
        let deadline = Instant::now() + Duration::from_secs(wait_secs);
        loop {
            // Listen before looking, so a decision in between is not missed.
            let notified = state.approval_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            crate::access::ensure_principal_active(state, call.ctx, Some(&call.service.secret_ref))
                .await?;
            let refused = match progress(call, request_hash, approval_id).await? {
                Progress::Approved(approved) => return Ok(approved),
                Progress::Denied => Some(("APPROVAL_DENIED", "was denied")),
                Progress::Expired => {
                    state.metrics.inc("keyden_approvals_expired_total", &[]);
                    Some(("APPROVAL_EXPIRED", "expired"))
                }
                Progress::Pending => None,
            };
            if let Some((code, what)) = refused {
                record_refusal(call, action, decision).await;
                let message = format!("approval '{approval_id}' {what}");
                return Err(
                    api_error(&call.ctx.request_id, StatusCode::FORBIDDEN, code, message)
                        .with_details(json!({
                            "approval_id": approval_id,
                            "request_hash": request_hash,
                        })),
                );
            }

            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            tokio::select! {
                _ = notified => {}
                _ = tokio::time::sleep(left.min(WAIT_POLL)) => {}
            }
        }
    }

    record_refusal(call, action, decision).await;
    Err(api_error(
        &call.ctx.request_id,
        StatusCode::FORBIDDEN,
        "APPROVAL_REQUIRED",
        format!(
            "approval '{approval_id}' is waiting for a person. Once it is approved, send exactly the same request again"
        ),
    )
    .with_details(json!({
        "approval_id": approval_id,
        "approval_binding": "exact_request",
        "request_hash": request_hash,
        "retry_header": APPROVAL_ID_HEADER,
        "poll_url": format!("/v1/approvals/{approval_id}"),
    })))
}

/// Parse RFC 7240 `Prefer: wait=N` (supports multiple tokens/headers).
pub(crate) fn parse_prefer_wait(headers: &HeaderMap) -> Option<u64> {
    for val in headers.get_all("prefer") {
        let Ok(s) = val.to_str() else { continue };
        for token in s.split(',') {
            let main = token.split(';').next().unwrap_or("").trim();
            if let Some((k, v)) = main.split_once('=') {
                if k.trim().eq_ignore_ascii_case("wait") {
                    if let Ok(secs) = v.trim().trim_matches('"').parse::<u64>() {
                        return Some(secs);
                    }
                }
            }
        }
    }
    None
}
