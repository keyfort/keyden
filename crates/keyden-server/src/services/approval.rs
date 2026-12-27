//! Live approvals bound to one exact request.

use crate::audit::audit_decision;
use crate::error::{api_error, ApiError};
use crate::services::gateway::{ApprovalRuleMeta, BoundApprovalRecord};
use crate::services::registry::{
    Service, APPROVAL_ID_HEADER, DEFAULT_WAIT_SECS, MAX_WAIT_SECS, WAIT_POLL,
};
use crate::state::AppState;
use axum::http::{HeaderMap, StatusCode};
use keyden_core::{
    approvals::{unix_now, Approval, ApprovalStatus, BodyPreview, BoundRequest},
    audit::AuditEvent,
    policy::{self},
};
use keyden_types::{RequestContext, SecretRef};
use serde_json::json;
use std::sync::Arc;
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
            "at": crate::approvals_api::rfc3339(d.at),
            "break_glass": d.break_glass,
        })).collect::<Vec<_>>(),
    })
}

/// Replay path: atomically validate and burn a single-use bound approval
/// supplied via `X-Keyden-Approval-Id`.
pub(crate) async fn consume_bound_approval(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    secret_ref: &SecretRef,
    request_hash: &str,
    approval_id: &str,
) -> Result<BoundApprovalRecord, ApiError> {
    let mut store = state.approvals.lock().await;
    store.expire_if_needed(approval_id).map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            format!("approval store error: {e}"),
        )
    })?;
    let approval = store.get_mut(approval_id).ok_or_else(|| {
        api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "APPROVAL_INVALID",
            "approval not found",
        )
    })?;
    approval
        .try_consume_bound(
            &ctx.principal.id,
            &secret_ref.as_full(),
            request_hash,
            unix_now(),
        )
        .map_err(|reason| {
            api_error(
                &ctx.request_id,
                StatusCode::FORBIDDEN,
                "APPROVAL_INVALID",
                reason,
            )
        })?;
    let receipt_entry = approval_receipt_entry(approval);
    store.save().map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            format!("failed to persist approval consumption: {e}"),
        )
    })?;
    Ok(BoundApprovalRecord {
        approval_id: approval_id.to_string(),
        receipt_entry,
    })
}

/// Live pause-and-approve path: create a single-use bound approval,
/// notify approvers via webhook, and hold the request open until either
/// quorum is reached, an approver denies, the principal/secret is
/// revoked, or the wait deadline elapses.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn open_and_wait_bound_approval(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    service_name: &str,
    service: &Service,
    method: &str,
    full_path: &str,
    request_hash: &str,
    body_sha256: &str,
    raw_query: Option<&str>,
    body: &[u8],
    headers: &HeaderMap,
    meta: ApprovalRuleMeta,
    decision: &policy::Decision,
) -> Result<BoundApprovalRecord, ApiError> {
    if meta.approvers.is_empty() {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            "matched approval rule has no approvers (lint should have caught this)",
        ));
    }

    crate::approvals_api::check_approval_limit(state, ctx).await?;

    let bound = BoundRequest {
        method: method.to_string(),
        host: service.host.clone(),
        path: match raw_query {
            Some(q) if !q.is_empty() => format!("{full_path}?{q}"),
            _ => full_path.to_string(),
        },
        body_sha256: body_sha256.to_string(),
        body: BodyPreview::new(
            body,
            headers
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
        ),
    };
    let justification = format!("{method} /p/{service_name}{full_path}");

    // Dedup: reuse an existing pending bound approval for the same
    // principal + secret + request hash instead of spamming approvers.
    let existing_id = {
        let store = state.approvals.lock().await;
        store
            .list(Some(ApprovalStatus::Pending))
            .into_iter()
            .find(|a| {
                a.requester.id == ctx.principal.id
                    && a.secret_ref == service.secret_ref.as_full()
                    && a.request_hash.as_deref() == Some(request_hash)
                    && a.bound_request.is_some()
            })
            .map(|a| a.id.clone())
    };
    if let Some(id) = existing_id {
        return wait_bound_approval(state, ctx, service, headers, &id, request_hash, decision)
            .await;
    }

    let approval = Approval::new_bound(
        ctx.principal.clone(),
        service.secret_ref.as_full(),
        justification.clone(),
        meta.approvers,
        meta.min_approvals,
        meta.ttl_secs,
        request_hash.to_string(),
        bound.clone(),
    );
    let approval_id = approval.id.clone();
    let expires_at = approval.expires_at;

    state.approvals.lock().await.insert(approval).map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            format!("cannot persist bound approval: {e}"),
        )
    })?;
    state.metrics.inc("keyden_approvals_requested_total", &[]);

    let mut ev = AuditEvent::new("approval.requested");
    ev.request_id = Some(ctx.request_id.clone());
    ev.principal_id = Some(ctx.principal.id.clone());
    ev.principal_type = Some(format!("{:?}", ctx.principal.principal_type));
    ev.secret_ref = Some(service.secret_ref.as_full());
    ev.approval_id = Some(approval_id.clone());
    ev.extra
        .insert("approval_binding".into(), "exact_request".into());
    ev.extra
        .insert("request_hash".into(), request_hash.to_string());
    ev.extra.insert("service".into(), service_name.to_string());
    crate::audit::record_audit(state, ev).await;

    crate::webhooks::emit(
        state,
        "approval.requested",
        json!({
            "approval_id": approval_id,
            "approval_binding": "exact_request",
            "secret_ref": service.secret_ref.as_full(),
            "service": service_name,
            "request_hash": request_hash,
            // Webhooks and chat leave this machine, so they get the hash only.
            "bound_request": BoundRequest { body: None, ..bound },
            "justification": justification,
            "requester": {
                "id": ctx.principal.id,
                "type": format!("{:?}", ctx.principal.principal_type),
            },
            "expires_at": crate::approvals_api::rfc3339(expires_at),
        }),
    )
    .await;

    wait_bound_approval(
        state,
        ctx,
        service,
        headers,
        &approval_id,
        request_hash,
        decision,
    )
    .await
}

/// Shared live-wait loop for bound approvals: holds the request until
/// quorum approves (consumes the single-use grant), an approver denies,
/// the approval expires, the principal/secret is revoked, or the wait
/// deadline / semaphore pool elapses — then returns the actionable
/// `APPROVAL_REQUIRED` error carrying the approval id for replay.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn wait_bound_approval(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    service: &Service,
    headers: &HeaderMap,
    approval_id: &str,
    request_hash: &str,
    decision: &policy::Decision,
) -> Result<BoundApprovalRecord, ApiError> {
    let wait_secs = parse_prefer_wait(headers)
        .unwrap_or_else(|| service.approval_wait_secs.unwrap_or(DEFAULT_WAIT_SECS))
        .min(MAX_WAIT_SECS);

    if wait_secs > 0 {
        if let Ok(_permit) = state.approval_wait_sem.clone().try_acquire_owned() {
            let deadline = Instant::now() + Duration::from_secs(wait_secs);
            loop {
                // Register waiter BEFORE inspecting state so no wakeup
                // between check and sleep can ever be missed.
                let notified = state.approval_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                // Abort immediately if principal was disabled or secret quarantined mid-wait.
                crate::access::ensure_principal_active(state, ctx, Some(&service.secret_ref))
                    .await?;

                enum WaitOutcome {
                    Consumed(BoundApprovalRecord),
                    Denied,
                    Expired,
                    Pending,
                }
                let outcome = {
                    let mut store = state.approvals.lock().await;
                    store.expire_if_needed(approval_id).map_err(|e| {
                        api_error(
                            &ctx.request_id,
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "INTERNAL",
                            format!("approval store error: {e}"),
                        )
                    })?;
                    match store.get_mut(approval_id) {
                        Some(a) => match a.effective_status(unix_now()) {
                            ApprovalStatus::Approved => {
                                a.try_consume_bound(
                                    &ctx.principal.id,
                                    &service.secret_ref.as_full(),
                                    request_hash,
                                    unix_now(),
                                )
                                .map_err(|reason| {
                                    api_error(
                                        &ctx.request_id,
                                        StatusCode::FORBIDDEN,
                                        "APPROVAL_INVALID",
                                        reason,
                                    )
                                })?;
                                let entry = approval_receipt_entry(a);
                                store.save().map_err(|e| {
                                    api_error(
                                        &ctx.request_id,
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        "INTERNAL",
                                        format!("failed to persist approval consumption: {e}"),
                                    )
                                })?;
                                WaitOutcome::Consumed(BoundApprovalRecord {
                                    approval_id: approval_id.to_string(),
                                    receipt_entry: entry,
                                })
                            }
                            ApprovalStatus::Denied => WaitOutcome::Denied,
                            ApprovalStatus::Expired => WaitOutcome::Expired,
                            ApprovalStatus::Pending => WaitOutcome::Pending,
                        },
                        None => WaitOutcome::Denied,
                    }
                };

                match outcome {
                    WaitOutcome::Consumed(rec) => return Ok(rec),
                    WaitOutcome::Denied => {
                        audit_decision(
                            state,
                            ctx,
                            "secret.proxy.denied",
                            &service.secret_ref,
                            decision,
                        )
                        .await;
                        return Err(api_error(
                            &ctx.request_id,
                            StatusCode::FORBIDDEN,
                            "APPROVAL_DENIED",
                            format!("approval '{approval_id}' was denied"),
                        )
                        .with_details(json!({
                            "approval_id": approval_id,
                            "request_hash": request_hash,
                        })));
                    }
                    WaitOutcome::Expired => {
                        state.metrics.inc("keyden_approvals_expired_total", &[]);
                        audit_decision(
                            state,
                            ctx,
                            "secret.proxy.denied",
                            &service.secret_ref,
                            decision,
                        )
                        .await;
                        return Err(api_error(
                            &ctx.request_id,
                            StatusCode::FORBIDDEN,
                            "APPROVAL_EXPIRED",
                            format!("approval '{approval_id}' expired"),
                        )
                        .with_details(json!({
                            "approval_id": approval_id,
                            "request_hash": request_hash,
                        })));
                    }
                    WaitOutcome::Pending => {}
                }

                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let step = (deadline - now).min(WAIT_POLL);
                tokio::select! {
                    _ = notified => {}
                    _ = tokio::time::sleep(step) => {}
                }
            }
        }
    }

    // Timeout / Prefer: wait=0 / live-wait pool full → return actionable
    // 403 with the approval_id so the caller can replay the exact request
    // with `X-Keyden-Approval-Id` once approved.
    audit_decision(
        state,
        ctx,
        "secret.proxy.denied",
        &service.secret_ref,
        decision,
    )
    .await;
    Err(api_error(
        &ctx.request_id,
        StatusCode::FORBIDDEN,
        "APPROVAL_REQUIRED",
        format!(
            "approval '{approval_id}' pending for exact request — once approved, replay with header {APPROVAL_ID_HEADER}: {approval_id}"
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
