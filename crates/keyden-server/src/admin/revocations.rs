//! Stopping a caller, an approval, or a secret at once.

use crate::authz::{perm, Admin};
use crate::error::ApiError;
use crate::error::{conflict, invalid, not_found};
use crate::state::AppState;
use axum::Json;
use keyden_types::{RequestContext, SecretRef};
use serde::Deserialize;
use serde_json::{json, Value};

use super::store_failed;
use keyden_core::approvals::{unix_now, ApprovalDecision, ApprovalStatus};

#[derive(Deserialize)]
pub struct RevokeTarget {
    /// "principal" | "approval" | "secret_ref"
    #[serde(rename = "type")]
    pub kind: String,
    /// Principal id, approval id, or `backend/path` secret ref.
    pub value: String,
}

#[derive(Deserialize)]
pub struct RevokeRequest {
    pub target: RevokeTarget,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Extract the `jti` claim from a JWT without verifying — used to
/// denylist an issued grant token. The token was minted by us, so
/// reading claims is safe; verification already happened at issuance.
fn jwt_jti(token: &str) -> Option<String> {
    use base64::Engine;
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    claims.get("jti")?.as_str().map(str::to_string)
}

/// GET /admin/v1/revocations — current revocation lists.
pub async fn list_revocations(
    Admin { state, .. }: Admin<perm::RevocationsRead>,
) -> Result<Json<Value>, ApiError> {
    let (secrets, grant_jtis) = state.revocations.lock().unwrap().list();
    Ok(Json(json!({
        "object": "revocations",
        "secrets": secrets,
        "grant_jtis": grant_jtis,
    })))
}

/// `POST /admin/v1/revoke`: stop a caller, an approval, or a secret. It
/// takes effect on the next request.
pub async fn revoke(
    Admin {
        state, ctx, grant, ..
    }: Admin<perm::RevocationsWrite>,
    Json(body): Json<RevokeRequest>,
) -> Result<Json<Value>, ApiError> {
    let RevokeTarget { kind, value } = body.target;
    let reason = body.reason.unwrap_or_default();
    let revoked_grant = match kind.as_str() {
        "principal" => {
            let mut disabled = state.disabled.lock().await;
            disabled
                .set(&value, true)
                .map_err(|e| store_failed(&ctx, e))?;
            None
        }
        "secret_ref" => {
            let secret =
                SecretRef::parse(&value).map_err(|e| invalid(&ctx.request_id, e.to_string()))?;
            let revocations = state.revocations.lock().unwrap();
            revocations
                .revoke_secret(&secret.as_full())
                .map_err(|e| store_failed(&ctx, e))?;
            None
        }
        "approval" => revoke_approval(&state, &ctx, &value, &reason).await?,
        other => {
            return Err(invalid(
                &ctx.request_id,
                format!(
                    "unknown revoke target type '{other}' — expected principal|approval|secret_ref"
                ),
            ))
        }
    };

    // Requests that are waiting for a decision check again at once.
    state.approval_notify.notify_waiters();
    let mut ev = grant.event(&ctx, "access.revoked");
    ev.set("target_type", &kind).set("target", &value);
    if !reason.is_empty() {
        ev.set("reason", &reason);
    }
    if let Some(jti) = revoked_grant {
        ev.set("grant_jti", jti);
    }
    crate::audit::record_audit(&state, ev).await;
    crate::notify::emit(
        &state,
        "access.denied",
        json!({
            "revocation": {
                "target_type": kind,
                "target": value,
                "reason": reason,
                "request_id": ctx.request_id,
            },
        }),
    )
    .await;

    Ok(Json(json!({
        "object": "revocation",
        "target": { "type": kind, "value": value },
        "revoked": true,
    })))
}

/// Deny a pending approval, or undo a granted one. Returns the id of the
/// grant token that stopped working, if there was one.
async fn revoke_approval(
    state: &AppState,
    ctx: &RequestContext,
    id: &str,
    reason: &str,
) -> Result<Option<String>, ApiError> {
    let mut store = state.approvals.lock().await;
    let approval = store
        .get_mut(id)
        .ok_or_else(|| not_found(&ctx.request_id, format!("approval '{id}' not found")))?;
    let now = unix_now();
    match approval.effective_status(now) {
        ApprovalStatus::Pending => {
            approval.status = ApprovalStatus::Denied;
            approval.decided_at = Some(now);
            approval.decisions.push(ApprovalDecision {
                approver_id: format!("admin:{}", ctx.principal.id),
                decision: "denied".into(),
                note: Some(format!("revoked: {reason}")),
                break_glass: false,
                at: now,
            });
        }
        // Bound to one request, so there is no token. Use it up instead.
        ApprovalStatus::Approved if approval.is_bound() => {
            approval.status = ApprovalStatus::Denied;
            approval.uses = approval.max_uses.max(1);
        }
        ApprovalStatus::Approved => {
            let token = approval.grant_token.clone().ok_or_else(|| {
                conflict(
                    &ctx.request_id,
                    "approved approval has no stored grant token",
                )
            })?;
            let jti = jwt_jti(&token)
                .ok_or_else(|| store_failed(ctx, "could not read jti from stored grant token"))?;
            let revocations = state.revocations.lock().unwrap();
            revocations
                .revoke_grant_jti(&jti)
                .map_err(|e| store_failed(ctx, e))?;
            return Ok(Some(jti));
        }
        other => {
            return Err(conflict(
                &ctx.request_id,
                format!("approval is already {}", other.as_str()),
            ))
        }
    }
    store.save().map_err(|e| store_failed(ctx, e))?;
    Ok(None)
}
