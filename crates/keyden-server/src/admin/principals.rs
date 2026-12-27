//! The kill switch for one caller.

use super::store_failed;
use crate::authz::AdminGrant;
use crate::authz::{perm, Admin};
use crate::error::ApiError;
use crate::state::AppState;
use axum::extract::Path;
use axum::Json;
use serde_json::{json, Value};
use std::sync::Arc;

async fn set_disabled(
    state: &Arc<AppState>,
    ctx: &keyden_types::RequestContext,
    admin_grant: &AdminGrant,
    id: &str,
    disabled: bool,
) -> Result<Json<Value>, ApiError> {
    let changed = state
        .disabled
        .lock()
        .await
        .set(id, disabled)
        .map_err(|e| store_failed(ctx, e))?;
    if disabled {
        state.approval_notify.notify_waiters();
    }
    let mut ev = admin_grant.event(
        ctx,
        if disabled {
            "principal.disabled"
        } else {
            "principal.enabled"
        },
    );
    ev.set("target_principal", id.to_string());
    ev.set("changed", changed.to_string());
    crate::audit::record_audit(state, ev).await;
    Ok(Json(json!({
        "object": "principal_status",
        "id": id,
        "disabled": disabled,
        "changed": changed,
    })))
}

/// GET /admin/v1/principals/disabled — list kill-switched ids.
pub async fn list_disabled(
    Admin { state, .. }: Admin<perm::PrincipalsRead>,
) -> Result<Json<Value>, ApiError> {
    let ids = state.disabled.lock().await.list();
    Ok(Json(json!({
        "object": "list",
        "data": ids,
    })))
}

/// POST /admin/v1/principals/{id}/disable
pub async fn disable_principal(
    Admin {
        state,
        ctx,
        grant: admin_grant,
        ..
    }: Admin<perm::PrincipalsWrite>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    set_disabled(&state, &ctx, &admin_grant, &id, true).await
}

/// POST /admin/v1/principals/{id}/enable
pub async fn enable_principal(
    Admin {
        state,
        ctx,
        grant: admin_grant,
        ..
    }: Admin<perm::PrincipalsWrite>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    set_disabled(&state, &ctx, &admin_grant, &id, false).await
}
