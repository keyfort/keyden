//! What each operator may do.

use crate::authz::{perm, Admin};
use crate::error::ApiError;
use crate::error::{api_error, invalid};
use axum::http::StatusCode;
use axum::Json;
use serde_json::{json, Value};

/// GET /admin/v1/rbac — inspect loaded per-operator RBAC bindings and
/// the calling operator's effective admin permissions.
pub async fn get_rbac(
    Admin {
        state,
        ctx,
        grant: admin_grant,
        caller: caller_auth,
        ..
    }: Admin<perm::RbacRead>,
) -> Result<Json<Value>, ApiError> {
    let rbac = state.admin_rbac.read().unwrap();
    let summaries = rbac.summaries();
    let auth_ctx = keyden_core::rbac::AdminAuthContext {
        auth_method: caller_auth.method.as_str(),
        now_unix: keyden_core::audit::unix_now(),
    };
    let effective = if matches!(admin_grant.auth_mode, "static_token" | "local_operator") {
        vec!["*"]
    } else {
        rbac.effective_permissions(&ctx.principal, auth_ctx)
    };
    let matching: Vec<String> = rbac
        .matching_bindings(&ctx.principal, auth_ctx)
        .into_iter()
        .map(str::to_string)
        .collect();
    Ok(Json(json!({
        "object": "admin_rbac",
        "rbac_file": state.config.admin_rbac_file.as_ref().map(|p| p.display().to_string()),
        "static_token_enabled": state.config.admin_token.is_some(),
        "bindings_count": summaries.len(),
        "bindings": summaries,
        "caller": {
            "principal_id": ctx.principal.id,
            "auth_method": caller_auth.method.as_str(),
            "admin_auth": admin_grant.auth_mode,
            "matching_bindings": matching,
            "effective_permissions": effective,
        },
    })))
}

/// POST /admin/v1/rbac/reload — atomically re-read `KEYDEN_ADMIN_RBAC_FILE`
/// without restarting the server. Invalid files leave the active RBAC
/// policy untouched.
pub async fn reload_rbac(
    Admin {
        state,
        ctx,
        grant: admin_grant,
        ..
    }: Admin<perm::RbacWrite>,
) -> Result<Json<Value>, ApiError> {
    let path = state
        .config
        .admin_rbac_file
        .clone()
        .ok_or_else(|| invalid(&ctx.request_id, "KEYDEN_ADMIN_RBAC_FILE is not configured"))?;
    let loaded = keyden_core::rbac::AdminRbacPolicy::load_file(&path).map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::UNPROCESSABLE_ENTITY,
            "RBAC_INVALID",
            format!("RBAC reload failed: {e}"),
        )
    })?;
    let count = loaded.len();
    *state.admin_rbac.write().unwrap() = loaded;

    let mut ev = admin_grant.event(&ctx, "admin.rbac.reload");
    ev.set("bindings", count.to_string());
    crate::audit::record_audit(&state, ev).await;

    Ok(Json(json!({
        "object": "admin_rbac_reload",
        "bindings_loaded": count,
    })))
}
