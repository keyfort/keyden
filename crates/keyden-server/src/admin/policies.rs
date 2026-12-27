//! Listing, checking, and reloading policies.

use crate::authz::{perm, Admin};
use crate::error::api_error;
use crate::error::ApiError;
use axum::http::StatusCode;
use axum::Json;
use keyden_core::policy;
use serde::Deserialize;
use serde_json::{json, Value};

/// GET /admin/v1/policies — currently loaded policy files.
pub async fn list_policies(
    Admin { state, .. }: Admin<perm::PoliciesRead>,
) -> Result<Json<Value>, ApiError> {
    let policies = state.policies.read().unwrap();
    let data: Vec<Value> = policies
        .iter()
        .map(|p| {
            json!({
                "object": "policy",
                "name": p.name,
                "policy_version": p.policy_version,
                "rules": p.rules.len(),
            })
        })
        .collect();
    Ok(Json(json!({
        "object": "list",
        "policy_dir": state.config.policy_dir.display().to_string(),
        "data": data,
    })))
}

/// POST /admin/v1/policies/reload — re-read the policy dir and swap
/// in the result atomically. A policy that fails lint is rejected and
/// the running one stays, exactly as it would be refused at startup.
pub async fn reload_policies(
    Admin {
        state,
        ctx,
        grant: admin_grant,
        ..
    }: Admin<perm::PoliciesWrite>,
) -> Result<Json<Value>, ApiError> {
    let loaded = policy::load_policies(&state.config.policy_dir).map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::UNPROCESSABLE_ENTITY,
            "POLICY_INVALID",
            format!("reload failed: {e}"),
        )
    })?;
    let warnings = policy::lint(&loaded);
    if !warnings.is_empty() {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::UNPROCESSABLE_ENTITY,
            "POLICY_INVALID",
            format!(
                "reload rejected, the running policy is unchanged: {}",
                warnings.join("; ")
            ),
        ));
    }
    let count = loaded.len();
    *state.policies.write().unwrap() = loaded;

    let mut ev = admin_grant.event(&ctx, "policy.reload");
    ev.set("files", count.to_string());
    ev.set("warnings", warnings.len().to_string());
    crate::audit::record_audit(&state, ev).await;

    Ok(Json(json!({
        "object": "policy_reload",
        "files_loaded": count,
        "warnings": warnings,
    })))
}

#[derive(Deserialize)]
pub struct LintRequest {
    /// Raw policy YAML to validate without loading (CI use).
    yaml: String,
}

/// POST /admin/v1/policies/lint — parse + lint a policy document.
pub async fn lint_policy(
    Admin {
        state,
        ctx,
        grant: admin_grant,
        ..
    }: Admin<perm::PoliciesRead>,
    Json(body): Json<LintRequest>,
) -> Result<Json<Value>, ApiError> {
    let parsed: Result<policy::PolicyFile, _> = serde_yaml::from_str(&body.yaml);
    let (name, errors) = match parsed {
        Ok(file) => {
            let name = file.name.clone();
            let errors = policy::lint(std::slice::from_ref(&file));
            (name, errors)
        }
        Err(e) => (String::new(), vec![format!("parse error: {e}")]),
    };
    let mut ev = admin_grant.event(&ctx, "policy.lint");
    ev.set("policy", name.clone());
    ev.set("errors", errors.len().to_string());
    crate::audit::record_audit(&state, ev).await;

    Ok(Json(json!({
        "object": "policy_lint",
        "policy": name,
        "ok": errors.is_empty(),
        "errors": errors,
    })))
}
