//! Read and edit the policy directory from the console and the CLI.
//!
//! A change is checked together with every other policy file before it is
//! written, so an edit can never leave the broker with a policy it would
//! refuse to start with.

use crate::approvals_api::require_admin;
use crate::authn::CallerAuth;
use crate::error::{api_error, ApiError};
use crate::services::CONFIG_WRITE_LOCK;
use crate::state::AppState;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use keyden_core::{audit::AuditEvent, home, policy, rbac::AdminPermission};
use keyden_types::RequestContext;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Plain file names only: no separators, no hidden files.
fn valid_file_name(name: &str) -> bool {
    let stem = name
        .strip_suffix(".yaml")
        .or_else(|| name.strip_suffix(".yml"))
        .unwrap_or("");
    !stem.is_empty()
        && !stem.starts_with('.')
        && name.len() <= 128
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// The directory as it would look after a change, checked as a whole.
/// `content: None` removes the file.
fn check(
    state: &AppState,
    file: &str,
    content: Option<&str>,
) -> Result<Vec<policy::PolicyFile>, String> {
    let dir = &state.config.policy_dir;
    let mut policies = Vec::new();
    for (path, parsed) in policy::load_policy_files(dir).map_err(|e| e.to_string())? {
        if path != dir.join(file) {
            policies.push(parsed);
        }
    }
    if let Some(text) = content {
        policies.push(serde_yaml::from_str(text).map_err(|e| e.to_string())?);
    }
    if policies.is_empty() {
        return Err("at least one policy file is required".into());
    }
    let errors = policy::lint(&policies);
    if errors.is_empty() {
        Ok(policies)
    } else {
        Err(errors.join("; "))
    }
}

/// Validate, write, and activate one policy file. Hold
/// `CONFIG_WRITE_LOCK` while calling.
pub(crate) fn save(state: &AppState, file: &str, content: &str) -> Result<(), String> {
    let policies = check(state, file, Some(content))?;
    home::write_private_atomic(&state.config.policy_dir.join(file), content.as_bytes())
        .map_err(|e| e.to_string())?;
    *state.policies.write().unwrap() = policies;
    Ok(())
}

/// Delete one policy file and activate the rest. Hold
/// `CONFIG_WRITE_LOCK` while calling.
pub(crate) fn remove(state: &AppState, file: &str) -> Result<(), String> {
    let policies = check(state, file, None)?;
    std::fs::remove_file(state.config.policy_dir.join(file)).map_err(|e| e.to_string())?;
    *state.policies.write().unwrap() = policies;
    Ok(())
}

/// `GET /admin/v1/policies/files`: every policy file with its text.
pub(crate) async fn list(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller): Extension<CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    require_admin(
        &state,
        &ctx,
        caller,
        &headers,
        AdminPermission::PoliciesRead,
    )
    .await?;
    let dir = &state.config.policy_dir;
    let mut data = Vec::new();
    for (path, parsed) in
        policy::load_policy_files(dir).map_err(|e| rejected(&ctx, e.to_string()))?
    {
        let file = path
            .strip_prefix(dir)
            .unwrap_or(&path)
            .display()
            .to_string();
        data.push(json!({
            "object": "policy_file",
            // Files in subdirectories are listed but managed on disk.
            "editable": valid_file_name(&file),
            "file": file,
            "name": parsed.name,
            "rules": parsed.rules.len(),
            "content": std::fs::read_to_string(&path).unwrap_or_default(),
        }));
    }
    data.sort_by(|a, b| a["file"].as_str().cmp(&b["file"].as_str()));
    Ok(Json(json!({
        "object": "list",
        "policy_dir": dir.display().to_string(),
        "data": data,
    })))
}

#[derive(Debug, Deserialize)]
pub(crate) struct SaveRequest {
    content: String,
}

/// `PUT /admin/v1/policies/files/{file}`: create or replace a file.
pub(crate) async fn put(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller): Extension<CallerAuth>,
    headers: HeaderMap,
    Path(file): Path<String>,
    Json(body): Json<SaveRequest>,
) -> Result<Json<Value>, ApiError> {
    change(state, ctx, caller, headers, file, Some(body.content)).await
}

/// `DELETE /admin/v1/policies/files/{file}`.
pub(crate) async fn delete(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller): Extension<CallerAuth>,
    headers: HeaderMap,
    Path(file): Path<String>,
) -> Result<Json<Value>, ApiError> {
    change(state, ctx, caller, headers, file, None).await
}

async fn change(
    state: Arc<AppState>,
    ctx: RequestContext,
    caller: CallerAuth,
    headers: HeaderMap,
    file: String,
    content: Option<String>,
) -> Result<Json<Value>, ApiError> {
    let grant = require_admin(
        &state,
        &ctx,
        caller,
        &headers,
        AdminPermission::PoliciesWrite,
    )
    .await?;
    if !valid_file_name(&file) {
        return Err(rejected(
            &ctx,
            "file must be a plain name ending in .yaml, such as stripe.yaml",
        ));
    }
    let _guard = CONFIG_WRITE_LOCK.lock().await;
    let action = match &content {
        Some(text) => save(&state, &file, text).map(|()| "saved"),
        None => remove(&state, &file).map(|()| "deleted"),
    }
    .map_err(|e| rejected(&ctx, e))?;

    let mut ev = AuditEvent::new("policy.write");
    ev.request_id = Some(ctx.request_id.clone());
    ev.principal_id = Some(ctx.principal.id.clone());
    ev.extra.insert("file".into(), file.clone());
    ev.extra.insert("action".into(), action.into());
    if let Some(text) = &content {
        ev.extra
            .insert("sha256".into(), crate::receipt::sha256_hex(text.as_bytes()));
    }
    grant.annotate_audit(&mut ev);
    crate::audit::record_audit(&state, ev).await;
    Ok(Json(json!({
        "object": "policy_file_change",
        "file": file,
        "status": action,
    })))
}

fn rejected(ctx: &RequestContext, message: impl Into<String>) -> ApiError {
    api_error(
        &ctx.request_id,
        StatusCode::UNPROCESSABLE_ENTITY,
        "POLICY_INVALID",
        message,
    )
}

#[cfg(test)]
mod tests {
    use super::valid_file_name;

    #[test]
    fn only_plain_yaml_names_are_editable() {
        for good in ["stripe.yaml", "service-my.api_1.yml"] {
            assert!(valid_file_name(good), "{good}");
        }
        for bad in [
            "../x.yaml",
            "a/b.yaml",
            ".yaml",
            ".hidden.yaml",
            "x.txt",
            "",
            "a\\b.yaml",
        ] {
            assert!(!valid_file_name(bad), "{bad}");
        }
    }
}
