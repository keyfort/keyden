//! Admin-plane endpoints (API.md §3): audit query + hash-chain
//! verification, policy list/lint/reload, connector health, principal
//! disable, break-glass grants (§10), and RBAC inspection/reload.
//!
//! All routes are gated by `require_admin` with per-operator OIDC/mTLS
//! RBAC (`KEYDEN_ADMIN_RBAC_FILE`) or legacy `X-Admin-Token`. Mutations
//! are audited with operator attribution; break-glass additionally emits
//! an `access.breakglass` webhook alert per spec.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use keyden_core::{audit::AuditEvent, audit_log, policy, policy::Delivery, rbac::AdminPermission};
use keyden_types::{Operation, Principal, PrincipalType, RequestContext, SecretRef};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use crate::authn::CallerAuth;
use crate::authz::{require_admin, AdminGrant};
use crate::error::{api_error, ApiError};
use crate::state::AppState;

// ---------- Disabled principals ----------

/// Persistent set of disabled principal ids (`KEYDEN_DISABLED_FILE`,
/// default `disabled.json`). A disabled principal is denied on every
/// data-plane path regardless of policy — the kill switch for
/// compromised or decommissioned identities (API.md §3
/// `principals/{id}/disable`).
#[derive(Debug)]
pub struct DisabledStore {
    path: PathBuf,
    ids: BTreeSet<String>,
}

impl DisabledStore {
    pub fn load(path: impl Into<PathBuf>) -> Result<Self, String> {
        let path = path.into();
        let ids = match std::fs::read_to_string(&path) {
            Ok(text) if !text.trim().is_empty() => {
                serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?
            }
            _ => BTreeSet::new(),
        };
        Ok(Self { path, ids })
    }

    pub fn contains(&self, id: &str) -> bool {
        self.ids.contains(id)
    }

    pub fn list(&self) -> Vec<String> {
        self.ids.iter().cloned().collect()
    }

    /// Returns true if the set changed.
    pub fn set(&mut self, id: &str, disabled: bool) -> Result<bool, String> {
        let changed = if disabled {
            self.ids.insert(id.to_string())
        } else {
            self.ids.remove(id)
        };
        if changed {
            self.save()?;
        }
        Ok(changed)
    }

    fn save(&self) -> Result<(), String> {
        let tmp = self.path.with_extension("json.tmp");
        let body = serde_json::to_string_pretty(&self.ids)
            .map_err(|e| format!("serialize disabled set: {e}"))?;
        std::fs::write(&tmp, body).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
        }
        std::fs::rename(&tmp, &self.path)
            .map_err(|e| format!("rename {}: {e}", self.path.display()))
    }
}

// ---------- Revocations (API.md §2.6) ----------

/// Persistent revocation lists (`KEYDEN_REVOCATIONS_FILE`, default
/// `revocations.json`):
///
/// - `secrets`: quarantined `backend/path` refs — denied for every
///   principal including grant holders (checked pre-policy).
/// - `grant_jtis`: revoked grant-token JWT ids — bearer tokens
///   carrying these are rejected at verification time.
///
/// Principal revocation reuses [`DisabledStore`]. std Mutex — the
/// store is read synchronously inside `resolve_principal`.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct RevocationFile {
    #[serde(default)]
    secrets: BTreeSet<String>,
    #[serde(default)]
    grant_jtis: BTreeSet<String>,
}

#[derive(Debug)]
pub struct Revocations {
    path: PathBuf,
    inner: std::sync::Mutex<RevocationFile>,
}

impl Revocations {
    pub fn load(path: impl Into<PathBuf>) -> Result<Self, String> {
        let path = path.into();
        let inner = match std::fs::read_to_string(&path) {
            Ok(text) if !text.trim().is_empty() => {
                serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?
            }
            _ => RevocationFile::default(),
        };
        Ok(Self {
            path,
            inner: std::sync::Mutex::new(inner),
        })
    }

    pub fn is_secret_revoked(&self, secret_ref_full: &str) -> bool {
        self.inner.lock().unwrap().secrets.contains(secret_ref_full)
    }

    pub fn is_grant_revoked(&self, jti: &str) -> bool {
        self.inner.lock().unwrap().grant_jtis.contains(jti)
    }

    /// Returns true if the set changed.
    pub fn revoke_secret(&self, secret_ref_full: &str) -> Result<bool, String> {
        let mut inner = self.inner.lock().unwrap();
        if !inner.secrets.insert(secret_ref_full.to_string()) {
            return Ok(false);
        }
        drop(inner);
        self.save()?;
        Ok(true)
    }

    /// Returns true if the set changed.
    pub fn revoke_grant_jti(&self, jti: &str) -> Result<bool, String> {
        let mut inner = self.inner.lock().unwrap();
        if !inner.grant_jtis.insert(jti.to_string()) {
            return Ok(false);
        }
        drop(inner);
        self.save()?;
        Ok(true)
    }

    pub fn list(&self) -> (Vec<String>, Vec<String>) {
        let inner = self.inner.lock().unwrap();
        (
            inner.secrets.iter().cloned().collect(),
            inner.grant_jtis.iter().cloned().collect(),
        )
    }

    fn save(&self) -> Result<(), String> {
        let inner = self.inner.lock().unwrap();
        let tmp = self.path.with_extension("json.tmp");
        let body = serde_json::to_string_pretty(&*inner)
            .map_err(|e| format!("serialize revocations: {e}"))?;
        std::fs::write(&tmp, body).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
        }
        std::fs::rename(&tmp, &self.path)
            .map_err(|e| format!("rename {}: {e}", self.path.display()))
    }
}

// ---------- Audit query + verify ----------

#[derive(Deserialize)]
pub struct AuditQuery {
    /// Exact event name, e.g. `access.deny`.
    event: Option<String>,
    principal_id: Option<String>,
    /// Exact `extra.session_id` match.
    session_id: Option<String>,
    decision: Option<String>,
    /// Substring match against the event's secret_ref path.
    secret_ref: Option<String>,
    /// RFC3339 timestamp or relative duration (`30m`, `1h`, `7d`).
    since: Option<String>,
    /// Page size (default 100, max 1000).
    limit: Option<usize>,
    /// Cursor from a previous page's `next_cursor` (a chain hash).
    starting_after: Option<String>,
}

/// GET /admin/v1/audit — filterable audit query, newest first. The cursor
/// leads to older events.
/// The log is re-read per request; fine at broker scale, and always
/// consistent with the on-disk chain.
pub async fn list_audit(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<CallerAuth>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::AuditRead,
    )
    .await?;

    let since_unix = match q.since.as_deref() {
        Some(s) => Some(parse_since(s).map_err(|e| {
            api_error(
                &ctx.request_id,
                StatusCode::BAD_REQUEST,
                "VALIDATION",
                format!("invalid 'since': {e}"),
            )
        })?),
        None => None,
    };
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);

    let text = std::fs::read_to_string(&state.config.audit_log).unwrap_or_default();
    // Newest first: the file is in order of time, and people look for what
    // just happened.
    let events: Vec<AuditEvent> = text
        .lines()
        .rev()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .filter(|ev: &AuditEvent| {
            q.event.as_deref().is_none_or(|e| ev.event == e)
                && q.principal_id
                    .as_deref()
                    .is_none_or(|p| ev.principal_id.as_deref() == Some(p))
                && q.session_id
                    .as_deref()
                    .is_none_or(|sid| ev.extra.get("session_id").map(String::as_str) == Some(sid))
                && q.decision
                    .as_deref()
                    .is_none_or(|d| ev.decision.as_deref() == Some(d))
                && q.secret_ref
                    .as_deref()
                    .is_none_or(|s| ev.secret_ref.as_deref().is_some_and(|r| r.contains(s)))
                && since_unix.is_none_or(|since| event_unix(ev).is_some_and(|t| t >= since))
        })
        .collect();
    // Cursor: position of `starting_after` hash in the filtered list.
    let start = match &q.starting_after {
        Some(cursor) => {
            let pos = events
                .iter()
                .position(|ev| ev.hash.as_deref() == Some(cursor.as_str()))
                .ok_or_else(|| {
                    api_error(
                        &ctx.request_id,
                        StatusCode::BAD_REQUEST,
                        "VALIDATION",
                        "unknown starting_after cursor",
                    )
                })?;
            pos + 1
        }
        None => 0,
    };
    let page: Vec<AuditEvent> = events.into_iter().skip(start).take(limit + 1).collect();
    let has_more = page.len() > limit;
    let page: Vec<AuditEvent> = page.into_iter().take(limit).collect();
    let next_cursor = if has_more {
        page.last().and_then(|ev| ev.hash.clone())
    } else {
        None
    };

    let data: Vec<Value> = page
        .into_iter()
        .map(|ev| {
            let mut v = serde_json::to_value(&ev).unwrap_or_else(|_| json!({}));
            if let Some(obj) = v.as_object_mut() {
                obj.insert("object".into(), json!("audit_event"));
            }
            v
        })
        .collect();

    Ok(Json(json!({
        "object": "list",
        "data": data,
        "has_more": has_more,
        "next_cursor": next_cursor,
    })))
}

/// GET /admin/v1/agents — principals observed in the audit log.
/// There is no enrollment registry in v1: identities are
/// cert/GitHub-derived, so "registered" means "seen by the broker".
/// Cursor-paginated by principal id; `starting_after` is the last id
/// of the previous page.
pub async fn list_agents(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<CallerAuth>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::AuditRead,
    )
    .await?;
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);

    #[derive(Default)]
    struct Seen {
        principal_type: Option<String>,
        first_seen: Option<String>,
        last_seen: Option<String>,
        requests: u64,
    }
    let text = std::fs::read_to_string(&state.config.audit_log).unwrap_or_default();
    let mut agents: std::collections::BTreeMap<String, Seen> = Default::default();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(ev) = serde_json::from_str::<AuditEvent>(line) else {
            continue;
        };
        let Some(id) = ev.principal_id else { continue };
        let s = agents.entry(id).or_default();
        if s.principal_type.is_none() {
            s.principal_type = ev.principal_type.clone();
        }
        if s.first_seen.is_none() || ev.ts < *s.first_seen.as_ref().unwrap() {
            s.first_seen = Some(ev.ts.clone());
        }
        if s.last_seen.is_none() || ev.ts > *s.last_seen.as_ref().unwrap() {
            s.last_seen = Some(ev.ts.clone());
        }
        s.requests += 1;
    }

    let disabled_set = state.disabled.lock().await;
    for disabled_id in disabled_set.list() {
        agents.entry(disabled_id).or_default();
    }

    let mut ids: Vec<String> = agents.keys().cloned().collect();
    if let Some(after) = &q.starting_after {
        ids.retain(|id| id > after);
    }
    let has_more = ids.len() > limit;
    let page: Vec<String> = ids.into_iter().take(limit).collect();
    let next_cursor = if has_more { page.last().cloned() } else { None };

    let data: Vec<Value> = page
        .iter()
        .map(|id| {
            let s = &agents[id];
            json!({
                "object": "agent",
                "id": id,
                "type": s.principal_type,
                "first_seen": s.first_seen,
                "last_seen": s.last_seen,
                "requests": s.requests,
                "disabled": disabled_set.contains(id),
            })
        })
        .collect();

    Ok(Json(json!({
        "object": "list",
        "data": data,
        "has_more": has_more,
        "next_cursor": next_cursor,
    })))
}

/// GET /admin/v1/audit/verify — hash-chain integrity check.
pub async fn verify_audit(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let admin_grant = require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::AuditRead,
    )
    .await?;
    match audit_log::verify_file(&state.config.audit_log) {
        Ok(n) => {
            let mut ev = AuditEvent::new("audit.verified");
            ev.request_id = Some(ctx.request_id.clone());
            ev.principal_id = Some(ctx.principal.id.clone());
            ev.extra.insert("events".into(), n.to_string());
            admin_grant.annotate_audit(&mut ev);
            crate::audit::record_audit(&state, ev).await;
            Ok(Json(json!({
                "object": "audit_verification",
                "valid": true,
                "events": n,
            })))
        }
        Err(e) => Ok(Json(json!({
            "object": "audit_verification",
            "valid": false,
            "error": e.to_string(),
        }))),
    }
}

/// Parse `since`: RFC3339 timestamp or relative duration spec.
fn parse_since(s: &str) -> Result<u64, String> {
    if let Ok(dt) = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339) {
        let unix = dt.unix_timestamp();
        if unix < 0 {
            return Err("timestamp before epoch".into());
        }
        return Ok(unix as u64);
    }
    if let Some(secs) = policy::parse_duration_secs(s) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        return Ok(now.saturating_sub(secs));
    }
    Err(format!(
        "expected RFC3339 timestamp or duration like '1h', got '{s}'"
    ))
}

fn event_unix(ev: &AuditEvent) -> Option<u64> {
    time::OffsetDateTime::parse(&ev.ts, &time::format_description::well_known::Rfc3339)
        .ok()
        .and_then(|dt| u64::try_from(dt.unix_timestamp()).ok())
}

// ---------- Policies ----------

/// GET /admin/v1/policies — currently loaded policy files.
pub async fn list_policies(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::PoliciesRead,
    )
    .await?;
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
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let admin_grant = require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::PoliciesWrite,
    )
    .await?;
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

    let mut ev = AuditEvent::new("policy.reload");
    ev.request_id = Some(ctx.request_id.clone());
    ev.principal_id = Some(ctx.principal.id.clone());
    ev.extra.insert("files".into(), count.to_string());
    ev.extra
        .insert("warnings".into(), warnings.len().to_string());
    admin_grant.annotate_audit(&mut ev);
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
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<CallerAuth>,
    headers: HeaderMap,
    Json(body): Json<LintRequest>,
) -> Result<Json<Value>, ApiError> {
    let admin_grant = require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::PoliciesRead,
    )
    .await?;
    let parsed: Result<policy::PolicyFile, _> = serde_yaml::from_str(&body.yaml);
    let (name, errors) = match parsed {
        Ok(file) => {
            let name = file.name.clone();
            let errors = policy::lint(std::slice::from_ref(&file));
            (name, errors)
        }
        Err(e) => (String::new(), vec![format!("parse error: {e}")]),
    };
    let mut ev = AuditEvent::new("policy.lint");
    ev.request_id = Some(ctx.request_id.clone());
    ev.principal_id = Some(ctx.principal.id.clone());
    ev.extra.insert("policy".into(), name.clone());
    ev.extra.insert("errors".into(), errors.len().to_string());
    admin_grant.annotate_audit(&mut ev);
    crate::audit::record_audit(&state, ev).await;

    Ok(Json(json!({
        "object": "policy_lint",
        "policy": name,
        "ok": errors.is_empty(),
        "errors": errors,
    })))
}

// ---------- Connectors ----------

/// GET /admin/v1/connectors — configured backends + a live health
/// probe (`list("")`; metadata only, never values).
pub async fn list_connectors(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::ConnectorsRead,
    )
    .await?;
    let probe_ctx = RequestContext {
        request_id: ctx.request_id.clone(),
        principal: Principal {
            id: "admin".into(),
            principal_type: PrincipalType::Human,
            attributes: Default::default(),
        },
        source_ip: None,
        timestamp: ctx.timestamp,
    };
    let mut data = Vec::new();
    for c in state.connectors.iter() {
        let (status, detail) = match c.list(&probe_ctx, "").await {
            Ok(metas) => ("ok", format!("{} entries", metas.len())),
            Err(e) => ("error", e.to_string()),
        };
        data.push(json!({
            "object": "connector",
            "backend": c.name(),
            "status": status,
            "detail": detail,
        }));
    }
    Ok(Json(json!({ "object": "list", "data": data })))
}

// ---------- Principal disable/enable ----------

async fn set_disabled(
    state: &Arc<AppState>,
    ctx: &keyden_types::RequestContext,
    admin_grant: &AdminGrant,
    id: &str,
    disabled: bool,
) -> Result<Json<Value>, ApiError> {
    let changed = state.disabled.lock().await.set(id, disabled).map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "STORE_ERROR",
            e,
        )
    })?;
    if disabled {
        state.approval_notify.notify_waiters();
    }
    let mut ev = AuditEvent::new(if disabled {
        "principal.disabled"
    } else {
        "principal.enabled"
    });
    ev.request_id = Some(ctx.request_id.clone());
    ev.principal_id = Some(ctx.principal.id.clone());
    ev.extra.insert("target_principal".into(), id.to_string());
    ev.extra.insert("changed".into(), changed.to_string());
    admin_grant.annotate_audit(&mut ev);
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
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::PrincipalsRead,
    )
    .await?;
    let ids = state.disabled.lock().await.list();
    Ok(Json(json!({
        "object": "list",
        "data": ids,
    })))
}

/// POST /admin/v1/principals/{id}/disable
pub async fn disable_principal(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let admin_grant = require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::PrincipalsWrite,
    )
    .await?;
    set_disabled(&state, &ctx, &admin_grant, &id, true).await
}

/// POST /admin/v1/principals/{id}/enable
pub async fn enable_principal(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let admin_grant = require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::PrincipalsWrite,
    )
    .await?;
    set_disabled(&state, &ctx, &admin_grant, &id, false).await
}

// ---------- Break-glass (API.md §10) ----------

#[derive(Deserialize)]
pub struct BreakglassRequest {
    /// Principal the grant is minted for.
    principal_id: String,
    #[serde(default = "default_workload")]
    principal_type: PrincipalType,
    /// Single secret ref the grant covers (`backend/path`).
    secret_ref: String,
    /// "inject" | "proxy" | absent = both.
    delivery_mode: Option<String>,
    /// Seconds; default 1h, hard cap 4h, non-renewable.
    ttl_secs: Option<u64>,
    /// Required written justification — lands in the audit chain.
    justification: String,
    /// Second admin identity co-approving this grant. Must differ
    /// from the caller's principal id (dual-approval, §10).
    second_approver: String,
}

fn default_workload() -> PrincipalType {
    PrincipalType::Workload
}

/// POST /admin/v1/breakglass — dual-approved, time-boxed, scoped
/// emergency grant. Deny rules remain absolute: the grant only
/// upgrades `require_approval`, exactly like an approval grant.
pub async fn breakglass(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<CallerAuth>,
    headers: HeaderMap,
    Json(body): Json<BreakglassRequest>,
) -> Result<Json<Value>, ApiError> {
    let admin_grant = require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::BreakglassIssue,
    )
    .await?;

    if body.justification.trim().is_empty() {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "justification is required",
        ));
    }
    if body.second_approver.trim().is_empty() || body.second_approver == ctx.principal.id {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "second_approver must be a distinct admin identity",
        ));
    }
    let secret_ref = SecretRef::parse(&body.secret_ref).map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            e.to_string(),
        )
    })?;
    let deliveries: Vec<String> = match body.delivery_mode.as_deref() {
        Some("inject") => vec!["inject".to_string()],
        Some("proxy") => vec!["proxy".to_string()],
        Some(other) => {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::BAD_REQUEST,
                "VALIDATION",
                format!("unknown delivery_mode '{other}' — expected inject|proxy"),
            ))
        }
        None => vec!["inject".to_string(), "proxy".to_string()],
    };
    // Refuse to mint a grant for a principal that policy already
    // denies outright — break-glass collapses quorum, it does not
    // override deny (POLICY.md).
    {
        let policies = state.policies.read().unwrap();
        for d in &deliveries {
            let delivery = Delivery::parse(d);
            let decision = policy::evaluate(
                &policies,
                &Principal {
                    id: body.principal_id.clone(),
                    principal_type: body.principal_type,
                    attributes: Default::default(),
                },
                &secret_ref,
                Operation::Read,
                delivery,
                &policy::EvalContext::at(ctx.timestamp, None),
            );
            if decision.kind == policy::DecisionKind::Deny {
                return Err(api_error(
                    &ctx.request_id,
                    StatusCode::FORBIDDEN,
                    "PERMISSION_DENIED",
                    format!(
                        "policy denies this access outright ({}) — break-glass cannot override deny",
                        decision.reason
                    ),
                ));
            }
        }
    }

    let ttl = body.ttl_secs.unwrap_or(3600).min(4 * 3600);
    let principal = Principal {
        id: body.principal_id.clone(),
        principal_type: body.principal_type,
        attributes: Default::default(),
    };
    let token = state
        .tokens
        .issue_breakglass(&principal, &secret_ref.as_full(), &deliveries, ttl)
        .map_err(|e| {
            api_error(
                &ctx.request_id,
                StatusCode::INTERNAL_SERVER_ERROR,
                "TOKEN_ERROR",
                e.to_string(),
            )
        })?;

    let mut ev = AuditEvent::new("access.breakglass");
    ev.request_id = Some(ctx.request_id.clone());
    ev.principal_id = Some(ctx.principal.id.clone());
    admin_grant.annotate_audit(&mut ev);
    ev.extra
        .insert("target_principal".into(), principal.id.clone());
    ev.extra.insert("secret_ref".into(), secret_ref.as_full());
    ev.extra.insert("deliveries".into(), deliveries.join(","));
    ev.extra.insert("ttl_secs".into(), ttl.to_string());
    ev.extra.insert("approver".into(), ctx.principal.id.clone());
    ev.extra
        .insert("second_approver".into(), body.second_approver.clone());
    ev.extra
        .insert("justification".into(), body.justification.clone());
    crate::audit::record_audit(&state, ev).await;

    crate::notify::emit(
        &state,
        "access.breakglass",
        json!({
            "principal_id": principal.id,
            "secret_ref": secret_ref.as_full(),
            "deliveries": deliveries,
            "ttl_secs": ttl,
            "approver": ctx.principal.id,
            "second_approver": body.second_approver,
            "justification": body.justification,
            "request_id": ctx.request_id,
        }),
    )
    .await;

    Ok(Json(json!({
        "object": "breakglass_grant",
        "grant_token": token,
        "principal_id": principal.id,
        "secret_ref": secret_ref.as_full(),
        "delivery_modes": deliveries,
        "ttl_secs": ttl,
        "expires_at": keyden_core::approvals::unix_now() + ttl,
    })))
}

// ---------- Revoke / kill switch (API.md §2.6) ----------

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
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::RevocationsRead,
    )
    .await?;
    let (secrets, grant_jtis) = state.revocations.lock().unwrap().list();
    Ok(Json(json!({
        "object": "revocations",
        "secrets": secrets,
        "grant_jtis": grant_jtis,
    })))
}

/// POST /admin/v1/revoke — kill switch (API.md §2.6).
///   - principal: disables the identity (all tokens/grants dead on
///     next request — handlers check the disabled set pre-policy).
///   - approval: pending → force-denied; approved → its grant token's
///     jti is denylisted so the bearer token stops working.
///   - secret_ref: quarantines the ref — denied for everyone,
///     including valid grant holders.
pub async fn revoke(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<CallerAuth>,
    headers: HeaderMap,
    Json(body): Json<RevokeRequest>,
) -> Result<Json<Value>, ApiError> {
    let admin_grant = require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::RevocationsWrite,
    )
    .await?;
    let reason = body.reason.clone().unwrap_or_default();
    let mut ev = AuditEvent::new("access.revoked");
    ev.request_id = Some(ctx.request_id.clone());
    ev.principal_id = Some(ctx.principal.id.clone());
    admin_grant.annotate_audit(&mut ev);
    ev.extra
        .insert("target_type".into(), body.target.kind.clone());
    ev.extra.insert("target".into(), body.target.value.clone());
    if !reason.is_empty() {
        ev.extra.insert("reason".into(), reason.clone());
    }

    match body.target.kind.as_str() {
        "principal" => {
            state
                .disabled
                .lock()
                .await
                .set(&body.target.value, true)
                .map_err(|e| {
                    api_error(
                        &ctx.request_id,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "STORE_ERROR",
                        e,
                    )
                })?;
        }
        "secret_ref" => {
            let r = SecretRef::parse(&body.target.value).map_err(|e| {
                api_error(
                    &ctx.request_id,
                    StatusCode::BAD_REQUEST,
                    "VALIDATION",
                    e.to_string(),
                )
            })?;
            state
                .revocations
                .lock()
                .unwrap()
                .revoke_secret(&r.as_full())
                .map_err(|e| {
                    api_error(
                        &ctx.request_id,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "STORE_ERROR",
                        e,
                    )
                })?;
        }
        "approval" => {
            let mut approvals = state.approvals.lock().await;
            let approval = approvals.get_mut(&body.target.value).ok_or_else(|| {
                api_error(
                    &ctx.request_id,
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    format!("approval '{}' not found", body.target.value),
                )
            })?;
            let now = keyden_core::approvals::unix_now();
            match approval.effective_status(now) {
                keyden_core::approvals::ApprovalStatus::Pending => {
                    approval.status = keyden_core::approvals::ApprovalStatus::Denied;
                    approval.decided_at = Some(now);
                    approval
                        .decisions
                        .push(keyden_core::approvals::ApprovalDecision {
                            approver_id: format!("admin:{}", ctx.principal.id),
                            decision: "denied".into(),
                            note: Some(format!("revoked: {reason}")),
                            break_glass: false,
                            at: now,
                        });
                    approvals.save().map_err(|e| {
                        api_error(
                            &ctx.request_id,
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "STORE_ERROR",
                            e.to_string(),
                        )
                    })?;
                }
                keyden_core::approvals::ApprovalStatus::Approved => {
                    if approval.is_bound() {
                        // Exact-request bound approvals have no grant JWT;
                        // mark denied + burn uses so any replay fails closed.
                        approval.status = keyden_core::approvals::ApprovalStatus::Denied;
                        approval.uses = approval.max_uses.max(1);
                        approvals.save().map_err(|e| {
                            api_error(
                                &ctx.request_id,
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "STORE_ERROR",
                                e.to_string(),
                            )
                        })?;
                    } else {
                        // The grant JWT is already minted — denylist its
                        // jti so the bearer token dies on next use.
                        let token = approval.grant_token.clone().ok_or_else(|| {
                            api_error(
                                &ctx.request_id,
                                StatusCode::CONFLICT,
                                "CONFLICT",
                                "approved approval has no stored grant token",
                            )
                        })?;
                        drop(approvals);
                        let jti = jwt_jti(&token).ok_or_else(|| {
                            api_error(
                                &ctx.request_id,
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "STORE_ERROR",
                                "could not read jti from stored grant token",
                            )
                        })?;
                        state
                            .revocations
                            .lock()
                            .unwrap()
                            .revoke_grant_jti(&jti)
                            .map_err(|e| {
                                api_error(
                                    &ctx.request_id,
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "STORE_ERROR",
                                    e,
                                )
                            })?;
                        ev.extra.insert("grant_jti".into(), jti);
                    }
                }
                other => {
                    return Err(api_error(
                        &ctx.request_id,
                        StatusCode::CONFLICT,
                        "CONFLICT",
                        format!("approval is already {}", other.as_str()),
                    ));
                }
            }
        }
        other => {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::BAD_REQUEST,
                "VALIDATION",
                format!(
                    "unknown revoke target type '{other}' — expected principal|approval|secret_ref"
                ),
            ));
        }
    }

    state.approval_notify.notify_waiters();
    crate::audit::record_audit(&state, ev).await;
    crate::notify::emit(
        &state,
        "access.denied",
        json!({
            "revocation": {
                "target_type": body.target.kind,
                "target": body.target.value,
                "reason": reason,
                "request_id": ctx.request_id,
            },
        }),
    )
    .await;

    Ok(Json(json!({
        "object": "revocation",
        "target": { "type": body.target.kind, "value": body.target.value },
        "revoked": true,
    })))
}

// ---------- Admin RBAC inspection + hot-reload ----------

/// GET /admin/v1/rbac — inspect loaded per-operator RBAC bindings and
/// the calling operator's effective admin permissions.
pub async fn get_rbac(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let admin_grant = require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::RbacRead,
    )
    .await?;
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
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<keyden_types::RequestContext>,
    axum::extract::Extension(caller_auth): axum::extract::Extension<CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let admin_grant = require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::RbacWrite,
    )
    .await?;
    let path = state.config.admin_rbac_file.clone().ok_or_else(|| {
        api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "KEYDEN_ADMIN_RBAC_FILE is not configured",
        )
    })?;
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

    let mut ev = AuditEvent::new("admin.rbac.reload");
    ev.request_id = Some(ctx.request_id.clone());
    ev.principal_id = Some(ctx.principal.id.clone());
    ev.extra.insert("bindings".into(), count.to_string());
    admin_grant.annotate_audit(&mut ev);
    crate::audit::record_audit(&state, ev).await;

    Ok(Json(json!({
        "object": "admin_rbac_reload",
        "bindings_loaded": count,
    })))
}
