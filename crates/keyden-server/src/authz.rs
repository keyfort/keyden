//! Who may use the operator endpoints.

use crate::error::{api_error, ApiError};
use crate::state::AppState;
use axum::http::{HeaderMap, StatusCode};
use keyden_core::approvals::unix_now;
use keyden_types::RequestContext;

/// Audit metadata describing how an `/admin/v1/*` request was authorized.
#[derive(Debug, Clone)]
pub(crate) struct AdminGrant {
    /// `"rbac"` (per-operator OIDC/mTLS RBAC) or `"static_token"` (`X-Admin-Token`).
    pub auth_mode: &'static str,
    /// Name of the matching RBAC binding when `auth_mode == "rbac"`.
    pub binding: Option<String>,
}

impl AdminGrant {
    pub(crate) fn annotate_audit(&self, ev: &mut keyden_core::audit::AuditEvent) {
        ev.extra.insert("admin_auth".into(), self.auth_mode.into());
        if let Some(ref b) = self.binding {
            ev.extra.insert("rbac_binding".into(), b.clone());
        }
    }
}

/// Authorize an `/admin/v1/*` call via either:
///   1. Per-operator RBAC (`KEYDEN_ADMIN_RBAC_FILE`) over a
///      cryptographically verified identity (`mTLS` client cert or
///      non-grant OIDC/broker `Bearer` JWT) with least-privilege
///      [`keyden_core::rbac::AdminPermission`] enforcement, OR
///   2. Legacy static `X-Admin-Token` (`KEYDEN_ADMIN_TOKEN`), constant-time
///      compared.
///
/// Security invariants:
/// - If neither RBAC nor `KEYDEN_ADMIN_TOKEN` is configured, fail closed (`403 ADMIN_DISABLED`).
/// - If `X-Admin-Token` is explicitly supplied and wrong, reject immediately (`401`).
/// - Plaintext local-dev fallback principals (`DevFallback`) NEVER satisfy RBAC.
/// - Scoped data-plane grant tokens (`has_grant == true`) NEVER satisfy RBAC.
/// - Disabled (kill-switched) principals lose RBAC access immediately (`403 PRINCIPAL_DISABLED`).
/// - Denied RBAC checks emit an `admin.denied` audit event in the hash chain.
pub(crate) async fn require_admin(
    state: &AppState,
    ctx: &RequestContext,
    caller_auth: crate::authn::CallerAuth,
    headers: &HeaderMap,
    permission: keyden_core::rbac::AdminPermission,
) -> Result<AdminGrant, ApiError> {
    let rbac_configured = !state.admin_rbac.read().unwrap().is_empty();
    let static_token = state.config.admin_token.as_deref();

    // A local operator holds every permission: this is their own broker.
    // An explicit but wrong X-Admin-Token is still rejected below.
    let local_operator = caller_auth.method == crate::authn::AuthMethod::LocalOperator;

    if !rbac_configured && static_token.is_none() && !local_operator {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "ADMIN_DISABLED",
            "admin plane not configured (set KEYDEN_ADMIN_RBAC_FILE or KEYDEN_ADMIN_TOKEN)",
        ));
    }

    // If the caller explicitly sent X-Admin-Token, validate it strictly
    // (never silently fall through on a bad static token).
    if let Some(raw_token) = headers.get("x-admin-token") {
        let provided = raw_token.to_str().unwrap_or("");
        match static_token {
            Some(expected) if ct_eq(expected.as_bytes(), provided.as_bytes()) => {
                return Ok(AdminGrant {
                    auth_mode: "static_token",
                    binding: None,
                });
            }
            _ => {
                return Err(api_error(
                    &ctx.request_id,
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHENTICATED",
                    "invalid admin token",
                ));
            }
        }
    }

    if local_operator {
        return Ok(AdminGrant {
            auth_mode: "local_operator",
            binding: None,
        });
    }

    if !rbac_configured {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
            "invalid admin token",
        ));
    }

    if caller_auth.method == crate::authn::AuthMethod::DevFallback {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
            "admin RBAC requires mTLS client certificate or Bearer token authentication",
        ));
    }

    if caller_auth.has_grant {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            "scoped grant tokens cannot access admin endpoints; authenticate with an identity token or mTLS",
        ));
    }

    // Kill-switched operators lose admin access immediately.
    if state.disabled.lock().await.contains(&ctx.principal.id) {
        let mut ev = keyden_core::audit::AuditEvent::new("admin.denied");
        ev.request_id = Some(ctx.request_id.clone());
        ev.principal_id = Some(ctx.principal.id.clone());
        ev.principal_type = Some(format!("{:?}", ctx.principal.principal_type));
        ev.decision = Some("deny".into());
        ev.extra
            .insert("permission".into(), permission.as_str().into());
        ev.extra
            .insert("auth_method".into(), caller_auth.method.as_str().into());
        ev.extra
            .insert("reason".into(), "principal_disabled".into());
        crate::audit::record_audit(state, ev).await;
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PRINCIPAL_DISABLED",
            format!("principal '{}' is disabled", ctx.principal.id),
        ));
    }

    let auth_ctx = keyden_core::rbac::AdminAuthContext {
        auth_method: caller_auth.method.as_str(),
        now_unix: unix_now(),
    };
    let decision = {
        let rbac = state.admin_rbac.read().unwrap();
        match rbac.authorize(&ctx.principal, auth_ctx, permission) {
            keyden_core::rbac::RbacDecision::Allowed { binding } => Ok(binding.to_string()),
            keyden_core::rbac::RbacDecision::ExplicitDeny { binding } => {
                Err(("explicit_deny", Some(binding.to_string())))
            }
            keyden_core::rbac::RbacDecision::NoMatch => Err(("lacks_permission", None)),
        }
    };

    match decision {
        Ok(binding) => Ok(AdminGrant {
            auth_mode: "rbac",
            binding: Some(binding),
        }),
        Err((reason, denied_by)) => {
            let mut ev = keyden_core::audit::AuditEvent::new("admin.denied");
            ev.request_id = Some(ctx.request_id.clone());
            ev.principal_id = Some(ctx.principal.id.clone());
            ev.principal_type = Some(format!("{:?}", ctx.principal.principal_type));
            ev.decision = Some("deny".into());
            ev.extra
                .insert("permission".into(), permission.as_str().into());
            ev.extra
                .insert("auth_method".into(), caller_auth.method.as_str().into());
            ev.extra.insert("reason".into(), reason.into());
            if let Some(ref b) = denied_by {
                ev.extra.insert("rbac_binding".into(), b.clone());
            }
            crate::audit::record_audit(state, ev).await;
            Err(api_error(
                &ctx.request_id,
                StatusCode::FORBIDDEN,
                "PERMISSION_DENIED",
                format!(
                    "principal '{}' lacks admin permission '{}'",
                    ctx.principal.id,
                    permission.as_str()
                ),
            ))
        }
    }
}

/// Compare without revealing where the two differ.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
