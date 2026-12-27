//! Who may use the operator endpoints.

use crate::error::{api_error, forbidden, ApiError};
use crate::state::AppState;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use keyden_core::approvals::unix_now;
use keyden_core::audit::AuditEvent;
use keyden_core::rbac::AdminPermission;
use keyden_types::RequestContext;
use std::marker::PhantomData;
use std::sync::Arc;

/// Audit metadata describing how an `/admin/v1/*` request was authorized.
#[derive(Debug, Clone)]
pub(crate) struct AdminGrant {
    /// `"rbac"` (per-operator OIDC/mTLS RBAC) or `"static_token"` (`X-Admin-Token`).
    pub auth_mode: &'static str,
    /// Name of the matching RBAC binding when `auth_mode == "rbac"`.
    pub binding: Option<String>,
}

impl AdminGrant {
    /// An event for something an operator did.
    pub(crate) fn event(&self, ctx: &RequestContext, name: &str) -> AuditEvent {
        let mut ev = AuditEvent::by(ctx, name);
        self.annotate_audit(&mut ev);
        ev
    }

    fn annotate_audit(&self, ev: &mut AuditEvent) {
        ev.set("admin_auth", self.auth_mode);
        if let Some(ref b) = self.binding {
            ev.set("rbac_binding", b.clone());
        }
    }
}

/// A request from an operator who holds permission `P`.
///
/// Taking this as an argument is how an endpoint requires a permission, so
/// it shows in the signature and cannot be skipped. It runs before the body
/// is read.
pub(crate) struct Admin<P> {
    pub(crate) state: Arc<AppState>,
    pub(crate) ctx: RequestContext,
    pub(crate) grant: AdminGrant,
    pub(crate) caller: crate::authn::CallerAuth,
    permission: PhantomData<P>,
}

pub(crate) trait Permission {
    const PERMISSION: AdminPermission;
}

/// Each [`AdminPermission`] as a type, for [`Admin`].
pub(crate) mod perm {
    use super::{AdminPermission, Permission};

    macro_rules! permissions {
        ($($name:ident),* $(,)?) => {$(
            pub(crate) struct $name;
            impl Permission for $name {
                const PERMISSION: AdminPermission = AdminPermission::$name;
            }
        )*};
    }
    permissions!(
        ApprovalsDecide,
        ApprovalsRead,
        AuditRead,
        BreakglassIssue,
        ConnectorsRead,
        PoliciesRead,
        PoliciesWrite,
        PrincipalsRead,
        PrincipalsWrite,
        RbacRead,
        RbacWrite,
        RevocationsRead,
        RevocationsWrite,
        ServicesRead,
        ServicesWrite,
        SessionsRead,
        SessionsWrite,
        WebhooksRead,
        WebhooksWrite
    );
}

impl<P: Permission> FromRequestParts<Arc<AppState>> for Admin<P> {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, ApiError> {
        let missing = || {
            api_error(
                "",
                StatusCode::UNAUTHORIZED,
                "UNAUTHENTICATED",
                "the caller was not identified",
            )
        };
        let ctx = parts
            .extensions
            .get::<RequestContext>()
            .cloned()
            .ok_or_else(missing)?;
        let caller = *parts
            .extensions
            .get::<crate::authn::CallerAuth>()
            .ok_or_else(missing)?;
        let grant = require_admin(state, &ctx, caller, &parts.headers, P::PERMISSION).await?;
        Ok(Self {
            state: Arc::clone(state),
            ctx,
            grant,
            caller,
            permission: PhantomData,
        })
    }
}

/// Authorize an `/admin/v1/*` call via either:
///   1. Per-operator RBAC (`KEYDEN_ADMIN_RBAC_FILE`) over a
///      cryptographically verified identity (`mTLS` client cert or
///      non-grant OIDC/broker `Bearer` JWT) with least-privilege
///      [`AdminPermission`] enforcement, OR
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
    permission: AdminPermission,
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
        return Err(forbidden(&ctx.request_id,
            "scoped grant tokens cannot access admin endpoints; authenticate with an identity token or mTLS",
        ));
    }

    // Kill-switched operators lose admin access immediately.
    if state.disabled.lock().await.contains(&ctx.principal.id) {
        let mut ev = AuditEvent::by(ctx, "admin.denied");
        ev.decision = Some("deny".into());
        ev.set("permission", permission.as_str());
        ev.set("auth_method", caller_auth.method.as_str());
        ev.set("reason", "principal_disabled");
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
            let mut ev = AuditEvent::by(ctx, "admin.denied");
            ev.decision = Some("deny".into());
            ev.set("permission", permission.as_str());
            ev.set("auth_method", caller_auth.method.as_str());
            ev.set("reason", reason);
            if let Some(ref b) = denied_by {
                ev.set("rbac_binding", b.clone());
            }
            crate::audit::record_audit(state, ev).await;
            Err(forbidden(
                &ctx.request_id,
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
