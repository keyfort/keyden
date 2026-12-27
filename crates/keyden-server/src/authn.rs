//! Caller authentication: mTLS, broker JWTs, and session tokens.

use crate::access::cnf_matches;
use crate::error::{api_error, ApiError};
use crate::sessions_api;
use crate::state::AppState;
use axum::http::{header, HeaderMap, StatusCode};
use keyden_core::token::GrantScope;
use keyden_types::Principal;
use std::net::SocketAddr;

/// How the current request's [`Principal`] was authenticated.
/// Admin RBAC trusts only cryptographically verified identities
/// (`Mtls` or `BearerJwt` without a scoped data-plane grant) — never
/// the plaintext local-dev fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthMethod {
    Mtls,
    BearerJwt,
    Session,
    /// `X-Admin-Token` on an admin path, with no other credential.
    StaticAdmin,
    /// The person running a local install.
    LocalOperator,
    /// The credential that starts agent sessions on a local install.
    LocalAgent,
    DevFallback,
}

impl AuthMethod {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Mtls => "mtls",
            Self::BearerJwt => "bearer_jwt",
            Self::Session => "session",
            Self::StaticAdmin => "static_admin",
            Self::LocalOperator => "local_operator",
            Self::LocalAgent => "local_agent",
            Self::DevFallback => "dev_fallback",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CallerAuth {
    pub method: AuthMethod,
    pub has_grant: bool,
}

pub(crate) fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

pub(crate) fn keyden_token_header(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-keyden-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

pub(crate) fn is_keyden_credential(token: &str) -> bool {
    keyden_core::session::is_session_token(token)
        || keyden_core::session::looks_like_jwt(token)
        || crate::local_auth::is_local_token(token)
}

pub(crate) fn verify_jwt(
    state: &AppState,
    token: &str,
    thumbprint: Option<&str>,
    request_id: &str,
) -> Result<keyden_core::token::VerifiedToken, ApiError> {
    state
        .tokens
        .verify_scoped(token)
        .and_then(|v| {
            if !cnf_matches(&v, thumbprint) {
                return Err(keyden_core::token::TokenError::Invalid(
                    "token is sender-constrained to a different client certificate".into(),
                ));
            }
            if state.revocations.lock().unwrap().is_grant_revoked(&v.jti) {
                Err(keyden_core::token::TokenError::Invalid(
                    "token has been revoked".into(),
                ))
            } else {
                Ok(v)
            }
        })
        .map_err(|e| {
            let code = match e {
                keyden_core::token::TokenError::Expired => "TOKEN_EXPIRED",
                _ => "UNAUTHENTICATED",
            };
            api_error(request_id, StatusCode::UNAUTHORIZED, code, e.to_string())
        })
}

pub(crate) fn verify_session(
    state: &AppState,
    token: &str,
    method: &axum::http::Method,
    path: &str,
    request_id: &str,
) -> Result<(Principal, sessions_api::SessionScope), ApiError> {
    if !sessions_api::session_token_allowed_on(method, path) {
        return Err(api_error(
            request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            "session tokens can only call /p/{service}, /r/{host}, GET /v1/sessions/me, GET /v1/sessions/me/services, DELETE /v1/sessions/me, and POST /v1/check",
        ));
    }
    sessions_api::resolve_session_token(state, token).map_err(|e| match e {
        keyden_core::session::SessionError::Expired => api_error(
            request_id,
            StatusCode::UNAUTHORIZED,
            "TOKEN_EXPIRED",
            e.to_string(),
        ),
        keyden_core::session::SessionError::Paused => api_error(
            request_id,
            StatusCode::UNAUTHORIZED,
            "SESSION_PAUSED",
            e.to_string(),
        ),
        _ => api_error(
            request_id,
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
            e.to_string(),
        ),
    })
}

/// Resolve the caller's identity (ADR-0008, RFC-0003):
///   1. mTLS client certificate → Principal (primary)
///   2. `X-Keyden-Token` → broker JWT or session token
///   3. `Authorization: Bearer` when the value is a Keyden JWT or session token
///   4. `X-Admin-Token` on `/admin/v1/*`
///   5. `KEYDEN_DEV_MODE=1` on loopback only → dev principal from env
///
/// Anything else is rejected, on loopback too: an agent on the same
/// machine must not reach the broker outside its session.
///
/// A vendor or placeholder `Authorization` header is ignored for identity
/// when another Keyden credential is present, and stripped before upstream
/// dispatch. Session tokens are accepted only on `/p/*`, `/r/*`,
/// `/v1/sessions/me`, `/v1/sessions/me/services`, `DELETE /v1/sessions/me`,
/// and `/v1/check`.
pub(crate) fn resolve_principal(
    state: &AppState,
    peer: &Option<(SocketAddr, Option<Principal>, Option<String>)>,
    headers: &HeaderMap,
    method: &axum::http::Method,
    path: &str,
    request_id: &str,
) -> Result<
    (
        Principal,
        Option<GrantScope>,
        AuthMethod,
        Option<sessions_api::SessionScope>,
    ),
    ApiError,
> {
    let bearer = bearer_token(headers);
    let header_token = keyden_token_header(headers);

    // mTLS peer identity wins when present. A Keyden JWT on the same
    // connection contributes only grant scope — and only when it was
    // issued to this same principal. Vendor Authorization is ignored.
    if let Some((_, Some(p), thumbprint)) = peer {
        let grant_token = header_token
            .or(bearer)
            .filter(|t| keyden_core::session::looks_like_jwt(t));
        let grant = match grant_token {
            Some(token) => {
                let v = verify_jwt(state, token, thumbprint.as_deref(), request_id)?;
                if v.principal.id != p.id {
                    return Err(api_error(
                        request_id,
                        StatusCode::UNAUTHORIZED,
                        "UNAUTHENTICATED",
                        "bearer token principal does not match client certificate",
                    ));
                }
                v.grant
            }
            None => None,
        };
        return Ok((p.clone(), grant, AuthMethod::Mtls, None));
    }

    let peer_thumbprint = peer.as_ref().and_then(|(_, _, t)| t.as_deref());
    let credential = match (header_token, bearer) {
        (Some(token), _) => Some(token),
        (None, Some(token)) if is_keyden_credential(token) => Some(token),
        (None, Some(_)) => {
            return Err(api_error(
                request_id,
                StatusCode::UNAUTHORIZED,
                "UNAUTHENTICATED",
                "Authorization is not a Keyden credential; send X-Keyden-Token or mTLS",
            ));
        }
        (None, None) => None,
    };

    match credential {
        Some(token) if keyden_core::session::is_session_token(token) => {
            let (principal, scope) = verify_session(state, token, method, path, request_id)?;
            Ok((principal, None, AuthMethod::Session, Some(scope)))
        }
        Some(token) if crate::local_auth::is_local_token(token) => state
            .local_auth
            .authenticate(token)
            .map(|(principal, method)| (principal, None, method, None))
            .ok_or_else(|| {
                api_error(
                    request_id,
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHENTICATED",
                    "this credential is not valid for this broker",
                )
            }),
        Some(token) => {
            let v = verify_jwt(state, token, peer_thumbprint, request_id)?;
            Ok((v.principal, v.grant, AuthMethod::BearerJwt, None))
        }
        None => {
            if peer.is_some() {
                Err(api_error(
                    request_id,
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHENTICATED",
                    "no usable client certificate or bearer token",
                ))
            } else if path.starts_with("/admin/v1/") && headers.contains_key("x-admin-token") {
                // `require_admin` checks the token itself. Reject a wrong
                // one here so it never counts as a caller.
                if has_static_admin_token(state, headers) {
                    Ok((static_admin(), None, AuthMethod::StaticAdmin, None))
                } else {
                    Err(api_error(
                        request_id,
                        StatusCode::UNAUTHORIZED,
                        "UNAUTHENTICATED",
                        "invalid admin token",
                    ))
                }
            } else if state.config.dev_mode {
                Ok((dev_principal(), None, AuthMethod::DevFallback, None))
            } else {
                Err(api_error(
                    request_id,
                    StatusCode::UNAUTHORIZED,
                    "UNAUTHENTICATED",
                    "a credential is required",
                ))
            }
        }
    }
}

fn has_static_admin_token(state: &AppState, headers: &HeaderMap) -> bool {
    match (
        state.config.admin_token.as_deref(),
        headers.get("x-admin-token").and_then(|v| v.to_str().ok()),
    ) {
        (Some(expected), Some(given)) => {
            crate::approvals_api::ct_eq(expected.as_bytes(), given.as_bytes())
        }
        _ => false,
    }
}

/// Whoever holds `KEYDEN_ADMIN_TOKEN`. A separate identity from any
/// agent, so it can approve what an agent asked for.
fn static_admin() -> Principal {
    Principal {
        id: "admin:static".into(),
        principal_type: keyden_types::PrincipalType::Human,
        attributes: [(
            "role".to_string(),
            keyden_core::starter_policy::OPERATOR_ROLE.to_string(),
        )]
        .into(),
    }
}

/// Dev-mode principal for plaintext local development — mirrors the CLI.
pub(crate) fn dev_principal() -> Principal {
    use keyden_types::PrincipalType;
    use std::collections::BTreeMap;
    let mut attributes = BTreeMap::new();
    for (k, v) in std::env::vars() {
        if let Some(rest) = k.strip_prefix("KEYDEN_ATTR_") {
            attributes.insert(rest.to_lowercase(), v);
        }
    }
    Principal {
        id: std::env::var("KEYDEN_PRINCIPAL_ID").unwrap_or_else(|_| "dev".into()),
        principal_type: match std::env::var("KEYDEN_PRINCIPAL_TYPE")
            .unwrap_or_else(|_| "workload".into())
            .as_str()
        {
            "agent" => PrincipalType::Agent,
            "human" => PrincipalType::Human,
            _ => PrincipalType::Workload,
        },
        attributes,
    }
}
