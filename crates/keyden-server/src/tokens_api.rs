//! Token issuance: broker JWTs, GitHub Actions OIDC, and generic OIDC.

use crate::access::ensure_principal_active;
use crate::audit::record_audit;
use crate::data_plane::replayed_response;
use crate::error::{api_error, ApiError};
use crate::state::AppState;
use crate::tls::CertThumbprint;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    response::Response,
    Json,
};
use keyden_core::audit::AuditEvent;
use keyden_types::RequestContext;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// POST /v1/token — issue a short-lived JWT for the authenticated
/// principal (mTLS peer, or dev principal in plaintext mode).
pub(crate) async fn issue_token(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(ctx): axum::extract::Extension<RequestContext>,
    axum::extract::Extension(cert): axum::extract::Extension<Option<CertThumbprint>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let principal = &ctx.principal;
    ensure_principal_active(&state, &ctx, None).await?;

    // Optional idempotent replay — token issuance is a POST mutation.
    if let Some(key) = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty() && v.len() <= 255)
    {
        if let Some(stored) = state.idempotency.lock().await.get(&principal.id, key) {
            return Ok(replayed_response(&stored));
        }
    }

    // Over an mTLS connection, bind the token to the client cert
    // (RFC 8705 cnf.x5t#S256) so a leaked JWT is useless without it.
    let issued = match &cert {
        Some(CertThumbprint(thumb)) => state.tokens.issue_with_cnf(principal, thumb),
        None => state.tokens.issue(principal),
    };
    match issued {
        Ok(token) => {
            state.metrics.inc("keyden_tokens_issued_total", &[]);
            let mut event = AuditEvent::new("token.issue");
            event.request_id = Some(ctx.request_id.clone());
            event.principal_id = Some(principal.id.clone());
            event.principal_type = Some(format!("{:?}", principal.principal_type));
            record_audit(&state, event).await;
            let body = json!({
                "object": "token",
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": 900,
            });
            if let Some(key) = headers
                .get("idempotency-key")
                .and_then(|v| v.to_str().ok())
                .filter(|v| !v.is_empty() && v.len() <= 255)
            {
                state
                    .idempotency
                    .lock()
                    .await
                    .insert(&principal.id, key, 200, body.clone());
            }
            Ok(Json(body).into_response())
        }
        Err(e) => Err(api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            e.to_string(),
        )),
    }
}

/// GET /.well-known/jwks.json — public keys for token verification.
pub(crate) async fn jwks(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(state.tokens.jwks())
}

// ---------- GitHub Actions OIDC exchange ----------

/// How long a fetched GitHub JWKS document is trusted. GitHub rotates
/// signing keys rarely; 1h bounds staleness without hammering them.
pub(crate) const GITHUB_JWKS_TTL: Duration = Duration::from_secs(3600);

/// Fetch (and cache) GitHub's OIDC JWKS for token verification.
pub(crate) async fn github_jwks(
    state: &Arc<AppState>,
    request_id: &str,
) -> Result<serde_json::Value, ApiError> {
    if let Some((at, jwks)) = state.github_jwks.lock().await.as_ref() {
        if at.elapsed().is_ok_and(|e| e < GITHUB_JWKS_TTL) {
            return Ok(jwks.clone());
        }
    }
    let upstream_err = |e: &dyn std::fmt::Display| {
        tracing::warn!(error = %e, "github jwks fetch failed");
        api_error(
            request_id,
            StatusCode::BAD_GATEWAY,
            "UPSTREAM_ERROR",
            "cannot reach GitHub OIDC JWKS",
        )
    };
    let resp = state
        .proxy_client
        .get(&state.config.github_jwks_url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|e| upstream_err(&e))?;
    let jwks: serde_json::Value = resp.json().await.map_err(|e| {
        tracing::warn!(error = %e, "github jwks parse failed");
        api_error(
            request_id,
            StatusCode::BAD_GATEWAY,
            "UPSTREAM_ERROR",
            "invalid JWKS response from GitHub",
        )
    })?;
    *state.github_jwks.lock().await = Some((SystemTime::now(), jwks.clone()));
    Ok(jwks)
}

#[derive(Deserialize)]
pub(crate) struct GithubTokenRequest {
    pub(crate) github_token: String,
}

/// POST /v1/token/github — exchange a GitHub Actions OIDC token for a
/// keyden principal token. Unauthenticated bootstrap: the GitHub
/// signature is the credential, and the endpoint is rate-limited by
/// source IP in middleware. Pin `KEYDEN_GITHUB_AUDIENCE` to the
/// workflow's `audience:` input in production.
pub(crate) async fn issue_github_token(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(request_id): axum::extract::Extension<String>,
    headers: HeaderMap,
    Json(body): Json<GithubTokenRequest>,
) -> Result<Response, ApiError> {
    if state.config.github_owners.is_empty() {
        return Err(api_error(
            &request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "GitHub sign-in is off; set KEYDEN_GITHUB_OWNERS to the accounts you trust",
        ));
    }
    let jwks = github_jwks(&state, &request_id).await?;
    let claims = keyden_core::github::verify_github_token(
        &body.github_token,
        &jwks,
        Some(&state.config.github_audience),
    )
    .map_err(|e| {
        let code = match e {
            keyden_core::github::GithubError::Expired => "TOKEN_EXPIRED",
            _ => "UNAUTHENTICATED",
        };
        api_error(&request_id, StatusCode::UNAUTHORIZED, code, e.to_string())
    })?;
    let principal = keyden_core::github::principal_from_claims(&claims);
    let owner = principal
        .attributes
        .get("repository")
        .and_then(|r| r.split('/').next())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !state.config.github_owners.contains(&owner) {
        return Err(api_error(
            &request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            format!("GitHub account '{owner}' is not in KEYDEN_GITHUB_OWNERS"),
        ));
    }

    // Idempotent replay — same store as /v1/token, scoped to the
    // resolved principal.
    let idem_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty() && v.len() <= 255);
    if let Some(key) = idem_key {
        if let Some(stored) = state.idempotency.lock().await.get(&principal.id, key) {
            return Ok(replayed_response(&stored));
        }
    }

    match state.tokens.issue(&principal) {
        Ok(token) => {
            state.metrics.inc("keyden_tokens_issued_total", &[]);
            let mut event = AuditEvent::new("token.issue");
            event.request_id = Some(request_id.clone());
            event.principal_id = Some(principal.id.clone());
            event.principal_type = Some(format!("{:?}", principal.principal_type));
            event
                .extra
                .insert("auth_method".into(), "github-oidc".into());
            event.extra.insert(
                "repository".into(),
                principal.attributes["repository"].clone(),
            );
            if let Some(ev_name) = principal.attributes.get("event_name") {
                event.extra.insert("event_name".into(), ev_name.clone());
            }
            record_audit(&state, event).await;
            let out = json!({
                "object": "token",
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": 900,
                "principal": {
                    "id": principal.id,
                    "type": format!("{:?}", principal.principal_type),
                    "attributes": principal.attributes,
                },
            });
            if let Some(key) = idem_key {
                state
                    .idempotency
                    .lock()
                    .await
                    .insert(&principal.id, key, 200, out.clone());
            }
            Ok(Json(out).into_response())
        }
        Err(e) => Err(api_error(
            &request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            e.to_string(),
        )),
    }
}

// ---------- Generic OIDC exchange (K8s SA tokens, issue #3) ----------

/// Fetch (and cache per jwks_url) an OIDC issuer's JWKS document.
pub(crate) async fn oidc_jwks(
    state: &Arc<AppState>,
    jwks_url: &str,
    request_id: &str,
) -> Result<serde_json::Value, ApiError> {
    if let Some((at, jwks)) = state.oidc_jwks.lock().await.get(jwks_url) {
        if at.elapsed().is_ok_and(|e| e < GITHUB_JWKS_TTL) {
            return Ok(jwks.clone());
        }
    }
    let upstream_err = |e: &dyn std::fmt::Display| {
        tracing::warn!(error = %e, jwks_url, "oidc jwks fetch failed");
        api_error(
            request_id,
            StatusCode::BAD_GATEWAY,
            "UPSTREAM_ERROR",
            "cannot reach OIDC issuer JWKS",
        )
    };
    let resp = state
        .proxy_client
        .get(jwks_url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|e| upstream_err(&e))?;
    let jwks: serde_json::Value = resp.json().await.map_err(|e| {
        tracing::warn!(error = %e, jwks_url, "oidc jwks parse failed");
        api_error(
            request_id,
            StatusCode::BAD_GATEWAY,
            "UPSTREAM_ERROR",
            "invalid JWKS response from OIDC issuer",
        )
    })?;
    state
        .oidc_jwks
        .lock()
        .await
        .insert(jwks_url.to_string(), (SystemTime::now(), jwks.clone()));
    Ok(jwks)
}

#[derive(Deserialize)]
pub(crate) struct OidcTokenRequest {
    /// The OIDC JWT — e.g. a K8s projected ServiceAccount token.
    pub(crate) token: String,
}

/// POST /v1/token/oidc — exchange a JWT from a configured OIDC issuer
/// for a keyden principal token. Unauthenticated bootstrap like
/// `/v1/token/github`: the issuer's signature is the credential, and
/// the endpoint is rate-limited by source IP in middleware.
///
/// Configure trusted issuers with `KEYDEN_OIDC_ISSUERS`:
/// `[{"issuer":"https://oidc.eks...","jwks_url":"https://.../keys.json","audiences":["keyden"]}]`
pub(crate) async fn issue_oidc_token(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(request_id): axum::extract::Extension<String>,
    headers: HeaderMap,
    Json(body): Json<OidcTokenRequest>,
) -> Result<Response, ApiError> {
    if state.config.oidc_issuers.is_empty() {
        return Err(api_error(
            &request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "no OIDC issuers configured (KEYDEN_OIDC_ISSUERS)",
        ));
    }
    let iss = keyden_core::oidc::unverified_issuer(&body.token).ok_or_else(|| {
        api_error(
            &request_id,
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
            "token is not a decodable JWT",
        )
    })?;
    let issuer = state
        .config
        .oidc_issuers
        .iter()
        .find(|i| i.issuer == iss)
        .ok_or_else(|| {
            api_error(
                &request_id,
                StatusCode::UNAUTHORIZED,
                "UNAUTHENTICATED",
                format!("oidc issuer '{iss}' is not trusted"),
            )
        })?;
    let jwks = oidc_jwks(&state, &issuer.jwks_url, &request_id).await?;
    let claims = keyden_core::oidc::verify_oidc_token(&body.token, &jwks, issuer).map_err(|e| {
        let code = match e {
            keyden_core::oidc::OidcError::Expired => "TOKEN_EXPIRED",
            _ => "UNAUTHENTICATED",
        };
        api_error(&request_id, StatusCode::UNAUTHORIZED, code, e.to_string())
    })?;
    let principal = keyden_core::oidc::principal_from_oidc_claims(issuer, &claims);

    let idem_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty() && v.len() <= 255);
    if let Some(key) = idem_key {
        if let Some(stored) = state.idempotency.lock().await.get(&principal.id, key) {
            return Ok(replayed_response(&stored));
        }
    }

    match state.tokens.issue(&principal) {
        Ok(token) => {
            state.metrics.inc("keyden_tokens_issued_total", &[]);
            let mut event = AuditEvent::new("token.issue");
            event.request_id = Some(request_id.clone());
            event.principal_id = Some(principal.id.clone());
            event.principal_type = Some(format!("{:?}", principal.principal_type));
            event.extra.insert("auth_method".into(), "oidc".into());
            event.extra.insert("issuer".into(), issuer.issuer.clone());
            record_audit(&state, event).await;
            let out = json!({
                "object": "token",
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": 900,
                "principal": {
                    "id": principal.id,
                    "type": format!("{:?}", principal.principal_type),
                    "attributes": principal.attributes,
                },
            });
            if let Some(key) = idem_key {
                state
                    .idempotency
                    .lock()
                    .await
                    .insert(&principal.id, key, 200, out.clone());
            }
            Ok(Json(out).into_response())
        }
        Err(e) => Err(api_error(
            &request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            e.to_string(),
        )),
    }
}

// ---------- Admin: policy explain ----------
