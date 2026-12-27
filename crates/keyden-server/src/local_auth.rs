//! Local credentials and console sign-in.
//!
//! A local install has two credentials: one for the operator and one
//! that starts agent sessions (see `keyden_core::home`). The console
//! never handles the operator credential. `keyden ui` trades it for a
//! short-lived, single-use code, and the browser trades the code for a
//! console token that lives in memory and dies with the broker.

use crate::authn::{AuthMethod, CallerAuth};
use crate::error::{api_error, ApiError};
use crate::state::AppState;
use axum::{extract::State, http::StatusCode, Extension, Json};
use keyden_core::audit::AuditEvent;
use keyden_core::home::{random_token, LocalCredentials, AGENT_PREFIX, OPERATOR_PREFIX};
use keyden_core::starter_policy::OPERATOR_ROLE;
use keyden_types::{Principal, PrincipalType, RequestContext};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

const CONSOLE_PREFIX: &str = "kd_con_";
const CODE_PREFIX: &str = "kd_code_";
const CODE_TTL: Duration = Duration::from_secs(60);
const CONSOLE_TTL: Duration = Duration::from_secs(12 * 3600);
/// Bounds memory if codes are requested in a loop.
const MAX_ENTRIES: usize = 256;

pub(crate) const OPERATOR_ID: &str = "operator:local";
pub(crate) const AGENT_ID: &str = "agent:local";

pub(crate) fn is_local_token(token: &str) -> bool {
    [OPERATOR_PREFIX, AGENT_PREFIX, CONSOLE_PREFIX]
        .iter()
        .any(|p| token.starts_with(p))
}

fn operator_principal() -> Principal {
    Principal {
        id: OPERATOR_ID.into(),
        principal_type: PrincipalType::Human,
        attributes: [("role".to_string(), OPERATOR_ROLE.to_string())].into(),
    }
}

fn agent_principal() -> Principal {
    Principal {
        id: AGENT_ID.into(),
        principal_type: PrincipalType::Agent,
        attributes: Default::default(),
    }
}

fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Verifies local credentials. Only digests are kept, and comparing
/// digests leaks nothing useful about the token through timing.
#[derive(Default)]
pub(crate) struct LocalAuth {
    credentials: Option<([u8; 32], [u8; 32])>,
    grants: std::sync::Mutex<HashMap<[u8; 32], Instant>>,
}

impl LocalAuth {
    pub(crate) fn new(credentials: Option<&LocalCredentials>) -> Self {
        let hash = |s: &keyden_types::SecretValue| digest(s.expose_str().unwrap_or_default());
        Self {
            credentials: credentials.map(|c| (hash(&c.operator), hash(&c.agent))),
            grants: Default::default(),
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.credentials.is_some()
    }

    pub(crate) fn authenticate(&self, token: &str) -> Option<(Principal, AuthMethod)> {
        let (operator, agent) = self.credentials.as_ref()?;
        let presented = digest(token);
        if token.starts_with(OPERATOR_PREFIX) && presented == *operator {
            return Some((operator_principal(), AuthMethod::LocalOperator));
        }
        if token.starts_with(AGENT_PREFIX) && presented == *agent {
            return Some((agent_principal(), AuthMethod::LocalAgent));
        }
        let live = token.starts_with(CONSOLE_PREFIX)
            && self
                .grants
                .lock()
                .unwrap()
                .get(&presented)
                .is_some_and(|expires| *expires > Instant::now());
        live.then(|| (operator_principal(), AuthMethod::LocalOperator))
    }

    fn issue(&self, prefix: &str, ttl: Duration) -> Option<String> {
        let now = Instant::now();
        let mut grants = self.grants.lock().unwrap();
        grants.retain(|_, expires| *expires > now);
        if grants.len() >= MAX_ENTRIES {
            return None;
        }
        let token = random_token(prefix);
        grants.insert(digest(&token), now + ttl);
        Some(token)
    }

    /// Exchange a login code for a console token. The code works once.
    fn redeem(&self, code: &str) -> Option<String> {
        if !code.starts_with(CODE_PREFIX) {
            return None;
        }
        let expires = self.grants.lock().unwrap().remove(&digest(code))?;
        if expires <= Instant::now() {
            return None;
        }
        self.issue(CONSOLE_PREFIX, CONSOLE_TTL)
    }

    fn revoke(&self, token: &str) {
        self.grants.lock().unwrap().remove(&digest(token));
    }
}

fn busy(request_id: &str) -> ApiError {
    api_error(
        request_id,
        StatusCode::TOO_MANY_REQUESTS,
        "RATE_LIMITED",
        "too many open console sign-ins; try again in a minute",
    )
}

/// `POST /v1/console/code`: a single-use code for `keyden ui`.
pub(crate) async fn create_code(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller): Extension<CallerAuth>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if caller.method != AuthMethod::LocalOperator {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            "only the local operator can open the console this way",
        ));
    }
    let code = state
        .local_auth
        .issue(CODE_PREFIX, CODE_TTL)
        .ok_or_else(|| busy(&ctx.request_id))?;
    Ok(Json(json!({
        "object": "console_code",
        "code": code,
        "expires_in": CODE_TTL.as_secs(),
    })))
}

#[derive(Deserialize)]
pub(crate) struct LoginRequest {
    code: String,
}

/// `POST /v1/console/login`: public, rate limited by address. Trades a
/// code for a console token.
pub(crate) async fn login(
    State(state): State<Arc<AppState>>,
    Extension(request_id): Extension<String>,
    Json(body): Json<LoginRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let token = state.local_auth.redeem(&body.code).ok_or_else(|| {
        api_error(
            &request_id,
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
            "this sign-in link has expired or was already used; run `keyden ui` again",
        )
    })?;
    let mut event = AuditEvent::new("console.login");
    event.request_id = Some(request_id);
    event.principal_id = Some(OPERATOR_ID.into());
    crate::audit::record_audit(&state, event).await;
    Ok(Json(json!({
        "object": "console_session",
        "token": token,
        "expires_in": CONSOLE_TTL.as_secs(),
    })))
}

#[derive(Deserialize)]
pub(crate) struct ProofRequest {
    role: String,
    nonce: String,
}

/// `POST /v1/broker/proof`: public. Lets the CLI check that this is its
/// own broker before it sends a credential (see `home::broker_proof`).
pub(crate) async fn prove(
    State(state): State<Arc<AppState>>,
    Extension(request_id): Extension<String>,
    Json(body): Json<ProofRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let digest = state
        .local_auth
        .credentials
        .as_ref()
        .and_then(|(operator, agent)| match body.role.as_str() {
            "operator" => Some(operator),
            "agent" => Some(agent),
            _ => None,
        })
        .filter(|_| (16..=128).contains(&body.nonce.len()))
        .ok_or_else(|| {
            api_error(
                &request_id,
                StatusCode::BAD_REQUEST,
                "VALIDATION",
                "this broker has no such local credential, or the nonce is not 16 to 128 bytes",
            )
        })?;
    let proof = keyden_core::home::broker_proof(digest, state.config.bind.port(), &body.nonce);
    Ok(Json(json!({ "object": "broker_proof", "proof": proof })))
}

/// `DELETE /v1/console/session`: sign out.
pub(crate) async fn logout(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> StatusCode {
    if let Some(token) = crate::authn::bearer_token(&headers) {
        state.local_auth.revoke(token);
    }
    StatusCode::NO_CONTENT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operator_and_agent_are_different_people() {
        let creds = LocalCredentials::generate();
        let auth = LocalAuth::new(Some(&creds));
        let (op, method) = auth
            .authenticate(creds.operator.expose_str().unwrap())
            .unwrap();
        assert_eq!(
            (op.id.as_str(), method),
            (OPERATOR_ID, AuthMethod::LocalOperator)
        );
        let (agent, method) = auth
            .authenticate(creds.agent.expose_str().unwrap())
            .unwrap();
        assert_eq!(
            (agent.id.as_str(), method),
            (AGENT_ID, AuthMethod::LocalAgent)
        );
        assert!(auth.authenticate("kd_op_guess").is_none());
        assert!(LocalAuth::new(None).authenticate("kd_op_guess").is_none());
    }

    #[test]
    fn login_codes_work_once_and_console_tokens_can_be_revoked() {
        let auth = LocalAuth::new(Some(&LocalCredentials::generate()));
        let code = auth.issue(CODE_PREFIX, CODE_TTL).unwrap();
        assert!(auth.authenticate(&code).is_none(), "a code is not a token");
        let token = auth.redeem(&code).unwrap();
        assert!(auth.redeem(&code).is_none());
        assert!(auth.authenticate(&token).is_some());
        auth.revoke(&token);
        assert!(auth.authenticate(&token).is_none());

        let stale = auth.issue(CODE_PREFIX, Duration::ZERO).unwrap();
        assert!(auth.redeem(&stale).is_none());
    }
}
