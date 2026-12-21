//! GitHub Actions OIDC workload identity (API.md §2.1, ADR-0008 fallback).
//!
//! GitHub Actions jobs can mint an OIDC JWT (`ACTIONS_ID_TOKEN_REQUEST_*`)
//! signed by `https://token.actions.githubusercontent.com`. The broker
//! verifies it against GitHub's JWKS and exchanges it for a keyden
//! principal token — the same pattern Vault JWT auth and AWS IAM OIDC
//! use. Claims become principal attributes so policies can gate on
//! repository, workflow, environment, and event.
//!
//! This is a *bootstrap* path: the caller has no keyden identity yet,
//! so `/v1/token/github` sits outside principal resolution and is
//! rate-limited by source IP instead.

use keyden_types::{Principal, PrincipalType};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// GitHub's OIDC issuer — tokens must carry exactly this `iss`.
pub const GITHUB_OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";
/// Default JWKS endpoint for GitHub's signing keys.
pub const GITHUB_OIDC_JWKS_URL: &str =
    "https://token.actions.githubusercontent.com/.well-known/jwks";

#[derive(Debug, thiserror::Error)]
pub enum GithubError {
    #[error("invalid github token: {0}")]
    Invalid(String),
    #[error("github token expired")]
    Expired,
    #[error("github token audience mismatch")]
    AudienceMismatch,
}

/// Claims we care about from a GitHub Actions OIDC token. Unknown
/// claims are ignored; numeric claims arrive as JSON numbers and are
/// stringified into principal attributes.
#[derive(Debug, Deserialize)]
pub struct GithubClaims {
    pub iss: String,
    /// GitHub sends `aud` as a string; tolerate arrays too.
    pub aud: Value,
    pub sub: String,
    pub repository: String,
    pub repository_owner: String,
    #[serde(default)]
    pub event_name: Option<String>,
    #[serde(default)]
    pub workflow: Option<String>,
    #[serde(default)]
    pub workflow_ref: Option<String>,
    #[serde(default)]
    pub job_workflow_ref: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub runner_environment: Option<String>,
    #[serde(rename = "ref", default)]
    pub git_ref: Option<String>,
    #[serde(default)]
    pub sha: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub run_id: Option<Value>,
    #[serde(default)]
    pub run_number: Option<Value>,
    #[serde(default)]
    pub run_attempt: Option<Value>,
    #[serde(default)]
    pub iat: Option<u64>,
    #[serde(default)]
    pub exp: Option<u64>,
    #[serde(default)]
    pub jti: Option<String>,
}

/// Verify a GitHub Actions OIDC token against GitHub's JWKS document.
///
/// `expected_aud`: when `Some`, the token's `aud` claim must contain it
/// (set via the workflow's `audience:` input). When `None` any audience
/// is accepted — dev mode only; production should pin
/// `KEYDEN_GITHUB_AUDIENCE`.
pub fn verify_github_token(
    token: &str,
    jwks: &Value,
    expected_aud: Option<&str>,
) -> Result<GithubClaims, GithubError> {
    let header = jsonwebtoken::decode_header(token)
        .map_err(|e| GithubError::Invalid(format!("bad header: {e}")))?;
    if header.alg != jsonwebtoken::Algorithm::RS256 {
        return Err(GithubError::Invalid(format!(
            "unsupported alg {:?} — GitHub OIDC uses RS256",
            header.alg
        )));
    }
    let kid = header
        .kid
        .ok_or_else(|| GithubError::Invalid("missing kid".into()))?;
    let jwk_value = jwks
        .get("keys")
        .and_then(|k| k.as_array())
        .and_then(|keys| {
            keys.iter()
                .find(|k| k.get("kid").and_then(|v| v.as_str()) == Some(kid.as_str()))
        })
        .ok_or_else(|| GithubError::Invalid(format!("unknown signing key '{kid}'")))?;
    let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_value(jwk_value.clone())
        .map_err(|e| GithubError::Invalid(format!("bad jwk: {e}")))?;
    let key = jsonwebtoken::DecodingKey::from_jwk(&jwk)
        .map_err(|e| GithubError::Invalid(format!("bad jwk: {e}")))?;

    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.set_issuer(&[GITHUB_OIDC_ISSUER]);
    validation.validate_exp = true;
    // Audience checked manually below — GitHub's `aud` is a plain
    // string and we want a clear MISMATCH error, not a decode error.
    validation.validate_aud = false;

    let data = jsonwebtoken::decode::<GithubClaims>(token, &key, &validation).map_err(|e| {
        if *e.kind() == jsonwebtoken::errors::ErrorKind::ExpiredSignature {
            GithubError::Expired
        } else {
            GithubError::Invalid(e.to_string())
        }
    })?;
    let claims = data.claims;

    if claims.iss != GITHUB_OIDC_ISSUER {
        return Err(GithubError::Invalid(format!(
            "unexpected issuer '{}'",
            claims.iss
        )));
    }
    if claims.repository.is_empty() || claims.repository_owner.is_empty() {
        return Err(GithubError::Invalid(
            "token missing repository claims".into(),
        ));
    }
    if let Some(expected) = expected_aud {
        let ok = match &claims.aud {
            Value::String(s) => s == expected,
            Value::Array(items) => items.iter().any(|v| v.as_str() == Some(expected)),
            _ => false,
        };
        if !ok {
            return Err(GithubError::AudienceMismatch);
        }
    }
    Ok(claims)
}

/// Map verified GitHub claims to a keyden [`Principal`].
///
/// Identity is repo-scoped: `github:{owner}/{repo}`. Workflow,
/// environment, event, and ref granularity lives in attributes so
/// policies can narrow with `when.principal.match.attributes` — e.g.
/// only `environment: [production]` jobs may read prod secrets.
pub fn principal_from_claims(c: &GithubClaims) -> Principal {
    let mut attributes = BTreeMap::new();
    let mut put = |k: &str, v: Option<&str>| {
        if let Some(v) = v.filter(|s| !s.is_empty()) {
            attributes.insert(k.to_string(), v.to_string());
        }
    };
    put("repository", Some(c.repository.as_str()));
    put("repository_owner", Some(c.repository_owner.as_str()));
    put("event_name", c.event_name.as_deref());
    put("workflow", c.workflow.as_deref());
    put("workflow_ref", c.workflow_ref.as_deref());
    put("job_workflow_ref", c.job_workflow_ref.as_deref());
    put("environment", c.environment.as_deref());
    put("runner_environment", c.runner_environment.as_deref());
    put("git_ref", c.git_ref.as_deref());
    put("sha", c.sha.as_deref());
    put("actor", c.actor.as_deref());
    for (k, v) in [
        ("run_id", &c.run_id),
        ("run_number", &c.run_number),
        ("run_attempt", &c.run_attempt),
    ] {
        if let Some(v) = v {
            attributes.insert(k.to_string(), value_to_string(v));
        }
    }
    Principal {
        id: format!("github:{}", c.repository),
        principal_type: PrincipalType::Workload,
        attributes,
    }
}

fn value_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use serde_json::json;

    fn b64url(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    /// Mint a test RSA keypair; returns (JWKS document, private PEM
    /// for signing test tokens).
    fn test_key_and_jwks() -> (Value, String) {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        use rsa::traits::PublicKeyParts;
        use rsa::RsaPrivateKey;
        let mut rng = rand::thread_rng();
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pub_key = priv_key.to_public_key();
        let pem = priv_key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF).unwrap();
        let jwks = json!({
            "keys": [{
                "kty": "RSA",
                "kid": "test-key-1",
                "use": "sig",
                "alg": "RS256",
                "n": b64url(&pub_key.n().to_bytes_be()),
                "e": b64url(&pub_key.e().to_bytes_be()),
            }]
        });
        (jwks, pem.to_string())
    }

    fn sign(claims: &Value, pem: &str, kid: &str) -> String {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some(kid.to_string());
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
        jsonwebtoken::encode(&header, claims, &key).unwrap()
    }

    fn claims_json() -> Value {
        json!({
            "iss": GITHUB_OIDC_ISSUER,
            "aud": "keyden",
            "sub": "repo:myorg/myrepo:ref:refs/heads/main",
            "repository": "myorg/myrepo",
            "repository_owner": "myorg",
            "event_name": "push",
            "workflow_ref": "myorg/myrepo/.github/workflows/ci.yml@refs/heads/main",
            "environment": "production",
            "runner_environment": "github-hosted",
            "ref": "refs/heads/main",
            "sha": "abc123",
            "actor": "octocat",
            "run_id": 12345,
            "run_number": 7,
            "run_attempt": 1,
            "iat": 1000,
            "exp": 9999999999u64,
            "jti": "x"
        })
    }

    #[test]
    fn verify_and_map_claims() {
        let (jwks, pem) = test_key_and_jwks();
        let token = sign(&claims_json(), &pem, "test-key-1");
        let claims = verify_github_token(&token, &jwks, Some("keyden")).unwrap();
        assert_eq!(claims.repository, "myorg/myrepo");

        let p = principal_from_claims(&claims);
        assert_eq!(p.id, "github:myorg/myrepo");
        assert_eq!(p.principal_type, PrincipalType::Workload);
        assert_eq!(p.attributes["environment"], "production");
        assert_eq!(p.attributes["git_ref"], "refs/heads/main");
        assert_eq!(p.attributes["run_id"], "12345");
        assert_eq!(p.attributes["repository"], "myorg/myrepo");
    }

    #[test]
    fn rejects_wrong_audience_and_issuer() {
        let (jwks, pem) = test_key_and_jwks();
        let token = sign(&claims_json(), &pem, "test-key-1");
        assert!(matches!(
            verify_github_token(&token, &jwks, Some("other")),
            Err(GithubError::AudienceMismatch)
        ));
        // No expected audience → accepted.
        assert!(verify_github_token(&token, &jwks, None).is_ok());

        let mut bad = claims_json();
        bad["iss"] = json!("https://evil.example.com");
        let bad_token = sign(&bad, &pem, "test-key-1");
        assert!(verify_github_token(&bad_token, &jwks, None).is_err());
    }

    #[test]
    fn rejects_unknown_kid_and_garbage() {
        let (jwks, pem) = test_key_and_jwks();
        let token = sign(&claims_json(), &pem, "other-key");
        assert!(verify_github_token(&token, &jwks, None).is_err());
        assert!(verify_github_token("not-a-jwt", &jwks, None).is_err());
    }
}
