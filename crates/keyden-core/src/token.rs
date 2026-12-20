//! Broker token issuance — short-lived Ed25519 JWTs (API.md §2.1).
//!
//! Workloads authenticate via mTLS (ADR-0008); `/v1/token` wraps the
//! resolved Principal into a signed JWT for CLI/human flows and for
//! callers that need a bearer credential downstream. Keys are loaded
//! from `KEYDEN_SIGNING_KEY` (PKCS8 PEM) or generated ephemerally in
//! dev — ephemeral keys invalidate tokens on restart, so production
//! MUST set the env var.

use base64::Engine as _;
use keyden_types::Principal;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_TTL_SECS: u64 = 15 * 60;
const ISSUER: &str = "keyden";
const AUDIENCE: &str = "keyden";

#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("signing key error: {0}")]
    Key(String),
    #[error("jwt encode failed: {0}")]
    Encode(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    #[serde(rename = "type")]
    principal_type: String,
    attributes: BTreeMap<String, String>,
    iat: u64,
    exp: u64,
    jti: String,
}

/// Issues and describes broker access tokens.
pub struct TokenIssuer {
    encoding_key: jsonwebtoken::EncodingKey,
    verifying_key: jsonwebtoken::DecodingKey,
    kid: String,
    public_jwk: Value,
    ttl_secs: u64,
    ephemeral: bool,
}

impl std::fmt::Debug for TokenIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenIssuer")
            .field("kid", &self.kid)
            .field("ephemeral", &self.ephemeral)
            .finish_non_exhaustive()
    }
}

impl TokenIssuer {
    /// Load signing key from `KEYDEN_SIGNING_KEY` (PKCS8 PEM path) or
    /// generate an ephemeral Ed25519 keypair (dev only).
    pub fn from_env() -> Result<Self, TokenError> {
        match std::env::var("KEYDEN_SIGNING_KEY") {
            Ok(path) if !path.is_empty() => {
                let pem = std::fs::read_to_string(&path)
                    .map_err(|e| TokenError::Key(format!("read {path}: {e}")))?;
                Self::from_pkcs8_pem(&pem, false)
            }
            _ => {
                let signing = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
                let doc = ed25519_dalek::pkcs8::EncodePrivateKey::to_pkcs8_der(&signing)
                    .map_err(|e| TokenError::Key(e.to_string()))?;
                let mut issuer = Self::from_pkcs8_der(doc.as_bytes(), true)?;
                issuer.kid = format!("dev-{}", &issuer.kid);
                Ok(issuer)
            }
        }
    }

    fn from_pkcs8_pem(pem: &str, ephemeral: bool) -> Result<Self, TokenError> {
        let key = rustls_pemfile::private_key(&mut pem.as_bytes())
            .map_err(|e| TokenError::Key(format!("parse pem: {e}")))?
            .ok_or_else(|| TokenError::Key("no private key in PEM".into()))?;
        let der = match &key {
            rustls_pki_types::PrivateKeyDer::Pkcs8(d) => d.secret_pkcs8_der().to_vec(),
            rustls_pki_types::PrivateKeyDer::Sec1(d) => d.secret_sec1_der().to_vec(),
            _ => {
                return Err(TokenError::Key(
                    "unsupported key type (need PKCS8/SEC1)".into(),
                ))
            }
        };
        Self::from_pkcs8_der(&der, ephemeral)
    }

    fn from_pkcs8_der(der: &[u8], ephemeral: bool) -> Result<Self, TokenError> {
        use ed25519_dalek::pkcs8::DecodePrivateKey;
        let signing = ed25519_dalek::SigningKey::from_pkcs8_der(der)
            .map_err(|e| TokenError::Key(format!("parse pkcs8 der: {e}")))?;
        let verifying = signing.verifying_key();
        let public_bytes = verifying.to_bytes();

        let encoding_key = jsonwebtoken::EncodingKey::from_ed_der(der);
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public_bytes);
        let verifying_key = jsonwebtoken::DecodingKey::from_ed_components(&x)
            .map_err(|e| TokenError::Key(format!("verifying key: {e}")))?;

        let kid = format!("keyden-{}", &ring_thumbprint(&x)[..16]);

        let public_jwk = json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": x,
            "kid": kid,
            "alg": "EdDSA",
            "use": "sig",
        });

        Ok(Self {
            encoding_key,
            verifying_key,
            kid,
            public_jwk,
            ttl_secs: std::env::var("KEYDEN_TOKEN_TTL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(DEFAULT_TTL_SECS),
            ephemeral,
        })
    }

    /// Issue a signed JWT for the given principal.
    pub fn issue(&self, principal: &Principal) -> Result<String, TokenError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let claims = Claims {
            iss: ISSUER.to_string(),
            aud: AUDIENCE.to_string(),
            sub: principal.id.clone(),
            principal_type: format!("{:?}", principal.principal_type),
            attributes: principal.attributes.clone(),
            iat: now,
            exp: now + self.ttl_secs,
            jti: uuid::Uuid::now_v7().to_string(),
        };
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        header.kid = Some(self.kid.clone());
        jsonwebtoken::encode(&header, &claims, &self.encoding_key)
            .map_err(|e| TokenError::Encode(e.to_string()))
    }

    /// JWKS document for `/.well-known/jwks.json`.
    pub fn jwks(&self) -> Value {
        json!({ "keys": [self.public_jwk.clone()] })
    }

    pub fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }

    #[allow(dead_code)]
    fn verifying_key(&self) -> &jsonwebtoken::DecodingKey {
        &self.verifying_key
    }
}

fn ring_thumbprint(x: &str) -> String {
    use base64::Engine;
    use sha2::Digest;
    let digest = sha2::Sha256::digest(x.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyden_types::PrincipalType;

    #[test]
    fn issue_and_verify_roundtrip() {
        let issuer = TokenIssuer::from_env().unwrap();
        let p = Principal {
            id: "spiffe://keyden.dev/ns/ml/sa/trainer".into(),
            principal_type: PrincipalType::Agent,
            attributes: [("namespace".to_string(), "ml".to_string())]
                .into_iter()
                .collect(),
        };
        let token = issuer.issue(&p).unwrap();
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::EdDSA);
        validation.set_issuer(&[ISSUER]);
        validation.set_audience(&[AUDIENCE]);
        let data =
            jsonwebtoken::decode::<Claims>(&token, &issuer.verifying_key, &validation).unwrap();
        assert_eq!(data.claims.sub, p.id);
        assert_eq!(data.claims.principal_type, "Agent");
        assert_eq!(data.claims.attributes["namespace"], "ml");
        assert!(data.claims.exp > data.claims.iat);
    }

    #[test]
    fn jwks_shape() {
        let issuer = TokenIssuer::from_env().unwrap();
        let jwks = issuer.jwks();
        assert_eq!(jwks["keys"][0]["kty"], "OKP");
        assert_eq!(jwks["keys"][0]["crv"], "Ed25519");
        assert!(jwks["keys"][0]["x"].is_string());
    }
}
