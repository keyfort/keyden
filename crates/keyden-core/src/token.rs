//! Broker token issuance — short-lived Ed25519 JWTs (API.md §2.1).
//!
//! Workloads authenticate via mTLS (ADR-0008); `/v1/token` wraps the
//! resolved Principal into a signed JWT for CLI/human flows and for
//! callers that need a bearer credential downstream. Keys are loaded
//! from `KEYDEN_SIGNING_KEY` (PKCS8 PEM) or generated ephemerally in
//! dev — ephemeral keys invalidate tokens on restart, so production
//! MUST set the env var.

use base64::Engine as _;
use keyden_types::{Principal, PrincipalType};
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
    #[error("token expired")]
    Expired,
    #[error("invalid token: {0}")]
    Invalid(String),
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
    /// Approval-grant scope: present only on grant tokens minted after
    /// an approval decision (or break-glass). Scoped to exactly one
    /// secret_ref.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grant_secret_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grant_deliveries: Option<Vec<String>>,
    /// "approval" (default) or "breakglass" — distinguishes emergency
    /// grants for audit (`access.breakglass` on use, API.md §10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grant_kind: Option<String>,
    /// RFC 8705 sender-constraining: when present, the token is only
    /// valid on requests bearing the mTLS client certificate whose
    /// SHA-256 thumbprint (base64url, no pad) matches `x5t#S256`.
    #[serde(rename = "cnf", default, skip_serializing_if = "Option::is_none")]
    cnf: Option<Cnf>,
}

/// `cnf` claim (RFC 8705) — proof-of-possession binding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cnf {
    #[serde(rename = "x5t#S256")]
    pub x5t_s256: String,
}

/// Where a scoped grant came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantKind {
    /// Minted by an approval quorum (`POST .../decision`).
    Approval,
    /// Minted directly by an admin via `/admin/v1/breakglass`.
    Breakglass,
}

impl GrantKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approval => "approval",
            Self::Breakglass => "breakglass",
        }
    }
}

/// The narrowed scope carried by an approval-grant token.
#[derive(Debug, Clone)]
pub struct GrantScope {
    /// `backend/path` this grant covers — exact match, no globs.
    pub secret_ref: String,
    /// Delivery modes the grant permits (`inject`/`proxy`).
    pub deliveries: Vec<String>,
    /// Approval quorum vs. admin break-glass.
    pub kind: GrantKind,
}

impl GrantScope {
    /// Does this grant cover a request for `secret_ref_full`
    /// (`backend/path`, no version) over `delivery`?
    #[must_use]
    pub fn covers(&self, secret_ref_full: &str, delivery: &str) -> bool {
        self.secret_ref == secret_ref_full && self.deliveries.iter().any(|d| d == delivery)
    }
}

/// A verified token: the principal plus optional grant scope.
#[derive(Debug)]
pub struct VerifiedToken {
    pub principal: Principal,
    pub grant: Option<GrantScope>,
    /// JWT id — revocation lists match on this (API.md §2.6).
    pub jti: String,
    /// RFC 8705 `cnf.x5t#S256` — `Some` means the token is bound to a
    /// specific mTLS client certificate and MUST NOT be accepted on
    /// any other (or no) certificate.
    pub cnf_x5t_s256: Option<String>,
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

/// A new Ed25519 signing key as PKCS8 PEM, for `keyden init`.
pub fn generate_signing_key_pem() -> Result<String, String> {
    use base64::Engine as _;
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let der = ed25519_dalek::pkcs8::EncodePrivateKey::to_pkcs8_der(&signing)
        .map_err(|e| e.to_string())?;
    let body = base64::engine::general_purpose::STANDARD.encode(der.as_bytes());
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .filter_map(|c| std::str::from_utf8(c).ok())
        .collect();
    Ok(format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        lines.join("\n")
    ))
}

impl TokenIssuer {
    /// Load signing key from `KEYDEN_SIGNING_KEY` (PKCS8 PEM path) or
    /// generate an ephemeral Ed25519 keypair (dev only).
    pub fn from_env() -> Result<Self, TokenError> {
        let path = std::env::var_os("KEYDEN_SIGNING_KEY").filter(|p| !p.is_empty());
        Self::from_key_file(path.as_ref().map(std::path::Path::new))
    }

    /// Load the signing key from a PKCS8 PEM file, or generate an
    /// ephemeral key when no path is given.
    pub fn from_key_file(path: Option<&std::path::Path>) -> Result<Self, TokenError> {
        match path {
            Some(path) => {
                let pem = std::fs::read_to_string(path)
                    .map_err(|e| TokenError::Key(format!("read {}: {e}", path.display())))?;
                Self::from_pkcs8_pem(&pem, false)
            }
            None => {
                let mut seed = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
                let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
                let doc = ed25519_dalek::pkcs8::EncodePrivateKey::to_pkcs8_der(&signing)
                    .map_err(|e| TokenError::Key(e.to_string()))?;
                Self::from_pkcs8_der(doc.as_bytes(), true)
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

        let prefix = if ephemeral { "dev-keyden" } else { "keyden" };
        let kid = format!("{prefix}-{}", &ring_thumbprint(&x)[..16]);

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
        self.issue_inner(principal, None, None, None, None, self.ttl_secs)
    }

    /// Issue a sender-constrained token (RFC 8705): the JWT carries
    /// `cnf.x5t#S256` and is only accepted on requests presenting the
    /// mTLS client certificate with that SHA-256 thumbprint. Used when
    /// `/v1/token` is called over an mTLS-authenticated connection.
    pub fn issue_with_cnf(
        &self,
        principal: &Principal,
        x5t_s256: &str,
    ) -> Result<String, TokenError> {
        self.issue_inner(
            principal,
            None,
            None,
            None,
            Some(Cnf {
                x5t_s256: x5t_s256.to_string(),
            }),
            self.ttl_secs,
        )
    }

    /// Issue an approval-grant token: same signature/claims as a
    /// principal token, plus a scope pinning it to one `secret_ref`
    /// (`backend/path`) and the approved delivery modes. TTL is
    /// hard-capped at 1h regardless of the requested value (API.md §2.5).
    pub fn issue_grant(
        &self,
        principal: &Principal,
        secret_ref: &str,
        deliveries: &[String],
        ttl_secs: u64,
    ) -> Result<String, TokenError> {
        self.issue_inner(
            principal,
            Some(secret_ref.to_string()),
            Some(deliveries.to_vec()),
            Some("approval"),
            None,
            ttl_secs.min(3600),
        )
    }

    /// Issue a break-glass grant (API.md §10): same scoped shape as an
    /// approval grant but minted directly by an admin, capped at 4h.
    /// Non-renewable by construction — callers must request a new
    /// dual-approved grant to extend.
    pub fn issue_breakglass(
        &self,
        principal: &Principal,
        secret_ref: &str,
        deliveries: &[String],
        ttl_secs: u64,
    ) -> Result<String, TokenError> {
        self.issue_inner(
            principal,
            Some(secret_ref.to_string()),
            Some(deliveries.to_vec()),
            Some("breakglass"),
            None,
            ttl_secs.min(4 * 3600),
        )
    }

    fn issue_inner(
        &self,
        principal: &Principal,
        grant_secret_ref: Option<String>,
        grant_deliveries: Option<Vec<String>>,
        grant_kind: Option<&str>,
        cnf: Option<Cnf>,
        ttl_secs: u64,
    ) -> Result<String, TokenError> {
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
            exp: now + ttl_secs,
            jti: uuid::Uuid::now_v7().to_string(),
            grant_secret_ref,
            grant_deliveries,
            grant_kind: grant_kind.map(str::to_string),
            cnf,
        };
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        header.kid = Some(self.kid.clone());
        jsonwebtoken::encode(&header, &claims, &self.encoding_key)
            .map_err(|e| TokenError::Encode(e.to_string()))
    }

    /// Verify a bearer token and reconstruct the Principal it was
    /// issued for. Validates signature, issuer, audience, and expiry.
    pub fn verify(&self, token: &str) -> Result<Principal, TokenError> {
        self.verify_scoped(token).map(|v| v.principal)
    }

    /// Verify a bearer token and return the principal plus any
    /// approval-grant scope it carries.
    pub fn verify_scoped(&self, token: &str) -> Result<VerifiedToken, TokenError> {
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::EdDSA);
        validation.set_issuer(&[ISSUER]);
        validation.set_audience(&[AUDIENCE]);
        validation.validate_exp = true;
        let data = jsonwebtoken::decode::<Claims>(token, &self.verifying_key, &validation)
            .map_err(|e| {
                if *e.kind() == jsonwebtoken::errors::ErrorKind::ExpiredSignature {
                    TokenError::Expired
                } else {
                    TokenError::Invalid(e.to_string())
                }
            })?;
        let c = data.claims;
        let principal_type = match c.principal_type.to_ascii_lowercase().as_str() {
            "workload" => PrincipalType::Workload,
            "human" => PrincipalType::Human,
            "agent" => PrincipalType::Agent,
            other => {
                return Err(TokenError::Invalid(format!(
                    "unknown principal type '{other}'"
                )))
            }
        };
        // Partial grant claims are malformed — reject, don't guess.
        if c.grant_secret_ref.is_some() != c.grant_deliveries.is_some() {
            return Err(TokenError::Invalid("malformed grant claims".into()));
        }
        let grant = match (c.grant_secret_ref, c.grant_deliveries) {
            (Some(secret_ref), Some(deliveries)) => Some(GrantScope {
                secret_ref,
                deliveries,
                kind: match c.grant_kind.as_deref() {
                    Some("breakglass") => GrantKind::Breakglass,
                    _ => GrantKind::Approval,
                },
            }),
            _ => None,
        };
        Ok(VerifiedToken {
            jti: c.jti.clone(),
            principal: Principal {
                id: c.sub,
                principal_type,
                attributes: c.attributes,
            },
            grant,
            cnf_x5t_s256: c.cnf.map(|c| c.x5t_s256),
        })
    }

    /// Sign an arbitrary JSON payload as a compact JWS with the same
    /// Ed25519 key — used for action receipts (`X-Keyden-Receipt`).
    /// The payload must already contain `iss`/`aud`/`iat`; `typ` is
    /// set to `keyden-receipt` so verifiers can distinguish receipts
    /// from access tokens.
    pub fn sign_receipt(&self, payload: &Value) -> Result<String, TokenError> {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        header.kid = Some(self.kid.clone());
        header.typ = Some(RECEIPT_TYP.to_string());
        jsonwebtoken::encode(&header, payload, &self.encoding_key)
            .map_err(|e| TokenError::Encode(e.to_string()))
    }

    /// JWKS document for `/.well-known/jwks.json`.
    pub fn jwks(&self) -> Value {
        json!({ "keys": [self.public_jwk.clone()] })
    }

    pub fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }
}

/// Expected `aud` and header `typ` for signed action receipts.
/// Distinct from `AUDIENCE` so a receipt JWS can never verify as a
/// bearer access token.
pub const RECEIPT_AUDIENCE: &str = "keyden-receipt";
pub const RECEIPT_TYP: &str = "keyden-receipt";

/// Verify an `X-Keyden-Receipt` compact JWS offline against a Keyden
/// JWKS document (`/.well-known/jwks.json`). Returns the verified
/// receipt claims JSON.
///
/// Enforces:
/// - `alg == EdDSA`, `typ == "keyden-receipt"`, known `kid` in JWKS
/// - `iss == "keyden"`, `aud == "keyden-receipt"`
/// - the right format, and a `request_hash` that fits the request described
/// - cryptographic signature validity (receipts are historical proofs
///   of past actions, so `exp` is not required).
pub fn verify_receipt_with_jwks(jws: &str, jwks: &Value) -> Result<Value, TokenError> {
    let header = jsonwebtoken::decode_header(jws)
        .map_err(|e| TokenError::Invalid(format!("invalid receipt header: {e}")))?;
    if header.alg != jsonwebtoken::Algorithm::EdDSA {
        return Err(TokenError::Invalid(format!(
            "unsupported receipt alg {:?} — expected EdDSA",
            header.alg
        )));
    }
    if header.typ.as_deref() != Some(RECEIPT_TYP) {
        return Err(TokenError::Invalid(
            "token is not a keyden-receipt (bad typ header)".into(),
        ));
    }
    let kid = header
        .kid
        .ok_or_else(|| TokenError::Invalid("receipt header missing kid".into()))?;
    let jwk_value = jwks
        .get("keys")
        .and_then(|k| k.as_array())
        .and_then(|keys| {
            keys.iter()
                .find(|k| k.get("kid").and_then(|v| v.as_str()) == Some(kid.as_str()))
        })
        .ok_or_else(|| TokenError::Invalid(format!("unknown receipt signing key '{kid}'")))?;
    let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_value(jwk_value.clone())
        .map_err(|e| TokenError::Invalid(format!("invalid jwk: {e}")))?;
    let key = jsonwebtoken::DecodingKey::from_jwk(&jwk)
        .map_err(|e| TokenError::Invalid(format!("invalid jwk key: {e}")))?;

    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::EdDSA);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[RECEIPT_AUDIENCE]);
    validation.validate_exp = false;
    validation.required_spec_claims.clear();
    validation.required_spec_claims.insert("iss".to_string());
    validation.required_spec_claims.insert("aud".to_string());
    validation.required_spec_claims.insert("iat".to_string());

    let data = jsonwebtoken::decode::<Value>(jws, &key, &validation)
        .map_err(|e| TokenError::Invalid(format!("receipt verification failed: {e}")))?;
    crate::receipt::check_claims(&data.claims).map_err(TokenError::Invalid)?;
    Ok(data.claims)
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
    fn verify_roundtrip_and_rejects_garbage() {
        let issuer = TokenIssuer::from_env().unwrap();
        let p = Principal {
            id: "agent:deploy-bot".into(),
            principal_type: PrincipalType::Agent,
            attributes: [("team".to_string(), "platform".to_string())]
                .into_iter()
                .collect(),
        };
        let token = issuer.issue(&p).unwrap();
        let back = issuer.verify(&token).unwrap();
        assert_eq!(back.id, p.id);
        assert_eq!(back.principal_type, PrincipalType::Agent);
        assert_eq!(back.attributes["team"], "platform");

        assert!(issuer.verify("not-a-jwt").is_err());
        // A token signed by a different key must not verify.
        let other = TokenIssuer::from_env().unwrap();
        let foreign = other.issue(&p).unwrap();
        assert!(issuer.verify(&foreign).is_err());
    }

    #[test]
    fn grant_token_is_scoped_and_capped() {
        let issuer = TokenIssuer::from_env().unwrap();
        let p = Principal {
            id: "agent:support".into(),
            principal_type: PrincipalType::Agent,
            attributes: Default::default(),
        };
        // Request 2h — hard cap is 1h.
        let grant = issuer
            .issue_grant(&p, "aws-sm/prod/key", &["proxy".to_string()], 7200)
            .unwrap();
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::EdDSA);
        validation.set_issuer(&[ISSUER]);
        validation.set_audience(&[AUDIENCE]);
        let data =
            jsonwebtoken::decode::<Claims>(&grant, &issuer.verifying_key, &validation).unwrap();
        assert!(data.claims.exp - data.claims.iat <= 3600);
        assert_eq!(
            data.claims.grant_secret_ref.as_deref(),
            Some("aws-sm/prod/key")
        );

        let verified = issuer.verify_scoped(&grant).unwrap();
        let scope = verified.grant.unwrap();
        assert!(scope.covers("aws-sm/prod/key", "proxy"));
        assert!(!scope.covers("aws-sm/prod/key", "inject"));
        assert!(!scope.covers("aws-sm/prod/other", "proxy"));

        // Plain principal tokens carry no grant scope.
        let plain = issuer.issue(&p).unwrap();
        assert!(issuer.verify_scoped(&plain).unwrap().grant.is_none());
    }

    #[test]
    fn breakglass_grant_kind_and_cap() {
        let issuer = TokenIssuer::from_env().unwrap();
        let p = Principal {
            id: "dev".into(),
            principal_type: PrincipalType::Workload,
            attributes: Default::default(),
        };
        // Approval grants default to kind=approval; break-glass caps at 4h.
        let approval = issuer
            .issue_grant(&p, "static/x", &["inject".to_string()], 600)
            .unwrap();
        assert_eq!(
            issuer.verify_scoped(&approval).unwrap().grant.unwrap().kind,
            GrantKind::Approval
        );
        let bg = issuer
            .issue_breakglass(
                &p,
                "static/x",
                &["inject".to_string(), "proxy".to_string()],
                99999,
            )
            .unwrap();
        let scope = issuer.verify_scoped(&bg).unwrap().grant.unwrap();
        assert_eq!(scope.kind, GrantKind::Breakglass);
        assert!(scope.covers("static/x", "proxy"));
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::EdDSA);
        validation.set_issuer(&[ISSUER]);
        validation.set_audience(&[AUDIENCE]);
        let data = jsonwebtoken::decode::<Claims>(&bg, &issuer.verifying_key, &validation).unwrap();
        assert!(data.claims.exp - data.claims.iat <= 4 * 3600);
    }

    #[test]
    fn jwks_shape() {
        let issuer = TokenIssuer::from_env().unwrap();
        let jwks = issuer.jwks();
        assert_eq!(jwks["keys"][0]["kty"], "OKP");
        assert_eq!(jwks["keys"][0]["crv"], "Ed25519");
        assert!(jwks["keys"][0]["x"].is_string());
    }

    #[test]
    fn receipt_verifies_offline_and_cannot_act_as_bearer_token() {
        let issuer = TokenIssuer::from_env().unwrap();
        let facts = crate::receipt::RequestFacts::default();
        let mut request = json!(facts);
        request["request_hash"] = json!(facts.hash());
        let payload = json!({
            "iss": ISSUER,
            "aud": RECEIPT_AUDIENCE,
            "iat": 1_700_000_000u64,
            "jti": "rcpt_1",
            "receipt": "keyden-action-v1",
            "request": request,
        });
        let jws = issuer.sign_receipt(&payload).unwrap();
        let claims = verify_receipt_with_jwks(&jws, &issuer.jwks()).unwrap();
        assert_eq!(claims["jti"], "rcpt_1");
        assert_eq!(claims["request"]["request_hash"], facts.hash());

        // Security invariant: a receipt JWS must NEVER verify as a bearer token.
        assert!(issuer.verify_scoped(&jws).is_err());

        // And a bearer access token must NEVER verify as a receipt.
        let p = Principal {
            id: "agent:x".into(),
            principal_type: PrincipalType::Agent,
            attributes: Default::default(),
        };
        let access = issuer.issue(&p).unwrap();
        assert!(verify_receipt_with_jwks(&access, &issuer.jwks()).is_err());

        // A foreign JWKS key must fail verification.
        let other = TokenIssuer::from_env().unwrap();
        assert!(verify_receipt_with_jwks(&jws, &other.jwks()).is_err());
    }

    #[test]
    fn cnf_sender_constraining_round_trip() {
        let issuer = TokenIssuer::from_env().unwrap();
        let p = Principal {
            id: "agent:x".into(),
            principal_type: PrincipalType::Agent,
            attributes: Default::default(),
        };
        // Unconstrained token: no cnf claim.
        let plain = issuer.issue(&p).unwrap();
        assert!(issuer.verify_scoped(&plain).unwrap().cnf_x5t_s256.is_none());

        // Bound token carries cnf.x5t#S256 through the round trip.
        let bound = issuer.issue_with_cnf(&p, "thumbprint123").unwrap();
        let v = issuer.verify_scoped(&bound).unwrap();
        assert_eq!(v.cnf_x5t_s256.as_deref(), Some("thumbprint123"));

        // Grants never carry cnf (they're minted server-side).
        let grant = issuer
            .issue_grant(&p, "static/prod/x", &["proxy".into()], 300)
            .unwrap();
        assert!(issuer.verify_scoped(&grant).unwrap().cnf_x5t_s256.is_none());
    }
}
