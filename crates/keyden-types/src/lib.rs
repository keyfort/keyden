//! Shared types for Keyden.
//!
//! Inviolable rule: secret material is only ever represented by
//! [`SecretValue`], which wraps `secrecy::SecretString`. It cannot be
//! Debug-printed, logged, or accidentally serialized.

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// What kind of identity a principal represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PrincipalType {
    #[serde(alias = "workload")]
    Workload,
    #[serde(alias = "human")]
    Human,
    #[serde(alias = "agent")]
    Agent,
}

/// An authenticated identity resolved by the Identity Plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Principal {
    pub id: String,
    #[serde(rename = "type")]
    pub principal_type: PrincipalType,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

/// A parsed secret reference of the form `backend/path/to/secret`.
///
/// Examples: `aws-sm/prod/db/password`, `vault/secret/data/app/api-key`,
/// `static/dev/test`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SecretRef {
    pub backend: String,
    pub path: String,
}

#[derive(Debug, thiserror::Error)]
pub enum RefError {
    #[error("secret ref must be of the form 'backend/path', got '{0}'")]
    InvalidFormat(String),
    #[error("secret ref has empty backend or path")]
    EmptyComponent,
}

impl SecretRef {
    pub fn parse(s: &str) -> Result<Self, RefError> {
        let (backend, path) = s
            .split_once('/')
            .ok_or_else(|| RefError::InvalidFormat(s.to_string()))?;
        if backend.is_empty() || path.is_empty() {
            return Err(RefError::EmptyComponent);
        }
        Ok(Self {
            backend: backend.to_string(),
            path: path.to_string(),
        })
    }

    /// Full reference string `backend/path` — used for policy matching
    /// and audit logs.
    #[must_use]
    pub fn as_full(&self) -> String {
        format!("{}/{}", self.backend, self.path)
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.backend, self.path)
    }
}

/// Secret material. The inner value cannot be Debug-formatted or
/// serialized — enforced by `secrecy` at compile time.
#[derive(Clone)]
pub struct SecretValue(SecretString);

impl SecretValue {
    pub fn new(s: impl Into<String>) -> Self {
        Self(SecretString::from(s.into()))
    }

    /// Access the plaintext. Call sites must be audited — this is the
    /// only place secret bytes leave the type system.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

/// Per-request context passed to connectors and the policy engine.
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub request_id: String,
    pub principal: Principal,
}

/// Operations a policy rule can govern. v1 backends are read-only;
/// `Write`/`Rotate` parse but are denied by policy validation until
/// Phase 1.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Read,
    List,
    Write,
    Rotate,
}

impl Operation {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Operation::Read => "read",
            Operation::List => "list",
            Operation::Write => "write",
            Operation::Rotate => "rotate",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "read" => Some(Operation::Read),
            "list" => Some(Operation::List),
            "write" => Some(Operation::Write),
            "rotate" => Some(Operation::Rotate),
            _ => None,
        }
    }
}
