//! Shared types for Keyden.
//!
//! Inviolable rule: secret material is only ever represented by
//! [`SecretValue`], which wraps `secrecy::SecretString`. It cannot be
//! Debug-printed, logged, or accidentally serialized.

use secrecy::{ExposeSecret, SecretSlice};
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

impl PrincipalType {
    /// Lowercase API name: `workload`, `human`, or `agent`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Workload => "workload",
            Self::Human => "human",
            Self::Agent => "agent",
        }
    }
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
/// `static/dev/test`. An optional `#version` suffix pins a backend
/// version (`aws-sm/prod/db/password#AWSPREVIOUS`) — `#` is not a legal
/// character in AWS SM names, so it can't collide with the path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SecretRef {
    pub backend: String,
    pub path: String,
    pub version: Option<String>,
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
        let (backend, rest) = s
            .split_once('/')
            .ok_or_else(|| RefError::InvalidFormat(s.to_string()))?;
        let (path, version) = match rest.split_once('#') {
            Some((p, v)) if !v.is_empty() => (p, Some(v.to_string())),
            Some(_) => return Err(RefError::EmptyComponent),
            None => (rest, None),
        };
        if backend.is_empty() || path.is_empty() {
            return Err(RefError::EmptyComponent);
        }
        Ok(Self {
            backend: backend.to_string(),
            path: path.to_string(),
            version,
        })
    }

    /// Full reference string `backend/path` — used for policy matching
    /// and audit logs. Version suffix is excluded: policy governs the
    /// secret, not the version.
    #[must_use]
    pub fn as_full(&self) -> String {
        format!("{}/{}", self.backend, self.path)
    }

    /// Full reference including `#version` when pinned — for audit logs.
    #[must_use]
    pub fn as_full_with_version(&self) -> String {
        match &self.version {
            Some(v) => format!("{}/{}#{}", self.backend, self.path, v),
            None => self.as_full(),
        }
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.version {
            Some(v) => write!(f, "{}/{}#{}", self.backend, self.path, v),
            None => write!(f, "{}/{}", self.backend, self.path),
        }
    }
}

/// Secret material. The inner value cannot be Debug-formatted or
/// serialized — enforced by `secrecy` at compile time. Stored as raw
/// bytes so binary secrets (keys, tokens, certs) round-trip losslessly.
#[derive(Clone)]
pub struct SecretValue(SecretSlice<u8>);

impl SecretValue {
    /// From raw bytes — the correct constructor for binary secrets.
    pub fn new_bytes(b: impl Into<Vec<u8>>) -> Self {
        Self(secrecy::SecretBox::new(b.into().into_boxed_slice()))
    }

    /// From a UTF-8 string.
    pub fn new_str(s: impl Into<String>) -> Self {
        Self::new_bytes(s.into().into_bytes())
    }

    /// Backwards-compatible alias for `new_str`.
    pub fn new(s: impl Into<String>) -> Self {
        Self::new_str(s)
    }

    /// Access the plaintext bytes. Call sites must be audited — this is
    /// the only place secret bytes leave the type system.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose_secret()
    }

    /// UTF-8 view when the secret is text. Returns `None` for binary.
    #[must_use]
    pub fn expose_str(&self) -> Option<&str> {
        std::str::from_utf8(self.expose()).ok()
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
    /// Client IP — evaluated against `when.source_cidr` policy clauses.
    /// `None` when the source is unknown (e.g. unix socket, dev mode
    /// without peer info); CIDR clauses simply won't match.
    pub source_ip: Option<std::net::IpAddr>,
    /// Request time — evaluated against `when.time` policy clauses.
    pub timestamp: std::time::SystemTime,
}

impl RequestContext {
    /// Minimal context for tests and CLI paths that have no transport
    /// metadata (no source IP, current time).
    #[must_use]
    pub fn for_test(principal: Principal) -> Self {
        Self {
            request_id: uuid::Uuid::now_v7().to_string(),
            principal,
            source_ip: None,
            timestamp: std::time::SystemTime::now(),
        }
    }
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
