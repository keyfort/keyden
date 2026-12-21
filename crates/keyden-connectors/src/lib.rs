//! Secret backend connectors.
//!
//! Every backend implements [`Connector`]. Connectors NEVER log secret
//! values — `fetch` returns a [`SecretValue`] which cannot be
//! Debug-formatted.

use async_trait::async_trait;
use keyden_types::{RequestContext, SecretRef, SecretValue};
use std::collections::BTreeMap;

#[derive(Debug, thiserror::Error)]
pub enum ConnectorError {
    #[error("backend '{0}' not found")]
    UnknownBackend(String),
    #[error("secret not found: {0}")]
    NotFound(String),
    #[error("backend error: {0}")]
    Backend(String),
    #[error("connector not implemented yet: {0}")]
    Unimplemented(&'static str),
}

#[derive(Debug, Clone)]
pub struct SecretMeta {
    pub name: String,
    pub tags: BTreeMap<String, String>,
    pub last_rotated_at: Option<String>,
}

/// Uniform interface every secret backend implements.
#[async_trait]
pub trait Connector: Send + Sync {
    /// Backend name as used in secret refs, e.g. `aws-sm`, `vault`.
    fn name(&self) -> &'static str;

    /// Fetch a secret value. The only place plaintext leaves a backend.
    async fn fetch(
        &self,
        ctx: &RequestContext,
        r: &SecretRef,
    ) -> Result<SecretValue, ConnectorError>;

    /// List secret metadata under a prefix. NEVER returns values.
    async fn list(
        &self,
        ctx: &RequestContext,
        prefix: &str,
    ) -> Result<Vec<SecretMeta>, ConnectorError>;

    /// Trigger backend-native rotation if supported.
    async fn rotate(&self, ctx: &RequestContext, r: &SecretRef) -> Result<(), ConnectorError> {
        let _ = (ctx, r);
        Err(ConnectorError::Unimplemented("rotate"))
    }
}

#[cfg(feature = "aws-sm")]
pub mod aws_sm;
#[cfg(feature = "hashicorp-vault")]
pub mod vault;

/// Registry of configured connectors, keyed by backend name.
pub struct ConnectorRegistry {
    connectors: Vec<Box<dyn Connector>>,
}

impl std::fmt::Debug for ConnectorRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectorRegistry")
            .field("connectors", &self.connectors.len())
            .finish()
    }
}

impl ConnectorRegistry {
    pub fn new(connectors: Vec<Box<dyn Connector>>) -> Self {
        Self { connectors }
    }

    pub fn get(&self, backend: &str) -> Option<&dyn Connector> {
        self.connectors
            .iter()
            .find(|c| c.name() == backend)
            .map(|c| c.as_ref())
    }

    /// All configured connectors — powers `GET /admin/v1/connectors`.
    pub fn iter(&self) -> impl Iterator<Item = &dyn Connector> {
        self.connectors.iter().map(|c| c.as_ref())
    }
}

// ---------- Static connector (dev/test/bootstrap) ----------

/// `static/` backend: reads `KEYDEN_STATIC_<SANITIZED_PATH>` env vars.
/// Exists so the CLI and tests work before real backends land.
/// NEVER for production secrets.
#[derive(Debug)]
pub struct StaticConnector;

impl StaticConnector {
    fn env_key(r: &SecretRef) -> String {
        let sanitized: String = r
            .path
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        format!("KEYDEN_STATIC_{}", sanitized)
    }
}

#[async_trait]
impl Connector for StaticConnector {
    fn name(&self) -> &'static str {
        "static"
    }

    async fn fetch(
        &self,
        _ctx: &RequestContext,
        r: &SecretRef,
    ) -> Result<SecretValue, ConnectorError> {
        let key = Self::env_key(r);
        match std::env::var(&key) {
            Ok(v) if !v.is_empty() => Ok(SecretValue::new_str(v)),
            _ => Err(ConnectorError::NotFound(format!(
                "{}/{} (set {} to provide a dev value)",
                r.backend, r.path, key
            ))),
        }
    }

    async fn list(
        &self,
        _ctx: &RequestContext,
        _prefix: &str,
    ) -> Result<Vec<SecretMeta>, ConnectorError> {
        // Static connector can't enumerate env vars meaningfully.
        Ok(vec![])
    }
}
