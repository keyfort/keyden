//! `keychain/` backend: the operating system's own secret store.
//!
//! macOS Keychain and the Linux Secret Service (GNOME Keyring, KWallet).
//! It gives a laptop install somewhere to keep keys without Keyden
//! running a vault of its own. The broker both writes and reads each
//! item, so on macOS the item belongs to the broker binary and another
//! program that asks for it triggers a prompt.

use crate::{Connector, ConnectorError, SecretMeta};
use async_trait::async_trait;
use keyden_types::{RequestContext, SecretRef, SecretValue};

const SERVICE: &str = "keyden";

/// macOS asks a person before a changed binary, such as an upgrade, may
/// read an item. Leave time to answer, then fail with an explanation
/// instead of holding the agent's call open.
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Connector over the OS keychain.
#[derive(Debug, Default)]
pub struct KeychainConnector;

impl KeychainConnector {
    /// Keychain calls block, and may wait for a person to unlock the
    /// store, so they run off the async threads.
    async fn blocking<T: Send + 'static>(
        r: &SecretRef,
        op: impl FnOnce(&keyring::Entry) -> keyring::Result<T> + Send + 'static,
    ) -> Result<T, ConnectorError> {
        let path = r.path.clone();
        let full = r.as_full();
        let call = tokio::task::spawn_blocking(move || op(&keyring::Entry::new(SERVICE, &path)?));
        tokio::time::timeout(TIMEOUT, call)
            .await
            .map_err(|_| {
                ConnectorError::Backend(
                    "the OS keychain is waiting for an answer; look for a system prompt and \
                     choose Always Allow for keyden-server"
                        .into(),
                )
            })?
            .map_err(|_| ConnectorError::Backend("keychain call did not finish".into()))?
            .map_err(|e| match e {
                keyring::Error::NoEntry => ConnectorError::NotFound(full),
                keyring::Error::NoStorageAccess(_) => ConnectorError::Backend(
                    "the OS keychain is locked or not available in this session".into(),
                ),
                other => ConnectorError::Backend(format!("keychain: {other}")),
            })
    }
}

#[async_trait]
impl Connector for KeychainConnector {
    fn name(&self) -> &'static str {
        "keychain"
    }

    async fn fetch(
        &self,
        _ctx: &RequestContext,
        r: &SecretRef,
    ) -> Result<SecretValue, ConnectorError> {
        Self::blocking(r, keyring::Entry::get_password)
            .await
            .map(SecretValue::new_str)
    }

    /// The keychain cannot list items without reading them, so this only
    /// confirms that the backend is compiled in.
    async fn list(
        &self,
        _ctx: &RequestContext,
        _prefix: &str,
    ) -> Result<Vec<SecretMeta>, ConnectorError> {
        Ok(Vec::new())
    }

    async fn store(
        &self,
        _ctx: &RequestContext,
        r: &SecretRef,
        value: &SecretValue,
    ) -> Result<(), ConnectorError> {
        if value.expose_str().is_none() {
            return Err(ConnectorError::Backend(
                "keychain values must be text".into(),
            ));
        }
        let value = value.clone();
        Self::blocking(r, move |entry| {
            entry.set_password(value.expose_str().unwrap_or_default())
        })
        .await
    }

    async fn delete(&self, _ctx: &RequestContext, r: &SecretRef) -> Result<(), ConnectorError> {
        Self::blocking(r, keyring::Entry::delete_credential).await
    }
}
