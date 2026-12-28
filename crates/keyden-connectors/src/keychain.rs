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
use keyring_core::{CredentialStore, Entry};
use std::sync::Arc;

const SERVICE: &str = "keyden";

/// macOS asks a person before a changed binary, such as an upgrade, may
/// read an item. Leave time to answer, then fail with an explanation
/// instead of holding the agent's call open.
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Opened for each call, so that a keychain service that starts after the
/// broker, or restarts, is picked up.
fn store() -> keyring_core::Result<Arc<CredentialStore>> {
    #[cfg(target_os = "macos")]
    return Ok(apple_native_keyring_store::keychain::Store::new()?);
    #[cfg(target_os = "linux")]
    return Ok(dbus_secret_service_keyring_store::Store::new()?);
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    Err(keyring_core::Error::NoDefaultStore)
}

/// Connector over the OS keychain.
#[derive(Debug, Default)]
pub struct KeychainConnector;

impl KeychainConnector {
    /// Keychain calls block, and may wait for a person to unlock the
    /// store, so they run off the async threads.
    async fn blocking<T: Send + 'static>(
        r: &SecretRef,
        op: impl FnOnce(&Entry) -> keyring_core::Result<T> + Send + 'static,
    ) -> Result<T, ConnectorError> {
        let path = r.path.clone();
        let full = r.as_full();
        let call = tokio::task::spawn_blocking(move || {
            op(&Entry::new_in_store(&store()?, SERVICE, &path)?)
        });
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
                keyring_core::Error::NoEntry => ConnectorError::NotFound(full),
                keyring_core::Error::NoStorageAccess(_) => ConnectorError::Backend(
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
        Self::blocking(r, Entry::get_password)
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
        Self::blocking(r, Entry::delete_credential).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Needs an unlocked keychain, so it runs only when asked for:
    /// `cargo test -p keyden-connectors --all-features -- --ignored keychain`
    #[tokio::test]
    #[ignore = "writes to the keychain of whoever runs it"]
    async fn a_key_is_stored_read_replaced_and_deleted() {
        let ctx = RequestContext::for_test(keyden_types::Principal {
            id: "test".into(),
            principal_type: keyden_types::PrincipalType::Human,
            attributes: Default::default(),
        });
        let name = format!("keychain/keyden-test-{}", std::process::id());
        let r = SecretRef::parse(&name).unwrap();
        for value in ["first", "second"] {
            let value = SecretValue::new_str(value);
            KeychainConnector.store(&ctx, &r, &value).await.unwrap();
            let read = KeychainConnector.fetch(&ctx, &r).await.unwrap();
            assert_eq!(read.expose_str(), value.expose_str());
        }
        KeychainConnector.delete(&ctx, &r).await.unwrap();
        assert!(matches!(
            KeychainConnector.fetch(&ctx, &r).await,
            Err(ConnectorError::NotFound(_))
        ));
    }
}
