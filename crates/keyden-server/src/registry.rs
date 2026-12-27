//! Secret connector registry construction.

use keyden_connectors::{Connector, ConnectorRegistry, StaticConnector};

/// Build the connector registry from compiled-in features. A local home
/// starts with the OS keychain and adds other backends once the
/// environment configures them. A backend that is configured but not
/// compiled in is a loud warning, not a silent skip.
pub(crate) async fn build_registry(local_home: bool) -> anyhow::Result<ConnectorRegistry> {
    let env_has = |prefixes: &[&str]| {
        std::env::vars_os().any(|(k, _)| {
            let k = k.to_string_lossy();
            prefixes.iter().any(|p| k.starts_with(p))
        })
    };
    let mut connectors: Vec<Box<dyn Connector>> = Vec::new();

    #[cfg(feature = "keychain")]
    if local_home {
        connectors.push(Box::new(keyden_connectors::keychain::KeychainConnector));
    }
    if !local_home || env_has(&["KEYDEN_STATIC_"]) {
        connectors.push(Box::new(StaticConnector::default()));
    }

    #[cfg(feature = "aws-sm")]
    if !local_home || env_has(&["AWS_", "KEYDEN_AWS_"]) {
        match keyden_connectors::aws_sm::AwsSmConnector::new().await {
            Ok(c) => {
                tracing::info!("connector enabled: aws-sm");
                connectors.push(Box::new(c));
            }
            Err(e) => tracing::warn!("aws-sm connector disabled: {e}"),
        }
    }
    #[cfg(not(feature = "aws-sm"))]
    if std::env::var("KEYDEN_AWS_REGION").is_ok() || std::env::var("AWS_REGION").is_ok() {
        tracing::warn!("AWS_* env set but server built without `aws-sm` feature");
    }

    #[cfg(feature = "hashicorp-vault")]
    if std::env::var("KEYDEN_VAULT_ADDR").is_ok() {
        match keyden_connectors::vault::VaultConnector::new() {
            Ok(c) => {
                tracing::info!("connector enabled: vault");
                connectors.push(Box::new(c));
            }
            Err(e) => tracing::warn!("vault connector disabled: {e}"),
        }
    }
    #[cfg(not(feature = "hashicorp-vault"))]
    if std::env::var("KEYDEN_VAULT_ADDR").is_ok() {
        tracing::warn!("KEYDEN_VAULT_ADDR set but server built without `hashicorp-vault` feature");
    }

    Ok(ConnectorRegistry::new(connectors))
}
