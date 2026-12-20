//! AWS Secrets Manager connector (`aws-sm` backend).
//!
//! Auth: default AWS credential chain — IRSA/web-identity in EKS,
//! instance profile on EC2, env/static creds in dev. The broker's IAM
//! role should be read-only (`secretsmanager:GetSecretValue`,
//! `DescribeSecret`, `ListSecrets`) plus `RotateSecret` only if rotation
//! is enabled for the deployment.
//!
//! Secret ref mapping: `aws-sm/<path>` → Secrets Manager secret named
//! `<path>` (SM names allow `/`). Region comes from `AWS_REGION` or the
//! default chain; override with `KEYDEN_AWS_REGION`.

use crate::{Connector, ConnectorError, SecretMeta};
use async_trait::async_trait;
use aws_sdk_secretsmanager::Client;
use keyden_types::{RequestContext, SecretRef, SecretValue};
use std::collections::BTreeMap;

/// AWS Secrets Manager backend.
pub struct AwsSmConnector {
    client: Client,
}

impl std::fmt::Debug for AwsSmConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsSmConnector").finish_non_exhaustive()
    }
}

impl AwsSmConnector {
    /// Build a client from the default credential chain.
    /// Call once at startup — SDK clients are cheap to clone internally.
    pub async fn new() -> Result<Self, ConnectorError> {
        let region = std::env::var("KEYDEN_AWS_REGION")
            .or_else(|_| std::env::var("AWS_REGION"))
            .unwrap_or_else(|_| "us-east-1".to_string());
        let config = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .region(aws_config::Region::new(region))
            .load()
            .await;
        Ok(Self {
            client: Client::new(&config),
        })
    }

    fn secret_id(r: &SecretRef) -> &str {
        r.path.as_str()
    }

    fn map_err(e: impl std::fmt::Display) -> ConnectorError {
        // SM errors arrive as service errors; classify the common cases.
        let s = e.to_string();
        if s.contains("ResourceNotFoundException") {
            ConnectorError::NotFound(s)
        } else {
            ConnectorError::Backend(format!("aws-sm: {s}"))
        }
    }
}

#[async_trait]
impl Connector for AwsSmConnector {
    fn name(&self) -> &'static str {
        "aws-sm"
    }

    async fn fetch(
        &self,
        _ctx: &RequestContext,
        r: &SecretRef,
    ) -> Result<SecretValue, ConnectorError> {
        let out = self
            .client
            .get_secret_value()
            .secret_id(Self::secret_id(r))
            .send()
            .await
            .map_err(Self::map_err)?;

        // Prefer SecretString; fall back to SecretBinary (base64-decoded
        // by the SDK into raw bytes — store as UTF-8-lossy for v1).
        if let Some(s) = out.secret_string() {
            return Ok(SecretValue::new(s.to_string()));
        }
        if let Some(b) = out.secret_binary() {
            let bytes = b.as_ref();
            let text = String::from_utf8_lossy(bytes).into_owned();
            return Ok(SecretValue::new(text));
        }
        Err(ConnectorError::Backend(format!(
            "aws-sm/{}/{}: secret has no value",
            r.backend, r.path
        )))
    }

    async fn list(
        &self,
        _ctx: &RequestContext,
        prefix: &str,
    ) -> Result<Vec<SecretMeta>, ConnectorError> {
        let mut metas = Vec::new();
        let mut paginator = self.client.list_secrets().into_paginator().send();
        while let Some(page) = paginator.next().await {
            let page = page.map_err(|e| ConnectorError::Backend(format!("aws-sm list: {e}")))?;
            for s in page.secret_list() {
                let name = s.name().unwrap_or_default().to_string();
                if !prefix.is_empty() && !name.starts_with(prefix) {
                    continue;
                }
                let mut tags = BTreeMap::new();
                for t in s.tags() {
                    if let (Some(k), Some(v)) = (t.key(), t.value()) {
                        tags.insert(k.to_string(), v.to_string());
                    }
                }
                metas.push(SecretMeta {
                    name,
                    tags,
                    last_rotated_at: s
                        .last_rotated_date()
                        .map(|d| d.to_string()),
                });
            }
        }
        Ok(metas)
    }

    async fn rotate(
        &self,
        _ctx: &RequestContext,
        r: &SecretRef,
    ) -> Result<(), ConnectorError> {
        // AWS SM `RotateSecret` triggers the configured rotation Lambda
        // immediately (or staged rotation if configured). Requires the
        // broker role to have secretsmanager:RotateSecret on this secret.
        self.client
            .rotate_secret()
            .secret_id(Self::secret_id(r))
            .send()
            .await
            .map_err(|e| ConnectorError::Backend(format!("aws-sm rotate: {e}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_id_uses_path() {
        let r = SecretRef::parse("aws-sm/prod/db/password").unwrap();
        assert_eq!(AwsSmConnector::secret_id(&r), "prod/db/password");
    }
}
