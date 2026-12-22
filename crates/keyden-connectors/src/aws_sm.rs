//! AWS Secrets Manager connector (`aws-sm` backend).
//!
//! Auth: default AWS credential chain — IRSA/web-identity in EKS,
//! instance profile on EC2, env/static creds in dev. The broker's IAM
//! role should be read-only (`secretsmanager:GetSecretValue`,
//! `DescribeSecret`, `ListSecrets`) plus `RotateSecret` only if rotation
//! is enabled for the deployment. `kms:Decrypt` is required on the
//! secret's KMS key when using a CMK.
//!
//! Secret ref mapping: `aws-sm/<path>` → Secrets Manager secret named
//! `<path>` (SM names allow `/`). `aws-sm/<path>#<version>` pins a
//! `VersionId` or `VersionStage` (e.g. `#AWSPREVIOUS`).
//! Region: `KEYDEN_AWS_REGION` → `AWS_REGION` → `us-east-1`.

use crate::{Connector, ConnectorError, SecretMeta};
use async_trait::async_trait;
use aws_sdk_secretsmanager::operation::create_secret::CreateSecretError;
use aws_sdk_secretsmanager::operation::delete_secret::DeleteSecretError;
use aws_sdk_secretsmanager::operation::list_secrets::ListSecretsError;
use aws_sdk_secretsmanager::operation::put_secret_value::PutSecretValueError;
use aws_sdk_secretsmanager::operation::rotate_secret::RotateSecretError;
use aws_sdk_secretsmanager::types::SecretListEntry;
use aws_sdk_secretsmanager::Client;
use aws_smithy_runtime_api::client::result::SdkError;
use keyden_types::{RequestContext, SecretRef, SecretValue};
use std::collections::BTreeMap;
use std::time::Duration;

/// Per-call timeout — a hung AWS call must not hang the broker.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);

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

    /// Apply the optional `#version` pin: known stages map to
    /// `version_stage`, everything else is treated as a `version_id`.
    fn apply_version(
        builder: aws_sdk_secretsmanager::operation::get_secret_value::builders::GetSecretValueFluentBuilder,
        r: &SecretRef,
    ) -> aws_sdk_secretsmanager::operation::get_secret_value::builders::GetSecretValueFluentBuilder
    {
        match r.version.as_deref() {
            None => builder,
            Some(v) if v.starts_with("AWSPREVIOUS") || v.starts_with("AWSCURRENT") => {
                builder.version_stage(v)
            }
            Some(v) => builder.version_id(v),
        }
    }

    fn not_found_or_backend<E, R>(
        ctx: &RequestContext,
        r: &SecretRef,
        e: &SdkError<E, R>,
    ) -> ConnectorError
    where
        E: std::fmt::Display,
    {
        let _ = (ctx, r);
        let s = e.to_string();
        if s.contains("ResourceNotFoundException") {
            ConnectorError::NotFound(format!("aws-sm/{}", r.path))
        } else {
            ConnectorError::Backend(format!("aws-sm: {s}"))
        }
    }

    fn meta_from_entry(e: &SecretListEntry) -> SecretMeta {
        let mut tags = BTreeMap::new();
        for t in e.tags() {
            if let (Some(k), Some(v)) = (t.key(), t.value()) {
                tags.insert(k.to_string(), v.to_string());
            }
        }
        SecretMeta {
            name: e.name().unwrap_or_default().to_string(),
            tags,
            last_rotated_at: e.last_rotated_date().map(|d| d.to_string()),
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
        ctx: &RequestContext,
        r: &SecretRef,
    ) -> Result<SecretValue, ConnectorError> {
        tracing::debug!(
            request_id = %ctx.request_id,
            secret = %r.as_full_with_version(),
            "aws-sm fetch"
        );
        let builder = self.client.get_secret_value().secret_id(Self::secret_id(r));
        let builder = Self::apply_version(builder, r);
        let out = tokio::time::timeout(CALL_TIMEOUT, builder.send())
            .await
            .map_err(|_| ConnectorError::Backend("aws-sm fetch timed out".into()))?
            .map_err(|e| Self::not_found_or_backend(ctx, r, &e))?;

        // SecretBinary is raw bytes — pass through losslessly.
        if let Some(b) = out.secret_binary() {
            return Ok(SecretValue::new_bytes(b.as_ref().to_vec()));
        }
        if let Some(s) = out.secret_string() {
            return Ok(SecretValue::new_str(s.to_string()));
        }
        Err(ConnectorError::Backend(format!(
            "aws-sm/{}: secret has no value",
            r.path
        )))
    }

    async fn list(
        &self,
        ctx: &RequestContext,
        prefix: &str,
    ) -> Result<Vec<SecretMeta>, ConnectorError> {
        tracing::debug!(request_id = %ctx.request_id, prefix, "aws-sm list");
        let mut metas = Vec::new();
        let mut paginator = self.client.list_secrets().into_paginator().send();
        while let Some(page) = paginator.next().await {
            let page = page.map_err(|e| match &e {
                SdkError::ServiceError(se) => match se.err() {
                    ListSecretsError::InternalServiceError(_) => {
                        ConnectorError::Backend(format!("aws-sm list: {e}"))
                    }
                    _ => ConnectorError::Backend(format!("aws-sm list: {e}")),
                },
                _ => ConnectorError::Backend(format!("aws-sm list: {e}")),
            })?;
            for s in page.secret_list() {
                let name = s.name().unwrap_or_default();
                if !prefix.is_empty() && !name.starts_with(prefix) {
                    continue;
                }
                metas.push(Self::meta_from_entry(s));
            }
        }
        let _ = ctx;
        Ok(metas)
    }

    async fn rotate(&self, ctx: &RequestContext, r: &SecretRef) -> Result<(), ConnectorError> {
        tracing::info!(
            request_id = %ctx.request_id,
            secret = %r.as_full(),
            "aws-sm rotate"
        );
        self.client
            .rotate_secret()
            .secret_id(Self::secret_id(r))
            .send()
            .await
            .map_err(|e| match e {
                SdkError::ServiceError(se) => match se.err() {
                    RotateSecretError::ResourceNotFoundException(_) => {
                        ConnectorError::NotFound(format!("aws-sm/{}", r.path))
                    }
                    _ => ConnectorError::Backend(format!("aws-sm rotate: {}", se.err())),
                },
                other => ConnectorError::Backend(format!("aws-sm rotate: {other}")),
            })?;
        Ok(())
    }

    async fn store(
        &self,
        ctx: &RequestContext,
        r: &SecretRef,
        value: &SecretValue,
    ) -> Result<(), ConnectorError> {
        let s = value.expose_str().ok_or_else(|| {
            ConnectorError::Backend("aws-sm store: binary secret unsupported".into())
        })?;
        tracing::info!(
            request_id = %ctx.request_id,
            secret = %r.as_full(),
            "aws-sm store"
        );
        let put = || {
            self.client
                .put_secret_value()
                .secret_id(Self::secret_id(r))
                .secret_string(s.to_string())
                .send()
        };
        match tokio::time::timeout(CALL_TIMEOUT, put()).await {
            Err(_) => return Err(ConnectorError::Backend("aws-sm store timed out".into())),
            Ok(Err(e)) => {
                // Secret may not exist yet — create then put once.
                let missing = match &e {
                    SdkError::ServiceError(se) => {
                        matches!(se.err(), PutSecretValueError::ResourceNotFoundException(_))
                    }
                    _ => false,
                };
                if !missing {
                    return Err(ConnectorError::Backend(format!("aws-sm store: {e}")));
                }
            }
            Ok(Ok(_)) => return Ok(()),
        }
        match tokio::time::timeout(
            CALL_TIMEOUT,
            self.client
                .create_secret()
                .name(Self::secret_id(r))
                .secret_string(s.to_string())
                .send(),
        )
        .await
        .map_err(|_| ConnectorError::Backend("aws-sm store timed out".into()))?
        {
            Ok(_) => Ok(()),
            Err(e) => {
                let raced = match &e {
                    SdkError::ServiceError(se) => {
                        matches!(se.err(), CreateSecretError::ResourceExistsException(_))
                    }
                    _ => false,
                };
                if !raced {
                    return Err(ConnectorError::Backend(format!("aws-sm store: {e}")));
                }
                // Another writer created the secret between our failed
                // put and this create. Put again so the latest value wins.
                tokio::time::timeout(CALL_TIMEOUT, put())
                    .await
                    .map_err(|_| ConnectorError::Backend("aws-sm store timed out".into()))?
                    .map_err(|e| ConnectorError::Backend(format!("aws-sm store: {e}")))?;
                Ok(())
            }
        }
    }

    async fn delete(&self, ctx: &RequestContext, r: &SecretRef) -> Result<(), ConnectorError> {
        tracing::info!(
            request_id = %ctx.request_id,
            secret = %r.as_full(),
            "aws-sm delete"
        );
        self.client
            .delete_secret()
            .secret_id(Self::secret_id(r))
            .force_delete_without_recovery(true)
            .send()
            .await
            .map_err(|e| match e {
                SdkError::ServiceError(se) => match se.err() {
                    DeleteSecretError::ResourceNotFoundException(_) => {
                        ConnectorError::NotFound(format!("aws-sm/{}", r.path))
                    }
                    _ => ConnectorError::Backend(format!("aws-sm delete: {}", se.err())),
                },
                other => ConnectorError::Backend(format!("aws-sm delete: {other}")),
            })?;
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
        assert_eq!(r.as_full_with_version(), "aws-sm/prod/db/password");
    }

    #[test]
    fn version_pin_parses() {
        let r = SecretRef::parse("aws-sm/prod/db/password#AWSPREVIOUS").unwrap();
        assert_eq!(r.path, "prod/db/password");
        assert_eq!(r.version.as_deref(), Some("AWSPREVIOUS"));
        assert_eq!(r.as_full(), "aws-sm/prod/db/password"); // policy sees path only
        assert_eq!(
            r.as_full_with_version(),
            "aws-sm/prod/db/password#AWSPREVIOUS"
        );
    }
}
