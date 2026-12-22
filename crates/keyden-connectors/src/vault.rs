//! HashiCorp Vault connector (`vault` backend).
//!
//! Auth (first match wins):
//! - `KEYDEN_VAULT_TOKEN` — static token (dev/break-glass only; Vault
//!   tokens should be short-lived, prefer AppRole in production).
//! - AppRole: `KEYDEN_VAULT_ADDR` + `KEYDEN_VAULT_ROLE_ID` +
//!   `KEYDEN_VAULT_SECRET_ID` — the broker logs in via
//!   `auth/approle/login` and caches the client token until ~90% of its
//!   lease, re-authenticating on expiry or a 403 response.
//!
//! Optional env: `KEYDEN_VAULT_NAMESPACE` (Vault Enterprise namespace),
//! `KEYDEN_VAULT_CACERT` (path to PEM CA bundle for self-signed clusters).
//!
//! Secret ref mapping: `vault/<api-path>` is passed through to the Vault
//! HTTP API verbatim — `vault/secret/data/app/api-key` reads KV v2 at
//! mount `secret`, `vault/kv-v1/app/key` reads a v1 mount. `#<n>` pins a
//! KV v2 secret version (`?version=`).
//!
//! Multi-key KV secrets: a data map with exactly one key returns that
//! key's raw value; multiple keys return the canonical JSON object.
//! `list` performs a Vault `LIST` on the given path — for KV v2 pass
//! `<mount>/metadata/<prefix>`.
//!
//! Out of scope (Phase 2 `Connector::provision`): dynamic secrets
//! (`database/creds/...`), lease renewal, PKI/transit engines.

use crate::{Connector, ConnectorError, SecretMeta};
use async_trait::async_trait;
use keyden_types::{RequestContext, SecretRef, SecretValue};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// Vault's LIST verb (RFC 5789) — reqwest has no constant for it.
fn list_method() -> reqwest::Method {
    reqwest::Method::from_bytes(b"LIST").expect("LIST is a valid HTTP method token")
}

/// Per-call timeout — a hung Vault call must not hang the broker.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// Refresh the AppRole token at 90% of its lease so we never serve a
/// request with a token that expires mid-flight.
const LEASE_SAFETY: f64 = 0.9;

#[derive(Debug, Clone)]
enum Auth {
    /// Static token from `KEYDEN_VAULT_TOKEN`.
    Token(String),
    /// AppRole login — role_id is not secret, secret_id is held in a
    /// `SecretValue`-equivalent (String kept out of Debug via finish_non_exhaustive).
    AppRole { role_id: String, secret_id: String },
}

#[derive(Debug)]
struct TokenState {
    token: String,
    expires_at: Instant,
}

/// KV v2 write paths carry a `/data/` segment (same convention as
/// reads, where the ref is the Vault API path verbatim).
fn is_kv_v2_path(path: &str) -> bool {
    path.split('/').any(|seg| seg == "data")
}

/// KV v2 permanent delete is `DELETE /v1/{mount}/metadata/{path}`.
/// The data path (`…/data/…`) only soft-deletes the latest version.
fn kv_v2_metadata_path(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = path.split('/').collect();
    let idx = parts.iter().position(|seg| *seg == "data")?;
    parts[idx] = "metadata";
    Some(parts.join("/"))
}

/// HashiCorp Vault backend (KV v1/v2 read + list).
pub struct VaultConnector {
    http: reqwest::Client,
    addr: String,
    namespace: Option<String>,
    auth: Auth,
    /// Cached AppRole token; `None` for static-token auth.
    token_state: Mutex<Option<TokenState>>,
}

impl std::fmt::Debug for VaultConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultConnector")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl VaultConnector {
    /// Build a connector from `KEYDEN_VAULT_*` env vars.
    /// Fails loudly at startup if required config is missing — a
    /// half-configured connector must not silently serve requests.
    pub fn new() -> Result<Self, ConnectorError> {
        let addr = std::env::var("KEYDEN_VAULT_ADDR")
            .map_err(|_| ConnectorError::Backend("KEYDEN_VAULT_ADDR is required".into()))?;
        let addr = addr.trim_end_matches('/').to_string();

        let auth = match std::env::var("KEYDEN_VAULT_TOKEN") {
            Ok(t) if !t.is_empty() => Auth::Token(t),
            _ => {
                let role_id = std::env::var("KEYDEN_VAULT_ROLE_ID").map_err(|_| {
                    ConnectorError::Backend(
                        "set KEYDEN_VAULT_TOKEN or KEYDEN_VAULT_ROLE_ID+KEYDEN_VAULT_SECRET_ID"
                            .into(),
                    )
                })?;
                let secret_id = std::env::var("KEYDEN_VAULT_SECRET_ID").map_err(|_| {
                    ConnectorError::Backend("KEYDEN_VAULT_SECRET_ID is required for AppRole".into())
                })?;
                Auth::AppRole { role_id, secret_id }
            }
        };

        let mut builder = reqwest::Client::builder()
            .timeout(CALL_TIMEOUT)
            .user_agent("keyden/vault-connector");
        if let Ok(ca) = std::env::var("KEYDEN_VAULT_CACERT") {
            let pem = std::fs::read(&ca)
                .map_err(|e| ConnectorError::Backend(format!("KEYDEN_VAULT_CACERT {ca}: {e}")))?;
            let cert = reqwest::Certificate::from_pem(&pem)
                .map_err(|e| ConnectorError::Backend(format!("KEYDEN_VAULT_CACERT {ca}: {e}")))?;
            builder = builder.add_root_certificate(cert);
        }
        let http = builder
            .build()
            .map_err(|e| ConnectorError::Backend(format!("vault http client: {e}")))?;

        Ok(Self {
            http,
            addr,
            namespace: std::env::var("KEYDEN_VAULT_NAMESPACE")
                .ok()
                .filter(|s| !s.is_empty()),
            auth,
            token_state: Mutex::new(None),
        })
    }

    /// Vault API path for a secret ref: `/v1/<path>` with optional
    /// `?version=` for KV v2 pins.
    fn api_path(r: &SecretRef) -> String {
        match &r.version {
            Some(v) => format!("/v1/{}?version={}", r.path, v),
            None => format!("/v1/{}", r.path),
        }
    }

    /// Perform an authenticated Vault request, retrying once on 403
    /// (covers AppRole token expiry mid-lease).
    async fn vault_request(
        &self,
        ctx: &RequestContext,
        method: reqwest::Method,
        path: &str,
    ) -> Result<reqwest::Response, ConnectorError> {
        self.vault_request_body(ctx, method, path, None).await
    }

    /// `vault_request` with an optional raw body (writes).
    async fn vault_request_body(
        &self,
        ctx: &RequestContext,
        method: reqwest::Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::Response, ConnectorError> {
        let send = |token: &str| {
            let mut req = self
                .http
                .request(method.clone(), format!("{}{path}", self.addr))
                .header("X-Vault-Token", token);
            if let Some(ns) = &self.namespace {
                req = req.header("X-Vault-Namespace", ns);
            }
            if let Some(b) = &body {
                req = req.body(b.clone());
            }
            req
        };

        let token = self.current_token(ctx).await?;
        let resp = tokio::time::timeout(CALL_TIMEOUT, send(&token).send())
            .await
            .map_err(|_| ConnectorError::Backend("vault request timed out".into()))?
            .map_err(|e| ConnectorError::Backend(format!("vault request: {e}")))?;

        if resp.status() == reqwest::StatusCode::FORBIDDEN
            && matches!(self.auth, Auth::AppRole { .. })
        {
            // Token may have been revoked early — force re-login, retry once.
            *self.token_state.lock().await = None;
            let token = self.current_token(ctx).await?;
            return tokio::time::timeout(CALL_TIMEOUT, send(&token).send())
                .await
                .map_err(|_| ConnectorError::Backend("vault request timed out".into()))?
                .map_err(|e| ConnectorError::Backend(format!("vault request: {e}")));
        }
        Ok(resp)
    }

    /// Current Vault token: static token, or cached/renewed AppRole token.
    async fn current_token(&self, ctx: &RequestContext) -> Result<String, ConnectorError> {
        match &self.auth {
            Auth::Token(t) => Ok(t.clone()),
            Auth::AppRole { role_id, secret_id } => {
                let mut state = self.token_state.lock().await;
                if let Some(ts) = state.as_ref() {
                    if Instant::now() < ts.expires_at {
                        return Ok(ts.token.clone());
                    }
                }
                let token = self.approle_login(ctx, role_id, secret_id).await?;
                *state = Some(token);
                Ok(state.as_ref().expect("just set").token.clone())
            }
        }
    }

    async fn approle_login(
        &self,
        ctx: &RequestContext,
        role_id: &str,
        secret_id: &str,
    ) -> Result<TokenState, ConnectorError> {
        tracing::debug!(request_id = %ctx.request_id, "vault approle login");
        let resp = self
            .http
            .post(format!("{}/v1/auth/approle/login", self.addr))
            .json(&serde_json::json!({
                "role_id": role_id,
                "secret_id": secret_id,
            }))
            .send()
            .await
            .map_err(|e| ConnectorError::Backend(format!("vault approle login: {e}")))?;

        if !resp.status().is_success() {
            return Err(ConnectorError::Backend(format!(
                "vault approle login: HTTP {}",
                resp.status()
            )));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| ConnectorError::Backend(format!("vault approle login parse: {e}")))?;
        let auth = body
            .get("auth")
            .ok_or_else(|| ConnectorError::Backend("vault approle login: no auth block".into()))?;
        let token = auth
            .get("client_token")
            .and_then(Value::as_str)
            .ok_or_else(|| ConnectorError::Backend("vault approle login: no client_token".into()))?
            .to_string();
        // lease_duration is seconds; default 32d if absent (token auth
        // still refreshes on 403 retry, so a wrong guess is safe).
        let lease_secs = auth
            .get("lease_duration")
            .and_then(Value::as_f64)
            .unwrap_or(3600.0);
        let ttl = Duration::from_secs_f64(lease_secs.max(60.0) * LEASE_SAFETY);
        Ok(TokenState {
            token,
            expires_at: Instant::now() + ttl,
        })
    }

    /// Extract the KV data map from a Vault read response.
    /// KV v2 wraps values in `data.data`; KV v1 returns `data` directly.
    fn extract_data(body: &Value) -> Option<&serde_json::Map<String, Value>> {
        let outer = body.get("data")?.as_object()?;
        if let Some(inner) = outer.get("data").and_then(Value::as_object) {
            // KV v2 — but only when `metadata` is also present, to avoid
            // misreading a v1 secret that happens to have a "data" key.
            if outer.contains_key("metadata") {
                return Some(inner);
            }
        }
        Some(outer)
    }

    /// Convert a KV data map to SecretValue bytes.
    fn data_to_secret(
        data: &serde_json::Map<String, Value>,
    ) -> Result<SecretValue, ConnectorError> {
        if data.len() == 1 {
            let v = data.values().next().expect("len checked");
            return match v {
                Value::String(s) => Ok(SecretValue::new_str(s.clone())),
                other => Ok(SecretValue::new_bytes(serde_json::to_vec(other).map_err(
                    |e| ConnectorError::Backend(format!("vault value encode: {e}")),
                )?)),
            };
        }
        // Multi-key: canonical JSON (BTreeMap ordering is deterministic).
        let mut sorted = serde_json::Map::new();
        for (k, v) in data {
            sorted.insert(k.clone(), v.clone());
        }
        let bytes = serde_json::to_vec(&Value::Object(sorted))
            .map_err(|e| ConnectorError::Backend(format!("vault secret encode: {e}")))?;
        Ok(SecretValue::new_bytes(bytes))
    }

    fn status_err(status: reqwest::StatusCode, what: &str) -> ConnectorError {
        match status {
            reqwest::StatusCode::NOT_FOUND => ConnectorError::NotFound(format!("vault {what}")),
            reqwest::StatusCode::FORBIDDEN => ConnectorError::Backend(format!(
                "vault {what}: permission denied (check policy/token capabilities)"
            )),
            s => ConnectorError::Backend(format!("vault {what}: HTTP {s}")),
        }
    }
}

#[async_trait]
impl Connector for VaultConnector {
    fn name(&self) -> &'static str {
        "vault"
    }

    async fn fetch(
        &self,
        ctx: &RequestContext,
        r: &SecretRef,
    ) -> Result<SecretValue, ConnectorError> {
        tracing::debug!(
            request_id = %ctx.request_id,
            secret = %r.as_full_with_version(),
            "vault fetch"
        );
        let resp = self
            .vault_request(ctx, reqwest::Method::GET, &Self::api_path(r))
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(Self::status_err(status, &format!("read {}", r.path)));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| ConnectorError::Backend(format!("vault read parse: {e}")))?;
        let data = Self::extract_data(&body)
            .ok_or_else(|| ConnectorError::Backend(format!("vault {}: no data field", r.path)))?;
        if data.is_empty() {
            return Err(ConnectorError::NotFound(format!("vault/{}", r.path)));
        }
        Self::data_to_secret(data)
    }

    async fn list(
        &self,
        ctx: &RequestContext,
        prefix: &str,
    ) -> Result<Vec<SecretMeta>, ConnectorError> {
        tracing::debug!(request_id = %ctx.request_id, prefix, "vault list");
        // Health probes call list(""). Vault has no LIST on /v1/, so
        // treat an empty prefix as the default KV v2 metadata root.
        let prefix = if prefix.is_empty() {
            "secret/metadata"
        } else {
            prefix
        };
        let resp = self
            .vault_request(ctx, list_method(), &format!("/v1/{prefix}"))
            .await?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            // Vault returns 404 for LIST on empty/nonexistent paths.
            return Ok(vec![]);
        }
        if !status.is_success() {
            return Err(Self::status_err(status, &format!("list {prefix}")));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| ConnectorError::Backend(format!("vault list parse: {e}")))?;
        let keys = body
            .get("data")
            .and_then(|d| d.get("keys"))
            .and_then(Value::as_array)
            .ok_or_else(|| ConnectorError::Backend("vault list: no data.keys".into()))?;

        let mut metas = Vec::with_capacity(keys.len());
        for k in keys {
            let Some(name) = k.as_str() else { continue };
            // Keys ending in "/" are subdirectories, not secrets.
            if name.ends_with('/') {
                continue;
            }
            metas.push(SecretMeta {
                name: format!("{prefix}/{name}"),
                tags: BTreeMap::new(),
                last_rotated_at: None,
            });
        }
        Ok(metas)
    }

    async fn store(
        &self,
        ctx: &RequestContext,
        r: &SecretRef,
        value: &SecretValue,
    ) -> Result<(), ConnectorError> {
        let s = value.expose_str().ok_or_else(|| {
            ConnectorError::Backend("vault store: binary secret unsupported".into())
        })?;
        tracing::info!(
            request_id = %ctx.request_id,
            secret = %r.as_full(),
            "vault store"
        );
        let path = format!("/v1/{}", r.path);
        // KV v2 wraps values in {"data": {...}}; a single "value"
        // key round-trips through `fetch` as the raw string. KV v1
        // stores the raw body verbatim.
        let body = if is_kv_v2_path(&r.path) {
            serde_json::to_vec(&serde_json::json!({"data": {"value": s}}))
                .map_err(|e| ConnectorError::Backend(format!("vault store encode: {e}")))?
        } else {
            s.as_bytes().to_vec()
        };
        let resp = self
            .vault_request_body(ctx, reqwest::Method::POST, &path, Some(body))
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(Self::status_err(status, &format!("write {}", r.path)));
        }
        Ok(())
    }

    async fn delete(&self, ctx: &RequestContext, r: &SecretRef) -> Result<(), ConnectorError> {
        tracing::info!(
            request_id = %ctx.request_id,
            secret = %r.as_full(),
            "vault delete"
        );
        let path = if let Some(metadata) = kv_v2_metadata_path(&r.path) {
            format!("/v1/{metadata}")
        } else {
            format!("/v1/{}", r.path)
        };
        let resp = self
            .vault_request(ctx, reqwest::Method::DELETE, &path)
            .await?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(ConnectorError::NotFound(format!("vault/{}", r.path)));
        }
        if !status.is_success() {
            return Err(Self::status_err(status, &format!("delete {}", r.path)));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_path_passes_through() {
        let r = SecretRef::parse("vault/secret/data/app/api-key").unwrap();
        assert_eq!(VaultConnector::api_path(&r), "/v1/secret/data/app/api-key");
    }

    #[test]
    fn kv_v2_delete_uses_metadata_path() {
        assert_eq!(
            kv_v2_metadata_path("secret/data/oauth/github").as_deref(),
            Some("secret/metadata/oauth/github")
        );
        assert_eq!(kv_v2_metadata_path("kv-v1/app/key"), None);
    }

    #[test]
    fn api_path_version_pin() {
        let r = SecretRef::parse("vault/secret/data/app/api-key#3").unwrap();
        assert_eq!(
            VaultConnector::api_path(&r),
            "/v1/secret/data/app/api-key?version=3"
        );
    }

    #[test]
    fn kv_v2_single_key_returns_raw() {
        let body = serde_json::json!({
            "data": {
                "data": {"password": "hunter2"},
                "metadata": {"version": 1}
            }
        });
        let data = VaultConnector::extract_data(&body).unwrap();
        let sv = VaultConnector::data_to_secret(data).unwrap();
        assert_eq!(sv.expose_str(), Some("hunter2"));
    }

    #[test]
    fn kv_v2_multi_key_returns_json() {
        let body = serde_json::json!({
            "data": {
                "data": {"user": "app", "password": "hunter2"},
                "metadata": {"version": 1}
            }
        });
        let data = VaultConnector::extract_data(&body).unwrap();
        let sv = VaultConnector::data_to_secret(data).unwrap();
        let v: Value = serde_json::from_slice(sv.expose()).unwrap();
        assert_eq!(v["password"], "hunter2");
        assert_eq!(v["user"], "app");
    }

    #[test]
    fn kv_v1_flat_data() {
        let body = serde_json::json!({"data": {"api_key": "abc123"}});
        let data = VaultConnector::extract_data(&body).unwrap();
        let sv = VaultConnector::data_to_secret(data).unwrap();
        assert_eq!(sv.expose_str(), Some("abc123"));
    }

    #[test]
    fn kv_v1_with_data_key_not_misread() {
        // A v1 secret that literally has a "data" key must not be
        // treated as KV v2 (no metadata sibling).
        let body = serde_json::json!({"data": {"data": "nested-value", "other": "x"}});
        let data = VaultConnector::extract_data(&body).unwrap();
        assert!(data.contains_key("other"));
    }
}
