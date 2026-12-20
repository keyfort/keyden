//! Keyden Rust SDK.
//!
//! Thin typed client over the broker REST API. Skeleton for sprint 9 —
//! endpoint shapes mirror API.md.

use keyden_types::SecretRef;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum SdkError {
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("broker error {status}: {body}")]
    Broker { status: u16, body: String },
    #[error("invalid secret ref: {0}")]
    BadRef(String),
}

#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base_url: String,
    token: String,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("base_url", &self.base_url)
            .field("token", &"[redacted]")
            .finish()
    }
}

impl Client {
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Result<Self, SdkError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(Self {
            http,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token: token.into(),
        })
    }

    /// POST /v1/inject — fetch a secret value.
    /// Returns raw JSON; Phase 1.5 adds typed secret parsing.
    pub async fn inject(&self, secret_ref: &SecretRef) -> Result<serde_json::Value, SdkError> {
        let url = format!("{}/v1/inject", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.token)
            .header("Idempotency-Key", uuid::Uuid::now_v7().to_string())
            .json(&serde_json::json!({ "secret_ref": secret_ref.as_full() }))
            .send()
            .await?;
        self.unwrap(resp).await
    }

    /// POST /v1/proxy — broker attaches credential upstream.
    pub async fn proxy(&self, body: serde_json::Value) -> Result<serde_json::Value, SdkError> {
        let url = format!("{}/v1/proxy", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.token)
            .header("Idempotency-Key", uuid::Uuid::now_v7().to_string())
            .json(&body)
            .send()
            .await?;
        self.unwrap(resp).await
    }

    async fn unwrap(&self, resp: reqwest::Response) -> Result<serde_json::Value, SdkError> {
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if status >= 400 {
            return Err(SdkError::Broker { status, body: text });
        }
        serde_json::from_str(&text).map_err(|e| SdkError::Broker {
            status,
            body: format!("invalid json: {e}"),
        })
    }
}
