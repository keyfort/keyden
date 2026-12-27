//! Keyden Rust SDK.
//!
//! Thin typed client over the broker REST API (API.md). Sends
//! `Idempotency-Key` on every POST per spec §1.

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

    /// GET /v1/whoami — the principal this token resolves to.
    pub async fn whoami(&self) -> Result<serde_json::Value, SdkError> {
        let resp = self
            .http
            .get(format!("{}/v1/whoami", self.base_url))
            .bearer_auth(&self.token)
            .send()
            .await?;
        self.unwrap(resp).await
    }

    /// POST /v1/list — one page of secret metadata under `prefix`.
    /// Pass `starting_after` (a secret name cursor) for the next page;
    /// loop while `has_more` is true (API.md §1 cursor pagination).
    pub async fn list(
        &self,
        prefix: &str,
        limit: Option<u32>,
        starting_after: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        let url = format!("{}/v1/list", self.base_url);
        let mut body = serde_json::json!({ "prefix": prefix });
        if let Some(l) = limit {
            body["limit"] = serde_json::json!(l);
        }
        if let Some(c) = starting_after {
            body["starting_after"] = serde_json::json!(c);
        }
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

    /// Call an API through the broker, which attaches the credential.
    ///
    /// Returns the API's own response, whatever its status. When a person
    /// has to approve the call, this waits for them.
    pub async fn call(
        &self,
        service: &str,
        method: reqwest::Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<reqwest::Response, SdkError> {
        let url = format!(
            "{}/p/{service}/{}",
            self.base_url,
            path.trim_start_matches('/')
        );
        let mut req = self
            .http
            .request(method, url)
            .bearer_auth(&self.token)
            .timeout(Duration::from_secs(150));
        if let Some(body) = body {
            req = req.json(body);
        }
        Ok(req.send().await?)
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
