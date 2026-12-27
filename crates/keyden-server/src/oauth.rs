//! OAuth credential broker for `/p/{service}` (RFC-0005).
//!
//! Provider config lives in `services.yaml` (`oauth_providers`); a
//! service opts in with `credential: {type: oauth, provider: <name>}`
//! and stores its token set at `secret_ref` in the configured backend
//! (Vault / AWS Secrets Manager — never a Keyden vault).
//!
//! Data plane: `render_credential` parses the stored token set, refreshes
//! it under a per-secret lock when expired, stores the merged set, and
//! renders the access token through the provider's header template.
//!
//! Operator plane: `GET /admin/v1/oauth/{service}/authorize` mints a
//! signed authorize URL, the public `GET /oauth/start` sets a state
//! cookie and redirects to the provider, `GET /oauth/callback`
//! exchanges the code and stores tokens, `DELETE` disconnects,
//! `POST .../refresh` forces a refresh. Start and callback are
//! unauthenticated — the HMAC-signed, expiring `state` plus the
//! matching cookie are the credential.

mod api;
mod tokens;

use crate::error::{api_error, ApiError};
use crate::services::Service;
use crate::state::AppState;
use axum::http::{HeaderMap, StatusCode};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use keyden_connectors::ConnectorError;
use keyden_core::audit::AuditEvent;
use keyden_types::{RequestContext, SecretRef, SecretValue};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

use tokens::*;

/// OAuth `state` lifetime — covers a slow human consent click.
const STATE_TTL_SECS: i64 = 600;
const TOKEN_TIMEOUT: Duration = Duration::from_secs(15);
/// Browser cookie that binds the consent round-trip to this start, matching
/// OneCLI `oauth_state`. Path covers `/oauth/start` and `/oauth/callback`.
const STATE_COOKIE: &str = "keyden_oauth_state";

// ---------- Provider config (services.yaml `oauth_providers`) ----------

#[derive(Debug, Clone, Deserialize)]
pub struct OAuthProviderConfig {
    /// Provider name referenced by `credential.provider`.
    pub name: String,
    /// Authorization endpoint (e.g. `https://github.com/login/oauth/authorize`).
    pub authorize_url: String,
    /// Token endpoint (e.g. `https://github.com/login/oauth/access_token`).
    pub token_url: String,
    /// OAuth client id — literal, `env:VAR`, or `secret:backend/path`.
    pub client_id: String,
    /// OAuth client secret — literal, `env:VAR`, or `secret:backend/path`.
    pub client_secret: String,
    /// Scopes requested at authorize time.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Separator used to join scopes in the authorize URL (`" "` default,
    /// `","` for Linear).
    #[serde(default = "default_scope_separator")]
    pub scope_separator: String,
    /// Exact redirect URI registered with the provider. Literal or `env:VAR`.
    pub redirect_uri: String,
    /// How client credentials are presented at the token endpoint:
    /// `post` (body, default) or `basic` (Authorization header — Notion).
    #[serde(default)]
    pub token_auth: TokenAuth,
    /// Token request body encoding: `form` (default) or `json`.
    #[serde(default)]
    pub token_format: TokenFormat,
    /// Send an S256 PKCE `code_challenge`/`code_verifier` pair.
    #[serde(default)]
    pub pkce: bool,
    /// How the access token is attached upstream. `{secret}` is replaced
    /// by the token; default `Bearer {secret}`.
    #[serde(default = "default_header_template")]
    pub header_template: String,
    /// Extra authorize-time parameters (e.g. `prompt: select_account`,
    /// Google `access_type: offline`).
    #[serde(default)]
    pub extra_auth_params: BTreeMap<String, String>,
    /// Optional URL fetched after connect with the access token to
    /// populate operator-visible account metadata (GitHub `/user`).
    #[serde(default)]
    pub account_url: Option<String>,
}

fn default_scope_separator() -> String {
    " ".to_string()
}
fn default_header_template() -> String {
    "Bearer {secret}".to_string()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenAuth {
    /// client_id + client_secret in the token request body (default).
    #[default]
    Post,
    /// `Authorization: Basic base64(client_id:client_secret)`.
    Basic,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenFormat {
    #[default]
    Form,
    Json,
}

impl OAuthProviderConfig {
    /// Cheap validation at registry load — URLs and required fields.
    pub fn validate(&self) -> Result<(), String> {
        for (field, url) in [
            ("authorize_url", &self.authorize_url),
            ("token_url", &self.token_url),
        ] {
            let ok = url.starts_with("https://")
                || (url.starts_with("http://")
                    && (url.contains("localhost") || url.contains("127.0.0.1")));
            if !ok {
                return Err(format!(
                    "oauth provider '{}': {field} must be https (http allowed for localhost only)",
                    self.name
                ));
            }
        }
        if self.redirect_uri.is_empty() {
            return Err(format!(
                "oauth provider '{}': redirect_uri is required",
                self.name
            ));
        }
        if let Some(url) = &self.account_url {
            let ok = url.starts_with("https://")
                || (url.starts_with("http://")
                    && (url.contains("localhost") || url.contains("127.0.0.1")));
            if !ok {
                return Err(format!(
                    "oauth provider '{}': account_url must be https (http allowed for localhost only)",
                    self.name
                ));
            }
        }
        Ok(())
    }
}

/// Connection state surfaced to admins — never token material.
#[derive(Debug, Clone, Default)]
pub struct ConnectionStatus {
    /// `needs_reconnect` after a provider refused the refresh token.
    pub needs_reconnect: bool,
    pub expires_at: Option<i64>,
    pub last_refresh_at: Option<i64>,
    pub last_error: Option<String>,
}

// ---------- Broker ----------

pub struct OAuthBroker {
    http: reqwest::Client,
    /// HMAC key for signed OAuth `state` (RFC-0005).
    state_key: Vec<u8>,
    /// Per-secret_ref refresh locks — refresh tokens are single-use at
    /// rotating providers, so concurrent requests must not double-spend.
    locks: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
    /// Operator-visible connection state (ephemeral by design).
    status: Mutex<BTreeMap<String, ConnectionStatus>>,
}

impl std::fmt::Debug for OAuthBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthBroker").finish_non_exhaustive()
    }
}

impl OAuthBroker {
    pub fn new(http: reqwest::Client) -> Self {
        let state_key = match std::env::var("KEYDEN_OAUTH_STATE_SECRET") {
            Ok(k) if !k.is_empty() => k.into_bytes(),
            _ => {
                let mut k = [0u8; 32];
                use rand::RngCore;
                rand::rngs::OsRng.fill_bytes(&mut k);
                tracing::warn!(
                    "KEYDEN_OAUTH_STATE_SECRET unset — OAuth state uses an ephemeral per-process key; \
                     in-flight connects fail after a broker restart"
                );
                k.to_vec()
            }
        };
        Self {
            http,
            state_key,
            locks: Mutex::new(BTreeMap::new()),
            status: Mutex::new(BTreeMap::new()),
        }
    }

    async fn lock_for(&self, key: &str) -> Arc<Mutex<()>> {
        let mut map = self.locks.lock().await;
        map.entry(key.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    // ---------- state sign/verify ----------

    fn sign_state(&self, payload: &Value) -> String {
        let data = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.state_key)
            .expect("HMAC accepts any key length");
        mac.update(data.as_bytes());
        format!("{data}.{}", hex::encode(mac.finalize().into_bytes()))
    }

    fn verify_state(&self, raw: &str) -> Option<Value> {
        let (data, sig) = raw.split_once('.')?;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.state_key)
            .expect("HMAC accepts any key length");
        mac.update(data.as_bytes());
        let expected = hex::encode(mac.finalize().into_bytes());
        if !crate::authz::ct_eq(sig.as_bytes(), expected.as_bytes()) {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(data).ok()?;
        let payload: Value = serde_json::from_slice(&bytes).ok()?;
        let exp = payload.get("exp").and_then(Value::as_i64).unwrap_or(0);
        (exp > now_secs()).then_some(payload)
    }

    /// PKCE verifier bound to one signed state. HMAC(`pkce:{state}`) under
    /// the state key, matching OneCLI: the verifier never rides in `state`,
    /// so intercepting the callback URL is not enough to redeem the code.
    /// Any broker instance that shares `KEYDEN_OAUTH_STATE_SECRET` can
    /// recompute it.
    fn pkce_verifier(&self, signed_state: &str) -> String {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.state_key)
            .expect("HMAC accepts any key length");
        mac.update(b"pkce:");
        mac.update(signed_state.as_bytes());
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }

    fn pkce_challenge(verifier: &str) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
    }

    // ---------- config value resolution ----------

    /// Resolve `env:VAR` / `secret:backend/path` / literal config values.
    /// Secret refs fetch through the connector registry — the resolved
    /// value is never logged.
    async fn resolve_config_value(
        &self,
        state: &AppState,
        ctx: &RequestContext,
        raw: &str,
        field: &str,
    ) -> Result<String, ApiError> {
        if let Some(var) = raw.strip_prefix("env:") {
            return std::env::var(var).map_err(|_| {
                api_error(
                    &ctx.request_id,
                    StatusCode::BAD_REQUEST,
                    "VALIDATION",
                    format!("oauth {field}: env var '{var}' is not set"),
                )
            });
        }
        if let Some(r) = raw.strip_prefix("secret:") {
            let secret_ref = SecretRef::parse(r).map_err(|e| {
                api_error(
                    &ctx.request_id,
                    StatusCode::BAD_REQUEST,
                    "VALIDATION",
                    format!("oauth {field}: invalid secret ref: {e}"),
                )
            })?;
            let connector = state.connectors.get(&secret_ref.backend).ok_or_else(|| {
                api_error(
                    &ctx.request_id,
                    StatusCode::BAD_REQUEST,
                    "VALIDATION",
                    format!(
                        "oauth {field}: backend '{}' not configured",
                        secret_ref.backend
                    ),
                )
            })?;
            let v = connector.fetch(ctx, &secret_ref).await.map_err(|e| {
                api_error(
                    &ctx.request_id,
                    StatusCode::BAD_GATEWAY,
                    "BACKEND_ERROR",
                    format!("oauth {field}: cannot resolve secret ref: {e}"),
                )
            })?;
            return v.expose_str().map(str::to_string).ok_or_else(|| {
                api_error(
                    &ctx.request_id,
                    StatusCode::BAD_GATEWAY,
                    "BACKEND_ERROR",
                    format!("oauth {field}: secret ref is not UTF-8"),
                )
            });
        }
        Ok(raw.to_string())
    }

    async fn client_credentials(
        &self,
        state: &AppState,
        ctx: &RequestContext,
        provider: &OAuthProviderConfig,
    ) -> Result<(String, String), ApiError> {
        let id = self
            .resolve_config_value(state, ctx, &provider.client_id, "client_id")
            .await?;
        let secret = self
            .resolve_config_value(state, ctx, &provider.client_secret, "client_secret")
            .await?;
        Ok((id, secret))
    }

    async fn redirect_uri(
        &self,
        state: &AppState,
        ctx: &RequestContext,
        provider: &OAuthProviderConfig,
    ) -> Result<String, ApiError> {
        self.resolve_config_value(state, ctx, &provider.redirect_uri, "redirect_uri")
            .await
    }

    // ---------- token endpoint ----------

    /// POST the token endpoint. `params` are the grant-specific fields;
    /// client credentials are added per `token_auth`.
    async fn token_request(
        &self,
        ctx: &RequestContext,
        provider: &OAuthProviderConfig,
        client_id: &str,
        client_secret: &str,
        params: &[(&str, String)],
    ) -> Result<Value, ApiError> {
        let mut body_params: Vec<(String, String)> = Vec::new();
        let mut basic = false;
        match provider.token_auth {
            TokenAuth::Post => {
                body_params.push(("client_id".into(), client_id.to_string()));
                body_params.push(("client_secret".into(), client_secret.to_string()));
            }
            TokenAuth::Basic => basic = true,
        }
        for (k, v) in params {
            body_params.push((k.to_string(), v.clone()));
        }

        let mut req = self
            .http
            .post(&provider.token_url)
            .timeout(TOKEN_TIMEOUT)
            // GitHub returns form-urlencoded unless the client asks for JSON.
            .header("accept", "application/json");
        if basic {
            req = req.header(
                "authorization",
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD
                        .encode(format!("{client_id}:{client_secret}"))
                ),
            );
        }
        req = match provider.token_format {
            TokenFormat::Form => req
                .header("content-type", "application/x-www-form-urlencoded")
                .body(
                    body_params
                        .iter()
                        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
                        .collect::<Vec<_>>()
                        .join("&"),
                ),
            TokenFormat::Json => {
                let map: serde_json::Map<String, Value> = body_params
                    .into_iter()
                    .map(|(k, v)| (k, Value::String(v)))
                    .collect();
                req.header("content-type", "application/json")
                    .json(&Value::Object(map))
            }
        };
        let resp = req.send().await.map_err(|e| {
            api_error(
                &ctx.request_id,
                StatusCode::BAD_GATEWAY,
                "BACKEND_ERROR",
                format!("oauth token endpoint unreachable: {}", e.without_url()),
            )
        })?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| {
            api_error(
                &ctx.request_id,
                StatusCode::BAD_GATEWAY,
                "BACKEND_ERROR",
                format!("oauth token response read failed: {}", e.without_url()),
            )
        })?;
        let body = parse_token_body(&text);
        let refused = token_refusal_is_permanent(status, &body);
        if !status.is_success() || token_body_is_error(&body) {
            // Permanent grant death (`invalid_grant`, GitHub
            // `bad_refresh_token`) needs reconnect. A wrong client
            // secret, 429, 5xx, or Google clock-skew stay retryable —
            // reconnecting cannot fix those (OneCLI `refresh.rs`).
            return Err(api_error(
                &ctx.request_id,
                StatusCode::BAD_GATEWAY,
                if refused {
                    "OAUTH_TOKEN_REFUSED"
                } else {
                    "OAUTH_TOKEN_ERROR"
                },
                format!(
                    "oauth token endpoint returned HTTP {}: {}",
                    status.as_u16(),
                    oauth_error_summary(&body)
                ),
            ));
        }
        Ok(body)
    }

    /// Exchange an authorization `code` for a token set.
    async fn exchange_code(
        &self,
        state: &AppState,
        ctx: &RequestContext,
        provider: &OAuthProviderConfig,
        code: &str,
        code_verifier: Option<&str>,
        signed_redirect_uri: Option<&str>,
    ) -> Result<TokenSet, ApiError> {
        let (client_id, client_secret) = self.client_credentials(state, ctx, provider).await?;
        let redirect_uri = match signed_redirect_uri {
            Some(uri) if !uri.is_empty() => uri.to_string(),
            _ => self.redirect_uri(state, ctx, provider).await?,
        };
        let mut params = vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", code.to_string()),
            ("redirect_uri", redirect_uri),
        ];
        if let Some(v) = code_verifier {
            params.push(("code_verifier", v.to_string()));
        }
        let body = self
            .token_request(ctx, provider, &client_id, &client_secret, &params)
            .await?;
        let mut set = TokenSet::from_token_response(&body).ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::BAD_GATEWAY,
                "OAUTH_TOKEN_ERROR",
                "oauth token response missing access_token",
            )
        })?;
        set.needs_reconnect = false;
        self.enrich_account(ctx, provider, &mut set).await;
        Ok(set)
    }

    /// Fill non-secret account metadata from the token response, then
    /// from `account_url` when the provider omits it (GitHub).
    async fn enrich_account(
        &self,
        ctx: &RequestContext,
        provider: &OAuthProviderConfig,
        set: &mut TokenSet,
    ) {
        if account_label(set).is_some() {
            return;
        }
        let Some(url) = provider.account_url.as_deref() else {
            return;
        };
        let Some(token) = set.access_token.as_deref() else {
            return;
        };
        let resp = self
            .http
            .get(url)
            .timeout(TOKEN_TIMEOUT)
            .header("accept", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header("user-agent", "keyden-oauth")
            .send()
            .await;
        let Ok(resp) = resp else {
            tracing::warn!(
                request_id = %ctx.request_id,
                provider = %provider.name,
                "oauth account metadata fetch failed"
            );
            return;
        };
        if !resp.status().is_success() {
            return;
        }
        let Ok(body) = resp.json::<Value>().await else {
            return;
        };
        if let Some(label) = extract_account_label(&body) {
            set.extra
                .insert("account".into(), json!({ "login": label }));
        }
    }

    /// Refresh an expired token set. Caller MUST hold the per-secret
    /// lock and MUST have re-read the stored set inside it.
    /// Only a permanent grant refusal (`invalid_grant`, GitHub
    /// `bad_refresh_token`, Slack `token_revoked`) flags
    /// `needs_reconnect`. Transport errors, 5xx, and `invalid_client`
    /// stay retryable.
    async fn refresh_locked(
        &self,
        state: &AppState,
        ctx: &RequestContext,
        secret_ref: &SecretRef,
        provider: &OAuthProviderConfig,
        current: &TokenSet,
    ) -> Result<TokenSet, ApiError> {
        let refresh_token = match current.refresh_token.clone() {
            Some(token) => token,
            None => {
                self.persist_needs_reconnect(
                    state,
                    ctx,
                    secret_ref,
                    current,
                    "oauth connection has no refresh token".into(),
                )
                .await;
                return Err(api_error(
                    &ctx.request_id,
                    StatusCode::UNAUTHORIZED,
                    "OAUTH_RECONNECT",
                    "oauth connection has no refresh token — reconnect required",
                ));
            }
        };
        let (client_id, client_secret) = self.client_credentials(state, ctx, provider).await?;
        let params = vec![
            ("grant_type", "refresh_token".to_string()),
            ("refresh_token", refresh_token),
        ];
        let body = match self
            .token_request(ctx, provider, &client_id, &client_secret, &params)
            .await
        {
            Ok(body) => body,
            Err(e) => {
                if e.code == "OAUTH_TOKEN_REFUSED" {
                    self.persist_needs_reconnect(
                        state,
                        ctx,
                        secret_ref,
                        current,
                        e.message.clone(),
                    )
                    .await;
                    return Err(api_error(
                        &ctx.request_id,
                        StatusCode::UNAUTHORIZED,
                        "OAUTH_RECONNECT",
                        "oauth provider refused the refresh token — reconnect required",
                    ));
                }
                return Err(e);
            }
        };
        TokenSet::from_token_response(&body)
            .map(|mut new_set| {
                // Merge: keep the old refresh token when the provider
                // does not rotate it; keep scope when unreturned.
                if new_set.refresh_token.is_none() {
                    new_set.refresh_token = current.refresh_token.clone();
                }
                if new_set.scope.is_none() {
                    new_set.scope = current.scope.clone();
                }
                new_set.extra.extend(current.extra.clone());
                new_set.needs_reconnect = false;
                new_set
            })
            .ok_or_else(|| {
                api_error(
                    &ctx.request_id,
                    StatusCode::BAD_GATEWAY,
                    "OAUTH_TOKEN_ERROR",
                    "oauth refresh response missing access_token",
                )
            })
    }

    // ---------- data plane ----------

    /// Resolve the OAuth credential for one `/p` request: fetch the
    /// stored token set, refresh when expired (serialized per secret),
    /// and render the access token as header material.
    /// Associated function so the slow path can spawn a detached
    /// refresh task that outlives this request.
    pub async fn render_credential(
        oauth: &Arc<Self>,
        state: &Arc<AppState>,
        ctx: &RequestContext,
        service: &Service,
    ) -> Result<crate::services::credential::RenderedCredential, ApiError> {
        let provider = service.oauth_provider().ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL",
                "service credential is oauth but no provider is configured",
            )
        })?;
        let secret_ref = service.secret_ref().clone();
        let connector = state.connectors.get(&secret_ref.backend).ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("backend '{}' not configured", secret_ref.backend),
            )
        })?;

        // Fast path: fetch once, use if the access token is live.
        let fetched = connector
            .fetch(ctx, &secret_ref)
            .await
            .map_err(|e| match e {
                ConnectorError::NotFound(m) => api_error(
                    &ctx.request_id,
                    StatusCode::UNAUTHORIZED,
                    "OAUTH_RECONNECT",
                    format!("oauth service is not connected: {m}"),
                ),
                ConnectorError::UnknownBackend(b) => api_error(
                    &ctx.request_id,
                    StatusCode::NOT_FOUND,
                    "NOT_FOUND",
                    format!("backend '{b}' not configured"),
                ),
                other => api_error(
                    &ctx.request_id,
                    StatusCode::BAD_GATEWAY,
                    "BACKEND_ERROR",
                    other.to_string(),
                ),
            })?;
        let parsed = TokenSet::parse(&fetched)
            .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_GATEWAY, "BACKEND_ERROR", e))?;
        if parsed.needs_reconnect {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::UNAUTHORIZED,
                "OAUTH_RECONNECT",
                "oauth connection needs reconnect",
            ));
        }
        let now = now_secs();
        if let Some(tok) = parsed.usable_access_token(now) {
            return Ok(oauth.render(provider, &parsed, tok));
        }

        // Slow path: a detached task owns the per-secret lock end to
        // end — it re-reads the stored set inside the lock (a
        // concurrent refresh or reconnect may have moved it on),
        // exchanges the refresh token, and persists. If this request
        // is cancelled mid-refresh the task still completes, so a
        // provider-issued token is never lost (OneCLI refresh.rs
        // posture); queued requests reuse the fresh set instead of
        // spending the refresh token again.
        let handle = tokio::spawn(Self::refresh_and_store(
            oauth.clone(),
            Arc::clone(state),
            ctx.clone(),
            secret_ref.clone(),
            provider.clone(),
        ));
        let refreshed = match handle.await {
            Ok(Ok(set)) => set,
            Ok(Err(e)) => {
                let mut ev = AuditEvent::new("oauth.refresh_failed");
                ev.request_id = Some(ctx.request_id.clone());
                ev.principal_id = Some(ctx.principal.id.clone());
                ev.secret_ref = Some(secret_ref.as_full_with_version());
                ev.extra.insert("provider".into(), provider.name.clone());
                crate::audit::record_audit(state, ev).await;
                return Err(e);
            }
            Err(join_err) => {
                return Err(api_error(
                    &ctx.request_id,
                    StatusCode::BAD_GATEWAY,
                    "BACKEND_ERROR",
                    format!("oauth refresh task failed: {join_err}"),
                ));
            }
        };

        // Audit: event + refs only, never token material.
        let mut ev = AuditEvent::new("oauth.refresh");
        ev.request_id = Some(ctx.request_id.clone());
        ev.principal_id = Some(ctx.principal.id.clone());
        ev.secret_ref = Some(secret_ref.as_full_with_version());
        ev.extra.insert("provider".into(), provider.name.clone());
        crate::audit::record_audit(state, ev).await;
        {
            let mut st = oauth.status.lock().await;
            let entry = st.entry(secret_ref.as_full()).or_default();
            entry.needs_reconnect = false;
            entry.expires_at = refreshed.expires_at;
            entry.last_refresh_at = Some(now_secs());
            entry.last_error = None;
        }

        let token = refreshed.access_token.clone().ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::BAD_GATEWAY,
                "OAUTH_TOKEN_ERROR",
                "oauth refresh produced no access_token",
            )
        })?;
        Ok(oauth.render(provider, &refreshed, &token))
    }

    /// Refresh because the provider refused the access token we just
    /// injected (401). If another request already replaced that token,
    /// reuse the stored set. Otherwise spend the refresh token once.
    pub async fn refresh_rejected_and_render(
        oauth: &Arc<Self>,
        state: &Arc<AppState>,
        ctx: &RequestContext,
        service: &Service,
        rejected: &str,
    ) -> Result<crate::services::credential::RenderedCredential, ApiError> {
        let provider = service.oauth_provider().ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL",
                "service credential is oauth but no provider is configured",
            )
        })?;
        let secret_ref = service.secret_ref().clone();
        let lock = oauth.lock_for(&secret_ref.as_full()).await;
        let _guard = lock.lock().await;
        let connector = state.connectors.get(&secret_ref.backend).ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("backend '{}' not configured", secret_ref.backend),
            )
        })?;
        let fetched = connector.fetch(ctx, &secret_ref).await.map_err(|e| {
            api_error(
                &ctx.request_id,
                StatusCode::BAD_GATEWAY,
                "BACKEND_ERROR",
                format!("oauth token refetch failed: {e}"),
            )
        })?;
        let current = TokenSet::parse(&fetched)
            .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_GATEWAY, "BACKEND_ERROR", e))?;
        if current.needs_reconnect {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::UNAUTHORIZED,
                "OAUTH_RECONNECT",
                "oauth connection needs reconnect",
            ));
        }
        if let Some(tok) = current.access_token.as_deref() {
            if tok != rejected {
                if let Some(live) = current.usable_access_token(now_secs()) {
                    return Ok(oauth.render(provider, &current, live));
                }
            }
        }
        let refreshed = oauth
            .refresh_locked(state, ctx, &secret_ref, provider, &current)
            .await?;
        let json = refreshed
            .to_json()
            .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_GATEWAY, "BACKEND_ERROR", e))?;
        connector
            .store(ctx, &secret_ref, &SecretValue::new_str(json))
            .await
            .map_err(|e| {
                api_error(
                    &ctx.request_id,
                    StatusCode::BAD_GATEWAY,
                    "BACKEND_ERROR",
                    format!("oauth token store failed: {e}"),
                )
            })?;
        let mut ev = AuditEvent::new("oauth.refresh");
        ev.request_id = Some(ctx.request_id.clone());
        ev.principal_id = Some(ctx.principal.id.clone());
        ev.secret_ref = Some(secret_ref.as_full_with_version());
        ev.extra.insert("provider".into(), provider.name.clone());
        ev.extra.insert("reason".into(), "upstream_rejected".into());
        crate::audit::record_audit(state, ev).await;
        let token = refreshed.access_token.clone().ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::BAD_GATEWAY,
                "OAUTH_TOKEN_ERROR",
                "oauth refresh produced no access_token",
            )
        })?;
        Ok(oauth.render(provider, &refreshed, &token))
    }

    /// Detached refresh body: acquires the per-secret lock, re-reads
    /// the stored token set inside it, refreshes if still unusable,
    /// and persists the merged set. Returns the usable set — either
    /// freshly minted or refreshed by whoever held the lock before us.
    async fn refresh_and_store(
        self: Arc<Self>,
        state: Arc<AppState>,
        ctx: RequestContext,
        secret_ref: SecretRef,
        provider: Arc<OAuthProviderConfig>,
    ) -> Result<TokenSet, ApiError> {
        let lock = self.lock_for(&secret_ref.as_full()).await;
        let _guard = lock.lock().await;
        let connector = state.connectors.get(&secret_ref.backend).ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("backend '{}' not configured", secret_ref.backend),
            )
        })?;
        let fetched = connector.fetch(&ctx, &secret_ref).await.map_err(|e| {
            api_error(
                &ctx.request_id,
                StatusCode::BAD_GATEWAY,
                "BACKEND_ERROR",
                format!("oauth token refetch failed: {e}"),
            )
        })?;
        let current = TokenSet::parse(&fetched)
            .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_GATEWAY, "BACKEND_ERROR", e))?;
        if current.needs_reconnect {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::UNAUTHORIZED,
                "OAUTH_RECONNECT",
                "oauth connection needs reconnect",
            ));
        }
        if let Some(_tok) = current.usable_access_token(now_secs()) {
            return Ok(current);
        }
        let refreshed = self
            .refresh_locked(&state, &ctx, &secret_ref, &provider, &current)
            .await?;
        let json = refreshed
            .to_json()
            .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_GATEWAY, "BACKEND_ERROR", e))?;
        connector
            .store(&ctx, &secret_ref, &SecretValue::new_str(json))
            .await
            .map_err(|e| {
                api_error(
                    &ctx.request_id,
                    StatusCode::BAD_GATEWAY,
                    "BACKEND_ERROR",
                    format!("oauth token store failed: {e}"),
                )
            })?;
        Ok(refreshed)
    }

    /// Render a live access token through the provider's header
    /// template and collect scrub needles for every token field.
    fn render(
        &self,
        provider: &OAuthProviderConfig,
        set: &TokenSet,
        access_token: &str,
    ) -> crate::services::credential::RenderedCredential {
        let template = &provider.header_template;
        let value = if template.contains("{secret}") {
            template.replace("{secret}", access_token)
        } else {
            access_token.to_string()
        };
        let mut extra_needles: Vec<String> = Vec::new();
        for t in [&set.access_token, &set.refresh_token]
            .into_iter()
            .flatten()
        {
            extra_needles.push(t.clone());
        }
        extra_needles.push(access_token.to_string());
        crate::services::credential::RenderedCredential {
            headers: vec![("authorization".to_string(), value)],
            query_param: None,
            extra_needles,
            oauth_access_token: Some(access_token.to_string()),
        }
    }

    // ---------- status ----------

    fn mark_needs_reconnect(&self, secret_ref: &SecretRef, reason: String) {
        // Best-effort: status map is keyed by secret ref; the lock is
        // sync-free here because callers may be sync contexts.
        let key = secret_ref.as_full();
        let status = &self.status;
        // We can't .await in a sync fn — stash via try_lock; the entry
        // is advisory only.
        if let Ok(mut map) = status.try_lock() {
            let entry = map.entry(key).or_default();
            entry.needs_reconnect = true;
            entry.last_error = Some(reason);
        }
    }

    /// Write `needs_reconnect` into the stored token set so a broker
    /// restart still fails closed. Called only on a permanent grant
    /// refusal.
    async fn persist_needs_reconnect(
        &self,
        state: &AppState,
        ctx: &RequestContext,
        secret_ref: &SecretRef,
        current: &TokenSet,
        reason: String,
    ) {
        self.mark_needs_reconnect(secret_ref, reason);
        let Some(connector) = state.connectors.get(&secret_ref.backend) else {
            return;
        };
        let mut flagged = current.clone();
        flagged.needs_reconnect = true;
        if let Ok(json) = flagged.to_json() {
            let _ = connector
                .store(ctx, secret_ref, &SecretValue::new_str(json))
                .await;
        }
    }

    async fn connection_status(
        &self,
        state: &AppState,
        ctx: &RequestContext,
        service_name: &str,
        service: &Service,
    ) -> serde_json::Value {
        let secret_ref = service.secret_ref();
        let key = secret_ref.as_full();
        let flagged = self
            .status
            .lock()
            .await
            .get(&key)
            .map(|s| s.needs_reconnect)
            .unwrap_or(false);
        let provider_name = service
            .oauth_provider()
            .map(|p| p.name.clone())
            .unwrap_or_default();

        // Derive live status from the stored token set — parse only,
        // never expose values.
        let (state_label, expires_at, scope, account) =
            match state.connectors.get(&secret_ref.backend) {
                Some(connector) => match connector.fetch(ctx, secret_ref).await {
                    Ok(v) => match TokenSet::parse(&v) {
                        Ok(set) => (
                            live_token_status(&set, now_secs()),
                            set.expires_at,
                            set.scope.clone(),
                            account_label(&set),
                        ),
                        Err(_) => ("error", None, None, None),
                    },
                    Err(ConnectorError::NotFound(_)) => ("not_connected", None, None, None),
                    Err(_) => ("error", None, None, None),
                },
                None => ("error", None, None, None),
            };
        let client_configured = if let Some(provider) = service.oauth_provider() {
            self.client_credentials(state, ctx, provider).await.is_ok()
        } else {
            false
        };
        let redirect_uri = if let Some(provider) = service.oauth_provider() {
            self.redirect_uri(state, ctx, provider).await.ok()
        } else {
            None
        };
        let last_error = self
            .status
            .lock()
            .await
            .get(&key)
            .and_then(|s| s.last_error.clone());
        let final_state = if !client_configured && state_label == "not_connected" {
            "needs_setup"
        } else if flagged {
            "needs_reconnect"
        } else {
            state_label
        };
        json!({
            "object": "oauth_connection",
            "service": service_name,
            "provider": provider_name,
            "status": final_state,
            "expires_at": expires_at,
            "scope": scope,
            "account": account,
            "redirect_uri": redirect_uri,
            "client_configured": client_configured,
            "last_error": last_error,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_json_and_form_token_bodies() {
        let json = parse_token_body(
            r#"{"access_token":"tok","refresh_token":"ref","expires_in":3600,"scope":"repo"}"#,
        );
        let set = TokenSet::from_token_response(&json).unwrap();
        assert_eq!(set.access_token.as_deref(), Some("tok"));
        assert_eq!(set.refresh_token.as_deref(), Some("ref"));
        assert!(set.expires_at.is_some());

        let form = parse_token_body("access_token=ghp_abc&scope=repo&token_type=bearer");
        let set = TokenSet::from_token_response(&form).unwrap();
        assert_eq!(set.access_token.as_deref(), Some("ghp_abc"));
        assert_eq!(set.scope.as_deref(), Some("repo"));
    }

    #[test]
    fn slack_and_notion_metadata_are_captured() {
        let slack = json!({
            "ok": true,
            "access_token": "xoxb-bot",
            "team": { "name": "Acme" }
        });
        let set = TokenSet::from_token_response(&slack).unwrap();
        assert_eq!(account_label(&set).as_deref(), Some("Acme"));

        let notion = json!({
            "access_token": "secret_notion",
            "workspace_name": "Keyden HQ",
            "bot_id": "bot-1"
        });
        let set = TokenSet::from_token_response(&notion).unwrap();
        assert_eq!(account_label(&set).as_deref(), Some("Keyden HQ"));
    }

    #[test]
    fn needs_reconnect_blocks_injection() {
        let mut set = TokenSet {
            access_token: Some("live".into()),
            refresh_token: Some("ref".into()),
            expires_at: Some(now_secs() + 3600),
            needs_reconnect: true,
            ..TokenSet::default()
        };
        assert!(set.usable_access_token(now_secs()).is_none());
        set.needs_reconnect = false;
        assert_eq!(set.usable_access_token(now_secs()), Some("live"));
        let json = set.to_json().unwrap();
        assert!(!json.contains("needs_reconnect"));
        assert_eq!(live_token_status(&set, now_secs()), "connected");
        set.needs_reconnect = true;
        assert_eq!(live_token_status(&set, now_secs()), "needs_reconnect");
        set.access_token = None;
        assert_eq!(live_token_status(&set, now_secs()), "not_connected");
    }

    #[test]
    fn signed_state_round_trip_and_expiry() {
        let broker = OAuthBroker::new(reqwest::Client::new());
        let payload = json!({"service":"github","exp": now_secs() + 60});
        let signed = broker.sign_state(&payload);
        let got = broker.verify_state(&signed).unwrap();
        assert_eq!(got["service"], "github");
        assert!(broker.verify_state("tampered.deadbeef").is_none());
        let expired = broker.sign_state(&json!({"service":"github","exp": now_secs() - 1}));
        assert!(broker.verify_state(&expired).is_none());
        assert!(got.get("cv").is_none());
    }

    #[test]
    fn pkce_verifier_is_derived_from_signed_state_and_never_embedded() {
        let broker = OAuthBroker::new(reqwest::Client::new());
        let signed = broker.sign_state(&json!({
            "service": "github",
            "provider": "github",
            "exp": now_secs() + 60
        }));
        let payload = broker.verify_state(&signed).unwrap();
        assert!(payload.get("cv").is_none());
        let verifier = broker.pkce_verifier(&signed);
        assert_eq!(verifier, broker.pkce_verifier(&signed));
        assert_ne!(verifier, broker.pkce_verifier("other.state"));
        let challenge = OAuthBroker::pkce_challenge(&verifier);
        assert_eq!(challenge.len(), 43);
        let decoded = URL_SAFE_NO_PAD
            .decode(signed.split_once('.').unwrap().0)
            .unwrap();
        let raw = String::from_utf8(decoded).unwrap();
        assert!(!raw.contains(&verifier));
    }

    #[test]
    fn only_permanent_grant_refusals_need_reconnect() {
        assert!(token_refusal_is_permanent(
            reqwest::StatusCode::BAD_REQUEST,
            &json!({"error":"invalid_grant"})
        ));
        assert!(token_refusal_is_permanent(
            reqwest::StatusCode::OK,
            &json!({"error":"bad_refresh_token"})
        ));
        assert!(!token_refusal_is_permanent(
            reqwest::StatusCode::UNAUTHORIZED,
            &json!({"error":"invalid_client"})
        ));
        assert!(!token_refusal_is_permanent(
            reqwest::StatusCode::BAD_REQUEST,
            &json!({
                "error":"invalid_grant",
                "error_description":"Token used too early, check iat. reasonable timeframe"
            })
        ));
        assert!(!token_refusal_is_permanent(
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            &json!({"error":"temporarily_unavailable"})
        ));
        assert!(token_refusal_is_permanent(
            reqwest::StatusCode::OK,
            &json!({"ok":false,"error":"token_revoked"})
        ));
        assert!(!token_refusal_is_permanent(
            reqwest::StatusCode::UNAUTHORIZED,
            &json!({})
        ));
        assert!(!token_refusal_is_permanent(
            reqwest::StatusCode::OK,
            &json!({"ok":false})
        ));
    }
}
