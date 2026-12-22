//! `/p/{service}/{*path}` — zero-rewrite service aliases (the
//! "Action-Bound Credential Firewall" data plane).
//!
//! A service maps a short name to a fixed upstream + backend secret
//! ref + credential template (see `KEYDEN_SERVICES_FILE`). Unmodified
//! SDKs/CLIs route through Keyden with one env var:
//!
//! ```text
//! STRIPE_API_BASE=https://keyden.internal/p/stripe
//! GITHUB_API_URL=https://keyden.internal/p/github
//! ```
//!
//! Security properties (same posture as `/v1/proxy`, plus live
//! request-bound approvals):
//! - Policy-gated per request: `access.secrets` + `access.delivery:
//!   proxy` + `access.actions` capability patterns
//!   (`"METHOD host/path-glob"`) + `access.upstreams` egress rules.
//! - `approval_binding: exact_request` rules pause the HTTP call,
//!   open a single-use approval bound to `sha256(method\nhost\npath\n
//!   query\nsha256(body))`, and resume it immediately when quorum is
//!   met — tampering with any byte changes the hash and fails closed.
//! - The caller's `Authorization` header (keyden token) and any header
//!   or query parameter colliding with the injected credential are
//!   stripped; the backend credential is injected broker-side and
//!   never logged.
//! - Every authorized action returns an `X-Keyden-Receipt` Ed25519
//!   signed action receipt (see `receipt.rs`).
//!
//! Request/response bodies are capped (1MB / 4MB); upstream timeout
//! shares `KEYDEN_PROXY_TIMEOUT_SECS` (default 30s).

use crate::{api_error, audit_decision, decision_with_grant, ApiError, AppState};
use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    Extension, Json,
};
use keyden_connectors::ConnectorError;
use keyden_core::{
    approvals::{unix_now, Approval, ApprovalStatus, BoundRequest},
    audit::AuditEvent,
    policy::{self, Action, Delivery, EvalContext},
    token::GrantScope,
};
use keyden_types::{Operation, RequestContext, SecretRef};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Header carrying a bound approval id when replaying an exact request
/// after `Prefer: wait=0` or a live-wait timeout.
pub const APPROVAL_ID_HEADER: &str = "x-keyden-approval-id";

/// Caller request body cap — same as `/v1/proxy`.
const MAX_REQ_BODY: usize = crate::proxy::MAX_BODY_BYTES;
/// Default live-approval hold when neither `Prefer: wait=` nor the
/// service config sets one.
const DEFAULT_WAIT_SECS: u64 = 30;
/// Hard cap on the live-approval hold — a paused request never parks
/// a connection longer than this.
const MAX_WAIT_SECS: u64 = 120;
/// Fallback re-check interval while waiting on `approval_notify`.
const WAIT_POLL: Duration = Duration::from_secs(1);
/// Default grant TTL for bound approvals when the policy rule sets none.
const DEFAULT_BOUND_TTL_SECS: u64 = 300;
const MAX_BOUND_TTL_SECS: u64 = 3600;

// ---------- Service registry ----------

#[derive(Debug, Deserialize)]
pub struct ServicesFile {
    #[serde(default)]
    pub services: Vec<ServiceConfig>,
    /// OAuth provider definitions referenced by
    /// `credential: {type: oauth, provider: <name>}` (RFC-0005).
    #[serde(default)]
    pub oauth_providers: Vec<crate::oauth::OAuthProviderConfig>,
}

/// Credential attached to upstream calls for a `/p/{service}` alias.
/// Superset of `/v1/proxy`'s `Credential`: adds `cookie`, `headers`
/// (RFC-0004), and `oauth` (RFC-0005), which only resolves inside the
/// service registry — the JSON proxy envelope rejects it.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServiceCredential {
    /// `{ "type": "header", "name": "Authorization", "template": "Bearer {secret}" }`
    Header {
        name: String,
        template: Option<String>,
    },
    /// `{ "type": "query", "name": "api_key", "template": "{secret}" }`
    Query {
        name: String,
        template: Option<String>,
    },
    /// HTTP Basic from a JSON secret `{"username","password"}`.
    Basic,
    /// `{ "type": "cookie" }` — structured pairs or raw cookie string.
    Cookie,
    /// `{ "type": "headers" }` — structured secret → many headers.
    Headers,
    /// `{ "type": "oauth", "provider": "github" }` — token set stored
    /// at `secret_ref`, refreshed by the OAuth broker (RFC-0005).
    #[serde(rename = "oauth")]
    OAuth { provider: String },
}

impl ServiceCredential {
    /// Static (non-OAuth) view for `proxy::render_credential`.
    /// `None` for `oauth`, which resolves through the OAuth broker.
    fn as_proxy(&self) -> Option<crate::proxy::Credential> {
        match self {
            Self::Header { name, template } => Some(crate::proxy::Credential::Header {
                name: name.clone(),
                template: template.clone(),
            }),
            Self::Query { name, template } => Some(crate::proxy::Credential::Query {
                name: name.clone(),
                template: template.clone(),
            }),
            Self::Basic => Some(crate::proxy::Credential::Basic),
            Self::Cookie => Some(crate::proxy::Credential::Cookie),
            Self::Headers => Some(crate::proxy::Credential::Headers),
            Self::OAuth { .. } => None,
        }
    }

    /// Stable type label for admin metadata.
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Header { .. } => "header",
            Self::Query { .. } => "query",
            Self::Basic => "basic",
            Self::Cookie => "cookie",
            Self::Headers => "headers",
            Self::OAuth { .. } => "oauth",
        }
    }

    /// Header names this credential is statically known to inject —
    /// used to reject `extra_headers` collisions at load time. `query`
    /// and `headers` inject no fixed header name (the latter's names
    /// come from the stored secret and are checked at request time).
    fn known_header_names(&self) -> Vec<String> {
        match self {
            Self::Header { name, .. } => vec![name.to_ascii_lowercase()],
            Self::Basic | Self::OAuth { .. } => vec!["authorization".to_string()],
            Self::Cookie => vec!["cookie".to_string()],
            Self::Query { .. } | Self::Headers => Vec::new(),
        }
    }
}

/// Transport protocol spoken by a `/p/{service}` alias.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceProtocol {
    /// Standard HTTP/REST reverse proxy (default).
    #[default]
    Http,
    /// Model Context Protocol (MCP) over Streamable HTTP (`2025-03-26` .. `2026-07-28`).
    Mcp,
}

impl ServiceProtocol {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Mcp => "mcp",
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ServiceConfig {
    /// Alias used in `/p/{name}/...` — `[a-zA-Z0-9._-]`.
    pub name: String,
    /// Transport protocol (`"http"` default, or `"mcp"`).
    #[serde(default)]
    pub protocol: ServiceProtocol,
    /// Upstream base URL, e.g. `https://api.stripe.com`. An optional
    /// path prefix (`https://host/api`) is prepended to every call.
    pub upstream: String,
    /// Backend secret ref injected into upstream calls.
    pub secret_ref: String,
    /// Credential template — same shape as `/v1/proxy` `upstream.credential`,
    /// plus `cookie`, `headers`, and `oauth` (RFC-0004/0005).
    pub credential: ServiceCredential,
    /// Default live-approval hold in seconds (overridable per request
    /// via `Prefer: wait=N`). Defaults to 30, capped at 120.
    #[serde(default)]
    pub approval_wait_secs: Option<u64>,
    /// Optional mTLS client certificate (PEM file path) presented to
    /// the upstream — for vendors that require mutual TLS.
    #[serde(default)]
    pub client_cert: Option<String>,
    /// Optional mTLS client private key (PEM file path). Required
    /// together with `client_cert`.
    #[serde(default)]
    pub client_key: Option<String>,
    /// Opt-in for internal VPC services on RFC1918 / loopback IPs.
    /// Cloud metadata (`169.254.0.0/16`, `fd00:ec2::254`, etc.) is
    /// still unconditionally blocked.
    #[serde(default)]
    pub allow_private_ip: bool,
    /// Optional MCP-specific guardrails (`pin_schemas`, `pinned_tools`).
    #[serde(default)]
    pub mcp: crate::mcp_gateway::McpServiceConfig,
    /// Child-process env wiring for secretless `keyden run` (RFC-0003).
    #[serde(default)]
    pub env: ServiceEnvConfig,
    /// Static non-secret headers sent on every upstream call (RFC-0004).
    /// Rejected at load when a name is invalid, hop-by-hop, a broker
    /// control header, or collides with the credential's known header.
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
}

/// How `keyden run` should point a child at this service.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ServiceEnvConfig {
    /// Env vars set to `{run_proxy}/r/{nonce}/p/{service}`.
    #[serde(default)]
    pub base_url: Vec<String>,
    /// Env vars set to the `keyden-managed` placeholder.
    #[serde(default)]
    pub placeholders: BTreeMap<String, String>,
}

#[derive(Debug)]
pub(crate) struct Service {
    protocol: ServiceProtocol,
    scheme: String,
    /// `scheme://host:port` + optional path prefix — for receipts and
    /// admin metadata. Never contains credentials.
    upstream_base: String,
    host: String,
    port: u16,
    /// Path prefix from the upstream URL ("" or "/api"), no trailing `/`.
    path_prefix: String,
    secret_ref: SecretRef,
    credential: ServiceCredential,
    /// Resolved OAuth provider config when `credential.type == oauth`.
    oauth_provider: Option<Arc<crate::oauth::OAuthProviderConfig>>,
    /// Validated static extra headers (RFC-0004), lowercase names.
    extra_headers: Vec<(String, String)>,
    approval_wait_secs: Option<u64>,
    allow_private_ip: bool,
    has_mtls: bool,
    mcp: crate::mcp_gateway::McpServiceConfig,
    base_url_env: Vec<String>,
    placeholders: BTreeMap<String, String>,
    /// Dedicated HTTP client when this service configures upstream mTLS
    /// or overrides the global egress policy (`allow_private_ip: true`).
    /// `None` reuses the shared `state.proxy_client` connection pool.
    /// Always built via `egress::build_upstream_client` (redirects
    /// disabled, DNS-pinning SSRF resolver, streaming-safe read timeout).
    custom_client: Option<reqwest::Client>,
}

impl Service {
    /// Backend secret ref holding this service's credential material.
    pub(crate) fn secret_ref(&self) -> &SecretRef {
        &self.secret_ref
    }

    /// Resolved OAuth provider config (`credential.type == oauth`).
    pub(crate) fn oauth_provider(&self) -> Option<&Arc<crate::oauth::OAuthProviderConfig>> {
        self.oauth_provider.as_ref()
    }

    /// The configured credential spec (static or oauth).
    pub(crate) fn credential(&self) -> &ServiceCredential {
        &self.credential
    }
}

fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_uppercase() || c == '_')
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn resolve_run_env(
    service: &str,
    env: &ServiceEnvConfig,
) -> Result<(Vec<String>, BTreeMap<String, String>), String> {
    let (default_base, default_placeholders) = keyden_core::session::default_run_env(service);
    let base_url = if env.base_url.is_empty() {
        default_base
    } else {
        env.base_url.clone()
    };
    for name in &base_url {
        if !valid_env_name(name) {
            return Err(format!(
                "service '{service}': env.base_url '{name}' must match [A-Z_][A-Z0-9_]*"
            ));
        }
    }
    let placeholders = if env.placeholders.is_empty() {
        default_placeholders.into_iter().collect()
    } else {
        env.placeholders.clone()
    };
    for (name, value) in &placeholders {
        if !valid_env_name(name) {
            return Err(format!(
                "service '{service}': placeholder env '{name}' must match [A-Z_][A-Z0-9_]*"
            ));
        }
        if value != keyden_core::session::PLACEHOLDER {
            return Err(format!(
                "service '{service}': placeholder '{name}' must be '{}'",
                keyden_core::session::PLACEHOLDER
            ));
        }
    }
    Ok((base_url, placeholders))
}

/// Loaded service aliases. Empty registry = `/p/*` answers 404.
#[derive(Debug, Default)]
pub struct ServiceRegistry {
    services: BTreeMap<String, Arc<Service>>,
    oauth_providers: BTreeMap<String, Arc<crate::oauth::OAuthProviderConfig>>,
}

impl ServiceRegistry {
    /// Load + validate `KEYDEN_SERVICES_FILE`. `None` path → empty
    /// registry (feature disabled, `/p/*` 404s).
    pub fn load(
        path: Option<&std::path::Path>,
        default_egress: crate::egress::EgressPolicy,
        read_timeout: Duration,
    ) -> Result<Self, String> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Self::from_yaml_with(&text, default_egress, read_timeout)
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    #[cfg(test)]
    pub fn from_yaml(yaml: &str) -> Result<Self, String> {
        Self::from_yaml_with(
            yaml,
            crate::egress::EgressPolicy::PublicOnly,
            Duration::from_secs(crate::egress::DEFAULT_PROXY_TIMEOUT_SECS),
        )
    }

    pub fn from_yaml_with(
        yaml: &str,
        default_egress: crate::egress::EgressPolicy,
        read_timeout: Duration,
    ) -> Result<Self, String> {
        let file: ServicesFile =
            serde_yaml::from_str(yaml).map_err(|e| format!("invalid YAML: {e}"))?;
        let mut providers: BTreeMap<String, Arc<crate::oauth::OAuthProviderConfig>> =
            BTreeMap::new();
        for p in &file.oauth_providers {
            let pname = p.name.trim();
            if pname.is_empty()
                || !pname
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(format!(
                    "oauth provider name '{pname}' must match [a-zA-Z0-9._-]"
                ));
            }
            p.validate()
                .map_err(|e| format!("oauth provider '{}': {e}", p.name))?;
            if providers
                .insert(pname.to_string(), Arc::new(p.clone()))
                .is_some()
            {
                return Err(format!("duplicate oauth provider '{pname}'"));
            }
        }
        let mut services = BTreeMap::new();
        for cfg in file.services {
            let name = cfg.name.trim().to_string();
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(format!("service name '{name}' must match [a-zA-Z0-9._-]"));
            }
            if services.contains_key(&name) {
                return Err(format!("duplicate service name '{name}'"));
            }
            let upstream = reqwest::Url::parse(&cfg.upstream).map_err(|e| {
                format!("service '{name}': invalid upstream '{}': {e}", cfg.upstream)
            })?;
            if !["http", "https"].contains(&upstream.scheme()) {
                return Err(format!(
                    "service '{name}': upstream scheme must be http or https"
                ));
            }
            if !upstream.username().is_empty() || upstream.password().is_some() {
                return Err(format!(
                    "service '{name}': upstream URL must not embed credentials"
                ));
            }
            if upstream.query().is_some() || upstream.fragment().is_some() {
                return Err(format!(
                    "service '{name}': upstream URL must not include query or fragment"
                ));
            }
            let host = upstream.host_str().unwrap_or("").to_string();
            if host.is_empty() {
                return Err(format!("service '{name}': upstream has no host"));
            }
            let eff_egress = if cfg.allow_private_ip {
                crate::egress::EgressPolicy::AllowPrivate
            } else {
                default_egress
            };
            if let Err(reason) = crate::egress::check_host_literal(&host, eff_egress) {
                return Err(format!(
                    "service '{name}': upstream host '{host}' blocked: {reason}"
                ));
            }
            let port = upstream
                .port_or_known_default()
                .ok_or_else(|| format!("service '{name}': unknown upstream port"))?;
            let secret_ref = SecretRef::parse(&cfg.secret_ref)
                .map_err(|e| format!("service '{name}': invalid secret_ref: {e}"))?;
            let raw_prefix = upstream.path().trim_end_matches('/');
            let path_prefix = if raw_prefix.is_empty() {
                String::new()
            } else {
                policy::canonicalize_action_path(raw_prefix)
                    .map_err(|e| format!("service '{name}': invalid upstream path prefix: {e}"))?
            };
            let scheme = upstream.scheme().to_string();
            let upstream_base = format!("{scheme}://{host}:{port}{path_prefix}");

            // Optional upstream mTLS: PEM cert + key file paths.
            // Every client (mTLS or custom egress) is built through
            // `egress::build_upstream_client` so redirects are ALWAYS
            // disabled and DNS-pinning SSRF protection is ALWAYS active.
            let identity = match (&cfg.client_cert, &cfg.client_key) {
                (Some(cert_path), Some(key_path)) => {
                    let cert_pem = std::fs::read(cert_path).map_err(|e| {
                        format!("service '{name}': cannot read client_cert '{cert_path}': {e}")
                    })?;
                    let key_pem = std::fs::read(key_path).map_err(|e| {
                        format!("service '{name}': cannot read client_key '{key_path}': {e}")
                    })?;
                    let mut pem = cert_pem;
                    pem.extend_from_slice(&key_pem);
                    Some(reqwest::Identity::from_pem(&pem).map_err(|e| {
                        format!("service '{name}': invalid client cert/key PEM: {e}")
                    })?)
                }
                (None, None) => None,
                _ => {
                    return Err(format!(
                        "service '{name}': client_cert and client_key must be set together"
                    ))
                }
            };
            let has_mtls = identity.is_some();
            let needs_custom_client = has_mtls || eff_egress != default_egress;
            let custom_client = if needs_custom_client {
                Some(
                    crate::egress::build_upstream_client(eff_egress, read_timeout, identity)
                        .map_err(|e| {
                            format!("service '{name}': cannot build upstream HTTP client: {e}")
                        })?,
                )
            } else {
                None
            };

            cfg.mcp.validate(&name)?;
            let (base_url_env, placeholders) = resolve_run_env(&name, &cfg.env)?;

            // OAuth provider resolution (RFC-0005): `type: oauth`
            // requires a matching `oauth_providers` entry.
            let oauth_provider = match &cfg.credential {
                ServiceCredential::OAuth { provider } => Some(
                    providers.get(provider).cloned().ok_or_else(|| {
                        format!(
                            "service '{name}': oauth provider '{provider}' is not defined in oauth_providers"
                        )
                    })?,
                ),
                _ => None,
            };

            // Static extra headers (RFC-0004): valid names, no
            // hop-by-hop/control headers, no collision with the
            // credential's statically known header name.
            let mut extra_headers: Vec<(String, String)> = Vec::new();
            for (hname, hval) in &cfg.extra_headers {
                if !crate::proxy::valid_inject_header_name(hname) {
                    return Err(format!(
                        "service '{name}': invalid extra_headers name '{hname}'"
                    ));
                }
                if !crate::proxy::valid_inject_header_value(hval) {
                    return Err(format!(
                        "service '{name}': invalid extra_headers value for '{hname}'"
                    ));
                }
                let lower = hname.to_ascii_lowercase();
                if cfg
                    .credential
                    .known_header_names()
                    .iter()
                    .any(|c| c == &lower)
                {
                    return Err(format!(
                        "service '{name}': extra_headers '{hname}' collides with the credential header"
                    ));
                }
                extra_headers.push((lower, hval.clone()));
            }
            extra_headers.sort();
            extra_headers.dedup_by(|a, b| a.0 == b.0);

            services.insert(
                name,
                Arc::new(Service {
                    protocol: cfg.protocol,
                    scheme,
                    upstream_base,
                    host,
                    port,
                    path_prefix,
                    secret_ref,
                    credential: cfg.credential,
                    oauth_provider,
                    extra_headers,
                    approval_wait_secs: cfg.approval_wait_secs.map(|s| s.min(MAX_WAIT_SECS)),
                    allow_private_ip: cfg.allow_private_ip,
                    has_mtls,
                    mcp: cfg.mcp,
                    base_url_env,
                    placeholders,
                    custom_client,
                }),
            );
        }
        Ok(Self {
            services,
            oauth_providers: providers,
        })
    }

    fn get(&self, name: &str) -> Option<Arc<Service>> {
        self.services.get(name).cloned()
    }

    /// Service lookup for the OAuth broker's admin/callback paths.
    pub(crate) fn service(&self, name: &str) -> Option<Arc<Service>> {
        self.get(name)
    }

    /// All registered services — for OAuth connection listing.
    pub(crate) fn all(&self) -> Vec<(String, Arc<Service>)> {
        self.services
            .iter()
            .map(|(n, s)| (n.clone(), Arc::clone(s)))
            .collect()
    }

    /// Configured OAuth providers, including those not yet bound to a service.
    pub(crate) fn oauth_providers(&self) -> Vec<Arc<crate::oauth::OAuthProviderConfig>> {
        self.oauth_providers.values().cloned().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.services.is_empty()
    }

    /// Service names — for readiness/logging.
    pub fn names(&self) -> Vec<&str> {
        self.services.keys().map(String::as_str).collect()
    }

    /// Service aliases whose upstream host matches `host`.
    /// A trailing `:port` is ignored so `/r/api.stripe.com:443/...` maps
    /// the same way as the bare host.
    pub fn names_for_host(&self, host: &str) -> Vec<String> {
        let want = host_without_port(host);
        self.services
            .iter()
            .filter(|(_, s)| s.host.eq_ignore_ascii_case(&want))
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Run-plan entries for secretless `keyden run` (RFC-0003).
    pub fn run_plan(&self, names: &[String]) -> Vec<serde_json::Value> {
        names
            .iter()
            .filter_map(|name| {
                let s = self.services.get(name)?;
                let base_path = if name == "openai" {
                    format!("/p/{name}/v1")
                } else {
                    format!("/p/{name}")
                };
                Some(json!({
                    "name": name,
                    "mount": format!("/p/{name}"),
                    "base_path": base_path,
                    "protocol": s.protocol.as_str(),
                    "base_url_env": s.base_url_env,
                    "placeholders": s.placeholders,
                }))
            })
            .collect()
    }

    /// Count of configured MCP services — for `/admin/v1/stats`.
    pub fn mcp_count(&self) -> usize {
        self.services
            .values()
            .filter(|s| s.protocol == ServiceProtocol::Mcp)
            .count()
    }

    /// Admin-safe metadata listing (never exposes credentials).
    fn describe(&self) -> Vec<serde_json::Value> {
        self.services
            .iter()
            .map(|(name, s)| {
                let cred_type = s.credential.type_name();
                json!({
                    "object": "service",
                    "name": name,
                    "protocol": s.protocol.as_str(),
                    "mount": format!("/p/{name}"),
                    "upstream": s.upstream_base,
                    "secret_ref": s.secret_ref.as_full(),
                    "credential_type": cred_type,
                    "oauth_provider": s.oauth_provider.as_ref().map(|p| p.name.as_str()),
                    "extra_headers": s.extra_headers.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
                    "approval_wait_secs": s.approval_wait_secs.unwrap_or(DEFAULT_WAIT_SECS),
                    "allow_private_ip": s.allow_private_ip,
                    "mtls_upstream": s.has_mtls,
                    "mcp_pin_schemas": if s.protocol == ServiceProtocol::Mcp {
                        Some(s.mcp.pin_schemas.as_str())
                    } else {
                        None
                    },
                })
            })
            .collect()
    }
}

// ---------- Admin endpoint ----------

/// `GET /admin/v1/services` — list configured `/p/{service}` aliases.
pub async fn admin_list_services(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<crate::CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        keyden_core::rbac::AdminPermission::ServicesRead,
    )
    .await?;
    let data = state.services.read().unwrap().describe();
    Ok(Json(json!({
        "object": "list",
        "data": data,
        "has_more": false,
    })))
}

/// `POST /admin/v1/services/reload` — re-read `KEYDEN_SERVICES_FILE`
/// and atomically swap the registry (hot-reload, no restart).
pub async fn admin_reload_services(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<crate::CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin_grant = crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        keyden_core::rbac::AdminPermission::ServicesWrite,
    )
    .await?;
    let path = state.config.services_file.clone().ok_or_else(|| {
        api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "KEYDEN_SERVICES_FILE is not configured",
        )
    })?;
    let registry = ServiceRegistry::load(
        Some(&path),
        state.config.egress_policy(),
        state.config.proxy_timeout,
    )
    .map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            format!("services reload failed: {e}"),
        )
    })?;
    let names = registry
        .names()
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
    *state.services.write().unwrap() = registry;
    // Reset TOFU schema pins on reload so updated service definitions start fresh.
    {
        let mut pins = state.mcp.pins.lock().unwrap();
        for n in &names {
            pins.clear_service(n);
        }
    }
    let mut ev = AuditEvent::new("services.reload");
    ev.request_id = Some(ctx.request_id.clone());
    ev.principal_id = Some(ctx.principal.id.clone());
    ev.extra.insert("count".into(), names.len().to_string());
    admin_grant.annotate_audit(&mut ev);
    crate::record_audit(&state, ev).await;
    Ok(Json(json!({
        "object": "service_reload",
        "services": names,
    })))
}

#[derive(Debug, Deserialize)]
pub struct CreateServiceRequest {
    /// Built-in catalog id (`github`, `notion`, `stripe`, …).
    #[serde(default)]
    pub catalog_id: Option<String>,
    /// Service alias. Defaults to the catalog id, or `{id}-oauth` when
    /// that alias is already used by a different credential type.
    #[serde(default)]
    pub name: Option<String>,
    /// Backend path that will hold the API key or OAuth token set.
    pub secret_ref: String,
    /// Required for a custom API-key service.
    #[serde(default)]
    pub upstream: Option<String>,
    /// Header name for a custom API-key service. Default `Authorization`.
    #[serde(default)]
    pub header_name: Option<String>,
}

fn valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn yaml_mapping_mut(doc: &mut serde_yaml::Value) -> Result<&mut serde_yaml::Mapping, String> {
    if doc.is_null() {
        *doc = serde_yaml::Value::Mapping(serde_yaml::Mapping::new());
    }
    doc.as_mapping_mut()
        .ok_or_else(|| "services file must be a YAML mapping".to_string())
}

fn yaml_seq_mut<'a>(
    map: &'a mut serde_yaml::Mapping,
    key: &str,
) -> Result<&'a mut Vec<serde_yaml::Value>, String> {
    let key = serde_yaml::Value::String(key.to_string());
    if !map.contains_key(&key) {
        map.insert(key.clone(), serde_yaml::Value::Sequence(Vec::new()));
    }
    map.get_mut(&key)
        .and_then(serde_yaml::Value::as_sequence_mut)
        .ok_or_else(|| format!("services file '{key:?}' must be a list"))
}

fn yaml_has_named(seq: &[serde_yaml::Value], name: &str) -> bool {
    seq.iter().any(|item| {
        item.get("name")
            .and_then(serde_yaml::Value::as_str)
            .is_some_and(|n| n == name)
    })
}

fn catalog_provider_value(
    app: &crate::app_catalog::CatalogApp,
    redirect_uri: &str,
) -> Result<serde_yaml::Value, String> {
    let oauth = app
        .oauth
        .ok_or_else(|| format!("catalog app '{}' is not OAuth", app.id))?;
    let mut extra = serde_yaml::Mapping::new();
    for (k, v) in oauth.extra_auth_params {
        extra.insert(
            serde_yaml::Value::String((*k).to_string()),
            serde_yaml::Value::String((*v).to_string()),
        );
    }
    let mut map = serde_yaml::Mapping::new();
    map.insert("name".into(), app.id.into());
    map.insert("authorize_url".into(), oauth.authorize_url.into());
    map.insert("token_url".into(), oauth.token_url.into());
    map.insert(
        "client_id".into(),
        format!("env:{}", oauth.client_id_env).into(),
    );
    map.insert(
        "client_secret".into(),
        format!("env:{}", oauth.client_secret_env).into(),
    );
    map.insert("redirect_uri".into(), redirect_uri.into());
    map.insert(
        "scopes".into(),
        serde_yaml::Value::Sequence(
            oauth
                .scopes
                .iter()
                .map(|s| serde_yaml::Value::String((*s).to_string()))
                .collect(),
        ),
    );
    map.insert("scope_separator".into(), oauth.scope_separator.into());
    map.insert("token_auth".into(), oauth.token_auth.into());
    map.insert("token_format".into(), oauth.token_format.into());
    map.insert("pkce".into(), oauth.pkce.into());
    if let Some(url) = oauth.account_url {
        map.insert("account_url".into(), url.into());
    }
    if !extra.is_empty() {
        map.insert(
            "extra_auth_params".into(),
            serde_yaml::Value::Mapping(extra),
        );
    }
    Ok(serde_yaml::Value::Mapping(map))
}

fn catalog_service_value(
    app: &crate::app_catalog::CatalogApp,
    name: &str,
    secret_ref: &str,
) -> serde_yaml::Value {
    let mut cred = serde_yaml::Mapping::new();
    match app.auth {
        crate::app_catalog::CatalogAuth::Oauth => {
            cred.insert("type".into(), "oauth".into());
            cred.insert("provider".into(), app.id.into());
        }
        crate::app_catalog::CatalogAuth::ApiKey => {
            cred.insert("type".into(), "header".into());
            cred.insert("name".into(), "Authorization".into());
            cred.insert("template".into(), "Bearer {secret}".into());
        }
    }
    let mut map = serde_yaml::Mapping::new();
    map.insert("name".into(), name.into());
    map.insert("upstream".into(), app.upstream.into());
    map.insert("secret_ref".into(), secret_ref.into());
    map.insert("credential".into(), serde_yaml::Value::Mapping(cred));
    if !app.extra_headers.is_empty() {
        let mut headers = serde_yaml::Mapping::new();
        for (k, v) in app.extra_headers {
            headers.insert((*k).into(), (*v).into());
        }
        map.insert("extra_headers".into(), serde_yaml::Value::Mapping(headers));
    }
    serde_yaml::Value::Mapping(map)
}

fn custom_api_key_service_value(
    name: &str,
    upstream: &str,
    secret_ref: &str,
    header_name: &str,
) -> serde_yaml::Value {
    let mut cred = serde_yaml::Mapping::new();
    cred.insert("type".into(), "header".into());
    cred.insert("name".into(), header_name.into());
    cred.insert("template".into(), "Bearer {secret}".into());
    let mut map = serde_yaml::Mapping::new();
    map.insert("name".into(), name.into());
    map.insert("upstream".into(), upstream.into());
    map.insert("secret_ref".into(), secret_ref.into());
    map.insert("credential".into(), serde_yaml::Value::Mapping(cred));
    serde_yaml::Value::Mapping(map)
}

fn default_oauth_redirect(bind: std::net::SocketAddr) -> String {
    std::env::var("KEYDEN_OAUTH_REDIRECT_URI")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("http://{bind}/oauth/callback"))
}

fn apply_create_to_yaml(
    text: &str,
    req: &CreateServiceRequest,
    redirect_uri: &str,
    existing_names: &[String],
) -> Result<(String, String), String> {
    let mut doc: serde_yaml::Value = if text.trim().is_empty() {
        serde_yaml::Value::Mapping(serde_yaml::Mapping::new())
    } else {
        serde_yaml::from_str(text).map_err(|e| format!("invalid YAML: {e}"))?
    };
    let map = yaml_mapping_mut(&mut doc)?;

    let catalog = req
        .catalog_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|id| crate::app_catalog::find(id).ok_or_else(|| format!("unknown catalog app '{id}'")))
        .transpose()?;

    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            let Some(app) = catalog else {
                return String::new();
            };
            if existing_names.iter().any(|n| n == app.id) {
                format!("{}-oauth", app.id)
            } else {
                app.id.to_string()
            }
        });
    if !valid_service_name(&name) {
        return Err("service name must match [a-zA-Z0-9._-]".into());
    }
    if existing_names.iter().any(|n| n == &name) {
        return Err(format!("service '{name}' already exists"));
    }
    let secret_ref = req.secret_ref.trim();
    if secret_ref.is_empty() {
        return Err("secret_ref is required".into());
    }
    SecretRef::parse(secret_ref).map_err(|e| format!("invalid secret_ref: {e}"))?;

    if let Some(app) = catalog {
        if app.auth == crate::app_catalog::CatalogAuth::Oauth {
            let providers = yaml_seq_mut(map, "oauth_providers")?;
            if !yaml_has_named(providers, app.id) {
                providers.push(catalog_provider_value(app, redirect_uri)?);
            }
        }
        yaml_seq_mut(map, "services")?.push(catalog_service_value(app, &name, secret_ref));
    } else {
        let upstream = req
            .upstream
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "upstream is required for a custom API key service".to_string())?;
        let header_name = req
            .header_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Authorization");
        yaml_seq_mut(map, "services")?.push(custom_api_key_service_value(
            &name,
            upstream,
            secret_ref,
            header_name,
        ));
    }

    let rendered = serde_yaml::to_string(&doc).map_err(|e| format!("cannot write YAML: {e}"))?;
    Ok((name, rendered))
}

/// Serializes `admin_create_service` read-modify-write cycles.
/// tokio Mutex so the guard is Send across the handler's awaits.
static SERVICES_FILE_WRITE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// `POST /admin/v1/services` — add a catalog app or custom API-key
/// service to `KEYDEN_SERVICES_FILE` and hot-reload the registry.
pub async fn admin_create_service(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<crate::CallerAuth>,
    headers: HeaderMap,
    Json(req): Json<CreateServiceRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin_grant = crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        keyden_core::rbac::AdminPermission::ServicesWrite,
    )
    .await?;
    let path = state.config.services_file.clone().ok_or_else(|| {
        api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "KEYDEN_SERVICES_FILE is not configured",
        )
    })?;
    // Serialize read-modify-write across concurrent creates, then
    // write atomically (temp + rename) so a crash cannot truncate the
    // operator's services file.
    let _write_guard = SERVICES_FILE_WRITE_LOCK.lock().await;
    let original = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::BAD_REQUEST,
                "VALIDATION",
                format!("cannot read {}: {e}", path.display()),
            ))
        }
    };
    let existing = state
        .services
        .read()
        .unwrap()
        .names()
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
    let redirect = default_oauth_redirect(state.config.bind);
    let (name, rendered) = apply_create_to_yaml(&original, &req, &redirect, &existing)
        .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_REQUEST, "VALIDATION", e))?;
    ServiceRegistry::from_yaml_with(
        &rendered,
        state.config.egress_policy(),
        state.config.proxy_timeout,
    )
    .map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            format!("services update failed: {e}"),
        )
    })?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                api_error(
                    &ctx.request_id,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INTERNAL",
                    format!("cannot create {}: {e}", parent.display()),
                )
            })?;
        }
    }
    let tmp_path = path.with_extension("yaml.tmp");
    std::fs::write(&tmp_path, &rendered).map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            format!("cannot write {}: {e}", tmp_path.display()),
        )
    })?;
    std::fs::rename(&tmp_path, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            format!("cannot replace {}: {e}", path.display()),
        )
    })?;
    let registry = ServiceRegistry::load(
        Some(&path),
        state.config.egress_policy(),
        state.config.proxy_timeout,
    )
    .map_err(|e| {
        let _ = std::fs::write(&path, &original);
        api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            format!("services reload failed: {e}"),
        )
    })?;
    let names = registry
        .names()
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
    *state.services.write().unwrap() = registry;
    {
        let mut pins = state.mcp.pins.lock().unwrap();
        for n in &names {
            pins.clear_service(n);
        }
    }
    let mut ev = AuditEvent::new("services.create");
    ev.request_id = Some(ctx.request_id.clone());
    ev.principal_id = Some(ctx.principal.id.clone());
    ev.extra.insert("service".into(), name.clone());
    admin_grant.annotate_audit(&mut ev);
    crate::record_audit(&state, ev).await;
    let created = state
        .services
        .read()
        .unwrap()
        .describe()
        .into_iter()
        .find(|row| row.get("name").and_then(|v| v.as_str()) == Some(name.as_str()));
    Ok(Json(json!({
        "object": "service_create",
        "service": created,
        "services": names,
    })))
}

// ---------- Data-plane handler ----------

struct ApprovalRuleMeta {
    exact_binding: bool,
    approvers: Vec<String>,
    min_approvals: u32,
    ttl_secs: u64,
}

struct BoundApprovalRecord {
    approval_id: String,
    receipt_entry: serde_json::Value,
}

/// Resolved, canonicalized action envelope fed into the shared
/// `authorize_action` kernel (used identically by `protocol: http` and
/// `protocol: mcp`).
struct ActionEnvelope<'a> {
    service_name: &'a str,
    service: &'a Service,
    /// Policy capability action (`GET host/v1/customers` or `MCP host/tools/refund_charge`).
    action: Action,
    /// Concrete HTTP method dispatched upstream (`GET`, `POST`, etc.).
    http_method: &'a str,
    /// Concrete HTTP path dispatched upstream (e.g., `/v1/refunds` or `/mcp`).
    http_path: &'a str,
    /// Optional raw query string.
    raw_query: Option<&'a str>,
    /// Label stored in `BoundRequest.method` and audit `method` (`POST` or `MCP`).
    audit_method: &'a str,
    /// Label stored in `BoundRequest.path` and audit `path` (`/v1/refunds` or `/tools/refund_charge`).
    audit_path: &'a str,
    /// Tamper-proof request digest bound into `exact_request` approvals & receipts.
    request_hash: String,
    /// SHA-256 hex of raw request bytes (never raw plaintext).
    body_sha256: String,
    /// Optional parsed JSON payload for `when.body` predicates.
    predicate_body: Option<serde_json::Value>,
}

/// Type-state execution permit — **can only be constructed by
/// [`authorize_action`]** after kill-switch, policy, rule upstreams, global
/// egress allowlist, per-action quota, and (when required) single-use burned
/// approval have ALL passed. `send_upstream` requires a permit so no code path
/// can accidentally reach secret injection without full governance.
struct ExecutionPermit {
    decision: policy::Decision,
    grant_used: bool,
    bound_record: Option<BoundApprovalRecord>,
}

/// Type-state permit for safe MCP lifecycle / discovery calls (`initialize`,
/// `ping`, `tools/list`, `resources/list`, `prompts/list`, session `DELETE`/`GET`)
/// after kill-switch, inject rate limit, `has_mcp_service_access`, and global
/// egress allowlist have ALL passed.
struct McpLifecyclePermit {
    _private: (),
}

struct UpstreamExchange {
    status: reqwest::StatusCode,
    headers: HeaderMap,
    raw_resp: reqwest::Response,
    needle_set: Arc<crate::proxy::NeedleSet>,
    elapsed_ms: u64,
}

/// `ANY /r/{host}/{*path}` — address form onto the same `/p` firewall.
/// Callers keep the vendor host in the URL; Keyden still reverse-proxies.
#[allow(clippy::too_many_arguments)]
pub async fn handle_address(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(grant): Extension<Option<GrantScope>>,
    Extension(session): Extension<Option<crate::sessions_api::SessionScope>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let rest = uri
        .path()
        .strip_prefix("/r/")
        .unwrap_or("")
        .trim_start_matches('/');
    let (host, remain) = match rest.split_once('/') {
        Some((h, p)) => (h, p),
        None => (rest, ""),
    };
    if host.is_empty() {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "address form requires /r/{host}/…",
        ));
    }
    let names = state.services.read().unwrap().names_for_host(host);
    let name = match names.as_slice() {
        [one] => one.clone(),
        [] => {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("no registered service for host '{host}'"),
            ));
        }
        _ => {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::CONFLICT,
                "CONFLICT",
                format!("host '{host}' maps to more than one service; call /p/{{service}}"),
            ));
        }
    };
    let new_path = if remain.is_empty() {
        format!("/p/{name}")
    } else {
        format!("/p/{name}/{remain}")
    };
    let rewritten = match uri.query() {
        Some(q) => format!("{new_path}?{q}"),
        None => new_path,
    };
    let new_uri: Uri = rewritten.parse().map_err(|_| {
        api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "invalid address-form path",
        )
    })?;
    handle(
        State(state),
        Extension(ctx),
        Extension(grant),
        Extension(session),
        method,
        new_uri,
        headers,
        body,
    )
    .await
}

#[derive(Debug, Deserialize)]
pub struct CheckRequest {
    pub service: String,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: Option<serde_json::Value>,
}

/// `POST /v1/check` — dry-run policy for one `/p` call. Does not fetch
/// or inject a secret.
pub async fn check(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(session): Extension<Option<crate::sessions_api::SessionScope>>,
    Json(body): Json<CheckRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(scope) = session.as_ref() {
        if !scope.allows(&body.service) {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::FORBIDDEN,
                "PERMISSION_DENIED",
                format!("session is not allowed to call service '{}'", body.service),
            ));
        }
    }
    let service = state
        .services
        .read()
        .unwrap()
        .get(&body.service)
        .ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("unknown service '{}'", body.service),
            )
        })?;
    let method = body.method.trim().to_ascii_uppercase();
    if !crate::proxy::ALLOWED_METHODS.contains(&method.as_str()) {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            format!("unsupported method '{method}'"),
        ));
    }
    let raw_path = if body.path.starts_with('/') {
        body.path.clone()
    } else {
        format!("/{}", body.path)
    };
    let clean = policy::canonicalize_action_path(&raw_path)
        .map_err(|msg| api_error(&ctx.request_id, StatusCode::BAD_REQUEST, "VALIDATION", msg))?;
    let full_path = if service.path_prefix.is_empty() {
        clean
    } else if clean == "/" {
        service.path_prefix.clone()
    } else {
        format!("{}{}", service.path_prefix, clean)
    };
    let body_bytes = body
        .body
        .as_ref()
        .map(|v| Bytes::from(v.to_string()))
        .unwrap_or_default();
    let action = Action {
        method: method.clone(),
        host: service.host.clone(),
        path: graphql_policy_path(&full_path, &body_bytes),
    };
    let mut eval = EvalContext::at(ctx.timestamp, ctx.source_ip).with_action(action.clone());
    eval.body = body.body.clone();
    let decision = {
        let policies = state.policies.read().unwrap();
        policy::evaluate(
            &policies,
            &ctx.principal,
            &service.secret_ref,
            Operation::Read,
            Some(Delivery::Proxy),
            &eval,
        )
    };
    let decision_str = match decision.kind {
        policy::DecisionKind::Allow => "allow",
        policy::DecisionKind::Deny => "deny",
        policy::DecisionKind::RequireApproval => "require_approval",
    };
    Ok(Json(json!({
        "object": "check",
        "decision": decision_str,
        "reason": decision.reason,
        "matched_rule": decision.matched_rule,
        "service": body.service,
        "action": {
            "method": action.method,
            "host": action.host,
            "path": action.path,
        },
    })))
}

/// `ANY /p/{*rest}` — resolve service alias and dispatch to the HTTP or MCP
/// firewall through the shared `ExecutionPermit` kernel.
#[allow(clippy::too_many_arguments)]
pub async fn handle(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(grant): Extension<Option<GrantScope>>,
    Extension(session): Extension<Option<crate::sessions_api::SessionScope>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    // ---- Validate method + body size ----
    let method_str = method.as_str().to_ascii_uppercase();
    if !crate::proxy::ALLOWED_METHODS.contains(&method_str.as_str()) {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::METHOD_NOT_ALLOWED,
            "VALIDATION",
            format!("method '{method_str}' not allowed"),
        ));
    }
    if body.len() > MAX_REQ_BODY {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::PAYLOAD_TOO_LARGE,
            "VALIDATION",
            "request body exceeds 1MB",
        ));
    }

    // ---- Resolve service alias ----
    let raw_uri_path = uri.path();
    let rel = raw_uri_path
        .strip_prefix("/p/")
        .unwrap_or(raw_uri_path)
        .trim_start_matches('/');
    let (service_name, rest) = match rel.split_once('/') {
        Some((s, r)) => (s, r),
        None => (rel, ""),
    };
    if service_name.is_empty() {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "unknown service",
        ));
    }
    if let Some(scope) = session.as_ref() {
        if !scope.allows(service_name) {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::FORBIDDEN,
                "PERMISSION_DENIED",
                format!("session is not allowed to call service '{service_name}'"),
            ));
        }
    }
    let service = state
        .services
        .read()
        .unwrap()
        .get(service_name)
        .ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("unknown service '{service_name}'"),
            )
        })?;

    // ---- Canonicalize path (fail closed on traversal/smuggling) ----
    let raw_rel = format!("/{rest}");
    let clean_rel = policy::canonicalize_action_path(&raw_rel)
        .map_err(|msg| api_error(&ctx.request_id, StatusCode::BAD_REQUEST, "VALIDATION", msg))?;
    let full_path = if service.path_prefix.is_empty() {
        clean_rel.clone()
    } else if clean_rel == "/" {
        service.path_prefix.clone()
    } else {
        format!("{}{}", service.path_prefix, clean_rel)
    };
    let raw_query = uri.query().filter(|q| !q.is_empty());

    match service.protocol {
        ServiceProtocol::Http => {
            handle_http(
                &state,
                &ctx,
                grant.as_ref(),
                service_name,
                &service,
                &method_str,
                &full_path,
                raw_query,
                &headers,
                &body,
            )
            .await
        }
        ServiceProtocol::Mcp => Ok(handle_mcp(
            &state,
            &ctx,
            grant.as_ref(),
            service_name,
            &service,
            &method_str,
            &full_path,
            raw_query,
            &headers,
            &body,
        )
        .await),
    }
}

/// Shared authorization kernel: evaluates kill-switch, rate limits, policy
/// (`access.actions` + `when.body`), rule upstreams, global egress, pre-approval
/// & post-approval `action_quotas`, and live/replay `exact_request` approvals.
async fn authorize_action(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    grant: Option<&GrantScope>,
    headers: &HeaderMap,
    env: &ActionEnvelope<'_>,
) -> Result<ExecutionPermit, ApiError> {
    // ---- Pre-policy kill switch + rate limit ----
    crate::ensure_principal_active(state, ctx, Some(&env.service.secret_ref)).await?;
    crate::check_inject_limit(state, ctx).await?;

    // ---- Policy evaluation (secrets + delivery + actions + when.body + upstreams) ----
    let (decision, grant_used, permitted, egress_permitted, approval_meta) = {
        let mut eval =
            EvalContext::at(ctx.timestamp, ctx.source_ip).with_action(env.action.clone());
        eval.body = env.predicate_body.clone();
        let policies = state.policies.read().unwrap();
        let (decision, grant_used) = decision_with_grant(
            &policies,
            &ctx.principal,
            &env.service.secret_ref,
            Operation::Read,
            Some(Delivery::Proxy),
            &eval,
            grant,
        );
        let governing_effect = match decision.kind {
            policy::DecisionKind::Allow if grant_used => policy::Effect::RequireApproval,
            policy::DecisionKind::RequireApproval => policy::Effect::RequireApproval,
            _ => policy::Effect::Allow,
        };
        let allowlist = policy::governing_upstreams(
            &policies,
            &ctx.principal,
            &env.service.secret_ref,
            Operation::Read,
            Some(Delivery::Proxy),
            &eval,
            governing_effect,
        );
        let permitted = allowlist
            .is_none_or(|list| policy::upstream_allowed(list, &env.service.host, env.service.port));
        let egress_permitted = policy::global_egress_allowlist(&policies).is_none_or(|list| {
            policy::upstream_allowed(&list, &env.service.host, env.service.port)
        });

        let approval_meta = if decision.kind == policy::DecisionKind::RequireApproval {
            policy::matching_rule(
                &policies,
                &ctx.principal,
                &env.service.secret_ref,
                Operation::Read,
                Some(Delivery::Proxy),
                &eval,
                policy::Effect::RequireApproval,
            )
            .map(|r| ApprovalRuleMeta {
                exact_binding: r.access.is_exact_request_binding(),
                approvers: r.access.approvers.clone(),
                min_approvals: r.access.min_approvals.unwrap_or(1),
                ttl_secs: r
                    .access
                    .ttl
                    .as_deref()
                    .and_then(policy::parse_duration_secs)
                    .unwrap_or(DEFAULT_BOUND_TTL_SECS)
                    .min(MAX_BOUND_TTL_SECS),
            })
        } else {
            None
        };
        (
            decision,
            grant_used,
            permitted,
            egress_permitted,
            approval_meta,
        )
    };

    state
        .metrics
        .secret_request("proxy", crate::decision_label(&decision.kind));

    if decision.kind == policy::DecisionKind::Deny {
        let sealed = audit_decision(
            state,
            ctx,
            "secret.proxy.denied",
            &env.service.secret_ref,
            &decision,
        )
        .await;
        let receipt = deny_receipt(
            state,
            env.service_name,
            env.service,
            env.audit_method,
            env.audit_path,
            env.raw_query,
            &env.request_hash,
            &env.body_sha256,
            ctx,
            &decision,
            "deny",
            sealed
                .as_ref()
                .and_then(|e| e.hash.as_deref())
                .unwrap_or(""),
        );
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            decision.reason,
        )
        .with_details(json!({ "receipt": receipt })));
    }
    if !permitted {
        let mut d = decision.clone();
        d.kind = policy::DecisionKind::Deny;
        d.reason = format!(
            "upstream '{}:{}' not permitted by policy upstreams",
            env.service.host, env.service.port
        );
        let sealed = audit_decision(
            state,
            ctx,
            "secret.proxy.denied",
            &env.service.secret_ref,
            &d,
        )
        .await;
        let receipt = deny_receipt(
            state,
            env.service_name,
            env.service,
            env.audit_method,
            env.audit_path,
            env.raw_query,
            &env.request_hash,
            &env.body_sha256,
            ctx,
            &d,
            "deny_upstream",
            sealed
                .as_ref()
                .and_then(|e| e.hash.as_deref())
                .unwrap_or(""),
        );
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            d.reason,
        )
        .with_details(json!({ "receipt": receipt })));
    }
    if !egress_permitted {
        let mut d = decision.clone();
        d.kind = policy::DecisionKind::Deny;
        d.reason = format!(
            "upstream '{}:{}' blocked by global egress policy",
            env.service.host, env.service.port
        );
        let sealed = audit_decision(
            state,
            ctx,
            "secret.proxy.denied",
            &env.service.secret_ref,
            &d,
        )
        .await;
        let receipt = deny_receipt(
            state,
            env.service_name,
            env.service,
            env.audit_method,
            env.audit_path,
            env.raw_query,
            &env.request_hash,
            &env.body_sha256,
            ctx,
            &d,
            "deny_egress",
            sealed
                .as_ref()
                .and_then(|e| e.hash.as_deref())
                .unwrap_or(""),
        );
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            d.reason,
        )
        .with_details(json!({ "receipt": receipt })));
    }

    // ---- Pre-check per-action quota before live approvals ----
    if decision.kind == policy::DecisionKind::RequireApproval {
        if let Some(q) = &decision.action_quota {
            let key = crate::action_quota_key(&ctx.principal.id, &decision, q);
            if let Err(retry_after) = state.rate.lock().await.check(&key, q.max) {
                return Err(quota_exceeded_error(
                    state,
                    env.service_name,
                    env.service,
                    env.audit_method,
                    env.audit_path,
                    env.raw_query,
                    &env.request_hash,
                    &env.body_sha256,
                    ctx,
                    &decision,
                    q,
                    retry_after,
                )
                .await);
            }
        }
    }

    // ---- Live approval-on-the-wire (`approval_binding: exact_request`) ----
    let mut bound_record: Option<BoundApprovalRecord> = None;
    if decision.kind == policy::DecisionKind::RequireApproval {
        let Some(meta) = approval_meta.filter(|m| m.exact_binding) else {
            audit_decision(
                state,
                ctx,
                "secret.proxy.denied",
                &env.service.secret_ref,
                &decision,
            )
            .await;
            return Err(api_error(
                &ctx.request_id,
                StatusCode::FORBIDDEN,
                "APPROVAL_REQUIRED",
                format!(
                    "{} — request a grant via POST /v1/approvals",
                    decision.reason
                ),
            ));
        };

        if let Some(provided_id) = headers
            .get(APPROVAL_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            bound_record = Some(
                consume_bound_approval(
                    state,
                    ctx,
                    &env.service.secret_ref,
                    &env.request_hash,
                    provided_id,
                )
                .await?,
            );
        } else {
            bound_record = Some(
                open_and_wait_bound_approval(
                    state,
                    ctx,
                    env.service_name,
                    env.service,
                    env.audit_method,
                    env.audit_path,
                    &env.request_hash,
                    &env.body_sha256,
                    headers,
                    meta,
                    &decision,
                )
                .await?,
            );
        }

        // Re-check kill switch + secret quarantine right before forwarding.
        crate::ensure_principal_active(state, ctx, Some(&env.service.secret_ref)).await?;
    }

    // ---- Per-action quota (access.action_quotas) ----
    if let Some(q) = &decision.action_quota {
        let key = crate::action_quota_key(&ctx.principal.id, &decision, q);
        let window = Duration::from_secs(q.window_secs);
        if let Err(retry_after) = state.rate.lock().await.hit(&key, q.max, window) {
            return Err(quota_exceeded_error(
                state,
                env.service_name,
                env.service,
                env.audit_method,
                env.audit_path,
                env.raw_query,
                &env.request_hash,
                &env.body_sha256,
                ctx,
                &decision,
                q,
                retry_after,
            )
            .await);
        }
    }

    Ok(ExecutionPermit {
        decision,
        grant_used,
        bound_record,
    })
}

/// Shared upstream injector & header scrubber.
///
/// Only callable with a valid permit (`ExecutionPermit` or `McpLifecyclePermit`)
/// so no unapproved request can ever fetch secrets or reach the upstream pool.
#[allow(clippy::too_many_arguments)]
async fn dispatch_service_upstream(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    service: &Service,
    http_method: &str,
    http_path: &str,
    raw_query: Option<&str>,
    headers: &HeaderMap,
    body: &Bytes,
    credential_headers: &crate::proxy::RenderedCredential,
) -> Result<reqwest::Response, ApiError> {
    let url = build_service_url(
        service,
        http_path,
        raw_query,
        &credential_headers.query_param,
    )
    .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_REQUEST, "VALIDATION", e))?;

    let client = service
        .custom_client
        .as_ref()
        .unwrap_or(&state.proxy_client);
    let mut req = client.request(
        reqwest::Method::from_bytes(http_method.as_bytes()).map_err(|_| {
            api_error(
                &ctx.request_id,
                StatusCode::BAD_REQUEST,
                "VALIDATION",
                "bad method",
            )
        })?,
        url,
    );

    let mut injected: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (name, value) in &service.extra_headers {
        injected.insert(name.clone(), (name.clone(), value.clone()));
    }
    for (k, v) in &credential_headers.headers {
        injected.insert(k.to_ascii_lowercase(), (k.clone(), v.clone()));
    }
    let injected_headers: Vec<String> = injected.keys().cloned().collect();
    for (k, v) in headers {
        let name = k.as_str().to_ascii_lowercase();
        if crate::proxy::HOP_BY_HOP.contains(&name.as_str())
            || matches!(
                name.as_str(),
                "host"
                    | "content-length"
                    | "accept-encoding"
                    | "authorization"
                    | "prefer"
                    | "x-keyden-receipt"
                    | "x-keyden-approval-id"
                    | "x-admin-token"
            )
            || injected_headers.iter().any(|h| h == &name)
        {
            continue;
        }
        if let (Ok(n), Ok(val)) = (
            reqwest::header::HeaderName::from_bytes(name.as_bytes()),
            reqwest::header::HeaderValue::from_bytes(v.as_bytes()),
        ) {
            req = req.header(n, val);
        }
    }
    req = req.header("accept-encoding", "identity");
    for (name, value) in injected.values() {
        req = crate::proxy::try_inject_header(req, name, value)
            .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_GATEWAY, "BACKEND_ERROR", e))?;
    }
    if !body.is_empty() {
        req = req.body(body.clone());
    }

    req.send().await.map_err(|e| {
        let is_timeout = e.is_timeout();
        api_error(
            &ctx.request_id,
            if is_timeout {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            },
            if is_timeout {
                "UPSTREAM_TIMEOUT"
            } else {
                "BACKEND_ERROR"
            },
            format!("upstream request failed: {e}"),
        )
    })
}

#[allow(clippy::too_many_arguments)]
async fn send_upstream_permitted(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    service: &Service,
    http_method: &str,
    http_path: &str,
    raw_query: Option<&str>,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<UpstreamExchange, ApiError> {
    // ---- Fetch secret + render credential (never logged) ----
    let connector = state
        .connectors
        .get(&service.secret_ref.backend)
        .ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("backend '{}' not configured", service.secret_ref.backend),
            )
        })?;
    // OAuth resolves and refreshes the token set itself. A missing
    // token set is "not connected", not a missing static secret.
    let (value, mut credential_headers) = match &service.credential {
        ServiceCredential::OAuth { .. } => {
            let rendered =
                crate::oauth::OAuthBroker::render_credential(&state.oauth, state, ctx, service)
                    .await?;
            (keyden_types::SecretValue::new_str(""), rendered)
        }
        other => {
            let value = connector
                .fetch(ctx, &service.secret_ref)
                .await
                .map_err(|e| match e {
                    ConnectorError::NotFound(m) => {
                        api_error(&ctx.request_id, StatusCode::NOT_FOUND, "NOT_FOUND", m)
                    }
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
            let static_cred = other.as_proxy().expect("non-oauth credential");
            let rendered = crate::proxy::render_credential(&static_cred, &value).map_err(|e| {
                api_error(&ctx.request_id, StatusCode::BAD_GATEWAY, "BACKEND_ERROR", e)
            })?;
            (value, rendered)
        }
    };

    // ---- Build + send upstream request ----
    let started = Instant::now();
    let mut upstream_resp = dispatch_service_upstream(
        state,
        ctx,
        service,
        http_method,
        http_path,
        raw_query,
        headers,
        body,
        &credential_headers,
    )
    .await?;

    // Provider refused the access token before local expiry (revocation,
    // Salesforce-style session timeout). Refresh once and retry, matching
    // OneCLI `refresh.rs` `rejected` handling.
    if matches!(&service.credential, ServiceCredential::OAuth { .. })
        && upstream_resp.status() == reqwest::StatusCode::UNAUTHORIZED
    {
        if let Some(rejected) = credential_headers.oauth_access_token.clone() {
            match crate::oauth::OAuthBroker::refresh_rejected_and_render(
                &state.oauth,
                state,
                ctx,
                service,
                &rejected,
            )
            .await
            {
                Ok(rendered) => {
                    credential_headers = rendered;
                    upstream_resp = dispatch_service_upstream(
                        state,
                        ctx,
                        service,
                        http_method,
                        http_path,
                        raw_query,
                        headers,
                        body,
                        &credential_headers,
                    )
                    .await?;
                }
                Err(e) if e.code == "OAUTH_RECONNECT" => return Err(e),
                Err(_) => {}
            }
        }
    }

    // ---- Scrub response headers (zero-copy Arc<NeedleSet>) ----
    let needle_set = Arc::new(crate::proxy::NeedleSet::from_strings(
        &crate::proxy::scrub_needles(&value, &credential_headers),
    ));
    let upstream_status = upstream_resp.status();
    let mut resp_headers = HeaderMap::new();
    for (k, v) in upstream_resp.headers() {
        let name = k.as_str().to_ascii_lowercase();
        if crate::proxy::HOP_BY_HOP.contains(&name.as_str())
            || name == crate::receipt::RECEIPT_HEADER
            || name == "content-length"
        {
            continue;
        }
        let scrubbed = needle_set.scrub_bytes(v.as_bytes());
        if let (Ok(hn), Ok(hv)) = (
            axum::http::header::HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(&scrubbed),
        ) {
            resp_headers.append(hn, hv);
        }
    }
    let elapsed_ms = started.elapsed().as_millis() as u64;
    state.metrics.observe_proxy(elapsed_ms);

    Ok(UpstreamExchange {
        status: upstream_status,
        headers: resp_headers,
        raw_resp: upstream_resp,
        needle_set,
        elapsed_ms,
    })
}

/// Optional JSON parse for REST `when.body` predicates: only parses when
/// non-empty and either `Content-Type` contains `json` or the payload begins
/// with `{`. Non-JSON bodies cleanly return `None` (failing `when.body` closed).
fn parse_optional_json_body(headers: &HeaderMap, body: &Bytes) -> Option<serde_json::Value> {
    if body.is_empty() {
        return None;
    }
    let ct_is_json = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("json"));
    let looks_like_object = body
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|&b| b == b'{');
    if ct_is_json || looks_like_object {
        serde_json::from_slice::<serde_json::Value>(body).ok()
    } else {
        None
    }
}

/// Strip a trailing `:port` from a host. IPv6 literals are left intact.
fn host_without_port(host: &str) -> String {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some((name, port)) = host.rsplit_once(':') {
        if !name.is_empty()
            && !name.contains(':')
            && !port.is_empty()
            && port.chars().all(|c| c.is_ascii_digit())
        {
            return name.to_string();
        }
    }
    host
}

fn is_graphql_path(path: &str) -> bool {
    path.split('/')
        .any(|segment| segment.eq_ignore_ascii_case("graphql"))
}

fn graphql_policy_path(full_path: &str, body: &[u8]) -> String {
    if !is_graphql_path(full_path) {
        return full_path.to_string();
    }
    keyden_core::graphql::policy_path(full_path, body)
        .unwrap_or_else(|| format!("{}/mutation", full_path.trim_end_matches('/')))
}

/// HTTP/REST `/p/{service}/*` data-plane handler (`protocol: http`).
#[allow(clippy::too_many_arguments)]
async fn handle_http(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    grant: Option<&GrantScope>,
    service_name: &str,
    service: &Service,
    method_str: &str,
    full_path: &str,
    raw_query: Option<&str>,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<Response, ApiError> {
    let env = ActionEnvelope {
        service_name,
        service,
        action: Action {
            method: method_str.to_string(),
            host: service.host.clone(),
            path: graphql_policy_path(full_path, body),
        },
        http_method: method_str,
        http_path: full_path,
        raw_query,
        audit_method: method_str,
        audit_path: full_path,
        request_hash: crate::receipt::action_request_hash(
            method_str,
            &service.host,
            full_path,
            raw_query,
            body,
        ),
        body_sha256: crate::receipt::sha256_hex(body),
        predicate_body: parse_optional_json_body(headers, body),
    };

    let permit = authorize_action(state, ctx, grant, headers, &env).await?;
    let mut exchange = send_upstream_permitted(
        state,
        ctx,
        service,
        env.http_method,
        env.http_path,
        env.raw_query,
        headers,
        body,
    )
    .await?;

    let resp_stream = crate::proxy::scrub_response_stream(exchange.raw_resp, exchange.needle_set);
    let receipt = record_proxy_audit_and_receipt(
        state,
        ctx,
        grant,
        &env,
        &permit,
        exchange.status,
        exchange.elapsed_ms,
        &[],
    )
    .await;
    if let Some(r) = receipt {
        if let Ok(v) = HeaderValue::from_str(&r) {
            exchange.headers.insert(crate::receipt::RECEIPT_HEADER, v);
        }
    }

    let mut builder = Response::builder()
        .status(StatusCode::from_u16(exchange.status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY));
    if let Some(h) = builder.headers_mut() {
        *h = exchange.headers;
    }
    builder.body(Body::from_stream(resp_stream)).map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            format!("response build failed: {e}"),
        )
    })
}

/// MCP Streamable HTTP (`2025-03-26` .. `2026-07-28`) data-plane handler
/// (`protocol: mcp`).
#[allow(clippy::too_many_arguments)]
async fn handle_mcp(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    grant: Option<&GrantScope>,
    service_name: &str,
    service: &Service,
    method_str: &str,
    full_path: &str,
    raw_query: Option<&str>,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response {
    use crate::mcp_gateway::{
        self, api_error_to_mcp_response, mcp_error_response, MAX_DISCOVERY_RESP_BYTES,
        MCP_SESSION_ID_HEADER,
    };
    use keyden_core::mcp::{self, McpError, McpErrorCode, McpMethodKind};

    let mcp_hdrs = mcp_gateway::extract_mcp_headers(headers);

    // ---- Streamable HTTP GET (optional SSE stream) & DELETE (session teardown) ----
    if method_str == "GET" || method_str == "DELETE" {
        if let Some(sid) = mcp_hdrs.mcp_session_id {
            if let Err(reason) = mcp::validate_session_id(sid) {
                return mcp_error_response(
                    &ctx.request_id,
                    McpError::new(McpErrorCode::InvalidRequest, reason, None),
                    None,
                    None,
                    None,
                );
            }
            if let Err(reason) = state.mcp.sessions.lock().unwrap().verify_or_bind(
                service_name,
                sid,
                &ctx.principal.id,
            ) {
                state.metrics.mcp_request(method_str, "deny");
                return mcp_error_response(
                    &ctx.request_id,
                    McpError::new(McpErrorCode::PermissionDenied, reason, None),
                    None,
                    None,
                    None,
                );
            }
        }
        let Ok(_life_permit) = authorize_mcp_lifecycle(
            state,
            ctx,
            service_name,
            service,
            method_str,
            full_path,
            raw_query,
            body,
        )
        .await
        else {
            state.metrics.mcp_request(method_str, "deny");
            return mcp_error_response(
                &ctx.request_id,
                McpError::new(
                    McpErrorCode::PermissionDenied,
                    format!(
                        "principal '{}' has no MCP access on service '{service_name}'",
                        ctx.principal.id
                    ),
                    None,
                ),
                None,
                None,
                None,
            );
        };
        let exchange = match send_upstream_permitted(
            state, ctx, service, method_str, full_path, raw_query, headers, body,
        )
        .await
        {
            Ok(ex) => ex,
            Err(e) => return api_error_to_mcp_response(e, None),
        };
        if method_str == "DELETE" {
            if let Some(sid) = mcp_hdrs.mcp_session_id {
                state.mcp.sessions.lock().unwrap().remove(service_name, sid);
            }
        }
        state.metrics.mcp_request(method_str, "allow");
        let resp_stream =
            crate::proxy::scrub_response_stream(exchange.raw_resp, exchange.needle_set);
        let mut builder = Response::builder().status(
            StatusCode::from_u16(exchange.status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
        );
        if let Some(h) = builder.headers_mut() {
            *h = exchange.headers;
        }
        return builder
            .body(Body::from_stream(resp_stream))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    if method_str != "POST" {
        return mcp_error_response(
            &ctx.request_id,
            McpError::new(
                McpErrorCode::InvalidRequest,
                format!(
                    "MCP Streamable HTTP only permits POST, GET, and DELETE (got {method_str})"
                ),
                None,
            ),
            None,
            None,
            None,
        );
    }

    // ---- 1. Parse single JSON-RPC 2.0 request (rejects batches `[...]`) ----
    let mcp_req = match mcp::parse_request(body) {
        Ok(r) => r,
        Err(e) => {
            state.metrics.mcp_request("invalid", "deny");
            return mcp_error_response(&ctx.request_id, e, None, None, None);
        }
    };

    // ---- 2. SEP-2243 header↔body anti-smuggling & session charset checks ----
    if let Err(e) = mcp::validate_headers(&mcp_req, mcp_hdrs) {
        state.metrics.mcp_request(&mcp_req.method, "deny");
        return mcp_error_response(&ctx.request_id, e, None, None, None);
    }

    // ---- 3. Session↔Principal isolation (stops cross-principal session hijacking) ----
    if let Some(sid) = mcp_hdrs.mcp_session_id {
        if let Err(reason) =
            state
                .mcp
                .sessions
                .lock()
                .unwrap()
                .verify_or_bind(service_name, sid, &ctx.principal.id)
        {
            state.metrics.mcp_request(&mcp_req.method, "deny");
            return mcp_error_response(
                &ctx.request_id,
                McpError::new(McpErrorCode::PermissionDenied, reason, mcp_req.id.clone()),
                None,
                None,
                None,
            );
        }
    }

    let body_sha256 = crate::receipt::sha256_hex(body);

    match &mcp_req.kind {
        // ---- 4A. Safe lifecycle & discovery lists (`initialize`, `ping`, `*/list`) ----
        McpMethodKind::Lifecycle | McpMethodKind::Discovery(_) => {
            let list_kind = match mcp_req.kind {
                McpMethodKind::Discovery(k) => Some(k),
                _ => None,
            };
            let _life_permit = match authorize_mcp_lifecycle(
                state,
                ctx,
                service_name,
                service,
                &mcp_req.method,
                full_path,
                raw_query,
                body,
            )
            .await
            {
                Ok(p) => p,
                Err(err) => {
                    state.metrics.mcp_request(&mcp_req.method, "deny");
                    return api_error_to_mcp_response(err, mcp_req.id.clone());
                }
            };

            let mut exchange = match send_upstream_permitted(
                state, ctx, service, "POST", full_path, raw_query, headers, body,
            )
            .await
            {
                Ok(ex) => ex,
                Err(err) => return api_error_to_mcp_response(err, mcp_req.id.clone()),
            };

            // Bind any upstream-issued Mcp-Session-Id to the authenticated principal.
            if let Some(up_sid) = exchange
                .headers
                .get(MCP_SESSION_ID_HEADER)
                .and_then(|v| v.to_str().ok())
            {
                state.mcp.sessions.lock().unwrap().bind_from_upstream(
                    service_name,
                    up_sid,
                    &ctx.principal.id,
                );
            }

            state.metrics.mcp_request(&mcp_req.method, "allow");

            let request_hash = mcp::mcp_request_hash(
                &service.host,
                &format!("/lifecycle/{}", mcp_req.method),
                &mcp_req.params,
                None,
            );
            let mut extra = vec![
                ("mcp_method", mcp_req.method.clone()),
                ("protocol", "mcp".to_string()),
            ];

            if let Some(lk) = list_kind {
                // Buffer discovery response up to 4 MiB, scrub credentials FIRST,
                // then filter out denied tools/resources/prompts + check schema pins.
                let raw_bytes = match read_bounded_response(
                    exchange.raw_resp,
                    MAX_DISCOVERY_RESP_BYTES,
                )
                .await
                {
                    Ok(b) => b,
                    Err(msg) => {
                        return mcp_error_response(
                            &ctx.request_id,
                            McpError::new(McpErrorCode::InvalidRequest, msg, mcp_req.id.clone()),
                            None,
                            None,
                            None,
                        );
                    }
                };
                let scrubbed = exchange.needle_set.scrub_bytes(&raw_bytes);
                let is_sse = exchange
                    .headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

                let report = mcp_gateway::filter_discovery_response(
                    state,
                    ctx,
                    service_name,
                    &service.host,
                    &service.secret_ref,
                    &service.mcp,
                    lk,
                    is_sse,
                    &scrubbed,
                )
                .await;
                extra.push(("mcp_items_kept", report.kept.to_string()));
                extra.push(("mcp_items_filtered", report.filtered_policy.to_string()));
                if report.filtered_drift > 0 {
                    extra.push(("mcp_items_drift_blocked", report.filtered_drift.to_string()));
                }

                let receipt = record_mcp_lifecycle_audit_and_receipt(
                    state,
                    ctx,
                    service_name,
                    service,
                    &mcp_req.method,
                    raw_query,
                    request_hash,
                    body_sha256,
                    exchange.status,
                    exchange.elapsed_ms,
                    &extra,
                )
                .await;
                if let Some(r) = receipt {
                    if let Ok(v) = HeaderValue::from_str(&r) {
                        exchange.headers.insert(crate::receipt::RECEIPT_HEADER, v);
                    }
                }
                let mut builder = Response::builder().status(
                    StatusCode::from_u16(exchange.status.as_u16())
                        .unwrap_or(StatusCode::BAD_GATEWAY),
                );
                if let Some(h) = builder.headers_mut() {
                    *h = exchange.headers;
                }
                return builder
                    .body(Body::from(report.body))
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            }

            let receipt = record_mcp_lifecycle_audit_and_receipt(
                state,
                ctx,
                service_name,
                service,
                &mcp_req.method,
                raw_query,
                request_hash,
                body_sha256,
                exchange.status,
                exchange.elapsed_ms,
                &extra,
            )
            .await;
            if let Some(r) = receipt {
                if let Ok(v) = HeaderValue::from_str(&r) {
                    exchange.headers.insert(crate::receipt::RECEIPT_HEADER, v);
                }
            }
            let resp_stream =
                crate::proxy::scrub_response_stream(exchange.raw_resp, exchange.needle_set);
            let mut builder = Response::builder().status(
                StatusCode::from_u16(exchange.status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            );
            if let Some(h) = builder.headers_mut() {
                *h = exchange.headers;
            }
            builder
                .body(Body::from_stream(resp_stream))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }

        // ---- 4B. Governed invocations (`tools/call`, `resources/read`, `prompts/get`, custom RPC) ----
        McpMethodKind::Invocation { .. } | McpMethodKind::CustomRpc(_) => {
            let action = match mcp_req.to_action(&service.host) {
                Ok(Some(a)) => a,
                Ok(None) => unreachable!(),
                Err(e) => {
                    state.metrics.mcp_request(&mcp_req.method, "deny");
                    return mcp_error_response(&ctx.request_id, e, None, None, None);
                }
            };

            // Pre-call tool schema pin check (blocks unpinned tools in `strict` mode
            // and binds known digest into canonical `exact_request` hash).
            let schema_digest = if let Some(tool_name) = mcp_req.tool_name() {
                match state.mcp.pins.lock().unwrap().resolve_call_pin(
                    service_name,
                    tool_name,
                    service.mcp.pin_schemas,
                    &service.mcp.pinned_tools,
                    mcp_req.id.as_ref(),
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        state.metrics.inc("keyden_mcp_schema_drift_total", &[]);
                        state.metrics.mcp_request(&mcp_req.method, "deny");
                        return mcp_error_response(&ctx.request_id, e, None, None, None);
                    }
                }
            } else {
                None
            };

            let request_hash = mcp::mcp_request_hash(
                &service.host,
                &action.path,
                &mcp_req.params,
                schema_digest.as_deref(),
            );
            let audit_path = action.path.clone();
            let env = ActionEnvelope {
                service_name,
                service,
                action,
                http_method: "POST",
                http_path: full_path,
                raw_query,
                audit_method: "MCP",
                audit_path: &audit_path,
                request_hash,
                body_sha256,
                predicate_body: Some(mcp_req.predicate_body()),
            };

            let permit = match authorize_action(state, ctx, grant, headers, &env).await {
                Ok(p) => p,
                Err(err) => {
                    state.metrics.mcp_request(&mcp_req.method, "deny");
                    return api_error_to_mcp_response(err, mcp_req.id.clone());
                }
            };

            let mut exchange = match send_upstream_permitted(
                state,
                ctx,
                service,
                env.http_method,
                env.http_path,
                env.raw_query,
                headers,
                body,
            )
            .await
            {
                Ok(ex) => ex,
                Err(err) => return api_error_to_mcp_response(err, mcp_req.id.clone()),
            };

            if let Some(up_sid) = exchange
                .headers
                .get(MCP_SESSION_ID_HEADER)
                .and_then(|v| v.to_str().ok())
            {
                state.mcp.sessions.lock().unwrap().bind_from_upstream(
                    service_name,
                    up_sid,
                    &ctx.principal.id,
                );
            }

            state.metrics.mcp_request(&mcp_req.method, "allow");

            let mut extra = vec![
                ("protocol", "mcp".to_string()),
                ("mcp_method", mcp_req.method.clone()),
            ];
            if let Some(target) = mcp_req.target_name() {
                extra.push(("mcp_target", target.to_string()));
            }
            if let Some(d) = schema_digest {
                extra.push(("tool_schema_sha256", d));
            }

            let resp_stream =
                crate::proxy::scrub_response_stream(exchange.raw_resp, exchange.needle_set);
            let receipt = record_proxy_audit_and_receipt(
                state,
                ctx,
                grant,
                &env,
                &permit,
                exchange.status,
                exchange.elapsed_ms,
                &extra,
            )
            .await;
            if let Some(r) = receipt {
                if let Ok(v) = HeaderValue::from_str(&r) {
                    exchange.headers.insert(crate::receipt::RECEIPT_HEADER, v);
                }
            }

            let mut builder = Response::builder().status(
                StatusCode::from_u16(exchange.status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            );
            if let Some(h) = builder.headers_mut() {
                *h = exchange.headers;
            }
            builder
                .body(Body::from_stream(resp_stream))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
    }
}

/// Gatekeeper for MCP lifecycle & discovery methods (`initialize`, `ping`,
/// `tools/list`, `resources/list`, `prompts/list`, session `GET`/`DELETE`).
#[allow(clippy::too_many_arguments)]
async fn authorize_mcp_lifecycle(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    service_name: &str,
    service: &Service,
    mcp_method: &str,
    full_path: &str,
    raw_query: Option<&str>,
    body: &Bytes,
) -> Result<McpLifecyclePermit, ApiError> {
    crate::ensure_principal_active(state, ctx, Some(&service.secret_ref)).await?;
    crate::check_inject_limit(state, ctx).await?;

    let (has_access, egress_permitted) = {
        let eval = EvalContext::at(ctx.timestamp, ctx.source_ip);
        let policies = state.policies.read().unwrap();
        let has_access = policy::has_mcp_service_access(
            &policies,
            &ctx.principal,
            &service.secret_ref,
            &service.host,
            service.port,
            &eval,
        );
        let egress_permitted = policy::global_egress_allowlist(&policies)
            .is_none_or(|list| policy::upstream_allowed(&list, &service.host, service.port));
        (has_access, egress_permitted)
    };

    if !has_access || !egress_permitted {
        let reason = if !egress_permitted {
            format!(
                "upstream '{}:{}' blocked by global egress policy",
                service.host, service.port
            )
        } else {
            format!(
                "principal '{}' has no MCP access on service '{service_name}' for '{mcp_method}'",
                ctx.principal.id
            )
        };
        let decision = policy::Decision::deny(reason.clone());
        let sealed = audit_decision(
            state,
            ctx,
            "secret.proxy.denied",
            &service.secret_ref,
            &decision,
        )
        .await;
        let request_hash =
            crate::receipt::action_request_hash("MCP", &service.host, full_path, raw_query, body);
        let body_sha256 = crate::receipt::sha256_hex(body);
        let receipt = deny_receipt(
            state,
            service_name,
            service,
            "MCP",
            &format!("/lifecycle/{mcp_method}"),
            raw_query,
            &request_hash,
            &body_sha256,
            ctx,
            &decision,
            if !egress_permitted {
                "deny_egress"
            } else {
                "deny"
            },
            sealed
                .as_ref()
                .and_then(|e| e.hash.as_deref())
                .unwrap_or(""),
        );
        return Err(api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "PERMISSION_DENIED",
            reason,
        )
        .with_details(json!({ "receipt": receipt })));
    }

    Ok(McpLifecyclePermit { _private: () })
}

/// Read an upstream response body up to `max_bytes` (used only for MCP
/// `*/list` responses that Keyden inspects and filters per item).
async fn read_bounded_response(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("upstream stream error: {e}"))?
    {
        if out.len() + chunk.len() > max_bytes {
            return Err(format!(
                "MCP discovery response exceeds {max_bytes} byte limit"
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
async fn record_proxy_audit_and_receipt(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    grant: Option<&GrantScope>,
    env: &ActionEnvelope<'_>,
    permit: &ExecutionPermit,
    upstream_status: reqwest::StatusCode,
    elapsed: u64,
    extra_fields: &[(&str, String)],
) -> Option<String> {
    let decision_label = if permit.bound_record.is_some() {
        "approval"
    } else if permit.grant_used {
        "grant"
    } else {
        "allow"
    };

    let mut event = AuditEvent::new("secret.proxy");
    event.request_id = Some(ctx.request_id.clone());
    event.principal_id = Some(ctx.principal.id.clone());
    event.principal_type = Some(format!("{:?}", ctx.principal.principal_type));
    event.secret_ref = Some(env.service.secret_ref.as_full_with_version());
    event.delivery_mode = Some("proxy".into());
    event.upstream = Some(format!(
        "{}://{}:{}",
        env.service.scheme, env.service.host, env.service.port
    ));
    event.decision = Some(decision_label.into());
    event.matched_rule = permit.decision.matched_rule.clone();
    event.policy_file = permit.decision.policy_file.clone();
    if let Some(ref b) = permit.bound_record {
        event.approval_id = Some(b.approval_id.clone());
    }
    event
        .extra
        .insert("service".into(), env.service_name.to_string());
    event
        .extra
        .insert("method".into(), env.audit_method.to_string());
    event
        .extra
        .insert("path".into(), env.audit_path.to_string());
    event
        .extra
        .insert("request_hash".into(), env.request_hash.clone());
    event
        .extra
        .insert("status".into(), upstream_status.as_u16().to_string());
    event.extra.insert("latency_ms".into(), elapsed.to_string());
    for (k, v) in extra_fields {
        event.extra.insert((*k).to_string(), v.clone());
    }
    if permit.grant_used {
        event.extra.insert("grant".into(), "true".into());
        if let Some(g) = grant {
            event.extra.insert(
                "grant_kind".into(),
                match g.kind {
                    keyden_core::token::GrantKind::Approval => "approval",
                    keyden_core::token::GrantKind::Breakglass => "breakglass",
                }
                .into(),
            );
        }
    }
    if let Some(ip) = ctx.source_ip {
        event.extra.insert("source_ip".into(), ip.to_string());
    }
    let sealed = crate::record_audit(state, event).await;

    let receipt_approvals = permit
        .bound_record
        .as_ref()
        .map(|b| vec![b.receipt_entry.clone()])
        .unwrap_or_default();
    crate::receipt::issue(
        state,
        crate::receipt::ReceiptInput {
            service: Some(env.service_name),
            secret_ref: &env.service.secret_ref.as_full(),
            method: env.audit_method,
            upstream: &format!(
                "{}://{}:{}{}",
                env.service.scheme, env.service.host, env.service.port, env.audit_path
            ),
            query_sha256: env
                .raw_query
                .map(|q| crate::receipt::sha256_hex(q.as_bytes())),
            request_hash: env.request_hash.clone(),
            body_sha256: env.body_sha256.clone(),
            principal: &ctx.principal,
            decision: decision_label,
            matched_rule: permit.decision.matched_rule.as_deref(),
            policy_file: permit.decision.policy_file.as_deref(),
            approvals: receipt_approvals,
            grant_kind: if permit.grant_used {
                grant.map(|g| match g.kind {
                    keyden_core::token::GrantKind::Approval => "approval",
                    keyden_core::token::GrantKind::Breakglass => "breakglass",
                })
            } else {
                None
            },
            audit_hash: sealed
                .as_ref()
                .and_then(|e| e.hash.clone())
                .unwrap_or_default(),
            upstream_status: upstream_status.as_u16(),
            latency_ms: elapsed,
        },
    )
}

#[allow(clippy::too_many_arguments)]
async fn record_mcp_lifecycle_audit_and_receipt(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    service_name: &str,
    service: &Service,
    mcp_method: &str,
    raw_query: Option<&str>,
    request_hash: String,
    body_sha256: String,
    upstream_status: reqwest::StatusCode,
    elapsed: u64,
    extra_fields: &[(&str, String)],
) -> Option<String> {
    let audit_path = format!("/lifecycle/{mcp_method}");
    let mut event = AuditEvent::new("secret.proxy");
    event.request_id = Some(ctx.request_id.clone());
    event.principal_id = Some(ctx.principal.id.clone());
    event.principal_type = Some(format!("{:?}", ctx.principal.principal_type));
    event.secret_ref = Some(service.secret_ref.as_full_with_version());
    event.delivery_mode = Some("proxy".into());
    event.upstream = Some(format!(
        "{}://{}:{}",
        service.scheme, service.host, service.port
    ));
    event.decision = Some("allow".into());
    event
        .extra
        .insert("service".into(), service_name.to_string());
    event.extra.insert("method".into(), "MCP".to_string());
    event.extra.insert("path".into(), audit_path.clone());
    event
        .extra
        .insert("request_hash".into(), request_hash.clone());
    event
        .extra
        .insert("status".into(), upstream_status.as_u16().to_string());
    event.extra.insert("latency_ms".into(), elapsed.to_string());
    for (k, v) in extra_fields {
        event.extra.insert((*k).to_string(), v.clone());
    }
    if let Some(ip) = ctx.source_ip {
        event.extra.insert("source_ip".into(), ip.to_string());
    }
    let sealed = crate::record_audit(state, event).await;

    crate::receipt::issue(
        state,
        crate::receipt::ReceiptInput {
            service: Some(service_name),
            secret_ref: &service.secret_ref.as_full(),
            method: "MCP",
            upstream: &format!(
                "{}://{}:{}{}",
                service.scheme, service.host, service.port, audit_path
            ),
            query_sha256: raw_query.map(|q| crate::receipt::sha256_hex(q.as_bytes())),
            request_hash,
            body_sha256,
            principal: &ctx.principal,
            decision: "allow",
            matched_rule: None,
            policy_file: None,
            approvals: vec![],
            grant_kind: None,
            audit_hash: sealed
                .as_ref()
                .and_then(|e| e.hash.clone())
                .unwrap_or_default(),
            upstream_status: upstream_status.as_u16(),
            latency_ms: elapsed,
        },
    )
}

// ---------- Exact-request approval helpers ----------

fn approval_receipt_entry(a: &Approval) -> serde_json::Value {
    let approver_ids: Vec<&str> = a
        .decisions
        .iter()
        .filter(|d| d.decision == "approved")
        .map(|d| d.approver_id.as_str())
        .collect();
    json!({
        "approval_id": a.id,
        "approver_ids": approver_ids,
        "decisions": a.decisions.iter().map(|d| json!({
            "approver_id": d.approver_id,
            "decision": d.decision,
            "at": crate::approvals_api::rfc3339(d.at),
            "break_glass": d.break_glass,
        })).collect::<Vec<_>>(),
    })
}

/// Replay path: atomically validate and burn a single-use bound approval
/// supplied via `X-Keyden-Approval-Id`.
async fn consume_bound_approval(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    secret_ref: &SecretRef,
    request_hash: &str,
    approval_id: &str,
) -> Result<BoundApprovalRecord, ApiError> {
    let mut store = state.approvals.lock().await;
    store.expire_if_needed(approval_id).map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            format!("approval store error: {e}"),
        )
    })?;
    let approval = store.get_mut(approval_id).ok_or_else(|| {
        api_error(
            &ctx.request_id,
            StatusCode::FORBIDDEN,
            "APPROVAL_INVALID",
            "approval not found",
        )
    })?;
    approval
        .try_consume_bound(
            &ctx.principal.id,
            &secret_ref.as_full(),
            request_hash,
            unix_now(),
        )
        .map_err(|reason| {
            api_error(
                &ctx.request_id,
                StatusCode::FORBIDDEN,
                "APPROVAL_INVALID",
                reason,
            )
        })?;
    let receipt_entry = approval_receipt_entry(approval);
    store.save().map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            format!("failed to persist approval consumption: {e}"),
        )
    })?;
    Ok(BoundApprovalRecord {
        approval_id: approval_id.to_string(),
        receipt_entry,
    })
}

/// Live pause-and-approve path: create a single-use bound approval,
/// notify approvers via webhook, and hold the request open until either
/// quorum is reached, an approver denies, the principal/secret is
/// revoked, or the wait deadline elapses.
#[allow(clippy::too_many_arguments)]
async fn open_and_wait_bound_approval(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    service_name: &str,
    service: &Service,
    method: &str,
    full_path: &str,
    request_hash: &str,
    body_sha256: &str,
    headers: &HeaderMap,
    meta: ApprovalRuleMeta,
    decision: &policy::Decision,
) -> Result<BoundApprovalRecord, ApiError> {
    if meta.approvers.is_empty() {
        return Err(api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            "matched approval rule has no approvers (lint should have caught this)",
        ));
    }

    crate::approvals_api::check_approval_limit(state, ctx).await?;

    let bound = BoundRequest {
        method: method.to_string(),
        host: service.host.clone(),
        path: full_path.to_string(),
        body_sha256: body_sha256.to_string(),
    };
    let justification = format!("{method} /p/{service_name}{full_path}");

    // Dedup: reuse an existing pending bound approval for the same
    // principal + secret + request hash instead of spamming approvers.
    let existing_id = {
        let store = state.approvals.lock().await;
        store
            .list(Some(ApprovalStatus::Pending))
            .into_iter()
            .find(|a| {
                a.requester.id == ctx.principal.id
                    && a.secret_ref == service.secret_ref.as_full()
                    && a.request_hash.as_deref() == Some(request_hash)
                    && a.bound_request.is_some()
            })
            .map(|a| a.id.clone())
    };
    if let Some(id) = existing_id {
        return wait_bound_approval(state, ctx, service, headers, &id, request_hash, decision)
            .await;
    }

    let approval = Approval::new_bound(
        ctx.principal.clone(),
        service.secret_ref.as_full(),
        justification.clone(),
        meta.approvers,
        meta.min_approvals,
        meta.ttl_secs,
        request_hash.to_string(),
        bound.clone(),
    );
    let approval_id = approval.id.clone();
    let expires_at = approval.expires_at;

    state.approvals.lock().await.insert(approval).map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            format!("cannot persist bound approval: {e}"),
        )
    })?;
    state.metrics.inc("keyden_approvals_requested_total", &[]);

    let mut ev = AuditEvent::new("approval.requested");
    ev.request_id = Some(ctx.request_id.clone());
    ev.principal_id = Some(ctx.principal.id.clone());
    ev.principal_type = Some(format!("{:?}", ctx.principal.principal_type));
    ev.secret_ref = Some(service.secret_ref.as_full());
    ev.approval_id = Some(approval_id.clone());
    ev.extra
        .insert("approval_binding".into(), "exact_request".into());
    ev.extra
        .insert("request_hash".into(), request_hash.to_string());
    ev.extra.insert("service".into(), service_name.to_string());
    crate::record_audit(state, ev).await;

    crate::webhooks::emit(
        state,
        "approval.requested",
        json!({
            "approval_id": approval_id,
            "approval_binding": "exact_request",
            "secret_ref": service.secret_ref.as_full(),
            "service": service_name,
            "request_hash": request_hash,
            "bound_request": bound,
            "justification": justification,
            "requester": {
                "id": ctx.principal.id,
                "type": format!("{:?}", ctx.principal.principal_type),
            },
            "expires_at": crate::approvals_api::rfc3339(expires_at),
        }),
    )
    .await;

    wait_bound_approval(
        state,
        ctx,
        service,
        headers,
        &approval_id,
        request_hash,
        decision,
    )
    .await
}

/// Shared live-wait loop for bound approvals: holds the request until
/// quorum approves (consumes the single-use grant), an approver denies,
/// the approval expires, the principal/secret is revoked, or the wait
/// deadline / semaphore pool elapses — then returns the actionable
/// `APPROVAL_REQUIRED` error carrying the approval id for replay.
#[allow(clippy::too_many_arguments)]
async fn wait_bound_approval(
    state: &Arc<AppState>,
    ctx: &RequestContext,
    service: &Service,
    headers: &HeaderMap,
    approval_id: &str,
    request_hash: &str,
    decision: &policy::Decision,
) -> Result<BoundApprovalRecord, ApiError> {
    let wait_secs = parse_prefer_wait(headers)
        .unwrap_or_else(|| service.approval_wait_secs.unwrap_or(DEFAULT_WAIT_SECS))
        .min(MAX_WAIT_SECS);

    if wait_secs > 0 {
        if let Ok(_permit) = state.approval_wait_sem.clone().try_acquire_owned() {
            let deadline = Instant::now() + Duration::from_secs(wait_secs);
            loop {
                // Register waiter BEFORE inspecting state so no wakeup
                // between check and sleep can ever be missed.
                let notified = state.approval_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                // Abort immediately if principal was disabled or secret quarantined mid-wait.
                crate::ensure_principal_active(state, ctx, Some(&service.secret_ref)).await?;

                enum WaitOutcome {
                    Consumed(BoundApprovalRecord),
                    Denied,
                    Expired,
                    Pending,
                }
                let outcome = {
                    let mut store = state.approvals.lock().await;
                    store.expire_if_needed(approval_id).map_err(|e| {
                        api_error(
                            &ctx.request_id,
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "INTERNAL",
                            format!("approval store error: {e}"),
                        )
                    })?;
                    match store.get_mut(approval_id) {
                        Some(a) => match a.effective_status(unix_now()) {
                            ApprovalStatus::Approved => {
                                a.try_consume_bound(
                                    &ctx.principal.id,
                                    &service.secret_ref.as_full(),
                                    request_hash,
                                    unix_now(),
                                )
                                .map_err(|reason| {
                                    api_error(
                                        &ctx.request_id,
                                        StatusCode::FORBIDDEN,
                                        "APPROVAL_INVALID",
                                        reason,
                                    )
                                })?;
                                let entry = approval_receipt_entry(a);
                                store.save().map_err(|e| {
                                    api_error(
                                        &ctx.request_id,
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        "INTERNAL",
                                        format!("failed to persist approval consumption: {e}"),
                                    )
                                })?;
                                WaitOutcome::Consumed(BoundApprovalRecord {
                                    approval_id: approval_id.to_string(),
                                    receipt_entry: entry,
                                })
                            }
                            ApprovalStatus::Denied => WaitOutcome::Denied,
                            ApprovalStatus::Expired => WaitOutcome::Expired,
                            ApprovalStatus::Pending => WaitOutcome::Pending,
                        },
                        None => WaitOutcome::Denied,
                    }
                };

                match outcome {
                    WaitOutcome::Consumed(rec) => return Ok(rec),
                    WaitOutcome::Denied => {
                        audit_decision(
                            state,
                            ctx,
                            "secret.proxy.denied",
                            &service.secret_ref,
                            decision,
                        )
                        .await;
                        return Err(api_error(
                            &ctx.request_id,
                            StatusCode::FORBIDDEN,
                            "APPROVAL_DENIED",
                            format!("approval '{approval_id}' was denied"),
                        )
                        .with_details(json!({
                            "approval_id": approval_id,
                            "request_hash": request_hash,
                        })));
                    }
                    WaitOutcome::Expired => {
                        state.metrics.inc("keyden_approvals_expired_total", &[]);
                        audit_decision(
                            state,
                            ctx,
                            "secret.proxy.denied",
                            &service.secret_ref,
                            decision,
                        )
                        .await;
                        return Err(api_error(
                            &ctx.request_id,
                            StatusCode::FORBIDDEN,
                            "APPROVAL_EXPIRED",
                            format!("approval '{approval_id}' expired"),
                        )
                        .with_details(json!({
                            "approval_id": approval_id,
                            "request_hash": request_hash,
                        })));
                    }
                    WaitOutcome::Pending => {}
                }

                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let step = (deadline - now).min(WAIT_POLL);
                tokio::select! {
                    _ = notified => {}
                    _ = tokio::time::sleep(step) => {}
                }
            }
        }
    }

    // Timeout / Prefer: wait=0 / live-wait pool full → return actionable
    // 403 with the approval_id so the caller can replay the exact request
    // with `X-Keyden-Approval-Id` once approved.
    audit_decision(
        state,
        ctx,
        "secret.proxy.denied",
        &service.secret_ref,
        decision,
    )
    .await;
    Err(api_error(
        &ctx.request_id,
        StatusCode::FORBIDDEN,
        "APPROVAL_REQUIRED",
        format!(
            "approval '{approval_id}' pending for exact request — once approved, replay with header {APPROVAL_ID_HEADER}: {approval_id}"
        ),
    )
    .with_details(json!({
        "approval_id": approval_id,
        "approval_binding": "exact_request",
        "request_hash": request_hash,
        "retry_header": APPROVAL_ID_HEADER,
        "poll_url": format!("/v1/approvals/{approval_id}"),
    })))
}

/// Parse RFC 7240 `Prefer: wait=N` (supports multiple tokens/headers).
fn parse_prefer_wait(headers: &HeaderMap) -> Option<u64> {
    for val in headers.get_all("prefer") {
        let Ok(s) = val.to_str() else { continue };
        for token in s.split(',') {
            let main = token.split(';').next().unwrap_or("").trim();
            if let Some((k, v)) = main.split_once('=') {
                if k.trim().eq_ignore_ascii_case("wait") {
                    if let Ok(secs) = v.trim().trim_matches('"').parse::<u64>() {
                        return Some(secs);
                    }
                }
            }
        }
    }
    None
}

fn build_service_url(
    service: &Service,
    full_path: &str,
    raw_query: Option<&str>,
    query_param: &Option<(String, String)>,
) -> Result<reqwest::Url, String> {
    let mut url = reqwest::Url::parse(&format!(
        "{}://{}:{}{}",
        service.scheme, service.host, service.port, full_path
    ))
    .map_err(|e| format!("invalid upstream URL: {e}"))?;
    if let Some(q) = raw_query {
        url.set_query(Some(q));
    }
    if let Some((name, value)) = query_param {
        // Strip any caller-supplied query param matching the injected
        // credential parameter name so the caller cannot smuggle one.
        let kept: Vec<(String, String)> = url
            .query_pairs()
            .filter(|(k, _)| k != name)
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        url.set_query(None);
        let mut qp = url.query_pairs_mut();
        for (k, v) in kept {
            qp.append_pair(&k, &v);
        }
        qp.append_pair(name, value);
    }
    Ok(url)
}

/// Sign a receipt for a DENIED action — tamper-proof evidence that
/// this exact call was blocked by policy (incident response).
/// `upstream_status` is 0 (no upstream call happened); `audit_hash`
/// links to the `secret.proxy.denied` audit event when available.
#[allow(clippy::too_many_arguments)]
fn deny_receipt(
    state: &Arc<AppState>,
    service_name: &str,
    service: &Service,
    method: &str,
    full_path: &str,
    raw_query: Option<&str>,
    request_hash: &str,
    body_sha256: &str,
    ctx: &RequestContext,
    decision: &policy::Decision,
    decision_label: &str,
    audit_hash: &str,
) -> Option<String> {
    crate::receipt::issue(
        state,
        crate::receipt::ReceiptInput {
            service: Some(service_name),
            secret_ref: &service.secret_ref.as_full(),
            method,
            upstream: &format!(
                "{}://{}:{}{}",
                service.scheme, service.host, service.port, full_path
            ),
            query_sha256: raw_query.map(|q| crate::receipt::sha256_hex(q.as_bytes())),
            request_hash: request_hash.to_string(),
            body_sha256: body_sha256.to_string(),
            principal: &ctx.principal,
            decision: decision_label,
            matched_rule: decision.matched_rule.as_deref(),
            policy_file: decision.policy_file.as_deref(),
            approvals: Vec::new(),
            grant_kind: None,
            audit_hash: audit_hash.to_string(),
            upstream_status: 0,
            latency_ms: 0,
        },
    )
}

#[allow(clippy::too_many_arguments)]
async fn quota_exceeded_error(
    state: &Arc<AppState>,
    service_name: &str,
    service: &Service,
    method: &str,
    full_path: &str,
    raw_query: Option<&str>,
    request_hash: &str,
    body_sha256: &str,
    ctx: &RequestContext,
    decision: &policy::Decision,
    quota: &policy::ActionQuota,
    retry_after: u64,
) -> ApiError {
    let mut event = AuditEvent::new("rate_limit.exceeded");
    event.request_id = Some(ctx.request_id.clone());
    event.principal_id = Some(ctx.principal.id.clone());
    event.secret_ref = Some(service.secret_ref.as_full_with_version());
    event.decision = Some("quota_exceeded".into());
    event.matched_rule = decision.matched_rule.clone();
    event.policy_file = decision.policy_file.clone();
    event
        .extra
        .insert("action_quota".into(), quota.pattern.clone());
    let sealed = crate::record_audit(state, event).await;
    let receipt = deny_receipt(
        state,
        service_name,
        service,
        method,
        full_path,
        raw_query,
        request_hash,
        body_sha256,
        ctx,
        decision,
        "quota_exceeded",
        sealed
            .as_ref()
            .and_then(|e| e.hash.as_deref())
            .unwrap_or(""),
    );
    api_error(
        &ctx.request_id,
        StatusCode::TOO_MANY_REQUESTS,
        "RATE_LIMITED",
        format!(
            "action quota exceeded: '{}' allows {} per {}s",
            quota.pattern, quota.max, quota.window_secs
        ),
    )
    .retry_after(retry_after)
    .with_details(json!({ "receipt": receipt }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefer_wait_header_parsing() {
        let mut h = HeaderMap::new();
        assert_eq!(parse_prefer_wait(&h), None);

        h.insert("prefer", HeaderValue::from_static("wait=45"));
        assert_eq!(parse_prefer_wait(&h), Some(45));

        h.insert(
            "prefer",
            HeaderValue::from_static("respond-async, WAIT=0; foo=bar"),
        );
        assert_eq!(parse_prefer_wait(&h), Some(0));
    }

    #[test]
    fn registry_rejects_bad_service_definitions() {
        let ok = r#"
services:
  - name: stripe
    upstream: https://api.stripe.com
    secret_ref: static/prod/stripe
    credential:
      type: header
      name: Authorization
      template: "Bearer {secret}"
"#;
        let reg = ServiceRegistry::from_yaml(ok).unwrap();
        assert_eq!(reg.names(), vec!["stripe"]);

        let bad_creds = r#"
services:
  - name: stripe
    upstream: https://user:pass@api.stripe.com
    secret_ref: static/prod/stripe
    credential: { type: basic }
"#;
        assert!(ServiceRegistry::from_yaml(bad_creds).is_err());

        let bad_name = r#"
services:
  - name: ../escape
    upstream: https://api.stripe.com
    secret_ref: static/prod/stripe
    credential: { type: basic }
"#;
        assert!(ServiceRegistry::from_yaml(bad_name).is_err());

        // Cloud metadata is ALWAYS rejected even with allow_private_ip: true.
        let imds = r#"
services:
  - name: imds
    upstream: http://169.254.169.254
    secret_ref: static/prod/stripe
    credential: { type: basic }
    allow_private_ip: true
"#;
        assert!(ServiceRegistry::from_yaml(imds).is_err());

        // Loopback is rejected under PublicOnly unless allow_private_ip: true.
        let loopback_denied = r#"
services:
  - name: local
    upstream: http://127.0.0.1:8080
    secret_ref: static/prod/stripe
    credential: { type: basic }
"#;
        assert!(ServiceRegistry::from_yaml(loopback_denied).is_err());

        let loopback_opt_in = r#"
services:
  - name: local
    upstream: http://127.0.0.1:8080
    secret_ref: static/prod/stripe
    credential: { type: basic }
    allow_private_ip: true
"#;
        assert!(ServiceRegistry::from_yaml(loopback_opt_in).is_ok());
    }

    #[test]
    fn registry_parses_oauth_and_extra_headers() {
        let yaml = r#"
oauth_providers:
  - name: notion
    authorize_url: https://api.notion.com/v1/oauth/authorize
    token_url: https://api.notion.com/v1/oauth/token
    client_id: "secret:static/prod/notion-id"
    client_secret: "secret:static/prod/notion-secret"
    redirect_uri: https://keyden.example.com/oauth/callback
    scopes: ["read_content"]
    token_auth: basic
services:
  - name: notion
    upstream: https://api.notion.com
    secret_ref: static/prod/notion-token
    credential: { type: oauth, provider: notion }
    extra_headers:
      Notion-Version: "2022-06-28"
  - name: webapp
    upstream: https://app.example.com
    secret_ref: static/prod/session
    credential: { type: cookie }
    extra_headers:
      X-Org-Id: "acme"
"#;
        let reg = ServiceRegistry::from_yaml(yaml).unwrap();
        assert_eq!(reg.names(), vec!["notion", "webapp"]);
        let notion = reg.service("notion").unwrap();
        assert!(matches!(
            notion.credential(),
            ServiceCredential::OAuth { .. }
        ));
        assert!(notion.oauth_provider.is_some());
        assert_eq!(
            notion.extra_headers,
            vec![("notion-version".to_string(), "2022-06-28".to_string())]
        );
        let providers = reg.oauth_providers();
        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0].name, "notion");
    }

    #[test]
    fn registry_keeps_oauth_providers_without_a_service() {
        let yaml = r#"
oauth_providers:
  - name: linear
    authorize_url: https://linear.app/oauth/authorize
    token_url: https://api.linear.app/oauth/token
    client_id: "secret:static/prod/linear-id"
    client_secret: "secret:static/prod/linear-secret"
    redirect_uri: https://keyden.example.com/oauth/callback
services: []
"#;
        let reg = ServiceRegistry::from_yaml(yaml).unwrap();
        assert!(reg.is_empty());
        let providers = reg.oauth_providers();
        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0].name, "linear");
    }

    #[test]
    fn registry_rejects_oauth_without_provider_and_bad_extra_headers() {
        // oauth credential with no matching provider → load error.
        let missing = r#"
services:
  - name: x
    upstream: https://api.example.com
    secret_ref: static/prod/x
    credential: { type: oauth, provider: ghost }
"#;
        assert!(ServiceRegistry::from_yaml(missing).is_err());

        // extra_headers colliding with credential/hop-by-hop names → error.
        let collide = r#"
services:
  - name: x
    upstream: https://api.example.com
    secret_ref: static/prod/x
    credential:
      type: header
      name: Authorization
      template: "Bearer {secret}"
    extra_headers:
      Authorization: "Bearer other"
"#;
        assert!(ServiceRegistry::from_yaml(collide).is_err());

        let hop = r#"
services:
  - name: x
    upstream: https://api.example.com
    secret_ref: static/prod/x
    credential: { type: basic }
    extra_headers:
      Content-Length: "10"
"#;
        assert!(ServiceRegistry::from_yaml(hop).is_err());

        let crlf = r#"
services:
  - name: x
    upstream: https://api.example.com
    secret_ref: static/prod/x
    credential: { type: basic }
    extra_headers:
      X-Org-Id: "acme\r\nX-Injected: 1"
"#;
        assert!(ServiceRegistry::from_yaml(crlf).is_err());
    }

    #[test]
    fn address_form_host_strips_port() {
        assert_eq!(host_without_port("API.stripe.com:443"), "api.stripe.com");
        assert_eq!(host_without_port("api.stripe.com."), "api.stripe.com");
        assert_eq!(host_without_port("::1"), "::1");
    }

    #[test]
    fn create_service_appends_catalog_oauth_and_provider() {
        let req = CreateServiceRequest {
            catalog_id: Some("notion".into()),
            name: None,
            secret_ref: "static/oauth/notion".into(),
            upstream: None,
            header_name: None,
        };
        let (name, yaml) = apply_create_to_yaml(
            "services: []\n",
            &req,
            "http://127.0.0.1:8400/oauth/callback",
            &[],
        )
        .unwrap();
        assert_eq!(name, "notion");
        let reg = ServiceRegistry::from_yaml(&yaml).unwrap();
        let notion = reg.service("notion").unwrap();
        assert!(matches!(
            notion.credential(),
            ServiceCredential::OAuth { .. }
        ));
        assert_eq!(reg.oauth_providers()[0].name, "notion");
        assert_eq!(
            notion.extra_headers,
            vec![("notion-version".to_string(), "2022-06-28".to_string())]
        );
    }
}
