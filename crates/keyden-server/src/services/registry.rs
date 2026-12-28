//! Service aliases: `services.yaml` parsing, validation, and lookup.

use crate::egress::EgressPolicy;
use crate::services::credential::{valid_inject_header_name, valid_inject_header_value};
use crate::services::gateway::host_without_port;
use keyden_core::policy;
use keyden_core::starter_policy::{Starter, StarterKind};
use keyden_types::SecretRef;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// Header carrying a bound approval id when replaying an exact request
/// after `Prefer: wait=0` or a live-wait timeout.
pub const APPROVAL_ID_HEADER: &str = "x-keyden-approval-id";

/// Default live-approval hold when neither `Prefer: wait=` nor the
/// service config sets one. A person has to notice, read, and decide, so
/// this is as long as the cap allows.
pub(crate) const DEFAULT_WAIT_SECS: u64 = MAX_WAIT_SECS;
/// Hard cap on the live-approval hold — a paused request never parks
/// a connection longer than this.
pub(crate) const MAX_WAIT_SECS: u64 = 120;
/// Fallback re-check interval while waiting on `approval_notify`.
pub(crate) const WAIT_POLL: Duration = Duration::from_secs(1);
/// Default grant TTL for bound approvals when the policy rule sets none.
pub(crate) const DEFAULT_BOUND_TTL_SECS: u64 = 300;
pub(crate) const MAX_BOUND_TTL_SECS: u64 = 3600;

// ---------- Service registry ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicesFile {
    #[serde(default)]
    pub services: Vec<ServiceConfig>,
    /// OAuth provider definitions referenced by
    /// `credential: {type: oauth, provider: <name>}` (RFC-0005).
    #[serde(default)]
    pub oauth_providers: Vec<crate::oauth::OAuthProviderConfig>,
}

/// Credential attached to upstream calls for a `/p/{service}` alias.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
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
    ///
    /// Written with braces, like the two below: serde does not report
    /// unknown fields for a unit variant.
    Basic {},
    /// `{ "type": "cookie" }` — structured pairs or raw cookie string.
    Cookie {},
    /// `{ "type": "headers" }` — structured secret → many headers.
    Headers {},
    /// `{ "type": "oauth", "provider": "github" }` — token set stored
    /// at `secret_ref`, refreshed by the OAuth broker (RFC-0005).
    #[serde(rename = "oauth")]
    OAuth { provider: String },
}

impl ServiceCredential {
    /// Stable type label for admin metadata.
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Header { .. } => "header",
            Self::Query { .. } => "query",
            Self::Basic {} => "basic",
            Self::Cookie {} => "cookie",
            Self::Headers {} => "headers",
            Self::OAuth { .. } => "oauth",
        }
    }

    /// Header names this credential is statically known to inject —
    /// used to reject `extra_headers` collisions at load time. `query`
    /// and `headers` inject no fixed header name (the latter's names
    /// come from the stored secret and are checked at request time).
    pub(crate) fn known_header_names(&self) -> Vec<String> {
        match self {
            Self::Header { name, .. } => vec![name.to_ascii_lowercase()],
            Self::Basic {} | Self::OAuth { .. } => vec!["authorization".to_string()],
            Self::Cookie {} => vec!["cookie".to_string()],
            Self::Query { .. } | Self::Headers {} => Vec::new(),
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
    /// git's smart HTTP protocol.
    Git,
}

impl ServiceProtocol {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Mcp => "mcp",
            Self::Git => "git",
        }
    }

    /// Largest request body.
    pub(crate) const fn max_request(self) -> usize {
        match self {
            Self::Http | Self::Mcp => crate::services::forward::MAX_BODY_BYTES,
            Self::Git => keyden_core::git::MAX_REQUEST_BYTES,
        }
    }

    /// Largest reply that is passed on.
    pub(crate) const fn max_reply(self) -> usize {
        match self {
            Self::Http | Self::Mcp => crate::services::scrub::MAX_STREAM_BODY,
            Self::Git => crate::services::git::MAX_REPLY_BYTES,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    /// Alias used in `/p/{name}/...` — `[a-zA-Z0-9._-]`.
    pub name: String,
    /// Transport protocol (`"http"` default, `"mcp"`, or `"git"`).
    #[serde(default)]
    pub protocol: ServiceProtocol,
    /// Upstream base URL, e.g. `https://api.stripe.com`. An optional
    /// path prefix (`https://host/api`) is prepended to every call.
    pub upstream: String,
    /// Backend secret ref injected into upstream calls.
    pub secret_ref: String,
    /// How the key is attached.
    pub credential: ServiceCredential,
    /// Default live-approval hold in seconds (overridable per request
    /// via `Prefer: wait=N`). Defaults to 120, which is also the cap.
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
#[serde(deny_unknown_fields)]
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
    pub(crate) protocol: ServiceProtocol,
    pub(crate) scheme: String,
    /// `scheme://host:port` + optional path prefix — for receipts and
    /// admin metadata. Never contains credentials.
    pub(crate) upstream_base: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    /// Path prefix from the upstream URL ("" or "/api"), no trailing `/`.
    pub(crate) path_prefix: String,
    pub(crate) secret_ref: SecretRef,
    pub(crate) credential: ServiceCredential,
    /// Resolved OAuth provider config when `credential.type == oauth`.
    pub(crate) oauth_provider: Option<Arc<crate::oauth::OAuthProviderConfig>>,
    /// Validated static extra headers (RFC-0004), lowercase names.
    pub(crate) extra_headers: Vec<(String, String)>,
    pub(crate) approval_wait_secs: Option<u64>,
    pub(crate) allow_private_ip: bool,
    pub(crate) has_mtls: bool,
    pub(crate) mcp: crate::mcp_gateway::McpServiceConfig,
    pub(crate) base_url_env: Vec<String>,
    pub(crate) placeholders: BTreeMap<String, String>,
    /// Dedicated HTTP client when this service configures upstream mTLS
    /// or overrides the global egress policy (`allow_private_ip: true`).
    /// `None` reuses the shared `state.proxy_client` connection pool.
    /// Always built via `egress::build_upstream_client` (redirects
    /// disabled, DNS-pinning SSRF resolver, streaming-safe read timeout).
    pub(crate) custom_client: Option<reqwest::Client>,
}

impl Service {
    /// Starter policy for this service.
    pub(crate) fn starter_policy<'a>(&'a self, name: &'a str) -> Starter<'a> {
        Starter {
            service: name,
            host: &self.host,
            path_prefix: &self.path_prefix,
            secret_ref: &self.secret_ref,
            kind: match self.protocol {
                ServiceProtocol::Git => StarterKind::GIT,
                _ => crate::app_catalog::starter_for_host(&self.host),
            },
        }
    }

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

pub(crate) fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_uppercase() || c == '_')
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

pub(crate) fn resolve_run_env(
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
    pub(crate) services: BTreeMap<String, Arc<Service>>,
    pub(crate) oauth_providers: BTreeMap<String, Arc<crate::oauth::OAuthProviderConfig>>,
}

type Providers = BTreeMap<String, Arc<crate::oauth::OAuthProviderConfig>>;

fn check_name(kind: &str, name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(format!("{kind} name '{name}' must match [a-zA-Z0-9._-]"))
    }
}

fn load_providers(configs: &[crate::oauth::OAuthProviderConfig]) -> Result<Providers, String> {
    let mut providers = Providers::new();
    for config in configs {
        let name = config.name.trim();
        check_name("oauth provider", name)?;
        config
            .validate()
            .map_err(|e| format!("oauth provider '{name}': {e}"))?;
        if providers
            .insert(name.to_string(), Arc::new(config.clone()))
            .is_some()
        {
            return Err(format!("duplicate oauth provider '{name}'"));
        }
    }
    Ok(providers)
}

/// Where a service sends calls. Checked once, when it is loaded.
struct Upstream {
    scheme: String,
    host: String,
    port: u16,
    path_prefix: String,
}

impl Upstream {
    fn parse(raw: &str, egress: EgressPolicy) -> Result<Self, String> {
        let url = reqwest::Url::parse(raw).map_err(|e| format!("invalid upstream '{raw}': {e}"))?;
        if !["http", "https"].contains(&url.scheme()) {
            return Err("upstream scheme must be http or https".into());
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("upstream URL must not embed credentials".into());
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err("upstream URL must not include query or fragment".into());
        }
        let host = url
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or("upstream has no host")?
            .to_string();
        crate::egress::check_host_literal(&host, egress)
            .map_err(|reason| format!("upstream host '{host}' blocked: {reason}"))?;
        let path_prefix = match url.path().trim_end_matches('/') {
            "" => String::new(),
            prefix => policy::canonicalize_action_path(prefix)
                .map_err(|e| format!("invalid upstream path prefix: {e}"))?,
        };
        Ok(Self {
            scheme: url.scheme().to_string(),
            port: url.port_or_known_default().ok_or("unknown upstream port")?,
            host,
            path_prefix,
        })
    }
}

/// The client certificate for an API that asks for one.
fn load_identity(
    cert: Option<&str>,
    key: Option<&str>,
) -> Result<Option<reqwest::Identity>, String> {
    let read = |what: &str, path: &str| {
        std::fs::read(path).map_err(|e| format!("cannot read {what} '{path}': {e}"))
    };
    match (cert, key) {
        (None, None) => Ok(None),
        (Some(cert), Some(key)) => {
            let mut pem = read("client_cert", cert)?;
            pem.extend_from_slice(&read("client_key", key)?);
            reqwest::Identity::from_pem(&pem)
                .map(Some)
                .map_err(|e| format!("invalid client cert/key PEM: {e}"))
        }
        _ => Err("client_cert and client_key must be set together".into()),
    }
}

/// Fixed headers sent beside the credential. They may not replace it.
fn check_extra_headers(config: &ServiceConfig) -> Result<Vec<(String, String)>, String> {
    let reserved = config.credential.known_header_names();
    let mut headers = BTreeMap::new();
    for (name, value) in &config.extra_headers {
        if !valid_inject_header_name(name) {
            return Err(format!("invalid extra_headers name '{name}'"));
        }
        if !valid_inject_header_value(value) {
            return Err(format!("invalid extra_headers value for '{name}'"));
        }
        let lower = name.to_ascii_lowercase();
        if reserved.contains(&lower) {
            return Err(format!(
                "extra_headers '{name}' collides with the credential header"
            ));
        }
        headers.entry(lower).or_insert_with(|| value.clone());
    }
    Ok(headers.into_iter().collect())
}

impl Service {
    fn new(
        name: &str,
        config: ServiceConfig,
        providers: &Providers,
        default_egress: EgressPolicy,
        read_timeout: Duration,
    ) -> Result<Self, String> {
        let egress = if config.allow_private_ip {
            EgressPolicy::AllowPrivate
        } else {
            default_egress
        };
        let Upstream {
            scheme,
            host,
            port,
            path_prefix,
        } = Upstream::parse(&config.upstream, egress)?;
        let secret_ref =
            SecretRef::parse(&config.secret_ref).map_err(|e| format!("invalid secret_ref: {e}"))?;

        let identity = load_identity(config.client_cert.as_deref(), config.client_key.as_deref())?;
        let has_mtls = identity.is_some();
        // Always through `build_upstream_client`, which turns redirects off
        // and pins DNS.
        let custom_client = if has_mtls || egress != default_egress {
            let client = crate::egress::build_upstream_client(egress, read_timeout, identity)
                .map_err(|e| format!("cannot build upstream HTTP client: {e}"))?;
            Some(client)
        } else {
            None
        };

        config.mcp.validate(name)?;
        let (base_url_env, placeholders) = resolve_run_env(name, &config.env)?;
        let oauth_provider = match &config.credential {
            ServiceCredential::OAuth { provider } => {
                let found = providers.get(provider).cloned().ok_or_else(|| {
                    format!("oauth provider '{provider}' is not defined in oauth_providers")
                })?;
                Some(found)
            }
            _ => None,
        };
        Ok(Self {
            upstream_base: format!("{scheme}://{host}:{port}{path_prefix}"),
            extra_headers: check_extra_headers(&config)?,
            protocol: config.protocol,
            scheme,
            host,
            port,
            path_prefix,
            secret_ref,
            credential: config.credential,
            oauth_provider,
            approval_wait_secs: config.approval_wait_secs.map(|s| s.min(MAX_WAIT_SECS)),
            allow_private_ip: config.allow_private_ip,
            has_mtls,
            mcp: config.mcp,
            base_url_env,
            placeholders,
            custom_client,
        })
    }
}

impl ServiceRegistry {
    /// Load + validate `KEYDEN_SERVICES_FILE`. `None` path → empty
    /// registry (feature disabled, `/p/*` 404s).
    pub fn load(
        path: Option<&std::path::Path>,
        default_egress: EgressPolicy,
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
            EgressPolicy::PublicOnly,
            Duration::from_secs(crate::egress::DEFAULT_PROXY_TIMEOUT_SECS),
        )
    }

    pub fn from_yaml_with(
        yaml: &str,
        default_egress: EgressPolicy,
        read_timeout: Duration,
    ) -> Result<Self, String> {
        let file: ServicesFile =
            serde_yaml::from_str(yaml).map_err(|e| format!("invalid YAML: {e}"))?;
        let oauth_providers = load_providers(&file.oauth_providers)?;
        let mut services = BTreeMap::new();
        for config in file.services {
            let name = config.name.trim().to_string();
            check_name("service", &name)?;
            let service = Service::new(
                &name,
                config,
                &oauth_providers,
                default_egress,
                read_timeout,
            )
            .map_err(|e| format!("service '{name}': {e}"))?;
            if services.insert(name.clone(), Arc::new(service)).is_some() {
                return Err(format!("duplicate service name '{name}'"));
            }
        }
        Ok(Self {
            services,
            oauth_providers,
        })
    }

    pub(crate) fn get(&self, name: &str) -> Option<Arc<Service>> {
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
                    "host": s.host,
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
    pub(crate) fn describe(&self) -> Vec<serde_json::Value> {
        self.services
            .iter()
            .map(|(name, s)| {
                let cred_type = s.credential.type_name();
                json!({
                    "object": "service",
                    "name": name,
                    "protocol": s.protocol.as_str(),
                    "mount": format!("/p/{name}"),
                    // The default port is noise in a listing.
                    "upstream": match (s.scheme.as_str(), s.port) {
                        ("https", 443) => s.upstream_base.replacen(":443", "", 1),
                        ("http", 80) => s.upstream_base.replacen(":80", "", 1),
                        _ => s.upstream_base.clone(),
                    },
                    "secret_ref": s.secret_ref.as_full(),
                    "credential_type": cred_type,
                    "oauth_provider": s.oauth_provider.as_ref().map(|p| p.name.as_str()),
                    "base_url_env": s.base_url_env,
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
