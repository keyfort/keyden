//! Service aliases: `services.yaml` parsing, validation, and lookup.

use crate::services::gateway::host_without_port;
use keyden_core::policy::{self};
use keyden_types::SecretRef;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// Header carrying a bound approval id when replaying an exact request
/// after `Prefer: wait=0` or a live-wait timeout.
pub const APPROVAL_ID_HEADER: &str = "x-keyden-approval-id";

/// Caller request body cap — same as `/v1/proxy`.
pub(crate) const MAX_REQ_BODY: usize = crate::proxy::MAX_BODY_BYTES;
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
    pub(crate) fn as_proxy(&self) -> Option<crate::proxy::Credential> {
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
    pub(crate) fn known_header_names(&self) -> Vec<String> {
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
    /// Starter policy text for this service.
    pub(crate) fn starter_policy(&self, name: &str) -> String {
        keyden_core::starter_policy::render(
            name,
            &self.host,
            &self.path_prefix,
            &self.secret_ref,
            crate::app_catalog::starter_for_host(&self.host),
        )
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
