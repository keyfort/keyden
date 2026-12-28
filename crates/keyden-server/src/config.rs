//! Validated server configuration, parsed once from the environment.

use crate::{egress, slack};
use keyden_core::home::{KeydenHome, LocalCredentials};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// Validated server configuration. A network bind needs TLS and a
/// persistent signing key; plaintext is for loopback.
#[derive(Debug, Clone)]
pub(crate) struct Config {
    pub(crate) bind: SocketAddr,
    /// Local home directory in use, when `keyden init` created one.
    pub(crate) home: Option<KeydenHome>,
    /// Local operator and agent credentials.
    pub(crate) credentials: Option<LocalCredentials>,
    /// Ed25519 signing key (`KEYDEN_SIGNING_KEY`).
    pub(crate) signing_key: Option<PathBuf>,
    /// Accept callers with no credential as a development principal
    /// (`KEYDEN_DEV_MODE=1`). Loopback only.
    pub(crate) dev_mode: bool,
    pub(crate) policy_dir: PathBuf,
    pub(crate) audit_log: PathBuf,
    pub(crate) tls_cert: Option<PathBuf>,
    pub(crate) tls_key: Option<PathBuf>,
    pub(crate) tls_client_ca: Option<PathBuf>,
    pub(crate) approvals_file: PathBuf,
    pub(crate) admin_token: Option<String>,
    /// Optional YAML/JSON per-operator RBAC policy for `/admin/v1/*`
    /// (`KEYDEN_ADMIN_RBAC_FILE`). Authorizes verified mTLS or OIDC
    /// Bearer principals with least-privilege roles/permissions.
    pub(crate) admin_rbac_file: Option<PathBuf>,
    /// GitHub accounts whose workflows may exchange a token
    /// (`KEYDEN_GITHUB_OWNERS`). Empty turns the exchange off: GitHub signs
    /// tokens for everyone, and the caller picks the audience.
    pub(crate) github_owners: Vec<String>,
    /// Expected `aud` on GitHub Actions OIDC tokens.
    pub(crate) github_audience: String,
    /// JWKS endpoint for verifying GitHub OIDC tokens.
    pub(crate) github_jwks_url: String,
    /// Trusted generic OIDC issuers for `/v1/token/oidc` (K8s SA
    /// tokens, SPIRE OIDC, corporate IdPs). Empty = endpoint disabled.
    pub(crate) oidc_issuers: Vec<keyden_core::oidc::OidcIssuerConfig>,
    pub(crate) webhooks_file: PathBuf,
    pub(crate) disabled_file: PathBuf,
    pub(crate) revocations_file: PathBuf,
    pub(crate) quotas_file: PathBuf,
    pub(crate) mcp_pins_file: PathBuf,
    /// Optional YAML registry of service aliases for `/p/{service}/*`
    /// (`KEYDEN_SERVICES_FILE`).
    pub(crate) services_file: Option<PathBuf>,
    /// Upstream read/proxy timeout (`KEYDEN_PROXY_TIMEOUT_SECS`, default 30s).
    /// Parsed once at startup instead of re-reading env per request.
    pub(crate) proxy_timeout: Duration,
    /// Opt-in to allow RFC1918 / loopback upstream egress (`KEYDEN_ALLOW_PRIVATE_EGRESS=1`).
    /// Cloud metadata (`169.254.0.0/16`, `fd00:ec2::254`, etc.) remains
    /// unconditionally blocked regardless of this flag.
    pub(crate) allow_private_egress: bool,
    /// Names besides loopback that may appear in `Host` when bound to
    /// loopback, for a tunnel or reverse proxy (`KEYDEN_ALLOWED_HOSTS`).
    pub(crate) allowed_hosts: Vec<String>,
    /// Slack chatops approval configuration (parsed once at startup).
    pub(crate) slack: slack::SlackConfig,
}

impl Config {
    pub(crate) fn from_env() -> anyhow::Result<Self> {
        let port: u16 = std::env::var("KEYDEN_PORT")
            .ok()
            .map(|p| {
                p.parse()
                    .map_err(|_| anyhow::anyhow!("KEYDEN_PORT '{}' is not a valid port", p))
            })
            .transpose()?
            .unwrap_or(8400);
        let host = std::env::var("KEYDEN_BIND").unwrap_or_else(|_| "127.0.0.1".into());
        let bind: SocketAddr = format!("{host}:{port}")
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid KEYDEN_BIND/PORT: {e}"))?;
        let proxy_timeout_secs: u64 = std::env::var("KEYDEN_PROXY_TIMEOUT_SECS")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse::<u64>().ok().filter(|&v| v > 0).ok_or_else(|| {
                    anyhow::anyhow!("KEYDEN_PROXY_TIMEOUT_SECS '{s}' must be a positive integer")
                })
            })
            .transpose()?
            .unwrap_or(egress::DEFAULT_PROXY_TIMEOUT_SECS);
        let path = |k: &str| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        let home = resolve_home(path("KEYDEN_HOME"), path("KEYDEN_POLICY_DIR").is_some())?;
        // Explicit setting, then the home directory, then the working directory.
        let state_file = |key: &str, name: &str| {
            path(key).unwrap_or_else(|| match &home {
                Some(h) => h.state().join(name),
                None => PathBuf::from(name),
            })
        };
        let signing_key =
            path("KEYDEN_SIGNING_KEY").or_else(|| home.as_ref().map(KeydenHome::signing_key));
        let credentials = local_credentials(home.as_ref())?;
        let config = Self {
            bind,
            signing_key,
            credentials,
            dev_mode: env_flag("KEYDEN_DEV_MODE"),
            policy_dir: path("KEYDEN_POLICY_DIR").unwrap_or_else(|| match &home {
                Some(h) => h.policies(),
                None => PathBuf::from("policies"),
            }),
            audit_log: state_file("KEYDEN_AUDIT_LOG", "audit.jsonl"),
            tls_cert: path("KEYDEN_TLS_CERT"),
            tls_key: path("KEYDEN_TLS_KEY"),
            tls_client_ca: path("KEYDEN_TLS_CLIENT_CA"),
            approvals_file: state_file("KEYDEN_APPROVALS_FILE", "approvals.json"),
            admin_token: std::env::var("KEYDEN_ADMIN_TOKEN")
                .ok()
                .filter(|t| !t.is_empty()),
            admin_rbac_file: path("KEYDEN_ADMIN_RBAC_FILE"),
            github_owners: env_list("KEYDEN_GITHUB_OWNERS"),
            github_audience: std::env::var("KEYDEN_GITHUB_AUDIENCE")
                .ok()
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| "keyden".into()),
            allowed_hosts: env_list("KEYDEN_ALLOWED_HOSTS"),
            github_jwks_url: std::env::var("KEYDEN_GITHUB_JWKS_URL")
                .ok()
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| keyden_core::github::GITHUB_OIDC_JWKS_URL.to_string()),
            oidc_issuers: std::env::var("KEYDEN_OIDC_ISSUERS")
                .ok()
                .filter(|t| !t.is_empty())
                .map(|raw| {
                    serde_json::from_str::<Vec<keyden_core::oidc::OidcIssuerConfig>>(&raw)
                        .map_err(|e| anyhow::anyhow!("KEYDEN_OIDC_ISSUERS is not valid JSON: {e}"))
                })
                .transpose()?
                .unwrap_or_default(),
            webhooks_file: state_file("KEYDEN_WEBHOOKS_FILE", "webhooks.json"),
            disabled_file: state_file("KEYDEN_DISABLED_FILE", "disabled.json"),
            revocations_file: state_file("KEYDEN_REVOCATIONS_FILE", "revocations.json"),
            quotas_file: state_file("KEYDEN_QUOTAS_FILE", "quotas.json"),
            mcp_pins_file: state_file("KEYDEN_MCP_PINS_FILE", "mcp-pins.json"),
            services_file: path("KEYDEN_SERVICES_FILE")
                .or_else(|| home.as_ref().map(KeydenHome::services)),
            proxy_timeout: Duration::from_secs(proxy_timeout_secs),
            allow_private_egress: env_flag("KEYDEN_ALLOW_PRIVATE_EGRESS"),
            slack: slack::SlackConfig::from_env(),
            home,
        };
        if let Some(open) = config.oidc_issuers.iter().find(|i| i.audiences.is_empty()) {
            anyhow::bail!(
                "OIDC issuer {} has no audiences, so a token it issued for any other application \
                 would work here. Set \"audiences\" in KEYDEN_OIDC_ISSUERS",
                open.issuer
            );
        }
        config.check_exposure(env_flag("KEYDEN_ALLOW_PLAINTEXT"))?;
        Ok(config)
    }

    /// Refuse combinations that would expose the broker to a network
    /// without authentication or encryption.
    fn check_exposure(&self, allow_plaintext: bool) -> anyhow::Result<()> {
        if self.bind.ip().is_loopback() {
            return Ok(());
        }
        if self.dev_mode {
            anyhow::bail!("KEYDEN_DEV_MODE accepts anonymous callers and only works on loopback");
        }
        if !self.tls_enabled() && !allow_plaintext {
            anyhow::bail!(
                "refusing to listen on {} without TLS. Set KEYDEN_TLS_CERT, KEYDEN_TLS_KEY and \
                 KEYDEN_TLS_CLIENT_CA. If something in front of the broker terminates TLS, or the \
                 port is only published on loopback, set KEYDEN_ALLOW_PLAINTEXT=1",
                self.bind
            );
        }
        if self.signing_key.is_none() {
            anyhow::bail!(
                "refusing to listen on {} without KEYDEN_SIGNING_KEY: receipts and tokens would \
                 stop verifying after a restart",
                self.bind
            );
        }
        Ok(())
    }

    pub(crate) fn tls_enabled(&self) -> bool {
        self.tls_cert.is_some() || self.tls_key.is_some() || self.tls_client_ca.is_some()
    }

    pub(crate) fn egress_policy(&self) -> egress::EgressPolicy {
        egress::EgressPolicy::from_allow_private(self.allow_private_egress)
    }
}

/// A comma-separated setting, lowercased.
fn env_list(name: &str) -> Vec<String> {
    std::env::var(name)
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// `KEYDEN_HOME` when set, else `~/.keyden` if `keyden init` ran there
/// and the environment does not already configure the broker.
fn resolve_home(
    explicit: Option<PathBuf>,
    has_policy_dir: bool,
) -> anyhow::Result<Option<KeydenHome>> {
    if let Some(root) = explicit {
        let home = KeydenHome::at(root);
        if !home.is_initialized() && !has_policy_dir {
            anyhow::bail!(
                "{} is not a Keyden home yet. Run `keyden init` first",
                home.root().display()
            );
        }
        return Ok(Some(home).filter(KeydenHome::is_initialized));
    }
    Ok(KeydenHome::from_env().filter(|h| !has_policy_dir && h.is_initialized()))
}

/// Credentials from the environment (containers) or the home directory.
fn local_credentials(home: Option<&KeydenHome>) -> anyhow::Result<Option<LocalCredentials>> {
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    match (var("KEYDEN_OPERATOR_TOKEN"), var("KEYDEN_AGENT_TOKEN")) {
        (Some(operator), Some(agent)) => LocalCredentials::new(&operator, &agent)
            .map(Some)
            .map_err(|e| anyhow::anyhow!("KEYDEN_OPERATOR_TOKEN / KEYDEN_AGENT_TOKEN: {e}")),
        (None, None) => home
            .map(|h| {
                LocalCredentials::load(&h.credentials())
                    .map_err(|e| anyhow::anyhow!("{}: {e}", h.credentials().display()))
            })
            .transpose(),
        _ => anyhow::bail!("set KEYDEN_OPERATOR_TOKEN and KEYDEN_AGENT_TOKEN together"),
    }
}

#[cfg(test)]
impl Config {
    /// Loopback configuration rooted in `dir`, with no local credentials.
    pub(crate) fn for_test(dir: &std::path::Path) -> Self {
        Self {
            bind: "127.0.0.1:0".parse().unwrap(),
            home: None,
            credentials: None,
            signing_key: None,
            dev_mode: false,
            policy_dir: dir.to_path_buf(),
            audit_log: dir.join("audit.jsonl"),
            tls_cert: None,
            tls_key: None,
            tls_client_ca: None,
            approvals_file: dir.join("approvals.json"),
            admin_token: None,
            admin_rbac_file: None,
            github_owners: Vec::new(),
            github_audience: "keyden".into(),
            allowed_hosts: Vec::new(),
            github_jwks_url: "https://invalid.local".into(),
            oidc_issuers: Vec::new(),
            webhooks_file: dir.join("webhooks.json"),
            disabled_file: dir.join("disabled.json"),
            revocations_file: dir.join("revocations.json"),
            quotas_file: dir.join("quotas.json"),
            mcp_pins_file: dir.join("mcp-pins.json"),
            services_file: None,
            proxy_timeout: Duration::from_secs(egress::DEFAULT_PROXY_TIMEOUT_SECS),
            allow_private_egress: true,
            slack: slack::SlackConfig::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_binds_need_tls_a_signing_key_and_no_dev_mode() {
        let mut c = Config::for_test(std::path::Path::new("/tmp"));
        assert!(c.check_exposure(false).is_ok(), "loopback needs nothing");

        c.bind = "0.0.0.0:8400".parse().unwrap();
        assert!(c
            .check_exposure(false)
            .unwrap_err()
            .to_string()
            .contains("TLS"));
        assert!(c
            .check_exposure(true)
            .unwrap_err()
            .to_string()
            .contains("KEYDEN_SIGNING_KEY"));
        c.signing_key = Some("/key.pem".into());
        assert!(c.check_exposure(true).is_ok());
        c.tls_cert = Some("/cert.pem".into());
        assert!(c.check_exposure(false).is_ok());
        c.dev_mode = true;
        assert!(c.check_exposure(true).is_err());
    }

    #[test]
    fn an_uninitialized_explicit_home_is_an_error() {
        let missing = std::env::temp_dir().join("keyden-no-such-home");
        assert!(resolve_home(Some(missing.clone()), false).is_err());
        assert_eq!(resolve_home(Some(missing), true).unwrap(), None);
    }
}
