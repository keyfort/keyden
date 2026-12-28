//! Shared application state.

use crate::config::Config;
use crate::limits::{IdempotencyStore, QuotaStore, RateLimiter};
use crate::metrics::Metrics;
use crate::{audit_export, egress, kill_switch, mcp_gateway, oauth, services};
use keyden_connectors::ConnectorRegistry;
use keyden_core::{approvals::ApprovalStore, audit_log::AuditLog, policy, token::TokenIssuer};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::SystemTime;
use tokio::sync::Mutex;

pub(crate) struct AppState {
    pub(crate) config: Config,
    /// Hot-reloadable via `POST /admin/v1/policies/reload`.
    pub(crate) policies: std::sync::RwLock<Vec<policy::PolicyFile>>,
    pub(crate) audit: Mutex<AuditLog>,
    /// Near-real-time export to stdout/file/webhook sinks (issue #18).
    /// `None` when `KEYDEN_AUDIT_EXPORT` is unset.
    pub(crate) audit_exporter: Option<audit_export::AuditExporter>,
    pub(crate) tokens: TokenIssuer,
    pub(crate) connectors: ConnectorRegistry,
    /// Limits that protect the broker itself. In memory.
    pub(crate) rate: Mutex<RateLimiter>,
    /// Limits on what agents may do. On disk.
    pub(crate) quotas: Mutex<QuotaStore>,
    pub(crate) idempotency: Mutex<IdempotencyStore>,
    pub(crate) approvals: Mutex<ApprovalStore>,
    /// Shared client for services without their own (and the GitHub JWKS
    /// fetch). Redirects are disabled — following one could leak the
    /// injected credential.
    pub(crate) proxy_client: reqwest::Client,
    /// Cached GitHub OIDC JWKS: (fetched_at, document).
    pub(crate) github_jwks: Mutex<Option<(SystemTime, serde_json::Value)>>,
    /// Cached JWKS per generic OIDC issuer, keyed by jwks_url.
    pub(crate) oidc_jwks: Mutex<HashMap<String, (SystemTime, serde_json::Value)>>,
    /// Registered webhook endpoints (API.md §4).
    pub(crate) webhooks: Mutex<keyden_core::webhooks::WebhookStore>,
    /// Disabled principal ids — the kill switch (API.md §3).
    pub(crate) breakglass: std::sync::Mutex<crate::admin::breakglass::BreakglassStore>,
    pub(crate) disabled: Mutex<kill_switch::DisabledStore>,
    /// Revoked secret refs + grant-token jtis (API.md §2.6).
    /// std Mutex — read synchronously inside `resolve_principal`.
    pub(crate) revocations: std::sync::Mutex<kill_switch::Revocations>,
    /// Service alias registry for `/p/{service}/*`.
    pub(crate) services: std::sync::RwLock<services::ServiceRegistry>,
    /// Hot-reloadable per-operator RBAC policy for `/admin/v1/*`.
    pub(crate) admin_rbac: std::sync::RwLock<keyden_core::rbac::AdminRbacPolicy>,
    /// Broadcast wakeup for `/p/{service}/*` live-approval waiters
    /// whenever an approval is decided, a principal is disabled, or a
    /// target is revoked.
    pub(crate) approval_notify: tokio::sync::Notify,
    /// Bounds concurrent paused live-approval HTTP requests so a
    /// runaway agent cannot exhaust sockets/tasks.
    pub(crate) approval_wait_sem: Arc<tokio::sync::Semaphore>,
    /// Accepted MCP tool definitions, and who owns each MCP session.
    pub(crate) mcp: mcp_gateway::McpRuntimeState,
    /// OAuth credential broker for `/p/{service}` oauth credentials
    /// (RFC-0005): token refresh, signed connect state, connection status.
    pub(crate) oauth: std::sync::Arc<oauth::OAuthBroker>,
    /// Short-lived agent sessions (RFC-0003). std Mutex — read inside
    /// `resolve_principal`.
    pub(crate) sessions: std::sync::Mutex<keyden_core::session::SessionStore>,
    pub(crate) metrics: Metrics,
    /// Local operator, agent, and console credentials.
    pub(crate) local_auth: crate::local_auth::LocalAuth,
}

/// Maximum concurrent live-paused `/p/{service}/*` approval waits.
pub(crate) const MAX_CONCURRENT_APPROVAL_WAITS: usize = 64;

impl AppState {
    /// Open the state files named by `config` and assemble the broker.
    pub(crate) fn new(
        config: Config,
        policies: Vec<policy::PolicyFile>,
        connectors: ConnectorRegistry,
        services: services::ServiceRegistry,
        admin_rbac: keyden_core::rbac::AdminRbacPolicy,
    ) -> anyhow::Result<Self> {
        fn open<T, E: std::fmt::Display>(
            path: &std::path::Path,
            result: Result<T, E>,
        ) -> anyhow::Result<T> {
            result.map_err(|e| anyhow::anyhow!("cannot open {}: {e}", path.display()))
        }
        let tokens = TokenIssuer::from_key_file(config.signing_key.as_deref())
            .map_err(|e| anyhow::anyhow!("token issuer: {e}"))?;
        if tokens.is_ephemeral() {
            tracing::warn!(
                "no signing key: receipts and tokens stop verifying after a restart \
                 (set KEYDEN_SIGNING_KEY or run `keyden init`)"
            );
        }
        let proxy_client =
            egress::build_upstream_client(config.egress_policy(), config.proxy_timeout, None)?;
        Ok(Self {
            policies: std::sync::RwLock::new(policies),
            audit: Mutex::new(open(&config.audit_log, AuditLog::open(&config.audit_log))?),
            audit_exporter: None,
            tokens,
            connectors,
            rate: Mutex::new(RateLimiter::default()),
            quotas: Mutex::new(open(
                &config.quotas_file,
                QuotaStore::load(&config.quotas_file),
            )?),
            idempotency: Mutex::new(IdempotencyStore::default()),
            approvals: Mutex::new(open(
                &config.approvals_file,
                ApprovalStore::load(&config.approvals_file),
            )?),
            oauth: Arc::new(oauth::OAuthBroker::new(proxy_client.clone())),
            proxy_client,
            github_jwks: Mutex::new(None),
            oidc_jwks: Mutex::new(HashMap::new()),
            webhooks: Mutex::new(open(
                &config.webhooks_file,
                keyden_core::webhooks::WebhookStore::load(&config.webhooks_file),
            )?),
            breakglass: Default::default(),
            disabled: Mutex::new(open(
                &config.disabled_file,
                kill_switch::DisabledStore::load(&config.disabled_file),
            )?),
            revocations: std::sync::Mutex::new(open(
                &config.revocations_file,
                kill_switch::Revocations::load(&config.revocations_file),
            )?),
            services: std::sync::RwLock::new(services),
            admin_rbac: std::sync::RwLock::new(admin_rbac),
            approval_notify: tokio::sync::Notify::new(),
            approval_wait_sem: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_APPROVAL_WAITS)),
            mcp: open(
                &config.mcp_pins_file,
                mcp_gateway::McpRuntimeState::load(&config.mcp_pins_file),
            )?,
            sessions: std::sync::Mutex::new(keyden_core::session::SessionStore::new()),
            metrics: Metrics::default(),
            local_auth: crate::local_auth::LocalAuth::new(config.credentials.as_ref()),
            config,
        })
    }
}
