//! keyden-server — the broker daemon.
//!
//! mTLS workload identity (ADR-0008) + bearer JWT fallback, audit
//! log, graceful shutdown, request IDs, rate limits, idempotency.
//! Data plane: `/v1/inject`, `/v1/list`, approvals
//! (`/v1/approvals`, `/admin/v1/approvals`).

mod access;
mod admin;
mod app_catalog;
mod approvals_api;
mod audit;
mod audit_export;
mod authn;
mod authz;
mod clock;
mod config;
mod data_plane;
mod egress;
mod error;
mod explain;
mod health;
mod kill_switch;
mod limits;
mod local_auth;
mod mcp_gateway;
mod metrics;
mod notify;
mod oauth;
mod policy_files;
mod receipt;
mod registry;
mod request_context;
mod rotator;
mod router;
mod services;
mod sessions_api;
mod slack;
mod state;
mod stats;
mod tls;
mod tokens_api;
mod ui;
mod webhooks;

#[cfg(test)]
mod tests;

use crate::config::Config;
use crate::registry::build_registry;
use crate::router::build_router;
use crate::state::AppState;
use crate::tls::{load_tls, MtlsConnectInfo, MtlsListener};
use keyden_core::policy;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if let Some(arg) = std::env::args().nth(1) {
        return match arg.as_str() {
            "--version" | "-V" => {
                println!("keyden-server {}", env!("CARGO_PKG_VERSION"));
                Ok(())
            }
            "--help" | "-h" => {
                println!(
                    "keyden-server {}\n\nThe Keyden broker. `keyden start` runs it for you.\n\
                     On a server, set its KEYDEN_* environment variables:\n\
                     https://docs.keyden.io/docs/configuration",
                    env!("CARGO_PKG_VERSION")
                );
                Ok(())
            }
            other => {
                anyhow::bail!("unknown argument '{other}'; settings are environment variables")
            }
        };
    }
    let env_filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    // KEYDEN_LOG_FORMAT=json emits one JSON object per line for
    // Loki/ELK ingestion; default is the human-readable fmt layer.
    if std::env::var("KEYDEN_LOG_FORMAT").is_ok_and(|v| v == "json") {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(env_filter)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(env_filter).init();
    }

    let config = Config::from_env()?;

    let policies = policy::load_policies(&config.policy_dir).map_err(|e| {
        anyhow::anyhow!(
            "cannot load policies from {}: {e}",
            config.policy_dir.display()
        )
    })?;
    let lint_errors = policy::lint(&policies);
    if !lint_errors.is_empty() {
        for e in &lint_errors {
            tracing::error!("policy lint: {}", e);
        }
        anyhow::bail!(
            "refusing to start: {} policy lint error(s)",
            lint_errors.len()
        );
    }
    if policies.is_empty() {
        anyhow::bail!(
            "refusing to start: no policy files in {} — default-deny would block everything",
            config.policy_dir.display()
        );
    }
    tracing::info!(
        "loaded {} policy file(s) from {}",
        policies.len(),
        config.policy_dir.display()
    );

    let audit_exporter = audit_export::AuditExporter::start(
        audit_export::sinks_from_env(config.egress_policy()),
        config
            .audit_log
            .parent()
            .unwrap_or_else(|| std::path::Path::new(".")),
    );
    if audit_exporter.is_some() {
        tracing::info!("audit export enabled (KEYDEN_AUDIT_EXPORT)");
    }

    let connectors = build_registry(config.home.is_some()).await?;
    let services = services::ServiceRegistry::load(
        config.services_file.as_deref(),
        config.egress_policy(),
        config.proxy_timeout,
    )
    .map_err(|e| anyhow::anyhow!("cannot load services registry: {e}"))?;
    if !services.is_empty() {
        tracing::info!(
            count = services.names().len(),
            services = ?services.names(),
            "service aliases loaded (/p/{{service}}/*)"
        );
    }
    let admin_rbac = match &config.admin_rbac_file {
        Some(path) => {
            let loaded = keyden_core::rbac::AdminRbacPolicy::load_file(path).map_err(|e| {
                anyhow::anyhow!("cannot load admin RBAC from {}: {e}", path.display())
            })?;
            tracing::info!(
                bindings = loaded.len(),
                path = %path.display(),
                "admin RBAC loaded (/admin/v1/*)"
            );
            loaded
        }
        None => {
            if config.admin_token.is_some() {
                tracing::warn!(
                    "admin plane using static KEYDEN_ADMIN_TOKEN without KEYDEN_ADMIN_RBAC_FILE \
                     — configure per-operator OIDC/mTLS RBAC for production"
                );
            }
            keyden_core::rbac::AdminRbacPolicy::empty()
        }
    };
    let rotation_jobs = rotator::jobs_from_env()?;
    if !rotation_jobs.is_empty() {
        tracing::info!(count = rotation_jobs.len(), "rotation jobs configured");
    }
    let rotation_locks = Arc::new(rotator::RotationLocks::default());
    let mut state = AppState::new(config.clone(), policies, connectors, services, admin_rbac)?;
    state.audit_exporter = audit_exporter;
    let state = Arc::new(state);
    rotator::spawn(state.clone(), rotation_jobs, rotation_locks);

    let listener = TcpListener::bind(config.bind).await?;
    // After taking the port, so that no other broker is still at work on
    // these calls.
    services::close_interrupted(&state).await?;

    let app = build_router(state);
    tracing::info!("keyden-server listening on {}", config.bind);

    let serve = async {
        if config.tls_enabled() {
            let mtls = MtlsListener::bind(listener, load_tls(&config)?).await;
            tracing::info!("TLS enabled: client certificates are accepted as identity");
            axum::serve(
                mtls,
                app.into_make_service_with_connect_info::<MtlsConnectInfo>(),
            )
            .with_graceful_shutdown(shutdown_signal())
            .await?;
        } else {
            if !config.bind.ip().is_loopback() {
                tracing::warn!(
                    "KEYDEN_ALLOW_PLAINTEXT is set: traffic to this port is not encrypted"
                );
            }
            if config.dev_mode {
                tracing::warn!("KEYDEN_DEV_MODE is on: callers without a credential are accepted");
            }
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal())
            .await?;
        }
        anyhow::Ok(())
    };
    // A request waiting for approval, or an idle browser connection, can
    // stay open for minutes. Pending approvals are on disk, so nothing is
    // lost by closing them.
    let drained = async {
        shutdown_signal().await;
        tokio::time::sleep(SHUTDOWN_GRACE).await;
    };
    tokio::select! {
        result = serve => result?,
        () = drained => tracing::info!("closing requests that are still open"),
    }
    tracing::info!("shutdown complete");
    Ok(())
}

/// How long in-flight requests get after a stop signal.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.ok();
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
