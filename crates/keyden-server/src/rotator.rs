//! Scheduled secret rotation (issue #4).
//!
//! Operator-declared jobs rotate backend secrets on an interval —
//! e.g. AWS Secrets Manager `rotate_secret` for RDS-managed creds.
//! Jobs come from `KEYDEN_ROTATION_JOBS`:
//!
//! ```json
//! [{"secret_ref":"aws-sm/prod/db/app","interval_secs":86400}]
//! ```
//!
//! Mutual exclusion is per-secret in-process: a `HashSet` of in-flight
//! refs means a scheduled run never overlaps itself or a concurrent
//! manual rotate for the same secret. Multi-replica deployments must
//! run the rotator on exactly one replica (leader election is out of
//! scope for v1 — same single-writer assumption as the audit log).
//!
//! Every attempt — success or failure — is audited as `secret.rotate`.

use crate::audit::record_audit;
use crate::state::AppState;
use keyden_core::audit::AuditEvent;
use keyden_types::{Principal, PrincipalType, RequestContext, SecretRef};
use serde::Deserialize;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// How often the scheduler scans jobs. Job granularity is seconds;
/// the tick just bounds how late a job can start.
const TICK: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Deserialize)]
pub struct RotationJob {
    /// Full secret ref, e.g. `aws-sm/prod/db/app`.
    pub secret_ref: String,
    /// Seconds between rotations.
    pub interval_secs: u64,
}

/// In-flight rotation locks, keyed by secret ref.
#[derive(Debug, Default)]
pub struct RotationLocks {
    inner: Arc<Mutex<HashSet<String>>>,
}

impl RotationLocks {
    /// Try to claim `secret_ref` for rotation. Returns `None` if
    /// another rotation of the same secret is already running.
    pub async fn try_acquire(self: &Arc<Self>, secret_ref: &str) -> Option<RotationGuard> {
        let mut set = self.inner.lock().await;
        if set.insert(secret_ref.to_string()) {
            Some(RotationGuard {
                inner: self.inner.clone(),
                secret_ref: secret_ref.to_string(),
            })
        } else {
            None
        }
    }
}

/// Releases the lock on drop (via a spawned task — Drop can't await).
pub struct RotationGuard {
    inner: Arc<Mutex<HashSet<String>>>,
    secret_ref: String,
}

impl Drop for RotationGuard {
    fn drop(&mut self) {
        let inner = self.inner.clone();
        let key = std::mem::take(&mut self.secret_ref);
        tokio::spawn(async move {
            inner.lock().await.remove(&key);
        });
    }
}

/// Parse `KEYDEN_ROTATION_JOBS`. Empty/unset = rotation disabled.
pub fn jobs_from_env() -> anyhow::Result<Vec<RotationJob>> {
    let Ok(raw) = std::env::var("KEYDEN_ROTATION_JOBS") else {
        return Ok(Vec::new());
    };
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let jobs: Vec<RotationJob> = serde_json::from_str(&raw)
        .map_err(|e| anyhow::anyhow!("KEYDEN_ROTATION_JOBS is not valid JSON: {e}"))?;
    for j in &jobs {
        anyhow::ensure!(j.interval_secs >= 60, "rotation interval must be >= 60s");
        anyhow::ensure!(
            SecretRef::parse(&j.secret_ref).is_ok(),
            "invalid secret_ref '{}'",
            j.secret_ref
        );
    }
    Ok(jobs)
}

/// Spawn the background rotator. Returns immediately; runs until the
/// process exits.
pub fn spawn(state: Arc<AppState>, jobs: Vec<RotationJob>, locks: Arc<RotationLocks>) {
    if jobs.is_empty() {
        return;
    }
    tokio::spawn(async move {
        tracing::info!(count = jobs.len(), "secret rotation scheduler started");
        // Jobs become due one interval after boot, then every interval.
        let boot = Instant::now();
        let mut last_run: Vec<Option<Instant>> = vec![Some(boot); jobs.len()];
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let now = Instant::now();
            for (i, job) in jobs.iter().enumerate() {
                let due = last_run[i]
                    .map(|t| now.duration_since(t) >= Duration::from_secs(job.interval_secs))
                    .unwrap_or(false);
                if !due {
                    continue;
                }
                last_run[i] = Some(now);
                rotate_one(&state, &locks, job).await;
            }
        }
    });
}

async fn rotate_one(state: &Arc<AppState>, locks: &Arc<RotationLocks>, job: &RotationJob) {
    let Ok(secret_ref) = SecretRef::parse(&job.secret_ref) else {
        return; // validated at startup
    };
    let Some(_guard) = locks.try_acquire(&job.secret_ref).await else {
        tracing::debug!(secret = %job.secret_ref, "rotation already in flight — skipping");
        return;
    };

    let mut ctx = RequestContext::for_test(Principal {
        id: "keyden-rotator".into(),
        principal_type: PrincipalType::Agent,
        attributes: Default::default(),
    });
    ctx.request_id = uuid::Uuid::now_v7().to_string();

    let result = match state.connectors.get(&secret_ref.backend) {
        Some(connector) => connector.rotate(&ctx, &secret_ref).await,
        None => Err(keyden_connectors::ConnectorError::NotFound(format!(
            "no connector for backend '{}'",
            secret_ref.backend
        ))),
    };

    let mut event = AuditEvent::new("secret.rotate");
    event.request_id = Some(ctx.request_id);
    event.principal_id = Some(ctx.principal.id);
    event.secret_ref = Some(job.secret_ref.clone());
    match &result {
        Ok(()) => {
            event.decision = Some("allow".into());
            tracing::info!(secret = %job.secret_ref, "scheduled rotation succeeded");
        }
        Err(e) => {
            event.decision = Some("error".into());
            event.extra.insert("error".into(), e.to_string());
            tracing::warn!(secret = %job.secret_ref, error = %e, "scheduled rotation failed");
        }
    }
    record_audit(state, event).await;
}
