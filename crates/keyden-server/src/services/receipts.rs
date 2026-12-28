//! Audit entries and signed receipts for calls to services.
//!
//! A call is written down twice: `secret.proxy.started` before it is sent,
//! and `secret.proxy` when it ends. If the second is missing, nobody knows
//! what the API did. The broker then says so, at the latest when it starts
//! again.

use crate::access::audit_decision;
use crate::error::{audit_unavailable, forbidden, rate_limited, ApiError};
use crate::receipt::{Receipt, Upstream};
use crate::services::call::{Action, Call, Permit};
use crate::services::gateway::{send, SendError, UpstreamExchange};
use crate::state::AppState;
use keyden_core::audit::{AuditEvent, CALL_STARTED, OUTCOME};
use keyden_core::policy;
use serde_json::json;
use std::sync::Arc;

/// What became of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The API answered with this status.
    Answered(u16),
    /// It was not sent, or no connection was made.
    NotSent,
    /// It may have been sent. No answer was seen.
    Unknown,
}

impl Outcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Answered(_) => "answered",
            Self::NotSent => "not_sent",
            Self::Unknown => "unknown",
        }
    }

    pub(crate) fn status(self) -> Option<u16> {
        match self {
            Self::Answered(status) => Some(status),
            Self::NotSent | Self::Unknown => None,
        }
    }
}

/// A call that is in the audit log and about to be sent, or already sent.
///
/// Dropping it before it has ended, which happens when the caller
/// disconnects, records the outcome as unknown.
pub(crate) struct InFlight {
    state: Arc<AppState>,
    permit: Permit,
    grant_kind: Option<&'static str>,
    /// The entry to write when the call ends.
    event: AuditEvent,
    started_hash: String,
    ended: bool,
}

impl InFlight {
    async fn begin(call: Call<'_>, action: &Action, permit: Permit) -> Result<Self, ApiError> {
        let Call { ctx, service, .. } = call;
        let grant_kind = call
            .grant
            .filter(|_| permit.grant_used)
            .map(|g| g.kind.as_str());

        let mut event = AuditEvent::by(ctx, CALL_STARTED);
        event.secret_ref = Some(service.secret_ref.as_full_with_version());
        event.delivery_mode = Some("proxy".into());
        event.upstream = Some(format!(
            "{}://{}:{}",
            service.scheme, service.host, service.port
        ));
        event.decision = Some(permit.label().into());
        event.matched_rule = permit.decision.matched_rule.clone();
        event.policy_file = permit.decision.policy_file.clone();
        event.approval_id = permit.approval.as_ref().map(|a| a.approval_id.clone());
        event
            .set("service", call.service_name)
            .set("method", &action.method)
            .set("path", &action.path)
            .set("request_hash", &action.request_hash);
        if let Some(kind) = grant_kind {
            event.set("grant", "true").set("grant_kind", kind);
        }
        if let Some(ip) = ctx.source_ip {
            event.set("source_ip", ip.to_string());
        }

        // No record, no call.
        let started_hash = crate::audit::record_audit(call.state, event.clone())
            .await
            .and_then(|sealed| sealed.hash)
            .ok_or_else(|| audit_unavailable(&ctx.request_id))?;
        Ok(Self {
            state: Arc::clone(call.state),
            permit,
            grant_kind,
            event: event.ended(&started_hash),
            started_hash,
            ended: false,
        })
    }

    /// Record how the call ended and sign a receipt for it.
    async fn end(
        mut self,
        call: Call<'_>,
        action: &Action,
        outcome: Outcome,
        latency_ms: u64,
        extra: &[(&str, String)],
    ) -> Option<String> {
        let mut event = self.event.clone();
        event.ts = keyden_core::audit::rfc3339_now();
        event
            .set(OUTCOME, outcome.as_str())
            .set("latency_ms", latency_ms.to_string());
        if let Some(status) = outcome.status() {
            event.set("status", status.to_string());
        }
        for (name, value) in extra {
            event.set(name, value);
        }
        let sealed = crate::audit::record_audit(call.state, event).await;
        self.ended = true;

        let receipt = Receipt {
            decision: &self.permit.decision,
            label: self.permit.label(),
            approvals: self
                .permit
                .approval
                .iter()
                .map(|a| a.receipt_entry.clone())
                .collect(),
            grant_kind: self.grant_kind,
            started_hash: Some(&self.started_hash),
            event_hash: sealed.as_ref().and_then(|e| e.hash.as_deref()),
            upstream: Upstream {
                outcome: outcome.as_str(),
                status: outcome.status(),
                latency_ms,
            },
        };
        crate::receipt::issue(call, action, receipt).await
    }

    /// Record that the API answered.
    pub(crate) async fn answered(
        self,
        call: Call<'_>,
        action: &Action,
        exchange: &UpstreamExchange,
        extra: &[(&str, String)],
    ) -> Option<String> {
        let outcome = Outcome::Answered(exchange.status.as_u16());
        self.end(call, action, outcome, exchange.elapsed_ms, extra)
            .await
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if self.ended {
            return;
        }
        // Without a runtime the broker is stopping, and the next start
        // records it.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let state = Arc::clone(&self.state);
        let event = self
            .event
            .clone()
            .unknown("the caller disconnected before the API answered");
        runtime.spawn(async move {
            crate::audit::record_audit(&state, event).await;
        });
    }
}

/// Record a call, send it, and hand back the answer with the record, which
/// the caller has to finish. A call that fails is finished here.
pub(crate) async fn perform(
    call: Call<'_>,
    action: &Action,
    permit: Permit,
) -> Result<(UpstreamExchange, InFlight), ApiError> {
    let record = InFlight::begin(call, action, permit).await?;
    let started = std::time::Instant::now();
    match send(call, &record).await {
        Ok(exchange) => Ok((exchange, record)),
        Err(SendError { error, outcome }) => {
            let latency_ms = started.elapsed().as_millis() as u64;
            let receipt = record.end(call, action, outcome, latency_ms, &[]).await;
            Err(error
                .with_detail("outcome", json!(outcome.as_str()))
                .with_detail("receipt", json!(receipt)))
        }
    }
}

/// Finish the calls that an earlier run of the broker left open. Runs before
/// the broker takes requests.
pub(crate) async fn close_interrupted(state: &AppState) -> anyhow::Result<()> {
    let open = keyden_core::audit_log::open_calls(&state.config.audit_log)?;
    if open.is_empty() {
        return Ok(());
    }
    tracing::warn!(
        count = open.len(),
        "calls were still open when the broker stopped; their outcome is unknown \
         (keyden audit query --outcome unknown)"
    );
    for started in open {
        let hash = started.hash.clone().unwrap_or_default();
        let event = started
            .ended(&hash)
            .unknown("the broker stopped before the API answered");
        if crate::audit::record_audit(state, event).await.is_none() {
            anyhow::bail!("the audit log cannot be written");
        }
    }
    Ok(())
}

/// Write down a call that was refused, or that is still waiting for a
/// person, and what it was.
pub(crate) async fn record_refusal(
    call: Call<'_>,
    action: &Action,
    decision: &policy::Decision,
) -> Option<AuditEvent> {
    let what = [
        ("service", call.service_name),
        ("method", &action.method),
        ("path", &action.path),
        ("request_hash", &action.request_hash),
        ("reason", &decision.reason),
    ];
    let secret_ref = &call.service.secret_ref;
    audit_decision(
        call.state,
        call.ctx,
        "secret.proxy.denied",
        secret_ref,
        decision,
        &what,
    )
    .await
}

/// Record a refused call. The receipt is evidence that it was blocked and
/// never sent.
pub(crate) async fn refuse(
    call: Call<'_>,
    action: &Action,
    decision: &policy::Decision,
    label: &str,
) -> ApiError {
    let sealed = record_refusal(call, action, decision).await;
    let receipt = refusal(call, action, decision, label, sealed.as_ref()).await;
    forbidden(&call.ctx.request_id, decision.reason.clone())
        .with_details(json!({ "receipt": receipt }))
}

pub(crate) async fn quota_exceeded(
    call: Call<'_>,
    action: &Action,
    decision: &policy::Decision,
    quota: &policy::ActionQuota,
    retry_after: u64,
) -> ApiError {
    let ctx = call.ctx;
    let mut event = AuditEvent::by(ctx, "rate_limit.exceeded");
    event.secret_ref = Some(call.service.secret_ref.as_full_with_version());
    event.decision = Some("quota_exceeded".into());
    event.matched_rule = decision.matched_rule.clone();
    event.policy_file = decision.policy_file.clone();
    event
        .set("service", call.service_name)
        .set("method", &action.method)
        .set("path", &action.path)
        .set("action_quota", &quota.pattern);
    let sealed = crate::audit::record_audit(call.state, event).await;
    let receipt = refusal(call, action, decision, "quota_exceeded", sealed.as_ref()).await;
    rate_limited(
        &ctx.request_id,
        format!(
            "action quota exceeded: '{}' allows {} per {}s",
            quota.pattern, quota.max, quota.window_secs
        ),
    )
    .retry_after(retry_after)
    .with_details(json!({ "receipt": receipt }))
}

async fn refusal(
    call: Call<'_>,
    action: &Action,
    decision: &policy::Decision,
    label: &str,
    sealed: Option<&AuditEvent>,
) -> Option<String> {
    let receipt = Receipt {
        decision,
        label,
        approvals: Vec::new(),
        grant_kind: None,
        started_hash: None,
        event_hash: sealed.and_then(|e| e.hash.as_deref()),
        upstream: Upstream {
            outcome: Outcome::NotSent.as_str(),
            status: None,
            latency_ms: 0,
        },
    };
    crate::receipt::issue(call, action, receipt).await
}
