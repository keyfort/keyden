//! Audit log writes.

use crate::state::AppState;
use keyden_core::audit::AuditEvent;

/// Append a sealed audit event to the JSONL chain and fan it out to
/// configured export sinks (issue #18). Returns the sealed event
/// (carrying its chain hash for `X-Keyden-Receipt` linkage). JSONL
/// failure is logged loudly; the exporter path is best-effort on top
/// of the durable record.
pub(crate) async fn record_audit(state: &AppState, event: AuditEvent) -> Option<AuditEvent> {
    let sealed = {
        let mut log = state.audit.lock().await;
        match log.append(event) {
            Ok(ev) => Some(ev),
            Err(e) => {
                tracing::error!("audit log append failed: {e}");
                None
            }
        }
    };
    if let (Some(ev), Some(exp)) = (&sealed, &state.audit_exporter) {
        exp.submit(ev.clone());
    }
    sealed
}
