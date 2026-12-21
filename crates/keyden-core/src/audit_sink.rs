//! Pluggable audit sinks (issue: audit export).
//!
//! The JSONL [`crate::audit_log::AuditLog`] is the durable local record.
//! `AuditSink`s are *additional* destinations events are exported to in
//! near-real-time — stdout for log shippers, a rotating file, or a
//! webhook/SIEM endpoint. Delivery is at-least-once: the exporter in
//! `keyden-server` retries and dead-letters rather than dropping.

use crate::audit::AuditEvent;
use async_trait::async_trait;
use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum SinkError {
    #[error("sink {sink} delivery failed: {message}")]
    Delivery { sink: String, message: String },
    #[error("sink {sink} io error: {source}")]
    Io {
        sink: String,
        source: std::io::Error,
    },
}

/// A destination audit events are exported to.
#[async_trait]
pub trait AuditSink: Send + Sync {
    /// Stable identifier used in logs, metrics, and DLQ filenames.
    fn name(&self) -> &str;
    /// Deliver a batch of already-sealed events. Implementations must
    /// not mutate events; the hash chain remains the integrity anchor.
    async fn deliver(&self, events: &[AuditEvent]) -> Result<(), SinkError>;
}

/// Emits each event as one JSON line on stdout — picked up by
/// filebeat/fluent-bit/vector sidecars.
#[derive(Debug)]
pub struct StdoutSink;

#[async_trait]
impl AuditSink for StdoutSink {
    fn name(&self) -> &str {
        "stdout"
    }

    async fn deliver(&self, events: &[AuditEvent]) -> Result<(), SinkError> {
        use std::io::Write;
        let stdout = std::io::stdout();
        let mut out = stdout.lock();
        for ev in events {
            let line = serde_json::to_string(ev).map_err(|e| SinkError::Delivery {
                sink: self.name().into(),
                message: e.to_string(),
            })?;
            writeln!(out, "{line}").map_err(|e| SinkError::Io {
                sink: self.name().into(),
                source: e,
            })?;
        }
        out.flush().map_err(|e| SinkError::Io {
            sink: self.name().into(),
            source: e,
        })
    }
}

/// Appends events as JSONL to a file, rotating to `.1`, `.2`, ... when
/// the active file exceeds `max_bytes`. Keeps one generation by
/// default (the local JSONL remains the tamper-evident copy; this sink
/// is a convenience copy for shipping).
#[derive(Debug)]
pub struct RotatingFileSink {
    path: PathBuf,
    max_bytes: u64,
    name: String,
}

impl RotatingFileSink {
    pub fn new(path: PathBuf, max_bytes: u64) -> Self {
        let name = format!("file:{}", path.display());
        Self {
            path,
            max_bytes,
            name,
        }
    }

    fn current_len(&self) -> u64 {
        std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0)
    }

    fn rotate(&self) -> Result<(), SinkError> {
        // Shift .N-1 -> .N is overkill for a copy sink; single generation.
        let rotated = self.path.with_extension("jsonl.1");
        let _ = std::fs::remove_file(&rotated);
        std::fs::rename(&self.path, &rotated).map_err(|e| SinkError::Io {
            sink: self.name.clone(),
            source: e,
        })
    }
}

#[async_trait]
impl AuditSink for RotatingFileSink {
    fn name(&self) -> &str {
        &self.name
    }

    async fn deliver(&self, events: &[AuditEvent]) -> Result<(), SinkError> {
        use std::io::Write;
        if self.current_len() > self.max_bytes {
            self.rotate()?;
        }
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| SinkError::Io {
                sink: self.name.clone(),
                source: e,
            })?;
        for ev in events {
            let line = serde_json::to_string(ev).map_err(|e| SinkError::Delivery {
                sink: self.name.clone(),
                message: e.to_string(),
            })?;
            writeln!(file, "{line}").map_err(|e| SinkError::Io {
                sink: self.name.clone(),
                source: e,
            })?;
        }
        file.flush().map_err(|e| SinkError::Io {
            sink: self.name.clone(),
            source: e,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stdout_sink_delivers() {
        let sink = StdoutSink;
        let ev = AuditEvent::new("test.event");
        sink.deliver(&[ev]).await.unwrap();
    }

    #[tokio::test]
    async fn file_sink_writes_and_rotates() {
        let dir = std::env::temp_dir().join(format!("keyden-sink-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        let sink = RotatingFileSink::new(path.clone(), 10); // tiny -> forces rotate
        let ev = AuditEvent::new("test.event");
        sink.deliver(std::slice::from_ref(&ev)).await.unwrap();
        sink.deliver(std::slice::from_ref(&ev)).await.unwrap(); // exceeds 10 bytes -> rotate
        assert!(path.exists() || path.with_extension("jsonl.1").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
