//! Audit export pipeline (issue #18).
//!
//! The JSONL [`AuditLog`] remains the durable, tamper-evident record.
//! This module fans every sealed event out to configured
//! [`AuditSink`]s — stdout (for log shippers), a rotating file, or an
//! HMAC-signed webhook (SIEM). Delivery is at-least-once:
//!
//! - bounded per-sink queues; on overflow the event is written straight
//!   to a dead-letter file rather than dropped
//! - per-sink workers batch (≤64 events or 1s) and retry with
//!   exponential backoff; persistent failure dead-letters the batch
//! - DLQ files are replayed into the pipeline on startup
//!
//! Config: `KEYDEN_AUDIT_EXPORT` is a comma-separated sink list:
//!   `stdout`, `file:/path[:max-bytes]`, `webhook:https://…`
//! `KEYDEN_AUDIT_WEBHOOK_SECRET` signs webhook deliveries
//! (same `t=…,v1=…` HMAC scheme as API.md §4).

use crate::webhooks::{signature_header, validate_url};
use async_trait::async_trait;
use keyden_core::audit::AuditEvent;
use keyden_core::audit_sink::{AuditSink, RotatingFileSink, SinkError, StdoutSink};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::mpsc;

const QUEUE_CAP: usize = 8192;
const BATCH_MAX: usize = 64;
const FLUSH_INTERVAL: Duration = Duration::from_secs(1);
const MAX_ATTEMPTS: u32 = 4;
const BACKOFF: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];
const DEFAULT_FILE_MAX_BYTES: u64 = 100 * 1024 * 1024;

/// Parsed `KEYDEN_AUDIT_EXPORT` value.
pub fn sinks_from_env(egress_policy: crate::egress::EgressPolicy) -> Vec<Box<dyn AuditSink>> {
    let Ok(spec) = std::env::var("KEYDEN_AUDIT_EXPORT") else {
        return Vec::new();
    };
    spec.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|spec| match sink_from_spec(spec, egress_policy) {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::warn!("ignoring audit export spec {spec:?}: {e}");
                None
            }
        })
        .collect()
}

fn sink_from_spec(
    spec: &str,
    egress_policy: crate::egress::EgressPolicy,
) -> Result<Box<dyn AuditSink>, String> {
    if spec == "stdout" {
        return Ok(Box::new(StdoutSink));
    }
    if let Some(rest) = spec.strip_prefix("file:") {
        let (path, max) = match rest.rsplit_once(':') {
            Some((p, n)) if n.chars().all(|c| c.is_ascii_digit()) => {
                (p, n.parse::<u64>().unwrap_or(DEFAULT_FILE_MAX_BYTES))
            }
            _ => (rest, DEFAULT_FILE_MAX_BYTES),
        };
        return Ok(Box::new(RotatingFileSink::new(PathBuf::from(path), max)));
    }
    if let Some(url) = spec.strip_prefix("webhook:") {
        return Ok(Box::new(WebhookSink::from_env(url, egress_policy)?));
    }
    Err("unknown sink spec (want stdout|file:PATH|webhook:URL)".to_string())
}

/// HMAC-signed webhook sink — POSTs `{events:[…]}` batches.
struct WebhookSink {
    name: String,
    url: String,
    secret: String,
    client: reqwest::Client,
}

impl WebhookSink {
    fn from_env(url: &str, egress_policy: crate::egress::EgressPolicy) -> Result<Self, String> {
        let url = validate_url(url, egress_policy)?;
        let secret = std::env::var("KEYDEN_AUDIT_WEBHOOK_SECRET")
            .map_err(|_| "webhook audit sink requires KEYDEN_AUDIT_WEBHOOK_SECRET".to_string())?;
        if secret.is_empty() {
            return Err("KEYDEN_AUDIT_WEBHOOK_SECRET must not be empty".into());
        }
        let client =
            crate::egress::build_upstream_client(egress_policy, Duration::from_secs(10), None)
                .map_err(|e| e.to_string())?;
        Ok(Self {
            name: format!("webhook:{}", url.host_str().unwrap_or("")),
            url: url.to_string(),
            secret,
            client,
        })
    }
}

#[async_trait]
impl AuditSink for WebhookSink {
    fn name(&self) -> &str {
        &self.name
    }

    async fn deliver(&self, events: &[AuditEvent]) -> Result<(), SinkError> {
        let body = json!({
            "type": "audit.batch",
            "sent_at": keyden_core::audit::rfc3339_now(),
            "events": events,
        });
        let payload = serde_json::to_vec(&body).map_err(|e| SinkError::Delivery {
            sink: self.name.clone(),
            message: e.to_string(),
        })?;
        let ts = keyden_core::audit::unix_now();
        let resp = self
            .client
            .post(&self.url)
            .header("content-type", "application/json")
            .header(
                "x-broker-signature",
                signature_header(&self.secret, ts, &payload),
            )
            .body(payload)
            .send()
            .await
            .map_err(|e| SinkError::Delivery {
                sink: self.name.clone(),
                message: e.to_string(),
            })?;
        if !resp.status().is_success() {
            return Err(SinkError::Delivery {
                sink: self.name.clone(),
                message: format!("HTTP {}", resp.status()),
            });
        }
        Ok(())
    }
}

/// Running exporter: ingestion sender + per-sink worker tasks.
pub struct AuditExporter {
    tx: mpsc::Sender<AuditEvent>,
    /// Overflow dead-letter for events that couldn't enter the queue.
    dlq_path: PathBuf,
}

impl AuditExporter {
    /// Start workers for `sinks`. `dlq_dir` holds `audit-dlq-*.jsonl`
    /// files; existing DLQ entries are replayed on boot.
    pub fn start(sinks: Vec<Box<dyn AuditSink>>, dlq_dir: &Path) -> Option<Self> {
        if sinks.is_empty() {
            return None;
        }
        let _ = std::fs::create_dir_all(dlq_dir);
        let (tx, mut rx) = mpsc::channel::<AuditEvent>(QUEUE_CAP * sinks.len());

        // Fan-out dispatcher.
        let mut sink_txs = Vec::with_capacity(sinks.len());
        for sink in sinks {
            let name = sink.name().to_string();
            let (stx, srx) = mpsc::channel::<AuditEvent>(QUEUE_CAP);
            tokio::spawn(worker(sink, srx, dlq_dir.to_path_buf()));
            sink_txs.push((name, stx));
        }
        let dlq_overflow = dlq_dir.join("audit-dlq-overflow.jsonl");
        let dlq_dir_buf = dlq_dir.to_path_buf();
        let dispatcher_txs = sink_txs.clone();
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                for (name, stx) in &dispatcher_txs {
                    if stx.try_send(ev.clone()).is_err() {
                        dead_letter(
                            &dlq_dir_buf.join(dlq_file_name(name)),
                            name,
                            std::slice::from_ref(&ev),
                        );
                    }
                }
            }
        });

        // Replay dead letters from previous runs.
        replay_dlq(dlq_dir, &sink_txs);

        Some(Self {
            tx,
            dlq_path: dlq_overflow,
        })
    }

    /// Non-blocking export of one sealed event. Queue overflow goes
    /// straight to the DLQ — nothing is silently dropped.
    pub fn submit(&self, event: AuditEvent) {
        if self.tx.try_send(event.clone()).is_err() {
            dead_letter(&self.dlq_path, "overflow", std::slice::from_ref(&event));
        }
    }
}

/// Per-sink worker: accumulate a batch, deliver with retries,
/// dead-letter on persistent failure.
async fn worker(sink: Box<dyn AuditSink>, mut rx: mpsc::Receiver<AuditEvent>, dlq_dir: PathBuf) {
    let sink_name = sink.name().to_string();
    let dlq_path = dlq_dir.join(dlq_file_name(&sink_name));
    let mut batch: Vec<AuditEvent> = Vec::with_capacity(BATCH_MAX);
    let mut flush = tokio::time::interval(FLUSH_INTERVAL);
    flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            maybe = rx.recv() => {
                match maybe {
                    Some(ev) => {
                        batch.push(ev);
                        if batch.len() >= BATCH_MAX {
                            deliver_with_retry(&*sink, &sink_name, &dlq_path, &mut batch).await;
                        }
                    }
                    None => {
                        if !batch.is_empty() {
                            deliver_with_retry(&*sink, &sink_name, &dlq_path, &mut batch).await;
                        }
                        return;
                    }
                }
            }
            _ = flush.tick() => {
                if !batch.is_empty() {
                    deliver_with_retry(&*sink, &sink_name, &dlq_path, &mut batch).await;
                }
            }
        }
    }
}

async fn deliver_with_retry(
    sink: &dyn AuditSink,
    sink_name: &str,
    dlq_path: &Path,
    batch: &mut Vec<AuditEvent>,
) {
    for attempt in 0..MAX_ATTEMPTS {
        match sink.deliver(batch).await {
            Ok(()) => {
                batch.clear();
                return;
            }
            Err(e) => {
                tracing::warn!(sink = sink_name, attempt, error = %e, "audit export delivery failed");
                if attempt + 1 < MAX_ATTEMPTS {
                    tokio::time::sleep(BACKOFF[attempt as usize]).await;
                }
            }
        }
    }
    dead_letter(dlq_path, sink_name, batch);
    batch.clear();
}

/// Append `{sink, ts, events}` as one JSONL line to `path`.
fn dead_letter(path: &Path, sink_name: &str, events: &[AuditEvent]) {
    let entry = json!({
        "sink": sink_name,
        "ts": keyden_core::audit::rfc3339_now(),
        "events": events,
    });
    let Ok(line) = serde_json::to_string(&entry) else {
        return;
    };
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        use std::io::Write;
        let _ = writeln!(f, "{line}");
        let _ = f.sync_data();
    } else {
        tracing::error!(path = %path.display(), "audit dead-letter write failed");
    }
}

/// DLQ filename for a sink — sanitized for filesystem safety. The
/// authoritative sink name is stored inside each DLQ entry.
fn dlq_file_name(sink_name: &str) -> PathBuf {
    let clean: String = sink_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    PathBuf::from(format!("audit-dlq-{clean}.jsonl"))
}

/// On boot, re-enqueue events from `audit-dlq-*.jsonl` files. Each
/// entry carries its owning `sink` name; entries route back to that
/// sink's queue (the overflow file is skipped for operators).
fn replay_dlq(dlq_dir: &Path, sink_txs: &[(String, mpsc::Sender<AuditEvent>)]) {
    let Ok(rd) = std::fs::read_dir(dlq_dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let is_dlq = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("audit-dlq-") && n.ends_with(".jsonl"));
        if !is_dlq {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in content.lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            let Some(sink_name) = v.get("sink").and_then(|s| s.as_str()) else {
                continue;
            };
            if sink_name == "overflow" {
                continue;
            }
            let Some((_, stx)) = sink_txs.iter().find(|(n, _)| n == sink_name) else {
                continue;
            };
            let Some(events) = v.get("events").and_then(|e| e.as_array()) else {
                continue;
            };
            let mut replayed = 0usize;
            for ev in events {
                if let Ok(ev) = serde_json::from_value::<AuditEvent>(ev.clone()) {
                    if stx.try_send(ev).is_ok() {
                        replayed += 1;
                    }
                }
            }
            if replayed > 0 {
                tracing::info!(sink = sink_name, replayed, path = %path.display(), "replayed audit dead letters");
            }
        }
    }
}
