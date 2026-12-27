//! Prometheus counters and histograms.

use axum::http::StatusCode;
use std::collections::BTreeMap;

/// Fixed proxy-latency histogram buckets (seconds).
pub(crate) const PROXY_BUCKETS: &[f64] = &[0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0];

/// In-process metrics. Counters are keyed by `name{labels}` strings;
/// the proxy latency histogram uses fixed buckets. Process-local —
/// resets on restart (documented; durable metrics come from the
/// audit log).
#[derive(Debug, Default)]
pub(crate) struct Metrics {
    pub(crate) counters: std::sync::Mutex<BTreeMap<String, u64>>,
    pub(crate) proxy_buckets: [std::sync::atomic::AtomicU64; PROXY_BUCKETS.len()],
    pub(crate) proxy_sum_ms: std::sync::atomic::AtomicU64,
    pub(crate) proxy_count: std::sync::atomic::AtomicU64,
    pub(crate) approval_latency_sum_ms: std::sync::atomic::AtomicU64,
    pub(crate) approval_latency_count: std::sync::atomic::AtomicU64,
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct MetricsSnapshot {
    pub approvals_requested_total: u64,
    pub approvals_decided_approved_total: u64,
    pub approvals_decided_denied_total: u64,
    pub approvals_expired_total: u64,
    pub approval_latency_sum_ms: u64,
    pub approval_latency_count: u64,
    pub secret_allow_total: u64,
    pub secret_deny_total: u64,
    pub secret_approval_total: u64,
    pub proxy_sum_ms: u64,
    pub proxy_count: u64,
    pub mcp_requests_total: u64,
    pub mcp_tools_filtered_total: u64,
    pub mcp_schema_drift_total: u64,
}

impl Metrics {
    pub(crate) fn inc(&self, name: &str, labels: &[(&str, &str)]) {
        self.add_labeled(name, labels, 1);
    }

    pub(crate) fn add(&self, name: &str, delta: u64) {
        self.add_labeled(name, &[], delta);
    }

    pub(crate) fn add_labeled(&self, name: &str, labels: &[(&str, &str)], delta: u64) {
        if delta == 0 {
            return;
        }
        let mut pairs: Vec<(&str, &str)> = labels.to_vec();
        pairs.sort();
        let label_str = pairs
            .iter()
            .map(|(k, v)| format!("{k}=\"{v}\""))
            .collect::<Vec<_>>()
            .join(",");
        let key = if label_str.is_empty() {
            name.to_string()
        } else {
            format!("{name}{{{label_str}}}")
        };
        *self.counters.lock().unwrap().entry(key).or_insert(0) += delta;
    }

    pub(crate) fn observe_proxy(&self, elapsed_ms: u64) {
        use std::sync::atomic::Ordering;
        let secs = elapsed_ms as f64 / 1000.0;
        for (i, b) in PROXY_BUCKETS.iter().enumerate() {
            if secs <= *b {
                self.proxy_buckets[i].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.proxy_sum_ms.fetch_add(elapsed_ms, Ordering::Relaxed);
        self.proxy_count.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn observe_approval_decision(&self, decision: &str, latency_ms: u64) {
        use std::sync::atomic::Ordering;
        self.inc("keyden_approvals_decided_total", &[("decision", decision)]);
        self.approval_latency_sum_ms
            .fetch_add(latency_ms, Ordering::Relaxed);
        self.approval_latency_count.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn mcp_request(&self, method: &str, decision: &str) {
        self.inc(
            "keyden_mcp_requests_total",
            &[("method", method), ("decision", decision)],
        );
    }

    pub(crate) fn snapshot(&self) -> MetricsSnapshot {
        use std::sync::atomic::Ordering;
        let counters = self.counters.lock().unwrap();
        let mut snap = MetricsSnapshot {
            approval_latency_sum_ms: self.approval_latency_sum_ms.load(Ordering::Relaxed),
            approval_latency_count: self.approval_latency_count.load(Ordering::Relaxed),
            proxy_sum_ms: self.proxy_sum_ms.load(Ordering::Relaxed),
            proxy_count: self.proxy_count.load(Ordering::Relaxed),
            ..Default::default()
        };
        for (k, &v) in counters.iter() {
            if k == "keyden_approvals_requested_total" {
                snap.approvals_requested_total += v;
            } else if k == "keyden_approvals_decided_total{decision=\"approved\"}" {
                snap.approvals_decided_approved_total += v;
            } else if k == "keyden_approvals_decided_total{decision=\"denied\"}" {
                snap.approvals_decided_denied_total += v;
            } else if k == "keyden_approvals_expired_total" {
                snap.approvals_expired_total += v;
            } else if k.starts_with("keyden_secret_requests_total{") {
                if k.contains("decision=\"allow\"") {
                    snap.secret_allow_total += v;
                } else if k.contains("decision=\"deny\"") {
                    snap.secret_deny_total += v;
                } else if k.contains("decision=\"require_approval\"") {
                    snap.secret_approval_total += v;
                }
            } else if k.starts_with("keyden_mcp_requests_total") {
                snap.mcp_requests_total += v;
            } else if k == "keyden_mcp_tools_filtered_total" {
                snap.mcp_tools_filtered_total += v;
            } else if k == "keyden_mcp_schema_drift_total" {
                snap.mcp_schema_drift_total += v;
            }
        }
        snap
    }

    pub(crate) fn http_request(&self, path: &str, status: StatusCode) {
        let class = format!("{}xx", status.as_u16() / 100);
        self.inc(
            "keyden_http_requests_total",
            &[("path", path), ("status", class.as_str())],
        );
    }

    pub(crate) fn secret_request(&self, op: &str, decision: &str) {
        self.inc(
            "keyden_secret_requests_total",
            &[("op", op), ("decision", decision)],
        );
    }

    pub(crate) fn render(&self, approvals_pending: u64) -> String {
        use std::sync::atomic::Ordering;
        let mut out = String::with_capacity(4096);
        let counters = self.counters.lock().unwrap();
        // Group counter lines by metric name for valid exposition.
        let mut names: BTreeMap<&str, Vec<(&String, u64)>> = BTreeMap::new();
        for (key, v) in counters.iter() {
            let name = key.split('{').next().unwrap_or(key);
            names.entry(name).or_default().push((key, *v));
        }
        let help = |name: &str| match name {
            "keyden_http_requests_total" => "HTTP requests handled, by path and status class",
            "keyden_secret_requests_total" => "Secret access decisions on inject/proxy/list",
            "keyden_tokens_issued_total" => "Broker tokens issued",
            "keyden_webhook_deliveries_total" => "Webhook deliveries by result",
            "keyden_approvals_requested_total" => {
                "Approvals opened (secret-scoped and exact-request)"
            }
            "keyden_approvals_decided_total" => {
                "Approvals reaching terminal decision (approved/denied)"
            }
            "keyden_approvals_expired_total" => "Approvals expired before quorum",
            "keyden_mcp_requests_total" => "MCP Streamable HTTP requests by method and decision",
            "keyden_mcp_tools_filtered_total" => {
                "MCP tools/resources/prompts hidden from discovery lists by policy"
            }
            "keyden_mcp_schema_drift_total" => {
                "MCP upstream tool schema drift / rug-pull detections"
            }
            _ => "Keyden counter",
        };
        for (name, rows) in &names {
            out.push_str(&format!("# HELP {name} {}\n", help(name)));
            out.push_str(&format!("# TYPE {name} counter\n"));
            for (key, v) in rows {
                // key already contains name{labels} or bare name.
                out.push_str(&format!("{key} {v}\n"));
            }
        }
        drop(counters);

        out.push_str("# HELP keyden_proxy_duration_seconds Proxy upstream latency\n");
        out.push_str("# TYPE keyden_proxy_duration_seconds histogram\n");
        let mut cumulative = 0u64;
        for (i, b) in PROXY_BUCKETS.iter().enumerate() {
            cumulative += self.proxy_buckets[i].load(Ordering::Relaxed);
            out.push_str(&format!(
                "keyden_proxy_duration_seconds_bucket{{le=\"{b}\"}} {cumulative}\n"
            ));
        }
        let count = self.proxy_count.load(Ordering::Relaxed);
        out.push_str(&format!(
            "keyden_proxy_duration_seconds_bucket{{le=\"+Inf\"}} {count}\n"
        ));
        out.push_str(&format!(
            "keyden_proxy_duration_seconds_sum {}\n",
            self.proxy_sum_ms.load(Ordering::Relaxed)
        ));
        out.push_str(&format!("keyden_proxy_duration_seconds_count {count}\n"));
        out.push_str("# HELP keyden_approval_latency_seconds Approval decision latency summary\n");
        out.push_str("# TYPE keyden_approval_latency_seconds summary\n");
        out.push_str(&format!(
            "keyden_approval_latency_seconds_sum {:.3}\n",
            self.approval_latency_sum_ms.load(Ordering::Relaxed) as f64 / 1000.0
        ));
        out.push_str(&format!(
            "keyden_approval_latency_seconds_count {}\n",
            self.approval_latency_count.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP keyden_approvals_pending Approvals awaiting decision\n");
        out.push_str("# TYPE keyden_approvals_pending gauge\n");
        out.push_str(&format!("keyden_approvals_pending {approvals_pending}\n"));
        out
    }
}

// ---------- Idempotency (API.md §1) ----------
