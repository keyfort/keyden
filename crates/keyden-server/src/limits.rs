//! Rate limiting and idempotent replay (API.md §2.2, §9).

use crate::error::{invalid, ApiError};
use axum::http::HeaderMap;
use keyden_core::{json_file, policy};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Requests per principal per minute — every authenticated request.
pub(crate) const REQUESTS_PER_MINUTE: u32 = 600;
/// Secret fetches per principal per hour.
pub(crate) const INJECTS_PER_HOUR: u32 = 1000;
/// Hard cap on tracked limiter keys; evicts expired or soonest-expiring
/// entries rather than wiping active quotas wholesale.
pub(crate) const RATE_LIMITER_MAX_KEYS: usize = 10_000;

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct RateEntry {
    pub(crate) count: u32,
    pub(crate) reset_at: SystemTime,
}

/// Fixed-window per-key rate limiter. Keys are caller-chosen strings
/// (`req:<principal>`, `inj:<principal>`, `actq:...`) so different
/// limits share one bounded map without cross-talk.
pub(crate) struct RateLimiter {
    pub(crate) entries: HashMap<String, RateEntry>,
    pub(crate) max_keys: usize,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::with_capacity(RATE_LIMITER_MAX_KEYS)
    }
}

impl RateLimiter {
    pub(crate) fn with_capacity(max_keys: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_keys: max_keys.max(1),
        }
    }

    /// Non-mutating check: returns `Err(retry_after_secs)` if `key` has
    /// already reached `limit` within its active window, or `Ok(())`
    /// otherwise. Used before opening live approvals so throttled
    /// principals never spam human approvers or burn single-use grants.
    pub(crate) fn check(&self, key: &str, limit: u32) -> Result<(), u64> {
        let now = SystemTime::now();
        let Some(entry) = self.entries.get(key) else {
            return Ok(());
        };
        if now >= entry.reset_at || entry.count < limit {
            return Ok(());
        }
        Err(entry
            .reset_at
            .duration_since(now)
            .map(|d| d.as_secs().max(1))
            .unwrap_or(1))
    }

    /// Record a hit. `Ok((remaining, reset_unix))` when allowed,
    /// `Err(retry_after_secs)` when the window is exhausted.
    pub(crate) fn hit(
        &mut self,
        key: &str,
        limit: u32,
        window: Duration,
    ) -> Result<(u32, u64), u64> {
        let now = SystemTime::now();
        if !self.entries.contains_key(key) && self.entries.len() >= self.max_keys {
            // Reclaim expired windows first; only if still full, evict
            // the single soonest-expiring entry (never wipe all active
            // quotas across the broker).
            self.entries.retain(|_, e| e.reset_at > now);
            if self.entries.len() >= self.max_keys {
                if let Some(victim) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.reset_at)
                    .map(|(k, _)| k.clone())
                {
                    self.entries.remove(&victim);
                }
            }
        }
        let entry = self.entries.entry(key.to_string()).or_insert(RateEntry {
            count: 0,
            reset_at: now + window,
        });
        if now >= entry.reset_at {
            entry.count = 0;
            entry.reset_at = now + window;
        }
        if entry.count >= limit {
            return Err(entry
                .reset_at
                .duration_since(now)
                .map(|d| d.as_secs().max(1))
                .unwrap_or(1));
        }
        entry.count += 1;
        let remaining = limit.saturating_sub(entry.count);
        let reset = entry
            .reset_at
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Ok((remaining, reset))
    }
}

/// Limits that a person set or relies on: `access.action_quotas`, and how
/// often an agent may ask for approval. They survive a restart, or an agent
/// could get a fresh quota by outliving the broker.
pub(crate) struct QuotaStore {
    path: PathBuf,
    limits: RateLimiter,
}

impl QuotaStore {
    pub(crate) fn load(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let limits = RateLimiter {
            entries: json_file::load(&path)?,
            // Forgetting a quota to make room would lift it. Keys come from
            // callers and rules, so there are few.
            max_keys: usize::MAX,
        };
        Ok(Self { path, limits })
    }

    /// `Err` holds the seconds until a call is allowed again.
    pub(crate) fn check(&self, key: &str, limit: u32) -> Result<(), u64> {
        self.limits.check(key, limit)
    }

    /// Count a call. The outer error means that it could not be written
    /// down, and the call must not go ahead.
    pub(crate) fn hit(
        &mut self,
        key: &str,
        limit: u32,
        window: Duration,
    ) -> io::Result<Result<(), u64>> {
        if let Err(retry_after) = self.limits.hit(key, limit, window) {
            return Ok(Err(retry_after));
        }
        let now = SystemTime::now();
        self.limits.entries.retain(|_, e| e.reset_at > now);
        json_file::save(&self.path, &self.limits.entries)?;
        Ok(Ok(()))
    }
}

/// Rule-scoped rate-limiter key for `access.action_quotas`. Including
/// the governing policy file + rule name prevents two independent rules
/// using a wildcard pattern (e.g. `"* *"`) from colliding.
pub(crate) fn action_quota_key(
    principal_id: &str,
    decision: &policy::Decision,
    q: &policy::ActionQuota,
) -> String {
    let file = decision.policy_file.as_deref().unwrap_or("_");
    let rule = decision.matched_rule.as_deref().unwrap_or("_");
    format!("actq:{principal_id}:{file}:{rule}:{}", q.pattern)
}

pub(crate) const IDEMPOTENCY_TTL: Duration = Duration::from_secs(24 * 3600);
pub(crate) const IDEMPOTENCY_MAX_KEYS: usize = 10_000;

#[derive(Clone)]
pub(crate) struct StoredResponse {
    pub(crate) status: u16,
    pub(crate) body: serde_json::Value,
    pub(crate) at: SystemTime,
}

/// Caches non-secret responses by (principal, Idempotency-Key) so
/// retries replay the original result. Secret-bearing responses are
/// NEVER stored — API.md §2.2 forbids caching secret material
/// broker-side, so `/v1/inject` requires the header but does not
/// populate this store.
#[derive(Default)]
pub(crate) struct IdempotencyStore {
    pub(crate) entries: HashMap<(String, String), StoredResponse>,
}

impl IdempotencyStore {
    pub(crate) fn get(&mut self, principal: &str, key: &str) -> Option<StoredResponse> {
        let now = SystemTime::now();
        self.entries.retain(|_, v| {
            now.duration_since(v.at)
                .map(|d| d < IDEMPOTENCY_TTL)
                .unwrap_or(false)
        });
        self.entries
            .get(&(principal.to_string(), key.to_string()))
            .cloned()
    }

    pub(crate) fn insert(
        &mut self,
        principal: &str,
        key: &str,
        status: u16,
        body: serde_json::Value,
    ) {
        if self.entries.len() >= IDEMPOTENCY_MAX_KEYS {
            self.entries.clear();
        }
        self.entries.insert(
            (principal.to_string(), key.to_string()),
            StoredResponse {
                status,
                body,
                at: SystemTime::now(),
            },
        );
    }

    pub(crate) fn remove(&mut self, principal: &str, key: &str) {
        self.entries
            .remove(&(principal.to_string(), key.to_string()));
    }
}

/// Extract the required `Idempotency-Key` header (API.md §1/§2.2).
pub(crate) fn require_idempotency_key(
    headers: &HeaderMap,
    request_id: &str,
) -> Result<String, ApiError> {
    headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty() && v.len() <= 255)
        .map(str::to_string)
        .ok_or_else(|| {
            invalid(
                request_id,
                "Idempotency-Key header is required (≤255 chars)",
            )
        })
}
