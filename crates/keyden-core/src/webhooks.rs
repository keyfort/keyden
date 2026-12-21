//! Webhook endpoint registry (API.md §4).
//!
//! Admins register HTTPS endpoints that receive signed event
//! deliveries (`approval.requested`, `approval.decided`,
//! `access.denied`, ...). Each endpoint has its own HMAC signing
//! secret, shown once at creation. The store is a JSON file with
//! atomic writes and 0600 perms — it holds signing secrets.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Events the broker can emit. `*` subscribes to all.
pub const KNOWN_EVENTS: &[&str] = &[
    "approval.requested",
    "approval.decided",
    "access.denied",
    "access.breakglass",
    "webhook.test",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookEndpoint {
    /// `wh_` prefixed ULID-ish id.
    pub id: String,
    /// Delivery URL — HTTPS required except loopback (dev).
    pub url: String,
    /// HMAC-SHA256 signing secret (`whsec_...`). Persisted in the
    /// 0600 store file; API responses build JSON manually and never
    /// expose it after creation.
    pub secret: String,
    /// Event names to deliver, or `["*"]` for all.
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Unix seconds.
    pub created_at: u64,
}

fn default_enabled() -> bool {
    true
}

impl WebhookEndpoint {
    /// Does this endpoint want `event_type`?
    pub fn subscribed(&self, event_type: &str) -> bool {
        self.enabled
            && (self.events.iter().any(|e| e == "*") || self.events.iter().any(|e| e == event_type))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WebhookError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Other(String),
}

/// Persistent registry of webhook endpoints.
#[derive(Debug)]
pub struct WebhookStore {
    path: PathBuf,
    endpoints: Vec<WebhookEndpoint>,
}

impl WebhookStore {
    pub fn load(path: impl Into<PathBuf>) -> Result<Self, WebhookError> {
        let path = path.into();
        let endpoints = match std::fs::read_to_string(&path) {
            Ok(text) if !text.trim().is_empty() => serde_json::from_str(&text)?,
            _ => Vec::new(),
        };
        Ok(Self { path, endpoints })
    }

    pub fn list(&self) -> &[WebhookEndpoint] {
        &self.endpoints
    }

    pub fn get(&self, id: &str) -> Option<&WebhookEndpoint> {
        self.endpoints.iter().find(|e| e.id == id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut WebhookEndpoint> {
        self.endpoints.iter_mut().find(|e| e.id == id)
    }

    /// Endpoints subscribed to `event_type` (enabled only).
    pub fn subscribers(&self, event_type: &str) -> Vec<WebhookEndpoint> {
        self.endpoints
            .iter()
            .filter(|e| e.subscribed(event_type))
            .cloned()
            .collect()
    }

    pub fn insert(&mut self, endpoint: WebhookEndpoint) -> Result<(), WebhookError> {
        self.endpoints.push(endpoint);
        self.save()
    }

    pub fn remove(&mut self, id: &str) -> Result<bool, WebhookError> {
        let before = self.endpoints.len();
        self.endpoints.retain(|e| e.id != id);
        if self.endpoints.len() == before {
            return Ok(false);
        }
        self.save()?;
        Ok(true)
    }

    /// Atomic write: temp file in the same directory, then rename.
    /// 0600 — the file holds HMAC signing secrets.
    pub fn save(&self) -> Result<(), WebhookError> {
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(&self.endpoints)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(events: &[&str], enabled: bool) -> WebhookEndpoint {
        WebhookEndpoint {
            id: "wh_test".into(),
            url: "https://example.com/hook".into(),
            secret: "whsec_x".into(),
            events: events.iter().map(|s| s.to_string()).collect(),
            enabled,
            created_at: 0,
        }
    }

    #[test]
    fn subscription_matching() {
        assert!(ep(&["*"], true).subscribed("approval.decided"));
        assert!(ep(&["approval.decided"], true).subscribed("approval.decided"));
        assert!(!ep(&["approval.decided"], true).subscribed("access.denied"));
        assert!(!ep(&["*"], false).subscribed("approval.decided"));
        assert!(!ep(&[], true).subscribed("approval.decided"));
    }

    #[test]
    fn store_roundtrip_and_secret_persists() {
        let dir = std::env::temp_dir().join(format!("keyden-wh-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("webhooks.json");
        let mut store = WebhookStore::load(&path).unwrap();
        store.insert(ep(&["approval.decided"], true)).unwrap();

        // Reload — secret must survive (deliveries need it).
        let store = WebhookStore::load(&path).unwrap();
        let e = store.get("wh_test").unwrap();
        assert_eq!(e.secret, "whsec_x");
        assert_eq!(store.subscribers("approval.decided").len(), 1);
        assert!(store.subscribers("access.denied").is_empty());

        let mut store = WebhookStore::load(&path).unwrap();
        assert!(store.remove("wh_test").unwrap());
        assert!(!store.remove("wh_test").unwrap());
        std::fs::remove_dir_all(&dir).ok();
    }
}
