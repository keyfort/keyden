//! Short-lived agent sessions (RFC-0003).
//!
//! A session is an opaque, hashed capability that can call `/p/{service}`
//! as its starter principal. It cannot inject secrets or reach the admin
//! plane. Tokens are shown once; the store keeps only an HMAC-SHA256 of
//! the token under a process-local pepper.
//!
//! Operators and the starter may pause, rename, change the end time
//! within the 8h cap, and remove services. A session can never gain a
//! service after create.

use base64::Engine as _;
use hmac::{Hmac, Mac};
use keyden_types::{Principal, SecretValue};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

/// Prefix for session tokens. Distinguishes them from broker JWTs.
pub const TOKEN_PREFIX: &str = "kd_sess_";
/// Placeholder credential written into a child environment. Not a secret.
pub const PLACEHOLDER: &str = "keyden-managed";
/// Default session lifetime.
pub const DEFAULT_TTL_SECS: u64 = 60 * 60;
/// Hard cap on session lifetime, measured from create.
pub const MAX_TTL_SECS: u64 = 8 * 60 * 60;
/// Bound on live + recently ended sessions retained in memory.
pub const MAX_SESSIONS: usize = 10_000;
/// Maximum label length in Unicode scalar values.
pub const MAX_LABEL_CHARS: usize = 64;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SessionError {
    #[error("session token is invalid")]
    Invalid,
    #[error("session has expired")]
    Expired,
    #[error("session has ended")]
    Ended,
    #[error("session is paused")]
    Paused,
    #[error("session not found: {0}")]
    NotFound(String),
    #[error("session store is full")]
    Full,
    #[error("{0}")]
    Validation(String),
}

/// Separates a starter from the agent it named: `agent:local#claude`. SPIFFE
/// ids cannot contain it, so a named agent is never mistaken for a workload.
const AGENT_SEPARATOR: char = '#';
/// The attribute that policies match for a named agent.
pub const AGENT_ATTRIBUTE: &str = "agent";
const MAX_AGENT_NAME: usize = 32;

/// What a person calls one of their agents, such as `claude`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AgentName(String);

impl AgentName {
    /// The name for a program, if one can be made from it.
    #[must_use]
    pub fn for_program(program: &str) -> Option<Self> {
        let name: String = program
            .to_ascii_lowercase()
            .chars()
            .map(|c| if is_name_char(c) { c } else { '-' })
            .take(MAX_AGENT_NAME)
            .collect();
        name.trim_matches(|c: char| !c.is_ascii_alphanumeric())
            .to_string()
            .try_into()
            .ok()
    }

    /// The identity of this agent when `starter` runs it.
    #[must_use]
    pub fn started_by(&self, starter: &Principal) -> Principal {
        let mut agent = starter.clone();
        agent.id = format!("{}{AGENT_SEPARATOR}{}", starter.id, self.0);
        agent
            .attributes
            .insert(AGENT_ATTRIBUTE.into(), self.0.clone());
        agent
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.')
}

impl TryFrom<String> for AgentName {
    type Error = String;

    fn try_from(name: String) -> Result<Self, String> {
        let valid = (1..=MAX_AGENT_NAME).contains(&name.len())
            && name.chars().all(is_name_char)
            && name.starts_with(|c: char| c.is_ascii_alphanumeric());
        if valid {
            Ok(Self(name))
        } else {
            Err(format!(
                "an agent name has up to {MAX_AGENT_NAME} lowercase letters, digits, '-', '_', or '.', \
                 and starts with a letter or digit"
            ))
        }
    }
}

impl From<AgentName> for String {
    fn from(name: AgentName) -> Self {
        name.0
    }
}

/// Whether `id` is `caller`, or an agent that `caller` started.
#[must_use]
pub fn is_or_belongs_to(id: &str, caller: &str) -> bool {
    id == caller
        || id
            .split_once(AGENT_SEPARATOR)
            .is_some_and(|(starter, _)| starter == caller)
}

/// Public session record. Never contains the raw token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    /// Who started the session, and may manage it.
    pub principal: Principal,
    /// Which of the starter's agents runs in it.
    #[serde(default)]
    pub agent: Option<AgentName>,
    pub services: Vec<String>,
    pub label: Option<String>,
    pub created_at: u64,
    pub expires_at: u64,
    pub ended_at: Option<u64>,
    #[serde(default)]
    pub last_used_at: Option<u64>,
    #[serde(default)]
    pub paused_at: Option<u64>,
    #[serde(default)]
    pub request_count: u64,
}

impl Session {
    /// Who calls made in this session come from.
    #[must_use]
    pub fn caller(&self) -> Principal {
        match &self.agent {
            Some(agent) => agent.started_by(&self.principal),
            None => self.principal.clone(),
        }
    }

    /// True when the session has not ended and has not expired.
    #[must_use]
    pub fn is_open(&self, now: u64) -> bool {
        self.ended_at.is_none() && now < self.expires_at
    }

    /// True when the token may authenticate a request.
    #[must_use]
    pub fn is_active(&self, now: u64) -> bool {
        self.is_open(now) && self.paused_at.is_none()
    }

    #[must_use]
    pub fn allows_service(&self, name: &str) -> bool {
        self.services.iter().any(|s| s == name)
    }

    /// Latest unix time this session may run until.
    #[must_use]
    pub fn max_expires_at(&self) -> u64 {
        self.created_at.saturating_add(MAX_TTL_SECS)
    }

    #[must_use]
    pub fn status(&self, now: u64) -> &'static str {
        if self.ended_at.is_some() {
            "ended"
        } else if now >= self.expires_at {
            "expired"
        } else if self.paused_at.is_some() {
            "paused"
        } else {
            "active"
        }
    }
}

/// Result of [`SessionStore::create`]. `token` is shown once.
#[derive(Clone)]
pub struct CreatedSession {
    pub session: Session,
    pub token: SecretValue,
}

impl fmt::Debug for CreatedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedSession")
            .field("session", &self.session)
            .field("token", &self.token)
            .finish()
    }
}

impl CreatedSession {
    /// UTF-8 session token. Call sites that put this on the wire must
    /// treat it as secret material.
    #[must_use]
    pub fn token_str(&self) -> &str {
        self.token.expose_str().unwrap_or("")
    }
}

#[derive(Clone)]
struct StoredSession {
    session: Session,
    token_hash: String,
}

/// In-memory session store. Broker restart fails outstanding tokens closed.
pub struct SessionStore {
    pepper: [u8; 32],
    by_id: HashMap<String, StoredSession>,
    by_hash: HashMap<String, String>,
}

impl fmt::Debug for SessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionStore")
            .field("sessions", &self.by_id.len())
            .finish()
    }
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionStore {
    #[must_use]
    pub fn new() -> Self {
        let mut pepper = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut pepper);
        Self {
            pepper,
            by_id: HashMap::new(),
            by_hash: HashMap::new(),
        }
    }

    /// Create a session for `principal` scoped to `services`.
    pub fn create(
        &mut self,
        principal: Principal,
        agent: Option<AgentName>,
        services: Vec<String>,
        ttl_secs: u64,
        label: Option<String>,
    ) -> Result<CreatedSession, SessionError> {
        self.evict_expired(now_secs());
        if self.by_id.len() >= MAX_SESSIONS {
            return Err(SessionError::Full);
        }
        if services.is_empty() {
            return Err(SessionError::Validation(
                "session must include at least one service".into(),
            ));
        }
        if ttl_secs == 0 || ttl_secs > MAX_TTL_SECS {
            return Err(SessionError::Validation(format!(
                "ttl must be between 1s and {MAX_TTL_SECS}s"
            )));
        }
        let label = normalize_label(label)?;

        let now = now_secs();
        let id = format!("ses_{}", uuid::Uuid::now_v7());
        let token = mint_token();
        let token_hash = self.hash_token(token.expose_str().unwrap_or(""));
        let session = Session {
            id: id.clone(),
            principal,
            agent,
            services,
            label,
            created_at: now,
            expires_at: now.saturating_add(ttl_secs),
            ended_at: None,
            last_used_at: None,
            paused_at: None,
            request_count: 0,
        };
        self.by_hash.insert(token_hash.clone(), id.clone());
        self.by_id.insert(
            id,
            StoredSession {
                session: session.clone(),
                token_hash,
            },
        );
        Ok(CreatedSession { session, token })
    }

    /// Resolve a raw session token to its live session.
    pub fn lookup_token(&mut self, token: &str) -> Result<Session, SessionError> {
        if !token.starts_with(TOKEN_PREFIX) {
            return Err(SessionError::Invalid);
        }
        let now = now_secs();
        self.evict_expired(now);
        let hash = self.hash_token(token);
        let id = self
            .by_hash
            .get(&hash)
            .cloned()
            .ok_or(SessionError::Invalid)?;
        let stored = self.by_id.get(&id).ok_or(SessionError::Invalid)?;
        if stored.session.ended_at.is_some() {
            return Err(SessionError::Ended);
        }
        if now >= stored.session.expires_at {
            return Err(SessionError::Expired);
        }
        if stored.session.paused_at.is_some() {
            return Err(SessionError::Paused);
        }
        if let Some(stored) = self.by_id.get_mut(&id) {
            stored.session.last_used_at = Some(now);
            stored.session.request_count = stored.session.request_count.saturating_add(1);
            return Ok(stored.session.clone());
        }
        Err(SessionError::Invalid)
    }

    /// Look up a retained session. Expired records are dropped first, so
    /// a get after expiry is the same miss as a list.
    pub fn get(&mut self, id: &str) -> Option<Session> {
        self.evict_expired(now_secs());
        self.by_id.get(id).map(|s| s.session.clone())
    }

    /// Sessions still retained in memory, newest first. Expired records
    /// are dropped; ended records stay until their original expiry.
    pub fn list(&mut self) -> Vec<Session> {
        self.evict_expired(now_secs());
        let mut out: Vec<Session> = self.by_id.values().map(|s| s.session.clone()).collect();
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
        out
    }

    /// Sessions whose tokens can still authenticate.
    #[must_use]
    pub fn active_count(&mut self) -> usize {
        let now = now_secs();
        self.evict_expired(now);
        self.by_id
            .values()
            .filter(|s| s.session.is_active(now))
            .count()
    }

    /// Sessions that have not ended or expired, including paused.
    #[must_use]
    pub fn live_count(&mut self) -> usize {
        let now = now_secs();
        self.evict_expired(now);
        self.by_id
            .values()
            .filter(|s| s.session.is_open(now))
            .count()
    }

    /// End a session. Idempotent if it already ended.
    ///
    /// The token hash stays until expiry so a later lookup can report
    /// [`SessionError::Ended`] instead of a generic invalid token.
    pub fn end(&mut self, id: &str) -> Result<Session, SessionError> {
        self.evict_expired(now_secs());
        let stored = self
            .by_id
            .get_mut(id)
            .ok_or_else(|| SessionError::NotFound(id.to_string()))?;
        if stored.session.ended_at.is_none() {
            stored.session.ended_at = Some(now_secs());
            stored.session.paused_at = None;
        }
        Ok(stored.session.clone())
    }

    /// Pause a live session. The token fails closed until resume.
    pub fn pause(&mut self, id: &str) -> Result<Session, SessionError> {
        let stored = self.open_mut(id)?;
        if stored.session.paused_at.is_none() {
            stored.session.paused_at = Some(now_secs());
        }
        Ok(stored.session.clone())
    }

    /// Resume a paused session.
    pub fn resume(&mut self, id: &str) -> Result<Session, SessionError> {
        let stored = self.open_mut(id)?;
        stored.session.paused_at = None;
        Ok(stored.session.clone())
    }

    /// Rename a live session.
    pub fn rename(&mut self, id: &str, label: Option<String>) -> Result<Session, SessionError> {
        let label = normalize_label(label)?;
        let stored = self.open_mut(id)?;
        stored.session.label = label;
        Ok(stored.session.clone())
    }

    /// Move the session end. `expires_at` must be in the future and no
    /// later than [`MAX_TTL_SECS`] after create.
    pub fn set_expires_at(&mut self, id: &str, expires_at: u64) -> Result<Session, SessionError> {
        let now = now_secs();
        let stored = self.open_mut(id)?;
        if expires_at <= now {
            return Err(SessionError::Validation(
                "expires_at must be in the future".into(),
            ));
        }
        let cap = stored.session.max_expires_at();
        if expires_at > cap {
            return Err(SessionError::Validation(format!(
                "session cannot live past {MAX_TTL_SECS}s from create"
            )));
        }
        stored.session.expires_at = expires_at;
        Ok(stored.session.clone())
    }

    /// Drop one service from a live session. The last service cannot be
    /// removed, and a session can never gain a service after create.
    pub fn remove_service(&mut self, id: &str, service: &str) -> Result<Session, SessionError> {
        let stored = self.open_mut(id)?;
        if !stored.session.allows_service(service) {
            return Err(SessionError::Validation(format!(
                "session does not include service '{service}'"
            )));
        }
        if stored.session.services.len() == 1 {
            return Err(SessionError::Validation(
                "session must keep at least one service".into(),
            ));
        }
        stored.session.services.retain(|s| s != service);
        Ok(stored.session.clone())
    }

    fn open_mut(&mut self, id: &str) -> Result<&mut StoredSession, SessionError> {
        self.evict_expired(now_secs());
        let stored = self
            .by_id
            .get_mut(id)
            .ok_or_else(|| SessionError::NotFound(id.to_string()))?;
        if stored.session.ended_at.is_some() {
            return Err(SessionError::Validation("session has ended".into()));
        }
        Ok(stored)
    }

    fn hash_token(&self, token: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.pepper).expect("HMAC-SHA256 accepts a 32-byte key");
        mac.update(token.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    fn evict_expired(&mut self, now: u64) {
        let expired: Vec<String> = self
            .by_id
            .iter()
            .filter(|(_, s)| now >= s.session.expires_at)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            if let Some(stored) = self.by_id.remove(&id) {
                self.by_hash.remove(&stored.token_hash);
            }
        }
    }

    #[cfg(test)]
    fn stored_hash(&self, id: &str) -> Option<&str> {
        self.by_id.get(id).map(|s| s.token_hash.as_str())
    }
}

/// True when `token` is shaped like a session token.
#[must_use]
pub fn is_session_token(token: &str) -> bool {
    token.starts_with(TOKEN_PREFIX) && token.len() > TOKEN_PREFIX.len()
}

/// True when `token` has the three-segment shape of a JWT.
#[must_use]
pub fn looks_like_jwt(token: &str) -> bool {
    let mut parts = token.split('.');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), Some(c), None) if !a.is_empty() && !b.is_empty() && !c.is_empty()
    )
}

/// Trim and validate a session label. `None` stays unlabeled.
pub fn normalize_label(label: Option<String>) -> Result<Option<String>, SessionError> {
    let Some(raw) = label else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SessionError::Validation("label must not be empty".into()));
    }
    if trimmed.chars().count() > MAX_LABEL_CHARS {
        return Err(SessionError::Validation(format!(
            "label must be at most {MAX_LABEL_CHARS} characters"
        )));
    }
    if trimmed.chars().any(is_disallowed_label_char) {
        return Err(SessionError::Validation(
            "label must not contain control or invisible characters".into(),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn is_disallowed_label_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
        )
}

fn mint_token() -> SecretValue {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    SecretValue::new_str(format!(
        "{TOKEN_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    ))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Well-known child env wiring when `services.yaml` omits `env`.
#[must_use]
pub fn default_run_env(service: &str) -> (Vec<String>, Vec<(String, String)>) {
    match service {
        "stripe" => (
            vec!["STRIPE_API_BASE".into()],
            vec![
                ("STRIPE_API_KEY".into(), PLACEHOLDER.into()),
                ("STRIPE_SECRET_KEY".into(), PLACEHOLDER.into()),
            ],
        ),
        "github" => (
            vec!["GITHUB_API_URL".into()],
            vec![
                ("GITHUB_TOKEN".into(), PLACEHOLDER.into()),
                ("GH_TOKEN".into(), PLACEHOLDER.into()),
            ],
        ),
        "openai" => (
            vec!["OPENAI_BASE_URL".into()],
            vec![("OPENAI_API_KEY".into(), PLACEHOLDER.into())],
        ),
        "anthropic" => (
            vec!["ANTHROPIC_BASE_URL".into()],
            vec![("ANTHROPIC_API_KEY".into(), PLACEHOLDER.into())],
        ),
        // Any other service gets `{NAME}_BASE_URL`, so scripts and agents
        // always have a variable to point at.
        other => {
            let mut name: String = other
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_uppercase()
                    } else {
                        '_'
                    }
                })
                .collect();
            if name.starts_with(|c: char| c.is_ascii_digit()) {
                name.insert(0, '_');
            }
            (vec![format!("{name}_BASE_URL")], Vec::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyden_types::PrincipalType;
    use sha2::Digest;
    use std::collections::BTreeMap;

    fn principal() -> Principal {
        Principal {
            id: "agent:support-bot".into(),
            principal_type: PrincipalType::Agent,
            attributes: BTreeMap::new(),
        }
    }

    #[test]
    fn create_lookup_and_end() {
        let mut store = SessionStore::new();
        let created = store
            .create(
                principal(),
                None,
                vec!["stripe".into()],
                60,
                Some("run".into()),
            )
            .unwrap();
        assert!(created.token_str().starts_with(TOKEN_PREFIX));
        let got = store.lookup_token(created.token_str()).unwrap();
        assert_eq!(got.id, created.session.id);
        assert_eq!(got.request_count, 1);
        assert!(got.allows_service("stripe"));
        assert!(!got.allows_service("github"));

        store.end(&created.session.id).unwrap();
        assert_eq!(
            store.lookup_token(created.token_str()).unwrap_err(),
            SessionError::Ended
        );
        let listed = store.list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.session.id);
        assert!(listed[0].ended_at.is_some());
    }

    #[test]
    fn pause_blocks_token_until_resume() {
        let mut store = SessionStore::new();
        let created = store
            .create(
                principal(),
                None,
                vec!["stripe".into(), "github".into()],
                60,
                Some("run".into()),
            )
            .unwrap();
        store.pause(&created.session.id).unwrap();
        assert_eq!(
            store.lookup_token(created.token_str()).unwrap_err(),
            SessionError::Paused
        );
        assert_eq!(store.live_count(), 1);
        assert_eq!(store.active_count(), 0);
        store.resume(&created.session.id).unwrap();
        assert!(store.lookup_token(created.token_str()).is_ok());
    }

    #[test]
    fn rename_change_end_and_remove_service() {
        let mut store = SessionStore::new();
        let created = store
            .create(
                principal(),
                None,
                vec!["stripe".into(), "github".into()],
                120,
                Some("run".into()),
            )
            .unwrap();
        let renamed = store
            .rename(&created.session.id, Some("  payments  ".into()))
            .unwrap();
        assert_eq!(renamed.label.as_deref(), Some("payments"));

        let now = now_secs();
        let shortened = store.set_expires_at(&created.session.id, now + 30).unwrap();
        assert_eq!(shortened.expires_at, now + 30);
        assert!(store
            .set_expires_at(&created.session.id, created.session.max_expires_at() + 1)
            .is_err());

        let removed = store.remove_service(&created.session.id, "github").unwrap();
        assert_eq!(removed.services, vec!["stripe".to_string()]);
        assert!(store.remove_service(&created.session.id, "stripe").is_err());
    }

    #[test]
    fn rejects_invisible_and_overlong_labels() {
        let mut store = SessionStore::new();
        assert!(store
            .create(
                principal(),
                None,
                vec!["stripe".into()],
                60,
                Some("bad\u{200B}name".into())
            )
            .is_err());
        assert!(store
            .create(
                principal(),
                None,
                vec!["stripe".into()],
                60,
                Some("a".repeat(MAX_LABEL_CHARS + 1))
            )
            .is_err());
        assert!(normalize_label(Some("   ".into())).is_err());
    }

    #[test]
    fn debug_redacts_raw_token() {
        let mut store = SessionStore::new();
        let created = store
            .create(principal(), None, vec!["stripe".into()], 60, None)
            .unwrap();
        let rendered = format!("{created:?}");
        assert!(!rendered.contains(created.token_str()));
        assert!(rendered.contains("REDACTED"));
        let store_dbg = format!("{store:?}");
        assert!(!store_dbg.contains(created.token_str()));
    }

    #[test]
    fn stored_hash_is_peppered_hmac_not_raw_sha256() {
        let mut store = SessionStore::new();
        let created = store
            .create(principal(), None, vec!["stripe".into()], 60, None)
            .unwrap();
        let stored = store.stored_hash(&created.session.id).unwrap();
        let unsalted = hex::encode(Sha256::digest(created.token_str().as_bytes()));
        assert_ne!(stored, unsalted);
        assert_eq!(stored.len(), 64);
    }

    #[test]
    fn rejects_unknown_and_malformed_tokens() {
        let mut store = SessionStore::new();
        assert_eq!(
            store.lookup_token("kd_sess_not-a-real-token").unwrap_err(),
            SessionError::Invalid
        );
        assert_eq!(
            store
                .lookup_token("eyJhbGciOiJFZERTQSJ9.e30.sig")
                .unwrap_err(),
            SessionError::Invalid
        );
    }

    #[test]
    fn get_drops_expired_sessions() {
        let mut store = SessionStore::new();
        let created = store
            .create(principal(), None, vec!["stripe".into()], 1, None)
            .unwrap();
        store
            .by_id
            .get_mut(&created.session.id)
            .unwrap()
            .session
            .expires_at = 0;
        assert!(store.get(&created.session.id).is_none());
    }

    #[test]
    fn rejects_empty_services_and_overlong_ttl() {
        let mut store = SessionStore::new();
        assert!(store.create(principal(), None, vec![], 60, None).is_err());
        assert!(store
            .create(
                principal(),
                None,
                vec!["stripe".into()],
                MAX_TTL_SECS + 1,
                None
            )
            .is_err());
    }

    #[test]
    fn jwt_shape_detection() {
        assert!(looks_like_jwt("aaa.bbb.ccc"));
        assert!(!looks_like_jwt("kd_sess_abc"));
        assert!(!looks_like_jwt("sk_live_secret"));
        assert!(!looks_like_jwt("keyden-managed"));
        assert!(is_session_token("kd_sess_abc"));
        assert!(!is_session_token("kd_sess_"));
    }

    #[test]
    fn a_named_agent_is_its_own_caller_and_belongs_to_its_starter() {
        let agent = AgentName::for_program("Claude Code").unwrap();
        assert_eq!(agent.as_str(), "claude-code");
        let mut store = SessionStore::new();
        let created = store
            .create(principal(), Some(agent), vec!["stripe".into()], 60, None)
            .unwrap();
        let starter = principal().id;
        let caller = created.session.caller();
        assert_eq!(caller.id, format!("{starter}#claude-code"));
        assert_eq!(caller.attributes[AGENT_ATTRIBUTE], "claude-code");
        assert_eq!(created.session.principal.id, starter);

        assert!(is_or_belongs_to(&caller.id, &starter));
        assert!(is_or_belongs_to(&starter, &starter));
        assert!(!is_or_belongs_to(&starter, &caller.id));
        assert!(!is_or_belongs_to(&format!("{starter}x"), &starter));
    }

    #[test]
    fn agent_names_cannot_forge_an_identity() {
        for bad in ["", "a#b", "A", "a b", "-a", "a/b", "é", &"a".repeat(33)] {
            assert!(AgentName::try_from(bad.to_string()).is_err(), "{bad}");
        }
        assert!(serde_json::from_str::<AgentName>("\"a#b\"").is_err());
        assert_eq!(AgentName::for_program("..."), None);
    }
}
