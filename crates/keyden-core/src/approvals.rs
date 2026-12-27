//! Approval workflow — pending access grants with M-of-N quorum.
//!
//! Semantics follow POLICY.md §4/§5a: approvers are matched by
//! principal id or `role:<name>` against principal attributes; the
//! same approver cannot count twice; self-approval is denied unless
//! the approver holds `break_glass`; pending requests auto-expire
//! after [`PENDING_TTL`]. State persists to a JSON file (atomic
//! writes) — the same trust domain as the audit log.

use keyden_types::Principal;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Pending approvals auto-deny after 24h (POLICY.md §5a).
pub const PENDING_TTL: Duration = Duration::from_secs(24 * 3600);

#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    #[error("approval not found: {0}")]
    NotFound(String),
    #[error("approval is not pending (status: {0})")]
    NotPending(String),
    #[error("principal '{0}' is not an authorized approver")]
    NotApprover(String),
    #[error("self-approval denied — approver must differ from requester")]
    SelfApproval,
    #[error("approver '{0}' has already decided")]
    DuplicateDecision(String),
    #[error("storage error: {0}")]
    Io(#[from] std::io::Error),
    #[error("corrupt approvals file: {0}")]
    Corrupt(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

impl ApprovalStatus {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalDecision {
    pub approver_id: String,
    pub decision: String, // "approved" | "denied"
    pub note: Option<String>,
    /// True when a break-glass principal self-approved (POLICY.md §5a).
    pub break_glass: bool,
    /// Unix seconds.
    pub at: u64,
}

/// Largest request body kept for an approver to read.
pub const MAX_PREVIEW_BYTES: usize = 16 * 1024;

/// What an approver sees of the request body. It lives only while the
/// approval is pending; the audit log and receipts carry the hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyPreview {
    pub content_type: Option<String>,
    /// Size of the whole body in bytes.
    pub size: usize,
    /// The body as text. `None` when it is not UTF-8.
    pub text: Option<String>,
    /// True when `text` stops before the end of the body. The approval
    /// still covers the whole body through its hash.
    pub truncated: bool,
}

impl BodyPreview {
    /// `None` for an empty body.
    #[must_use]
    pub fn new(body: &[u8], content_type: Option<&str>) -> Option<Self> {
        if body.is_empty() {
            return None;
        }
        let text = std::str::from_utf8(body).ok().map(|full| {
            let mut end = full.len().min(MAX_PREVIEW_BYTES);
            while !full.is_char_boundary(end) {
                end -= 1;
            }
            full[..end].to_string()
        });
        Some(Self {
            content_type: content_type.map(str::to_string),
            size: body.len(),
            truncated: text.as_ref().is_some_and(|t| t.len() < body.len()),
            text,
        })
    }
}

/// The exact upstream request an `exact_request`-bound approval
/// authorizes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoundRequest {
    pub method: String,
    pub host: String,
    /// Path plus query string as sent upstream.
    pub path: String,
    /// sha256 hex of the request body.
    pub body_sha256: String,
    /// The body itself, until the approval is decided or expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<BodyPreview>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Approval {
    pub id: String,
    #[serde(rename = "object")]
    pub object: String,
    /// `backend/path` the grant covers.
    pub secret_ref: String,
    pub requester: Principal,
    pub justification: String,
    /// Delivery modes the grant may be used with (`inject`/`proxy`).
    pub delivery_modes: Vec<String>,
    /// Approver patterns from the matched policy rule.
    pub approvers: Vec<String>,
    pub min_approvals: u32,
    /// Requested grant TTL in seconds (already capped by rule+hard max).
    pub grant_ttl_secs: u64,
    /// `exact_request` bindings: sha256 over
    /// `method\nhost\npath\nquery\nbody_sha256`. `None` for ordinary
    /// secret-scoped approvals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_hash: Option<String>,
    /// The bound request, for approvers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_request: Option<BoundRequest>,
    /// Single-use semantics for bound approvals: how many times the
    /// approved request may be consumed (default 1).
    #[serde(default = "default_max_uses")]
    pub max_uses: u32,
    /// How many times a bound approval has been consumed.
    #[serde(default)]
    pub uses: u32,
    pub status: ApprovalStatus,
    pub decisions: Vec<ApprovalDecision>,
    /// Minted on approval — a scoped JWT. Stored so `GET` can return
    /// it; the file lives in the same trust domain as the audit log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_token: Option<String>,
    /// Unix seconds.
    pub created_at: u64,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<u64>,
}

/// Current unix time in seconds — shared by store and API layers.
#[must_use]
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn default_max_uses() -> u32 {
    1
}

impl Approval {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        requester: Principal,
        secret_ref: String,
        justification: String,
        delivery_modes: Vec<String>,
        approvers: Vec<String>,
        min_approvals: u32,
        grant_ttl_secs: u64,
    ) -> Self {
        let mut a = Self::new_bound_inner(
            requester,
            secret_ref,
            justification,
            delivery_modes,
            approvers,
            min_approvals,
            grant_ttl_secs,
            None,
            None,
        );
        a.max_uses = 0; // secret-scoped approvals are consumed via grant tokens
        a
    }

    /// An `exact_request` approval: quorum authorizes exactly one
    /// in-flight proxied request identified by `request_hash`
    /// (`method\nhost\npath\nquery\nbody_sha256`, hex sha256). No grant
    /// token is minted — the waiting request consumes the approval
    /// directly, single-use by default.
    #[allow(clippy::too_many_arguments)]
    pub fn new_bound(
        requester: Principal,
        secret_ref: String,
        justification: String,
        approvers: Vec<String>,
        min_approvals: u32,
        grant_ttl_secs: u64,
        request_hash: String,
        bound_request: BoundRequest,
    ) -> Self {
        Self::new_bound_inner(
            requester,
            secret_ref,
            justification,
            vec!["proxy".to_string()],
            approvers,
            min_approvals,
            grant_ttl_secs,
            Some(request_hash),
            Some(bound_request),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_bound_inner(
        requester: Principal,
        secret_ref: String,
        justification: String,
        delivery_modes: Vec<String>,
        approvers: Vec<String>,
        min_approvals: u32,
        grant_ttl_secs: u64,
        request_hash: Option<String>,
        bound_request: Option<BoundRequest>,
    ) -> Self {
        let now = unix_now();
        Self {
            id: uuid::Uuid::now_v7().to_string(),
            object: "approval".to_string(),
            secret_ref,
            requester,
            justification,
            delivery_modes,
            approvers,
            min_approvals,
            grant_ttl_secs,
            request_hash,
            bound_request,
            max_uses: 1,
            uses: 0,
            status: ApprovalStatus::Pending,
            decisions: Vec::new(),
            grant_token: None,
            created_at: now,
            expires_at: now + PENDING_TTL.as_secs(),
            decided_at: None,
        }
    }

    /// True when this approval is bound to an exact upstream request
    /// hash (`approval_binding: exact_request`).
    #[must_use]
    pub fn is_bound(&self) -> bool {
        self.request_hash.is_some()
    }

    /// Burn one use of a bound approval. Returns false when the
    /// approval is not approved or `max_uses` is exhausted — callers
    /// must treat that as "needs a fresh approval".
    pub fn try_consume(&mut self) -> bool {
        if self.status != ApprovalStatus::Approved || self.uses >= self.max_uses {
            return false;
        }
        self.uses += 1;
        true
    }

    /// Atomically verify and consume one use of an `exact_request`
    /// approval. Enforces requester, secret_ref, request_hash, TTL
    /// since approval, and single-use `max_uses`.
    pub fn try_consume_bound(
        &mut self,
        requester_id: &str,
        secret_ref: &str,
        request_hash: &str,
        now: u64,
    ) -> Result<(), &'static str> {
        if !self.is_bound() {
            return Err("approval is not bound to an exact request");
        }
        if self.requester.id != requester_id {
            return Err("approval belongs to a different principal");
        }
        if self.secret_ref != secret_ref {
            return Err("approval is for a different secret_ref");
        }
        if self.request_hash.as_deref() != Some(request_hash) {
            return Err("request does not match approved request digest");
        }
        if self.effective_status(now) != ApprovalStatus::Approved {
            return Err("approval is not in approved state");
        }
        let grant_deadline = self
            .decided_at
            .unwrap_or(self.created_at)
            .saturating_add(self.grant_ttl_secs);
        if now > grant_deadline {
            return Err("approved grant has expired");
        }
        if !self.try_consume() {
            return Err("approval has already been consumed");
        }
        Ok(())
    }

    /// Lazily expire: pending past `expires_at` reports `Expired`.
    /// Callers persist the transition via the store.
    #[must_use]
    pub fn effective_status(&self, now: u64) -> ApprovalStatus {
        match self.status {
            ApprovalStatus::Pending if now >= self.expires_at => ApprovalStatus::Expired,
            s => s,
        }
    }

    /// Count of distinct approvers who voted "approved".
    #[must_use]
    pub fn approved_count(&self) -> usize {
        let mut ids: Vec<&str> = self
            .decisions
            .iter()
            .filter(|d| d.decision == "approved")
            .map(|d| d.approver_id.as_str())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids.len()
    }

    /// Record an approve/deny decision. Returns `Ok(true)` when the
    /// quorum was reached and the approval should be finalized
    /// (grant minted by the caller, which owns the signing key).
    /// Any single "denied" vote rejects the request immediately.
    pub fn record_decision(
        &mut self,
        approver: &Principal,
        approve: bool,
        note: Option<String>,
        now: u64,
    ) -> Result<bool, ApprovalError> {
        let status = self.effective_status(now);
        if status != ApprovalStatus::Pending {
            return Err(ApprovalError::NotPending(status.as_str().to_string()));
        }
        if !self.approvers.iter().any(|a| approver_matches(a, approver)) {
            return Err(ApprovalError::NotApprover(approver.id.clone()));
        }
        let self_approval = approver.id == self.requester.id;
        let break_glass = self_approval
            && approver
                .attributes
                .get("break_glass")
                .map(|v| v == "true")
                .unwrap_or(false);
        if self_approval && !break_glass {
            return Err(ApprovalError::SelfApproval);
        }
        if self.decisions.iter().any(|d| d.approver_id == approver.id) {
            return Err(ApprovalError::DuplicateDecision(approver.id.clone()));
        }

        self.decisions.push(ApprovalDecision {
            approver_id: approver.id.clone(),
            decision: if approve { "approved" } else { "denied" }.to_string(),
            note,
            break_glass,
            at: now,
        });

        if !approve {
            self.status = ApprovalStatus::Denied;
            self.decided_at = Some(now);
            return Ok(false);
        }
        if self.approved_count() as u32 >= self.min_approvals {
            self.status = ApprovalStatus::Approved;
            self.decided_at = Some(now);
            return Ok(true);
        }
        Ok(false)
    }
}

/// Does an approver pattern match this principal? Patterns are either
/// an exact principal id or `role:<name>` matched against the
/// principal's `role` attribute (comma-separated `roles` also works).
#[must_use]
pub fn approver_matches(pattern: &str, principal: &Principal) -> bool {
    if pattern == principal.id {
        return true;
    }
    if let Some(role) = pattern.strip_prefix("role:") {
        if principal.attributes.get("role").map(String::as_str) == Some(role) {
            return true;
        }
        return principal
            .attributes
            .get("roles")
            .map(|roles| crate::rbac::multi_attr_contains(roles, role))
            .unwrap_or(false);
    }
    false
}

/// Persistent store: one JSON document, rewritten atomically on
/// every mutation. Approval volume is low — full-file writes are
/// simpler and safer than a partial-update format.
pub struct ApprovalStore {
    path: PathBuf,
    approvals: Vec<Approval>,
}

impl std::fmt::Debug for ApprovalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalStore")
            .field("path", &self.path)
            .field("approvals", &self.approvals.len())
            .finish()
    }
}

impl ApprovalStore {
    /// Load existing approvals; a missing file starts empty.
    pub fn load(path: impl Into<PathBuf>) -> Result<Self, ApprovalError> {
        let path = path.into();
        let approvals = match std::fs::read_to_string(&path) {
            Ok(text) if !text.trim().is_empty() => serde_json::from_str(&text)?,
            _ => Vec::new(),
        };
        Ok(Self { path, approvals })
    }

    pub fn get(&self, id: &str) -> Option<&Approval> {
        self.approvals.iter().find(|a| a.id == id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut Approval> {
        self.approvals.iter_mut().find(|a| a.id == id)
    }

    /// All approvals, newest first. `status` filters on the *effective*
    /// status (pending past expiry reports as expired).
    pub fn list(&self, status: Option<ApprovalStatus>) -> Vec<&Approval> {
        let now = unix_now();
        let mut v: Vec<&Approval> = self
            .approvals
            .iter()
            .filter(|a| status.is_none_or(|s| a.effective_status(now) == s))
            .collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        v
    }

    pub fn insert(&mut self, approval: Approval) -> Result<(), ApprovalError> {
        self.approvals.push(approval);
        self.save()
    }

    /// Persist current state atomically: write temp file in the same
    /// directory, then rename. Restrictive perms (0600) — grant tokens
    /// live in this file.
    ///
    /// Request bodies are dropped here once an approval stops being
    /// pending, so they never outlive the decision they were kept for.
    pub fn save(&mut self) -> Result<(), ApprovalError> {
        let now = unix_now();
        for a in &mut self.approvals {
            if a.effective_status(now) != ApprovalStatus::Pending {
                if let Some(bound) = &mut a.bound_request {
                    bound.body = None;
                }
            }
        }
        let tmp = self.path.with_extension("json.tmp");
        let text = serde_json::to_string_pretty(&self.approvals)?;
        std::fs::write(&tmp, text)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// Mark a pending approval expired if its window passed.
    /// Returns true when a transition was persisted.
    pub fn expire_if_needed(&mut self, id: &str) -> Result<bool, ApprovalError> {
        let now = unix_now();
        let changed = match self.get_mut(id) {
            Some(a) if a.effective_status(now) == ApprovalStatus::Expired => {
                a.status = ApprovalStatus::Expired;
                a.decided_at = Some(now);
                true
            }
            _ => false,
        };
        if changed {
            self.save()?;
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyden_types::PrincipalType;

    fn principal(id: &str, attrs: &[(&str, &str)]) -> Principal {
        Principal {
            id: id.into(),
            principal_type: PrincipalType::Agent,
            attributes: attrs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    fn pending() -> Approval {
        Approval::new(
            principal("agent:x", &[]),
            "aws-sm/prod/key".into(),
            "incident 42".into(),
            vec!["proxy".into()],
            vec!["role:oncall".into(), "role:lead".into()],
            1,
            1800,
        )
    }

    #[test]
    fn approver_pattern_matching() {
        let p = principal("spiffe://x", &[("role", "oncall")]);
        assert!(approver_matches("role:oncall", &p));
        assert!(!approver_matches("role:lead", &p));
        assert!(approver_matches("spiffe://x", &p));
        let multi = principal("y", &[("roles", "dev, oncall ,ops")]);
        assert!(approver_matches("role:oncall", &multi));
        assert!(!approver_matches("role:lead", &multi));
    }

    #[test]
    fn quorum_requires_distinct_approvers() {
        // min_approvals=2 so the first vote stays pending.
        let mut a = Approval::new(
            principal("agent:x", &[]),
            "r".into(),
            "j".into(),
            vec![],
            vec!["role:oncall".into(), "role:lead".into()],
            2,
            60,
        );
        let now = unix_now();
        let oncall = principal("human:oncall", &[("role", "oncall")]);
        // Same approver twice doesn't count toward quorum.
        assert!(!a.record_decision(&oncall, true, None, now).unwrap());
        assert!(matches!(
            a.record_decision(&oncall, true, None, now),
            Err(ApprovalError::DuplicateDecision(_))
        ));
        assert_eq!(a.status, ApprovalStatus::Pending);
        assert_eq!(a.approved_count(), 1);
    }

    #[test]
    fn m_of_n_quorum() {
        let mut a = Approval::new(
            principal("agent:x", &[]),
            "r".into(),
            "j".into(),
            vec![],
            vec!["role:a".into(), "role:b".into()],
            2,
            60,
        );
        let now = unix_now();
        let a1 = principal("h1", &[("role", "a")]);
        let a2 = principal("h2", &[("role", "b")]);
        assert!(!a.record_decision(&a1, true, None, now).unwrap());
        assert_eq!(a.status, ApprovalStatus::Pending);
        assert!(a.record_decision(&a2, true, None, now).unwrap());
        assert_eq!(a.status, ApprovalStatus::Approved);
    }

    #[test]
    fn deny_rejects_immediately() {
        let mut a = pending();
        let lead = principal("h", &[("role", "lead")]);
        assert!(!a
            .record_decision(&lead, false, Some("no".into()), unix_now())
            .unwrap());
        assert_eq!(a.status, ApprovalStatus::Denied);
    }

    #[test]
    fn self_approval_denied_unless_break_glass() {
        // Requester is also a listed approver — self-approval must be
        // rejected unless they hold break_glass.
        let mut a2 = Approval::new(
            principal("agent:x", &[("role", "oncall")]),
            "r".into(),
            "j".into(),
            vec![],
            vec!["role:oncall".into()],
            1,
            60,
        );
        let now = unix_now();
        let requester = principal("agent:x", &[("role", "oncall")]);
        assert!(matches!(
            a2.record_decision(&requester, true, None, now),
            Err(ApprovalError::SelfApproval)
        ));
        // With break_glass attribute → allowed and flagged.
        let bg = principal("agent:x", &[("role", "oncall"), ("break_glass", "true")]);
        assert!(a2.record_decision(&bg, true, None, now).unwrap());
        assert_eq!(a2.status, ApprovalStatus::Approved);
        assert!(a2.decisions[0].break_glass);
    }

    #[test]
    fn pending_expires() {
        let mut a = pending();
        let past = a.expires_at + 1;
        assert_eq!(a.effective_status(past), ApprovalStatus::Expired);
        assert!(matches!(
            a.record_decision(&principal("h", &[("role", "lead")]), true, None, past),
            Err(ApprovalError::NotPending(_))
        ));
    }

    #[test]
    fn bound_approval_is_single_use() {
        let mut a = Approval::new_bound(
            principal("agent:x", &[]),
            "aws-sm/prod/key".into(),
            "live".into(),
            vec!["role:lead".into()],
            1,
            300,
            "deadbeef".into(),
            BoundRequest {
                method: "POST".into(),
                host: "api.stripe.com".into(),
                path: "/v1/refunds".into(),
                body_sha256: "cafe".into(),
                body: None,
            },
        );
        let now = unix_now();
        // Pending approvals can't be consumed.
        assert!(!a.try_consume());
        let lead = principal("h", &[("role", "lead")]);
        assert!(a.record_decision(&lead, true, None, now).unwrap());
        // Mismatched requester, secret, or digest all fail closed without burning uses.
        assert!(a
            .try_consume_bound("agent:other", "aws-sm/prod/key", "deadbeef", now)
            .is_err());
        assert!(a
            .try_consume_bound("agent:x", "aws-sm/prod/other", "deadbeef", now)
            .is_err());
        assert!(a
            .try_consume_bound("agent:x", "aws-sm/prod/key", "tampered", now)
            .is_err());
        // Past grant TTL fails without burning uses.
        assert!(a
            .try_consume_bound("agent:x", "aws-sm/prod/key", "deadbeef", now + 301)
            .is_err());
        assert_eq!(a.uses, 0);
        // Exact match consumes once.
        assert!(a
            .try_consume_bound("agent:x", "aws-sm/prod/key", "deadbeef", now)
            .is_ok());
        // Second consume fails — the grant is burned.
        assert!(a
            .try_consume_bound("agent:x", "aws-sm/prod/key", "deadbeef", now)
            .is_err());
        assert_eq!(a.uses, 1);
    }

    #[test]
    fn store_roundtrip() {
        let dir = std::env::temp_dir().join(format!("keyden-test-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("approvals.json");
        let mut store = ApprovalStore::load(&path).unwrap();
        store.insert(pending()).unwrap();
        drop(store);
        let store = ApprovalStore::load(&path).unwrap();
        assert_eq!(store.list(None).len(), 1);
        assert_eq!(store.list(Some(ApprovalStatus::Pending)).len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn request_body_is_kept_only_while_pending() {
        let dir = std::env::temp_dir().join(format!("keyden-preview-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("approvals.json");
        let mut store = ApprovalStore::load(&path).unwrap();
        let mut a = pending();
        a.bound_request = Some(BoundRequest {
            method: "POST".into(),
            host: "api.stripe.com".into(),
            path: "/v1/refunds".into(),
            body_sha256: "x".into(),
            body: BodyPreview::new(br#"{"amount":4200}"#, Some("application/json")),
        });
        let id = a.id.clone();
        store.insert(a).unwrap();
        assert!(std::fs::read_to_string(&path).unwrap().contains("4200"));

        store
            .get_mut(&id)
            .unwrap()
            .record_decision(
                &principal("h", &[("role", "lead")]),
                false,
                None,
                unix_now(),
            )
            .unwrap();
        store.save().unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("4200"));
        assert!(store
            .get(&id)
            .unwrap()
            .bound_request
            .as_ref()
            .unwrap()
            .body
            .is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn preview_is_bounded_and_flags_what_it_leaves_out() {
        assert_eq!(BodyPreview::new(b"", None), None);
        let long = "é".repeat(MAX_PREVIEW_BYTES);
        let p = BodyPreview::new(long.as_bytes(), None).unwrap();
        assert!(p.truncated && p.text.unwrap().len() <= MAX_PREVIEW_BYTES);
        assert_eq!(p.size, long.len());
        let binary = BodyPreview::new(&[0xff, 0xfe], None).unwrap();
        assert_eq!((binary.text, binary.truncated), (None, false));
    }
}
