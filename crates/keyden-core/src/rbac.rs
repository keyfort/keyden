//! Per-operator RBAC for Keyden's `/admin/v1/*` control plane.
//!
//! Replaces the single shared `X-Admin-Token` with least-privilege,
//! operator-attributed authorization backed by cryptographically
//! verified mTLS client certificates or OIDC-exchanged Bearer JWTs.
//!
//! Modeled after production OSS control planes (Kubernetes
//! `AuthenticationConfiguration` + RBAC, HashiCorp Vault / OpenBao OIDC
//! bound claims, Teleport, and ArgoCD), with explicit hardening against
//! common OIDC RBAC pitfalls:
//!
//! - **Fail-closed validation**: empty `match`, wildcard-only `principal_id: "*"`,
//!   unknown roles/permissions, or `email`/`group` selectors without an explicit
//!   `issuer` (cross-IdP spoofing) are all rejected at load time.
//! - **Deny-wins**: `effect: deny` bindings always override `allow` bindings.
//! - **Auth-method & MFA pinning**: bindings can require `auth_methods: ["mtls"]`,
//!   OIDC `require_mfa: true` (RFC 8176 `amr`), `required_acr` (e.g. Okta `"phr"`),
//!   and fresh-login `max_auth_age_secs` (`auth_time`).
//! - **Delimiter-injection safe**: multi-valued OIDC claims (`groups`, `roles`,
//!   `amr`) are decoded as JSON arrays when JSON-encoded, preventing a group
//!   named `"foo,admin"` from forging `"admin"` membership.
//! - **Custom roles + built-in roles**: supports both built-in roles
//!   (`super_admin`, `auditor`, `approver`, `security_responder`, `policy_admin`)
//!   and user-defined `roles:` in the same YAML/JSON document.
//!
//! Example (`KEYDEN_ADMIN_RBAC_FILE`):
//!
//! ```yaml
//! version: "1"
//! roles:
//!   release_manager:
//!     - policies:read
//!     - services:read
//!     - services:write
//! bindings:
//!   - name: platform-lead
//!     match:
//!       principal_id: "spiffe://acme.corp/human/alice"
//!     auth_methods: ["mtls"]
//!     roles: ["super_admin"]
//!
//!   - name: secops-oncall
//!     match:
//!       issuer: "https://acme.okta.com/oauth2/default"
//!       group: "keyden-secops"
//!     require_mfa: true
//!     max_auth_age_secs: 3600
//!     roles: ["security_responder"]
//!
//!   - name: deny-contractors
//!     effect: deny
//!     match:
//!       issuer: "https://acme.okta.com/oauth2/default"
//!       group: "contractors"
//!     permissions: ["*"]
//! ```

use keyden_types::{Principal, PrincipalType};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::policy::wildcard_match;

/// Fine-grained capability required to invoke an `/admin/v1/*` endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AdminPermission {
    All,
    AuditRead,
    PoliciesRead,
    PoliciesWrite,
    ServicesRead,
    ServicesWrite,
    ConnectorsRead,
    ApprovalsRead,
    ApprovalsDecide,
    WebhooksRead,
    WebhooksWrite,
    PrincipalsRead,
    PrincipalsWrite,
    SessionsRead,
    SessionsWrite,
    RevocationsRead,
    RevocationsWrite,
    BreakglassIssue,
    RbacRead,
    RbacWrite,
}

impl AdminPermission {
    pub const ALL_CONCRETE: &'static [AdminPermission] = &[
        Self::AuditRead,
        Self::PoliciesRead,
        Self::PoliciesWrite,
        Self::ServicesRead,
        Self::ServicesWrite,
        Self::ConnectorsRead,
        Self::ApprovalsRead,
        Self::ApprovalsDecide,
        Self::WebhooksRead,
        Self::WebhooksWrite,
        Self::PrincipalsRead,
        Self::PrincipalsWrite,
        Self::SessionsRead,
        Self::SessionsWrite,
        Self::RevocationsRead,
        Self::RevocationsWrite,
        Self::BreakglassIssue,
        Self::RbacRead,
        Self::RbacWrite,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "*",
            Self::AuditRead => "audit:read",
            Self::PoliciesRead => "policies:read",
            Self::PoliciesWrite => "policies:write",
            Self::ServicesRead => "services:read",
            Self::ServicesWrite => "services:write",
            Self::ConnectorsRead => "connectors:read",
            Self::ApprovalsRead => "approvals:read",
            Self::ApprovalsDecide => "approvals:decide",
            Self::WebhooksRead => "webhooks:read",
            Self::WebhooksWrite => "webhooks:write",
            Self::PrincipalsRead => "principals:read",
            Self::PrincipalsWrite => "principals:write",
            Self::SessionsRead => "sessions:read",
            Self::SessionsWrite => "sessions:write",
            Self::RevocationsRead => "revocations:read",
            Self::RevocationsWrite => "revocations:write",
            Self::BreakglassIssue => "breakglass:issue",
            Self::RbacRead => "rbac:read",
            Self::RbacWrite => "rbac:write",
        }
    }

    pub fn parse(s: &str) -> Result<Self, RbacError> {
        match s.trim() {
            "*" => Ok(Self::All),
            "audit:read" => Ok(Self::AuditRead),
            "policies:read" => Ok(Self::PoliciesRead),
            "policies:write" => Ok(Self::PoliciesWrite),
            "services:read" => Ok(Self::ServicesRead),
            "services:write" => Ok(Self::ServicesWrite),
            "connectors:read" => Ok(Self::ConnectorsRead),
            "approvals:read" => Ok(Self::ApprovalsRead),
            "approvals:decide" => Ok(Self::ApprovalsDecide),
            "webhooks:read" => Ok(Self::WebhooksRead),
            "webhooks:write" => Ok(Self::WebhooksWrite),
            "principals:read" => Ok(Self::PrincipalsRead),
            "principals:write" => Ok(Self::PrincipalsWrite),
            "sessions:read" => Ok(Self::SessionsRead),
            "sessions:write" => Ok(Self::SessionsWrite),
            "revocations:read" => Ok(Self::RevocationsRead),
            "revocations:write" => Ok(Self::RevocationsWrite),
            "breakglass:issue" => Ok(Self::BreakglassIssue),
            "rbac:read" => Ok(Self::RbacRead),
            "rbac:write" => Ok(Self::RbacWrite),
            other => Err(RbacError::Validation(format!(
                "unknown admin permission '{other}'"
            ))),
        }
    }
}

/// Built-in least-privilege admin roles that expand into sets of
/// [`AdminPermission`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminRole {
    SuperAdmin,
    Auditor,
    Approver,
    SecurityResponder,
    PolicyAdmin,
}

impl AdminRole {
    pub fn parse(s: &str) -> Result<Self, RbacError> {
        match s.trim() {
            "super_admin" | "admin" => Ok(Self::SuperAdmin),
            "auditor" => Ok(Self::Auditor),
            "approver" => Ok(Self::Approver),
            "security_responder" => Ok(Self::SecurityResponder),
            "policy_admin" => Ok(Self::PolicyAdmin),
            other => Err(RbacError::Validation(format!(
                "unknown admin role '{other}' \
                 (want super_admin|auditor|approver|security_responder|policy_admin or a custom role)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SuperAdmin => "super_admin",
            Self::Auditor => "auditor",
            Self::Approver => "approver",
            Self::SecurityResponder => "security_responder",
            Self::PolicyAdmin => "policy_admin",
        }
    }

    pub fn permissions(self) -> &'static [AdminPermission] {
        match self {
            Self::SuperAdmin => &[AdminPermission::All],
            Self::Auditor => &[
                AdminPermission::AuditRead,
                AdminPermission::PoliciesRead,
                AdminPermission::ServicesRead,
                AdminPermission::ConnectorsRead,
                AdminPermission::ApprovalsRead,
                AdminPermission::WebhooksRead,
                AdminPermission::PrincipalsRead,
                AdminPermission::SessionsRead,
                AdminPermission::RevocationsRead,
                AdminPermission::RbacRead,
            ],
            Self::Approver => &[
                AdminPermission::ApprovalsRead,
                AdminPermission::ApprovalsDecide,
                AdminPermission::AuditRead,
            ],
            Self::SecurityResponder => &[
                AdminPermission::AuditRead,
                AdminPermission::ApprovalsRead,
                AdminPermission::PrincipalsRead,
                AdminPermission::PrincipalsWrite,
                AdminPermission::SessionsRead,
                AdminPermission::SessionsWrite,
                AdminPermission::RevocationsRead,
                AdminPermission::RevocationsWrite,
                AdminPermission::BreakglassIssue,
            ],
            Self::PolicyAdmin => &[
                AdminPermission::PoliciesRead,
                AdminPermission::PoliciesWrite,
                AdminPermission::ServicesRead,
                AdminPermission::ServicesWrite,
                AdminPermission::ConnectorsRead,
                AdminPermission::AuditRead,
            ],
        }
    }
}

/// Effect of an admin RBAC binding (`allow` or `deny`; deny always wins).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BindingEffect {
    #[default]
    Allow,
    Deny,
}

impl BindingEffect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// Per-request authentication context supplied to [`AdminRbacPolicy::authorize`].
#[derive(Debug, Clone, Copy)]
pub struct AdminAuthContext<'a> {
    /// Verified transport/token authentication method (`"mtls"` or `"bearer_jwt"`).
    pub auth_method: &'a str,
    /// Current Unix timestamp in seconds (used to validate `max_auth_age_secs`).
    pub now_unix: u64,
}

/// Outcome of evaluating [`AdminRbacPolicy::authorize`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RbacDecision<'a> {
    Allowed { binding: &'a str },
    ExplicitDeny { binding: &'a str },
    NoMatch,
}

#[derive(Debug, thiserror::Error)]
pub enum RbacError {
    #[error("failed to read RBAC file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse RBAC policy: {0}")]
    Parse(String),
    #[error("invalid RBAC policy: {0}")]
    Validation(String),
}

// ---------- Multi-value attribute helper (JSON array or legacy CSV) ----------

/// Check whether `raw` (either a JSON string array `["a","b"]` emitted
/// by Keyden's OIDC mapper, or a legacy comma-separated string `"a, b"`
/// from Slack/static config) contains `expected` as an exact element.
///
/// Using JSON arrays for OIDC claims prevents comma-delimiter injection
/// where an IdP group named `"foo,admin"` would otherwise forge `"admin"`.
pub fn multi_attr_contains(raw: &str, expected: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        if let Ok(items) = serde_json::from_str::<Vec<String>>(trimmed) {
            return items.iter().any(|item| item == expected);
        }
        // Malformed `[...` fails closed rather than splitting on commas.
        return false;
    }
    trimmed
        .split(',')
        .map(str::trim)
        .any(|item| item == expected)
}

fn multi_attr_items(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        if let Ok(items) = serde_json::from_str::<Vec<String>>(trimmed) {
            return items;
        }
        return Vec::new();
    }
    trimmed
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// RFC 8176 `amr` MFA check: returns true if the IdP asserted explicit
/// multi-factor authentication (`"mfa"`), a hardware/phishing-resistant
/// key (`"hwk"`, `"fido"`, `"sc"`, `"mca"`), an OTP/TOTP/push factor
/// (`"otp"`, `"swk"`), or at least two distinct authentication factors.
fn has_oidc_mfa(principal: &Principal) -> bool {
    let Some(raw) = principal.attributes.get("amr") else {
        return false;
    };
    let items = multi_attr_items(raw);
    if items.is_empty() {
        return false;
    }
    let strong_single = items.iter().any(|m| {
        matches!(
            m.as_str(),
            "mfa" | "hwk" | "fido" | "otp" | "swk" | "sc" | "mca"
        )
    });
    if strong_single {
        return true;
    }
    let distinct: BTreeSet<&str> = items.iter().map(String::as_str).collect();
    distinct.len() >= 2
}

// ---------- Wire / file schema ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RbacFile {
    #[serde(default = "default_version")]
    version: String,
    #[serde(default)]
    roles: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    bindings: Vec<RawBinding>,
}

fn default_version() -> String {
    "1".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBinding {
    name: String,
    #[serde(default)]
    effect: BindingEffect,
    #[serde(rename = "match")]
    matcher: BindingMatch,
    /// Optional restriction on authentication transport (`"mtls"`, `"bearer_jwt"`).
    #[serde(default)]
    auth_methods: Vec<String>,
    /// Require RFC 8176 OIDC MFA evidence (`amr` claim) on this binding.
    #[serde(default)]
    require_mfa: bool,
    /// Optional exact OIDC `acr` claim required (e.g. Okta `"phr"`).
    #[serde(default)]
    required_acr: Option<String>,
    /// Optional maximum age in seconds since OIDC `auth_time` (fresh login).
    #[serde(default)]
    max_auth_age_secs: Option<u64>,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    permissions: Vec<String>,
}

/// Selector predicates for an admin RBAC binding. All specified fields
/// are ANDed together; at least one selector must be set (fail-closed).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BindingMatch {
    /// Glob pattern against `principal.id` (e.g. `"spiffe://acme.corp/human/*"`
    /// or exact `"oidc:acme.okta.com:alice@acme.com"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    /// Exact principal type (`human` | `workload` | `agent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_type: Option<PrincipalType>,
    /// Exact OIDC `issuer` attribute (from `KEYDEN_OIDC_ISSUERS`).
    /// Required whenever `email` or `group` is set (prevents cross-issuer spoofing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Exact group membership in `principal.attributes["groups"]`
    /// (populated from OIDC `groups` claim). Requires `issuer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Exact role membership in `principal.attributes["roles"]`
    /// (populated from OIDC `roles` claim or Slack user map).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Exact verified email match against `principal.attributes["email"]`.
    /// Requires `issuer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Additional attribute matches (`key -> expected value`; supports
    /// JSON-array and CSV multi-valued attributes as well as exact strings).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
}

impl BindingMatch {
    fn is_empty(&self) -> bool {
        self.principal_id.is_none()
            && self.principal_type.is_none()
            && self.issuer.is_none()
            && self.group.is_none()
            && self.role.is_none()
            && self.email.is_none()
            && self.attributes.is_empty()
    }

    fn is_unconstrained_wildcard(&self) -> bool {
        matches!(self.principal_id.as_deref(), Some("*"))
            && self.principal_type.is_none()
            && self.issuer.is_none()
            && self.group.is_none()
            && self.role.is_none()
            && self.email.is_none()
            && self.attributes.is_empty()
    }

    fn matches(&self, principal: &Principal) -> bool {
        if let Some(ref pat) = self.principal_id {
            if !wildcard_match(pat, &principal.id) {
                return false;
            }
        }
        if let Some(pt) = self.principal_type {
            if principal.principal_type != pt {
                return false;
            }
        }
        if let Some(ref iss) = self.issuer {
            if principal.attributes.get("issuer").map(String::as_str) != Some(iss.as_str()) {
                return false;
            }
        }
        if let Some(ref grp) = self.group {
            let Some(raw) = principal.attributes.get("groups") else {
                return false;
            };
            if !multi_attr_contains(raw, grp) {
                return false;
            }
        }
        if let Some(ref role) = self.role {
            let Some(raw) = principal.attributes.get("roles") else {
                return false;
            };
            if !multi_attr_contains(raw, role) {
                return false;
            }
        }
        if let Some(ref email) = self.email {
            if principal.attributes.get("email").map(String::as_str) != Some(email.as_str()) {
                return false;
            }
        }
        for (k, expected) in &self.attributes {
            let Some(actual) = principal.attributes.get(k) else {
                return false;
            };
            if actual != expected && !multi_attr_contains(actual, expected) {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone)]
pub struct AdminBinding {
    pub name: String,
    pub effect: BindingEffect,
    pub matcher: BindingMatch,
    pub auth_methods: Vec<String>,
    pub require_mfa: bool,
    pub required_acr: Option<String>,
    pub max_auth_age_secs: Option<u64>,
    pub role_names: Vec<String>,
    pub permissions: BTreeSet<AdminPermission>,
}

impl AdminBinding {
    fn covers(&self, perm: AdminPermission) -> bool {
        self.permissions.contains(&AdminPermission::All) || self.permissions.contains(&perm)
    }

    fn matches_request(&self, principal: &Principal, auth: AdminAuthContext<'_>) -> bool {
        if !self.matcher.matches(principal) {
            return false;
        }
        if !self.auth_methods.is_empty() && !self.auth_methods.iter().any(|m| m == auth.auth_method)
        {
            return false;
        }
        if self.require_mfa && !has_oidc_mfa(principal) {
            return false;
        }
        if let Some(ref acr) = self.required_acr {
            if principal.attributes.get("acr").map(String::as_str) != Some(acr.as_str()) {
                return false;
            }
        }
        if let Some(max_age) = self.max_auth_age_secs {
            let Some(auth_time) = principal
                .attributes
                .get("auth_time")
                .and_then(|s| s.parse::<u64>().ok())
            else {
                return false;
            };
            // Reject timestamps far in the future (>60s clock skew) or older than max_age.
            if auth_time > auth.now_unix.saturating_add(60) {
                return false;
            }
            if auth.now_unix.saturating_sub(auth_time) > max_age {
                return false;
            }
        }
        true
    }
}

/// Read-only summary of a binding returned by `GET /admin/v1/rbac`.
#[derive(Debug, Clone, Serialize)]
pub struct BindingSummary {
    pub name: String,
    pub effect: BindingEffect,
    #[serde(rename = "match")]
    pub matcher: BindingMatch,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub auth_methods: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub require_mfa: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_acr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_auth_age_secs: Option<u64>,
    pub roles: Vec<String>,
    pub permissions: Vec<&'static str>,
}

/// Compiled admin RBAC policy.
#[derive(Debug, Clone, Default)]
pub struct AdminRbacPolicy {
    bindings: Vec<AdminBinding>,
}

impl AdminRbacPolicy {
    pub fn empty() -> Self {
        Self {
            bindings: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    /// Load and strictly validate an RBAC policy from a YAML or JSON file.
    pub fn load_file(path: &Path) -> Result<Self, RbacError> {
        let raw = std::fs::read_to_string(path).map_err(|source| RbacError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::parse_str(&raw)
    }

    /// Parse and validate an RBAC policy document (YAML or JSON).
    pub fn parse_str(raw: &str) -> Result<Self, RbacError> {
        let file: RbacFile =
            serde_yaml::from_str(raw).map_err(|e| RbacError::Parse(e.to_string()))?;
        if file.version != "1" {
            return Err(RbacError::Validation(format!(
                "unsupported RBAC policy version '{}' (expected \"1\")",
                file.version
            )));
        }

        // Validate custom roles (cannot shadow built-in roles; fail closed on bad permissions).
        let mut custom_roles: BTreeMap<String, Vec<AdminPermission>> = BTreeMap::new();
        for (role_name, perm_strs) in file.roles {
            let name = role_name.trim().to_string();
            if name.is_empty() {
                return Err(RbacError::Validation(
                    "custom role name must not be empty".into(),
                ));
            }
            if AdminRole::parse(&name).is_ok() {
                return Err(RbacError::Validation(format!(
                    "custom role '{name}' cannot shadow built-in role"
                )));
            }
            if perm_strs.is_empty() {
                return Err(RbacError::Validation(format!(
                    "custom role '{name}' must grant at least one permission"
                )));
            }
            let mut perms = Vec::with_capacity(perm_strs.len());
            for p in &perm_strs {
                perms.push(AdminPermission::parse(p)?);
            }
            custom_roles.insert(name, perms);
        }

        let mut bindings = Vec::with_capacity(file.bindings.len());
        let mut seen_names = BTreeSet::new();
        for b in file.bindings {
            let name = b.name.trim().to_string();
            if name.is_empty() {
                return Err(RbacError::Validation(
                    "binding name must not be empty".into(),
                ));
            }
            if !seen_names.insert(name.clone()) {
                return Err(RbacError::Validation(format!(
                    "duplicate binding name '{name}'"
                )));
            }
            if b.matcher.is_empty() {
                return Err(RbacError::Validation(format!(
                    "binding '{name}' has an empty match block (at least one selector is required)"
                )));
            }
            if b.matcher.is_unconstrained_wildcard() {
                return Err(RbacError::Validation(format!(
                    "binding '{name}' cannot use unconstrained principal_id: \"*\" without additional selectors"
                )));
            }
            // Cross-issuer spoofing prevention: OIDC-asserted `email` and `group`
            // claims MUST be pinned to an explicit `issuer`.
            if (b.matcher.email.is_some() || b.matcher.group.is_some())
                && b.matcher.issuer.is_none()
            {
                return Err(RbacError::Validation(format!(
                    "binding '{name}' uses email/group selector without match.issuer \
                     (pin issuer to prevent cross-IdP claim spoofing)"
                )));
            }
            for m in &b.auth_methods {
                if m != "mtls" && m != "bearer_jwt" {
                    return Err(RbacError::Validation(format!(
                        "binding '{name}' has unknown auth_method '{m}' (want mtls|bearer_jwt)"
                    )));
                }
            }
            if b.max_auth_age_secs == Some(0) {
                return Err(RbacError::Validation(format!(
                    "binding '{name}' max_auth_age_secs must be > 0"
                )));
            }
            if b.roles.is_empty() && b.permissions.is_empty() {
                return Err(RbacError::Validation(format!(
                    "binding '{name}' must grant or deny at least one role or permission"
                )));
            }

            let mut role_names = Vec::with_capacity(b.roles.len());
            let mut perms = BTreeSet::new();
            for r in &b.roles {
                let r_trimmed = r.trim();
                if let Ok(builtin) = AdminRole::parse(r_trimmed) {
                    for &p in builtin.permissions() {
                        perms.insert(p);
                    }
                    role_names.push(builtin.as_str().to_string());
                } else if let Some(custom) = custom_roles.get(r_trimmed) {
                    for &p in custom {
                        perms.insert(p);
                    }
                    role_names.push(r_trimmed.to_string());
                } else {
                    return Err(RbacError::Validation(format!(
                        "unknown admin role '{r_trimmed}' \
                         (want super_admin|auditor|approver|security_responder|policy_admin or a custom role)"
                    )));
                }
            }
            for p in &b.permissions {
                perms.insert(AdminPermission::parse(p)?);
            }

            bindings.push(AdminBinding {
                name,
                effect: b.effect,
                matcher: b.matcher,
                auth_methods: b.auth_methods,
                require_mfa: b.require_mfa,
                required_acr: b.required_acr,
                max_auth_age_secs: b.max_auth_age_secs,
                role_names,
                permissions: perms,
            });
        }

        Ok(Self { bindings })
    }

    /// Evaluate whether `principal` under `auth` is authorized for `perm`.
    /// **Deny always wins**: any matching `effect: deny` binding covering
    /// `perm` overrides all matching `allow` bindings.
    pub fn authorize(
        &self,
        principal: &Principal,
        auth: AdminAuthContext<'_>,
        perm: AdminPermission,
    ) -> RbacDecision<'_> {
        if let Some(deny) = self.bindings.iter().find(|b| {
            b.effect == BindingEffect::Deny && b.covers(perm) && b.matches_request(principal, auth)
        }) {
            return RbacDecision::ExplicitDeny {
                binding: deny.name.as_str(),
            };
        }
        if let Some(allow) = self.bindings.iter().find(|b| {
            b.effect == BindingEffect::Allow && b.covers(perm) && b.matches_request(principal, auth)
        }) {
            return RbacDecision::Allowed {
                binding: allow.name.as_str(),
            };
        }
        RbacDecision::NoMatch
    }

    /// Compute the sorted effective concrete permissions granted to `principal`
    /// under `auth`, respecting deny-wins and auth/MFA constraints.
    pub fn effective_permissions(
        &self,
        principal: &Principal,
        auth: AdminAuthContext<'_>,
    ) -> Vec<&'static str> {
        AdminPermission::ALL_CONCRETE
            .iter()
            .copied()
            .filter(|&p| {
                matches!(
                    self.authorize(principal, auth, p),
                    RbacDecision::Allowed { .. }
                )
            })
            .map(AdminPermission::as_str)
            .collect()
    }

    /// Return names of all allow bindings currently matching `principal` + `auth`.
    pub fn matching_bindings(
        &self,
        principal: &Principal,
        auth: AdminAuthContext<'_>,
    ) -> Vec<&str> {
        self.bindings
            .iter()
            .filter(|b| b.effect == BindingEffect::Allow && b.matches_request(principal, auth))
            .map(|b| b.name.as_str())
            .collect()
    }

    /// Read-only summary of all configured bindings for `GET /admin/v1/rbac`.
    pub fn summaries(&self) -> Vec<BindingSummary> {
        self.bindings
            .iter()
            .map(|b| BindingSummary {
                name: b.name.clone(),
                effect: b.effect,
                matcher: b.matcher.clone(),
                auth_methods: b.auth_methods.clone(),
                require_mfa: b.require_mfa,
                required_acr: b.required_acr.clone(),
                max_auth_age_secs: b.max_auth_age_secs,
                roles: b.role_names.clone(),
                permissions: b.permissions.iter().map(|p| p.as_str()).collect(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_principal(id: &str, pt: PrincipalType, attrs: &[(&str, &str)]) -> Principal {
        Principal {
            id: id.into(),
            principal_type: pt,
            attributes: attrs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
        }
    }

    fn bearer_ctx(now: u64) -> AdminAuthContext<'static> {
        AdminAuthContext {
            auth_method: "bearer_jwt",
            now_unix: now,
        }
    }

    fn mtls_ctx(now: u64) -> AdminAuthContext<'static> {
        AdminAuthContext {
            auth_method: "mtls",
            now_unix: now,
        }
    }

    #[test]
    fn roles_custom_roles_mfa_auth_methods_and_deny_wins() {
        let yaml = r#"
version: "1"
roles:
  release_manager:
    - policies:read
    - services:read
    - services:write
bindings:
  - name: platform-lead
    match:
      principal_id: "spiffe://acme.corp/human/alice"
    auth_methods: ["mtls"]
    roles: ["super_admin"]

  - name: secops-oncall
    match:
      issuer: "https://acme.okta.com/oauth2/default"
      group: "keyden-secops"
    require_mfa: true
    required_acr: "phr"
    max_auth_age_secs: 3600
    roles: ["security_responder"]

  - name: deny-contractors
    effect: deny
    match:
      issuer: "https://acme.okta.com/oauth2/default"
      group: "contractors"
    permissions: ["*"]

  - name: release-eng
    match:
      principal_id: "oidc:acme.okta.com:dave@acme.com"
    roles: ["release_manager"]
"#;
        let policy = AdminRbacPolicy::parse_str(yaml).unwrap();
        let now = 1_700_001_000u64;

        // Alice requires mTLS — bearer_jwt alone is rejected, mTLS succeeds.
        let alice = mk_principal("spiffe://acme.corp/human/alice", PrincipalType::Human, &[]);
        assert_eq!(
            policy.authorize(&alice, bearer_ctx(now), AdminPermission::RbacWrite),
            RbacDecision::NoMatch
        );
        assert_eq!(
            policy.authorize(&alice, mtls_ctx(now), AdminPermission::RbacWrite),
            RbacDecision::Allowed {
                binding: "platform-lead"
            }
        );

        // Bob with fresh MFA + phr ACR succeeds.
        let bob_mfa = mk_principal(
            "oidc:acme.okta.com:bob@acme.com",
            PrincipalType::Human,
            &[
                ("issuer", "https://acme.okta.com/oauth2/default"),
                ("groups", r#"["engineering","keyden-secops"]"#),
                ("amr", r#"["pwd","hwk"]"#),
                ("acr", "phr"),
                ("auth_time", "1700000000"),
            ],
        );
        assert_eq!(
            policy.authorize(&bob_mfa, bearer_ctx(now), AdminPermission::PrincipalsWrite),
            RbacDecision::Allowed {
                binding: "secops-oncall"
            }
        );
        // Stale login (>3600s old) is rejected even with valid MFA!
        assert_eq!(
            policy.authorize(
                &bob_mfa,
                bearer_ctx(1_700_005_000),
                AdminPermission::PrincipalsWrite
            ),
            RbacDecision::NoMatch
        );
        // Password-only login (no MFA) is rejected!
        let bob_no_mfa = mk_principal(
            "oidc:acme.okta.com:bob@acme.com",
            PrincipalType::Human,
            &[
                ("issuer", "https://acme.okta.com/oauth2/default"),
                ("groups", r#"["keyden-secops"]"#),
                ("amr", r#"["pwd"]"#),
                ("acr", "phr"),
                ("auth_time", "1700000000"),
            ],
        );
        assert_eq!(
            policy.authorize(
                &bob_no_mfa,
                bearer_ctx(now),
                AdminPermission::PrincipalsWrite
            ),
            RbacDecision::NoMatch
        );

        // Explicit deny beats allow even when user is in keyden-secops with MFA!
        let contractor = mk_principal(
            "oidc:acme.okta.com:eve@acme.com",
            PrincipalType::Human,
            &[
                ("issuer", "https://acme.okta.com/oauth2/default"),
                ("groups", r#"["keyden-secops","contractors"]"#),
                ("amr", r#"["pwd","mfa"]"#),
                ("acr", "phr"),
                ("auth_time", "1700000000"),
            ],
        );
        assert_eq!(
            policy.authorize(
                &contractor,
                bearer_ctx(now),
                AdminPermission::PrincipalsWrite
            ),
            RbacDecision::ExplicitDeny {
                binding: "deny-contractors"
            }
        );
        assert!(policy
            .effective_permissions(&contractor, bearer_ctx(now))
            .is_empty());

        // Custom role works and stays least-privilege.
        let dave = mk_principal(
            "oidc:acme.okta.com:dave@acme.com",
            PrincipalType::Human,
            &[],
        );
        assert_eq!(
            policy.effective_permissions(&dave, bearer_ctx(now)),
            vec!["policies:read", "services:read", "services:write"]
        );
    }

    #[test]
    fn rejects_cross_issuer_spoofing_wildcard_and_shadowing() {
        // email without issuer MUST be rejected.
        assert!(AdminRbacPolicy::parse_str(
            r#"
version: "1"
bindings:
  - name: unpinned-email
    match:
      email: "alice@acme.com"
    roles: ["auditor"]
"#
        )
        .is_err());

        // group without issuer MUST be rejected.
        assert!(AdminRbacPolicy::parse_str(
            r#"
version: "1"
bindings:
  - name: unpinned-group
    match:
      group: "keyden-secops"
    roles: ["auditor"]
"#
        )
        .is_err());

        // Unconstrained principal_id: "*" MUST be rejected.
        assert!(AdminRbacPolicy::parse_str(
            r#"
version: "1"
bindings:
  - name: everyone
    match:
      principal_id: "*"
    roles: ["auditor"]
"#
        )
        .is_err());

        // Custom role shadowing built-in role MUST be rejected.
        assert!(AdminRbacPolicy::parse_str(
            r#"
version: "1"
roles:
  auditor: ["*"]
bindings: []
"#
        )
        .is_err());

        // Invalid auth_method MUST be rejected.
        assert!(AdminRbacPolicy::parse_str(
            r#"
version: "1"
bindings:
  - name: bad-auth
    match:
      principal_id: "human:alice"
    auth_methods: ["basic"]
    roles: ["auditor"]
"#
        )
        .is_err());
    }

    #[test]
    fn json_array_groups_block_comma_injection() {
        assert!(multi_attr_contains(
            r#"["a","keyden-secops"]"#,
            "keyden-secops"
        ));
        assert!(!multi_attr_contains(
            r#"["foo,keyden-secops"]"#,
            "keyden-secops"
        ));
        assert!(!multi_attr_contains(r#"["malformed"#, "malformed"));
        // Legacy CSV still works for non-OIDC attributes.
        assert!(multi_attr_contains("dev, oncall ,ops", "oncall"));
    }

    #[test]
    fn unknown_fields_are_refused() {
        let file = |binding: &str, matcher: &str| {
            format!(
                "version: \"1\"\nbindings:\n  - name: b\n    {binding}\n    \
                 match: {{ principal_id: \"spiffe://x/a\" {matcher} }}\n    roles: [auditor]\n"
            )
        };
        assert!(AdminRbacPolicy::parse_str(&file("", "")).is_ok());
        // Ignored, these would grant instead of deny, skip MFA, and match
        // more people.
        for (yaml, field) in [
            (file("efect: deny", ""), "efect"),
            (file("requires_mfa: true", ""), "requires_mfa"),
            (file("", ", roles: admin"), "roles"),
            (format!("binding: []\n{}", file("", "")), "binding"),
        ] {
            let e = AdminRbacPolicy::parse_str(&yaml).unwrap_err().to_string();
            assert!(e.contains(&format!("unknown field `{field}`")), "{e}");
        }
    }
}
