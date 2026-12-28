//! `/p/{service}/{*path}` — zero-rewrite service aliases (the
//! "Action-Bound Credential Firewall" data plane).
//!
//! A service maps a short name to a fixed upstream + backend secret
//! ref + credential template (see `KEYDEN_SERVICES_FILE`). Unmodified
//! SDKs/CLIs route through Keyden with one env var:
//!
//! ```text
//! STRIPE_API_BASE=https://keyden.internal/p/stripe
//! GITHUB_API_URL=https://keyden.internal/p/github
//! ```
//!
//! Security properties:
//! - Policy-gated per request: `access.secrets` + `access.delivery:
//!   proxy` + `access.actions` capability patterns
//!   (`"METHOD host/path-glob"`) + `access.upstreams` egress rules.
//! - `approval_binding: exact_request` rules pause the HTTP call,
//!   open a single-use approval bound to the request's hash
//!   (`keyden_core::receipt`), and resume it immediately when quorum is
//!   met — changing any of it changes the hash and fails closed.
//! - Nothing is sent before the audit log says that it will be.
//! - The caller's `Authorization` header (keyden token) and any header
//!   or query parameter colliding with the injected credential are
//!   stripped; the backend credential is injected broker-side and
//!   never logged.
//! - Every authorized action returns an `X-Keyden-Receipt` Ed25519
//!   signed action receipt (see `receipt.rs`).
//!
//! What a request and a reply may hold depends on the protocol; upstream timeout
//! shares `KEYDEN_PROXY_TIMEOUT_SECS` (default 30s).

mod admin;
mod approval;
pub(crate) mod call;
pub(crate) mod credential;
pub(crate) mod forward;
mod gateway;
pub(crate) mod git;
mod mcp;
mod receipts;
mod registry;
pub(crate) mod scrub;

#[cfg(test)]
mod tests;

pub(crate) use admin::{
    admin_create_service, admin_list_services, admin_reload_services, admin_remove_service,
    admin_service_catalog, admin_set_secret, CONFIG_WRITE_LOCK,
};
pub(crate) use gateway::{check, handle, handle_address};
pub(crate) use receipts::close_interrupted;
#[cfg(test)]
pub(crate) use registry::APPROVAL_ID_HEADER;
pub(crate) use registry::{Service, ServiceCredential, ServiceProtocol, ServiceRegistry};
