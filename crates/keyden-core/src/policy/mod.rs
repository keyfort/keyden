//! Policy engine — YAML policies in git, compiled at load, evaluated per
//! request. See POLICY.md for the full spec.
//!
//! Evaluation order (fail-closed):
//!   1. Any matching `deny` rule          → DENY
//!   2. Any matching `require_approval`   → REQUIRE_APPROVAL
//!   3. Any matching `allow` rule         → ALLOW
//!   4. No match                          → DENY (default-deny)

mod action;
mod evaluate;
mod load;
mod schema;
#[cfg(test)]
mod tests;

pub use action::*;
pub use evaluate::*;
pub use load::*;
pub use schema::*;
