# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Workspace: seven crates (`keyden-types`, `keyden-core`, `keyden-pki`,
  `keyden-connectors`, `keyden-cli`, `keyden-sdk`, `keyden-server`)
- mTLS-first identity plane (ADR-0008): dev CA (`keyden ca init/issue`),
  SPIFFE URI SAN → Principal mapping, client-cert-required listener
- Token issuer: Ed25519 JWTs (15-min TTL) via `POST /v1/token`,
  JWKS at `/.well-known/jwks.json`
- Policy engine v1: YAML load + fail-closed lint + evaluation
  (deny → require_approval → allow → default-deny) with glob matching
- Full permission spectrum: `access.delivery` (inject/proxy), `when.env`,
  `when.time` (HH:MM-HH:MM UTC windows, overnight wrap), `when.source_cidr`,
  approver quorum declarations (`min_approvals` ≤ approvers, lint-enforced)
- Hash-chained append-only audit log + `keyden audit verify`
- Connectors: `static/` (dev), `aws-sm/` (Secrets Manager: fetch/list/
  rotate, version pins, binary-safe, typed errors, timeouts),
  `vault/` (KV v1/v2 read+list, AppRole auth with token caching,
  version pins) — feature-gated
- Data plane: `POST /v1/inject` (json/raw/env formats, no-store headers,
  policy-gated) and `POST /v1/list` (metadata only)
- Stripe-style API conventions: `object` field, `Request-Id`,
  idempotency-key spec, cursor pagination spec, error envelope
- CLI: `whoami`, `get`, `list`, `ca init/issue`, `audit verify`,
  `policy lint`, `policy test` (with `--delivery`, `--at`, `--source-ip`)
- CI: fmt, clippy `-D warnings`, tests, `cargo audit`, `cargo deny`,
  policy lint + fixture checks

[Unreleased]: https://github.com/keyfort/keyden/commits/main
