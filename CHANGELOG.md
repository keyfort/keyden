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
  policy-gated) and `POST /v1/list` (metadata only, cursor-paginated)
- Bearer JWT auth on the data plane: `Authorization: Bearer` verified
  against the issuer key (mTLS cert still primary per ADR-0008);
  `TOKEN_EXPIRED`/`UNAUTHENTICATED` errors, no dev-principal fallback
  once TLS is configured
- API conventions enforced: required `Idempotency-Key` on fetch calls
  (24h replay store for non-secret responses — secret values are never
  cached broker-side), `request_id` in every error envelope,
  `RateLimit-*` headers + `429`/`Retry-After` (600 req/min per
  principal, 1000 injects/hour)
- CLI talks to the broker: `keyden get|list|whoami` use `--url`/
  `KEYDEN_URL` with `KEYDEN_TOKEN` bearer and optional mTLS client
  certs (`KEYDEN_TLS_CERT`/`KEYDEN_TLS_KEY`/`KEYDEN_TLS_CA`);
  `static/` refs still work offline
- SDK: `whoami()` and cursor-paginated `list()`
- Proxy mode: `POST /v1/proxy` fetches the secret broker-side and
  injects it into an upstream HTTP request (`header`/`query`/`basic`
  credential templates) — the caller never sees the value. SSRF
  guards: http/https only, `access.upstreams` egress allowlist from
  the governing rule (empty = unrestricted), 1MB body caps, 30s
  timeout, credential-bearing headers never logged
- Approval workflow: `POST/GET /v1/approvals` + `/{id}/use`, admin
  queue `GET /admin/v1/approvals` and `POST .../decision`
  (`X-Admin-Token`, approver = authenticated principal). M-of-N
  quorum, self-approval denied, 24h pending expiry; quorum mints a
  grant JWT scoped to one secret_ref + delivery modes (≤ rule `ttl`,
  ≤1h hard cap) that upgrades `require_approval` → allow on
  inject/proxy — deny rules stay absolute
- CLI approval commands: `keyden request`, `approvals` (own requests;
  `--queue` for the approver queue), `approve`, `deny`
- GitHub Actions workload identity: `POST /v1/token/github` exchanges
  a GitHub Actions OIDC JWT (verified against GitHub's JWKS, RS256,
  issuer + optional audience pinning via `KEYDEN_GITHUB_AUDIENCE`)
  for a keyden principal token. Claims map to a repo-scoped
  `github:{owner}/{repo}` principal with repository/environment/
  workflow/event/ref/actor attributes for policy matching.
  Unauthenticated bootstrap endpoint, IP rate-limited, JWKS cached 1h
- CLI: `keyden auth github` (full OIDC exchange inside a workflow
  job) and `keyden run --secret REF=ENV[:json.path] -- cmd` (inject
  brokered secrets as env vars, propagate exit code, never print
  values)
- Dev helper: `cargo run -p keyden-core --example mint_github` mints
  a fake GitHub OIDC token + JWKS for local exchange testing
- Webhooks (API.md §4): admin-registered HTTPS endpoints receive
  signed events — `approval.requested`, `approval.decided` (includes
  grant token), `access.denied` (opt-in), `webhook.test` challenge.
  Stripe-style `X-Broker-Signature: t=,v1=` HMAC-SHA256, event-id
  dedup header, 5-attempt exponential backoff, failures audited.
  Endpoints persist (0600) in `KEYDEN_WEBHOOKS_FILE`; http allowed
  for loopback only. Admin API + `keyden webhook list/add/remove/test`
- Stripe-style API conventions: `object` field, `Request-Id`,
  idempotency-key spec, cursor pagination spec, error envelope
- CLI: `whoami`, `get`, `list`, `request`, `approvals`, `approve`,
  `deny`, `run`, `auth github`, `webhook`, `ca init/issue`,
  `audit verify`,
  `policy lint`, `policy test` (with `--delivery`, `--at`, `--source-ip`)
- CI: fmt, clippy `-D warnings`, tests, `cargo audit`, `cargo deny`,
  policy lint + fixture checks

[Unreleased]: https://github.com/keyfort/keyden/commits/main
