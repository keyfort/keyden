# Keyden

[![CI](https://github.com/keyfort/keyden/actions/workflows/ci.yml/badge.svg)](https://github.com/keyfort/keyden/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable-orange.svg)](rust-toolchain.toml)

**Action-bound credential firewall for workloads and autonomous AI agents.**

Keyden is an open-source Rust credential broker and HTTP capability firewall:
workloads and AI agents route standard SDK calls through `/p/{service}/*`
without ever holding raw credentials, every outbound request is evaluated
against git-versioned capability policy and per-action quotas, high-risk calls
pause live on the wire for request-hash-bound M-of-N human approval, and every
decision returns an offline-verifiable Ed25519 signed receipt. (Multi-party
threshold key custody is on the longer-term roadmap — see [`DESIGN.md`](DESIGN.md).)

- Product spec: [`DESIGN.md`](DESIGN.md)
- System architecture: [`ARCHITECTURE.md`](ARCHITECTURE.md)
- API spec: [`API.md`](API.md)
- Policy language: [`POLICY.md`](POLICY.md)

## Status

Pre-alpha, v0.1.0-rc. Currently implemented:

- `keyden` CLI: `whoami`, `get`, `list`, `request`, `approvals`,
  `approve`, `deny`, `run` (inject secrets as env vars for a command),
  `auth github` (GitHub Actions OIDC → keyden token), `explain`
  (remote policy dry-run), `breakglass`, `revoke`,
  `principal disable|enable|disabled`,
  `audit query`/`audit verify-remote`, `ca init/issue`,
  `audit verify`, `policy lint`, `policy test` — broker-backed via
  `--url`/`KEYDEN_URL` with bearer JWT or mTLS client certs
- `keyden-server`: `/healthz`, `/readyz`, `/metrics`, `/v1/whoami`,
  `/v1/token` + JWKS, `/v1/token/github` (Actions OIDC exchange),
  `/v1/token/oidc` (generic OIDC issuers — K8s SA tokens →
  `k8s:<ns>/<sa>` principals), `/v1/inject`, `/v1/list`, `/v1/proxy`,
  `/p/{service}/*` service gateway (zero-rewrite aliases, credential
  injection, live approvals, `X-Keyden-Receipt` signed receipts,
  response scrubbing, upstream mTLS), MCP Streamable HTTP gateway
  with `when.body` payload predicates, `/ui/` embedded web console,
  `/slack/interactions`, `/v1/approvals` (+`/use`),
  `/admin/v1/approvals`, `/admin/v1/stats`, `/v1/policy/status`
- Admin plane (API.md §3): `/admin/v1/explain` (per-rule decision
  trace), `/admin/v1/audit` + `/audit/verify`, `/admin/v1/policies`
  (+`/reload`, `/lint`), `/admin/v1/connectors` (health probes),
  `/admin/v1/principals` kill-switch, `/admin/v1/breakglass`,
  `/admin/v1/revoke` (+`/revocations`), `/admin/v1/agents`
  (audit-observed principals), `/admin/v1/webhooks`,
  `/metrics` (Prometheus) — admin routes accept `X-Admin-Token` or
  per-operator Admin RBAC (`KEYDEN_ADMIN_RBAC_FILE`)
- Auth: mTLS workload identity (primary) + bearer JWT fallback;
  per-principal rate limits; idempotency keys; Stripe-style errors
- Policy engine: YAML load, lint, fail-closed evaluation (deny → approval →
  allow → default-deny), glob matching, delivery/env/time/cidr clauses,
  `access.upstreams` egress allowlists for proxy, `access.actions`
  method+path capability patterns, `approval_binding: exact_request`
  hash-bound single-use approvals, global `egress.allow` upstream
  allowlist, sender-constrained tokens (`cnf.x5t#S256`, RFC 8705)
- Approval workflow: M-of-N approver quorum, self-approval denied,
  24h pending expiry, grant = short-lived secret+delivery-scoped JWT
  (≤ rule `ttl`, ≤1h hard cap), live pause-and-approve via
  `Prefer: wait=N` on `/p`, Slack approve/deny cards,
  request-hash-bound single-use grants for `exact_request` rules
- Webhooks (API.md §4): signed event delivery (`approval.requested`,
  `approval.decided` w/ grant token, `access.denied`, `webhook.test`),
  HMAC-SHA256 `X-Broker-Signature`, exponential-backoff retries,
  admin CRUD + test endpoint, `keyden webhook` CLI
- Audit primitives: hash-chained JSONL event log with tamper-evidence
  verification + near-real-time export sinks (`KEYDEN_AUDIT_EXPORT`:
  stdout / rotating file / HMAC-signed webhook, at-least-once with
  dead-letter replay)
- Scheduled secret rotation: `KEYDEN_ROTATION_JOBS` with per-secret
  in-flight locks, audited as `secret.rotate`
- Connectors: `static/` (dev), `aws-sm/`, `vault/` (feature-gated)
- SDKs: Rust (`keyden-sdk`) + TypeScript (`sdks/typescript`, zero-dep)
- Packaging: `Dockerfile` (multi-stage, non-root), Helm chart
  (`deploy/helm/keyden`), Prometheus alerts (`deploy/prometheus/`),
  integration stack (`deploy/docker-compose.test.yml` + `scripts/itest.sh`)

Coming next: GCP SM connector, principal enrollment registry (v1
agents list is audit-derived), docs site polish. The Dockerfile
builds the embedded console and broker image; the Helm chart is
still unverified locally.

## GitHub Actions

Jobs authenticate with their OIDC token — no stored secrets in the
repo. See [`examples/ci/github-actions-keyden.yml`](examples/ci/github-actions-keyden.yml):

```yaml
permissions:
  id-token: write

- run: |
    KEYDEN_TOKEN="$(keyden auth github --audience keyden)"
    echo "KEYDEN_TOKEN=$KEYDEN_TOKEN" >> "$GITHUB_ENV"
- run: keyden run --secret aws-sm/prod/api-key=API_KEY -- ./deploy.sh
```

The broker verifies the token against GitHub's JWKS and maps claims to
a `github:{owner}/{repo}` principal — policy gates on `repository`,
`environment`, `workflow_ref`, `event_name` attributes. Set
`KEYDEN_GITHUB_AUDIENCE` on the broker to pin the audience.

## Quick start

```bash
cargo build --release

# Try the policy engine
./target/release/keyden policy lint --policy-dir policies
./target/release/keyden policy test \
  --principal-id test-agent --principal-type agent \
  --attr team=ml --secret aws-sm/prod/api-key --op read \
  --policy-dir policies

# Dev-mode secret fetch (static backend reads KEYDEN_STATIC_* env vars)
export KEYDEN_STATIC_DEV_TEST=hunter2
./target/release/keyden get static/dev/test

# Against a running broker (bearer token or mTLS client certs)
KEYDEN_URL=http://127.0.0.1:8400 KEYDEN_TOKEN=brk_at_... \
  ./target/release/keyden get aws-sm/prod/api-key

# Run the server
KEYDEN_POLICY_DIR=policies ./target/release/keyden-server
curl localhost:8400/healthz
```

## Layout

```
crates/
  keyden-types/        # shared types — SecretValue can't be printed/serialized
  keyden-core/         # policy engine, token issuer/verifier, audit chain
  keyden-pki/          # dev CA + SPIFFE identity
  keyden-connectors/   # secret backend connectors (trait + static/aws-sm/vault)
  keyden-cli/          # `keyden` CLI
  keyden-server/       # `keyden-server` daemon
  keyden-sdk/          # Rust SDK
sdks/
  typescript/          # TypeScript SDK (zero-dep, fetch-based)
docs/
  adr/                # architecture decision records
  rfc/                # spec-change proposals
  RUNBOOK.md          # ops runbook tied to Prometheus alerts
  TESTING.md          # unit / live / integration / load tests
  THREAT-MODEL.md     # threat model
policies/             # example policies
deploy/               # helm chart, compose test stack, prometheus alerts
```

## Development rules (non-negotiable)

1. Secret values are `SecretValue`/`SecretString` — never `String`, never logged.
2. Policy changes ship via PR + `keyden policy lint` + `policy test` fixtures.
3. Spec changes need an RFC in `docs/rfc/` before implementation.
4. The security test suite is a release gate.

See [`ARCHITECTURE.md` §11](ARCHITECTURE.md) for the ADR list and §12 for open
design questions.

## License

Apache-2.0 — see [LICENSE](LICENSE).
