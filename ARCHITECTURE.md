# Architecture: Credential Broker (Phase 1)

**Status**: v0.1 — pre-implementation spec
**Scope**: Phase 1 MVP — secretless credential access for workloads and AI agents
**Language/Runtime**: Rust (stable, edition 2021+), single static binary, async runtime `tokio`
**Companion docs**: `DESIGN.md` (product), `EXECUTION.md` (process), `API.md` (interface spec), `POLICY.md` (policy language)

---

## 1. System Context

```
                          ┌──────────────────────────────────────────┐
                          │              SECRET BACKENDS              │
                          │  AWS Secrets Manager · GCP SM · Azure KV │
                          │  HashiCorp Vault · GitHub · Infisical    │
                          └──────────────────▲───────────────────────┘
                                             │ read/rotate (broker creds)
┌──────────────┐   workload identity   ┌─────┴────────────────────────┐
│  CONSUMERS   │──────────────────────▶│        BROKER CORE          │
│              │                       │                            │
│ • AI agents  │   credential access   │  ┌──────────┐ ┌──────────┐  │
│ • CI jobs    │◀──────────────────────│  │ Identity │ │  Policy  │  │
│ • K8s pods   │   (injected/proxied)  │  │  Plane   │ │  Engine  │  │
│ • Humans/CLI │                       │  └──────────┘ └──────────┘  │
└──────────────┘                       │  ┌──────────┐ ┌──────────┐  │
                                       │  │ Delivery │ │  Audit   │  │
                                       │  │  Modes   │ │  Sink    │  │
                                       │  └──────────┘ └──────────┘  │
                                       └─────────────┬──────────────┘
                                                     │ audit events
                                              ┌──────▼──────┐
                                              │ SIEM / JSONL│
                                              └─────────────┘
```

**Design constraint**: the broker is the only component that ever holds plaintext secrets. Consumers, policy files, audit logs, and the database never do (except transiently in memory during delivery — see §8).

## 2. Component Architecture

### 2.1 Crate/workspace layout (Cargo workspace, monorepo)

```
crates/
  keyden-types/      # shared types; SecretValue cannot be printed or serialized
  keyden-core/       # policy, approvals, tokens, audit chain, ~/.keyden layout
  keyden-pki/        # development CA
  keyden-connectors/ # secret backends: keychain, aws-sm, vault, static
  keyden-server/     # the broker
    src/router.rs          # every endpoint
    src/request_context.rs # request id, rate limit, request audit
    src/authn.rs           # who is calling
    src/local_auth.rs      # local operator, agent, and console credentials
    src/approvals_api.rs   # approvals and admin authorization
    src/policy_files.rs    # policy editing
    src/services/          # /p/{service}: registry, gateway, mcp, approval,
                           # receipts, and the admin API for services
    src/tests/             # end-to-end tests by area
  keyden-cli/        # the `keyden` command, one module per command group
  keyden-sdk/        # Rust SDK
sdks/typescript/     # TypeScript SDK
web/                 # console, embedded in the broker from web/dist
examples/            # policies, services, OAuth providers, CI
deploy/              # container entrypoint, Helm chart, test stack, alerts
docs/                # threat model, runbook, ADRs, RFCs
```

### 2.2 Core components

#### Identity Plane (`internal/identity`)

Resolves a workload's cryptographic identity to a **Principal**. Pluggable providers, tried in order:

| Provider | Credential presented | Verification |
|---|---|---|
| `kubernetes` | Projected SA token (JWT) | TokenReview API against cluster CA; extract namespace, SA name, pod labels |
| `aws-iam` | SigV4-signed request / STS GetCallerIdentity | Call AWS STS; map ARN → principal |
| `gcp-iam` | Google-signed OIDC ID token | Verify against Google JWKS; extract SA email |
| `azure` | Azure AD token / managed identity | Verify via Azure AD JWKS |
| `oidc` | Generic OIDC JWT | JWKS verification against configured issuer |
| `spiffe` | SVID (X.509 or JWT-SVID) | SPIRE bundle verification |
| `token` | Static broker-issued token | For CI/human use where workload identity isn't available |

**Principal** = `{ id, type: workload|human|agent, attributes: {env, team, service, agent_id, ...} }`

Every authN attempt — success or failure — emits an audit event. **Failures are first-class data**; they're how you detect scanning.

#### Policy Engine (`internal/policy`)

See `POLICY.md` for the full spec. Summary:

- Policies are **YAML files in git** — versioned, reviewable, no hidden state.
- Evaluation returns `ALLOW` / `DENY` / `REQUIRE_APPROVAL` with a reason.
- Compiled at load time; evaluated per request; **fail closed** on any error.

#### Delivery Modes (`internal/delivery`)

Two modes, per-secret configurable:

**Mode A — Inject** (sidecar/init-container pattern):
```
Workload → Broker.Inject(secret_path) → plaintext in process env/file
```
- Broker fetches from backend, returns to caller over mTLS.
- Workload holds secret in memory only as long as it needs it.
- Use for: short-lived jobs, CLI usage.

**Mode B — Proxy** (preferred for anything stateful):
```
Workload → Broker.Proxy(secret_path, upstream_request) → Broker attaches credential → upstream
```
- Workload calls broker's proxy endpoint; broker attaches the real credential and forwards upstream.
- Secret **never enters the workload's address space**.
- v1 supports HTTP upstreams (API keys as headers/query). DB-protocol proxying is Phase 2.
- Use for: AI agents calling external APIs, services hitting databases/APIs.

#### Connectors (`internal/connectors`)

Uniform interface — every backend implements:

```rust
#[async_trait]
pub trait Connector: Send + Sync {
    fn name(&self) -> &'static str;
    // Returns SecretString — cannot be Debug-printed or serialized by accident.
    async fn fetch(&self, ctx: &RequestContext, r: &SecretRef)
        -> Result<SecretString, ConnectorError>;
    async fn list(&self, ctx: &RequestContext, prefix: &str)
        -> Result<Vec<SecretMeta>, ConnectorError>;   // metadata only, no values
    async fn rotate(&self, ctx: &RequestContext, r: &SecretRef)
        -> Result<(), ConnectorError>;
}
```

v1 connectors: `aws-sm`, `gcp-sm`, `azure-kv`, `vault`, `github`, `static` (for bootstrap/testing).

Connector credentials are the broker's own — stored in env vars / mounted files / its own cloud IAM role. **The broker never stores backend creds in its DB.**

#### Audit Sink (`internal/audit`)

Append-only event stream. Event schema:

```json
{
  "ts": "2026-12-20T10:00:00Z",
  "event": "access.request",
  "principal": {"id": "agent:deploy-bot", "type": "agent"},
  "secret_ref": "aws-sm/prod/db-password",   // path only, NEVER value
  "decision": "allow",
  "delivery_mode": "proxy",
  "upstream": "api.example.com",
  "approval_id": null,
  "request_id": "uuid"
}
```

Sinks: `jsonl` (stdout/file), `webhook`, `s3` (Phase 1.5). Every event is hash-chained (each event includes hash of previous) — tamper-evident audit trail, cheap to implement, big credibility win.

#### Store (`internal/store`)

SQLite embedded. Stores ONLY:
- Registered agents/services (metadata, not secrets)
- Policy assignments
- Approval requests/decisions
- Audit checkpoint (last hash for chain verification)

**Secrets are never persisted to the store.** The broker is a cache-less pass-through to backends.

## 3. API Surface

See `API.md` for the full spec. Three interfaces:

| Interface | Purpose | Auth |
|---|---|---|
| **REST** (`/v1/*`, `/admin/v1/*`) | All data-plane and control-plane calls | Bearer token / OIDC (see API.md) |
| **CLI** (`broker` binary) | Human + CI usage | Interactive or token |

Key endpoints (full spec in `API.md`):
- `POST /v1/token` — exchange workload credentials for a short-lived access token
- `POST /v1/inject` — fetch secret, return to caller
- `ANY /p/{service}/{path}` — broker attaches the credential and forwards to the registered API
- `GET /v1/secrets/{ref}/metadata` — names/tags only, never values
- `POST /v1/approvals`, `POST /v1/approvals/{id}/use` — JIT grants
- `POST /admin/v1/revoke` — kill switch

## 4. Data Model

```sql
-- principals: registered workloads/agents/humans
principals(id, type, name, attributes_json, created_at, disabled_at)

-- policies: references to git-managed YAML (hash-pinned)
policies(id, name, git_repo, git_ref, content_hash, loaded_at)

-- approvals: JIT access grants
approvals(id, principal_id, secret_ref, scope, requested_by, approver_id,
          status[pending|approved|denied|expired|revoked], expires_at, created_at)

-- audit_checkpoints: hash-chain state
audit_checkpoints(id, last_hash, event_count, updated_at)
```

No `secrets` table. No `secret_values` column anywhere. This is a **structural guarantee**, not a policy — enforced by code review and a lint rule.

## 5. Security Architecture

### 5.1 Trust boundaries

| Boundary | Crossing | Controls |
|---|---|---|
| Workload → Broker | Every request | **mTLS required** — client cert SAN/SPIFFE ID resolves to Principal (ADR-0008). Bearer token is human/CLI fallback only |
| Broker → Backend | Secret fetch | Broker's own cloud IAM / Vault token; least-privilege read-only where possible |
| Broker → Audit sink | Every event | Hash-chained, append-only |
| Human → Broker (admin) | Policy/approval ops | OIDC SSO, MFA, separate admin listener/port |

### 5.2 Secret handling rules (inviolable)

1. Secret values exist only in broker process memory, only for the duration of a fetch→deliver.
2. Never logged — at any level, including debug/trace. Enforced by a custom logger that redacts registered secret field names + a CI test that greps logs for fixture secrets.
3. Never written to disk, SQLite, or cache.
4. Never returned in error messages. Errors say "access denied for ref X" not "secret Y has value Z".
5. Broker memory: consider `mlock` for secret buffers in Phase 2; v1 accepts transient heap residency.

### 5.3 Fail-closed matrix

| Failure | Behavior |
|---|---|
| Backend unreachable | DENY + audit `backend.error` |
| Policy file invalid | DENY all + alert (never fail open on parse error) |
| Identity provider / CA down | DENY (except break-glass, separately audited) |
| Approval expired | DENY + audit |
| Token expired | DENY + `token.expired` event |

## 6. Non-Functional Requirements

| Requirement | Target | Notes |
|---|---|---|
| Broker latency (inject, cached-identity) | p99 < 50ms | Backend fetch dominates; cache nothing secret |
| Availability | Single node OK for v1 | Stateless-ish; scale = run more, share nothing |
| Audit durability | No event loss on crash | Write-ahead: event → durable sink before response |
| Token TTL | ≤ 15 min default | Short-lived by design |
| Binary size | < 15MB | Single static Rust binary, stripped |
| Startup time | < 500ms | No runtime, no GC warmup |

## 7. Deployment Topology

```
v1 (single binary, 3 modes):
  • broker server          — the daemon
  • broker cli             — human/CI client
  • broker sidecar         — inject-mode helper (thin client lib, not a separate service)

Deploy targets:
  • Bare binary / systemd
  • Docker container
  • Kubernetes (Deployment + Service + optional sidecar injection via webhook — Phase 1.5)
  • Cloud VM (self-hosted custody story intact — customer runs it anywhere)

HA: v1 is single-node (documented). Phase 2 adds active-passive via shared audit sink + policy git sync. We do NOT build Raft — that's what Vault is for.
```

## 8. Extension Points (designed now, built later)

| Future need | Extension point built in v1 |
|---|---|
| Phase 2 Agent Registry | `principals.attributes` already carries `agent_id`, `owner`, `purpose` |
| Phase 3 Native Vault + custody | `connectors` interface — our vault is just another connector; custody nodes sit behind it |
| Phase 3 Control Plane | `audit` sink abstraction — control plane consumes the same event stream |
| Phase 4 MPC | Custody node protocol isolated behind connector boundary |
| PQC | All TLS via `crypto/tls` config; algorithm agility is a config change, not a rewrite |

**The rule**: every Phase 2+ feature must be addable without changing the v1 wire protocol or data model. If a Phase 2 feature requires a breaking API change, the v1 design was wrong — revisit before building it.

## 9. Testing Strategy

| Level | What | Tools |
|---|---|---|
| Unit | Policy engine, token validation, hash chain | `cargo test` + table-driven tests |
| Property | Policy evaluation invariants (deny-wins, fail-closed) | `proptest` |
| Fuzz | Policy parser, JWT validation, JSONL audit parser | `cargo-fuzz` |
| Integration | Each connector against real backend (localstack / sandbox accounts) | `testcontainers` (Rust) or docker-compose fixtures |
| E2E | Full flow: workload → broker → backend → audit | `docker compose` + shell/bats |
| Security | Secret-never-in-logs (incl. Debug/serde attempts), fail-closed paths, token expiry | Dedicated `security` test module — compile-fail tests for `SecretString` misuse (`trybuild`) |

**The security test suite is a release gate.** No merge without it green. CI runs `cargo audit` + `cargo deny` (dependency/advisory checks) on every PR.

## 10. Build Sequence (Phase 1 sprints)

| Sprint | Deliverable | Done when |
|---|---|---|
| 1–2 | Workspace scaffold, core types, policy engine (YAML → decision), CLI skeleton | `broker auth whoami` works |
| 3–4 | First connector: **AWS Secrets Manager** (read + inject). K8s SA token auth. | Pod retrieves secret without holding it |
| 5–6 | Second connector: **GCP SM** or **Vault**. Audit log → JSONL with hash chain. | Two backends work |
| 7–8 | Proxy mode for HTTP upstreams. Approval workflow (async + TTL). | Agent calls API via broker, never sees key |
| 9–10 | GitHub Actions connector + CLI polish (`broker get`, `broker run`). Docs site. | One-command onboarding works |
| 11–12 | Helm chart, Docker image, security review of own code, OSS launch | Public repo, v0.1.0 |

**Rust-specific build notes**:
- Secret values are handled in `secrecy::SecretString` / `zeroize` types — they cannot be accidentally `Debug`-printed or `serde`-serialized. This is a *compile-time* version of the "never log secrets" rule — stronger than Go's convention-based approach.
- Connector backends: `aws-sdk-secretsmanager` (official SDK, good coverage), GCP/Azure via REST + `reqwest` + service-account JWT (their Rust SDKs are thinner — REST is fine for read/list/rotate).
- Policy YAML: `serde_yaml` + `jsonschema` crate for validation.
- HTTP server: `axum`; TLS/mTLS: `rustls` + `tokio-rustls`; JWT: `jsonwebtoken`.
- CLI: `clap` (derive). TUI later: `ratatui` if needed.

**Phase 1 exit criteria** (product-level, tracked in DESIGN.md):
- [ ] Broker injects/proxies real secrets in at least 2 backends
- [ ] 3+ design partners running it on real workloads
- [ ] Audit log is tamper-evident (hash chain verified)
- [ ] Public OSS launch with docs a stranger can follow in 30 min

## 11. ADRs to Write Before Coding

| # | Decision | Options | Lean |
|---|---|---|---|
| 0001 | Language | Rust / Go / TypeScript | **Rust** — memory safety for secret handling, `secrecy`/`zeroize` compile-time guarantees, single static binary; cost: slower velocity, thinner cloud SDKs (mitigated via REST) |
| 0002 | Policy format | YAML / Rego / CEL | YAML + JSON-schema validation (Rego is powerful but foreign to most teams) |
| 0003 | API transport | gRPC / REST-only | **REST-only v1** — proxy is naturally HTTP, single transport halves spec surface; gRPC only if benchmarks demand |
| 0004 | Storage | SQLite / embedded BoltDB / Postgres-only | SQLite (zero-ops) |
| 0005 | Secret delivery default | Inject / Proxy | Proxy preferred; inject for CI/CLI |
| 0006 | OSS license | MIT / Apache-2.0 / BSL | Apache-2.0 (patent grant, standard for infra) |
| 0007 | Audit chain | Hash-chain / signed events / plain | Hash-chain v1, signatures Phase 2 |
| 0008 | Workload identity | Bearer token primary / mTLS primary | **mTLS primary** — cert SAN/SPIFFE ID → Principal; tokens are human/CLI fallback; CA delegated (step-ca dev, cert-manager/Vault PKI prod, SPIRE Phase 2) |

## 12. Open Design Questions (resolve in first sprint)

- [ ] Policy scoping granularity: per-secret, per-path-prefix, per-tag? (Interview data will tell us)
- [ ] Approval workflow v1: synchronous (block until approved) or async (request grant, use later)? Lean: async with short TTL.
- [ ] Multi-tenancy: single-tenant v1 or namespace isolation from day one? Lean: single-tenant, design for namespaces.
- [ ] Do we support secret *writing* in v1 or read-only? Lean: read-only v1; rotation is Phase 1.5.
- [ ] Break-glass access: do we need it in v1? Lean: yes, but heavily audited and time-boxed.

---

*Next: `API.md` for the interface spec, `POLICY.md` for the policy language.*
