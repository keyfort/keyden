# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Breaking
- The receipt format is new, and earlier receipts and pending approvals are not
  supported. A receipt lists the covered headers by name and hash, so the
  request hash can be recomputed. Refused calls have `status: null` instead of
  `0`. See RFC-0006
- MCP calls are hashed as RFC 8785 JSON, and refused if a number in `params` is
  beyond ±(2^53 − 1)
- An MCP service only answers at its own address, `/p/{service}`. Policy judges
  the message and never saw a longer path
- Policy, services, and operator role files with a field that does not exist
  are refused, and so are two rules with the same name in one file. A misspelled
  restriction used to be ignored, which made the rule wider. The broker does
  not start with such a file. Run `keyden policy lint` before you upgrade
- A policy file or directory that cannot be read is an error. It used to be
  skipped, along with any `deny` rules in it
- `principals` at the top of a policy is refused. It was never enforced. Use
  `when.principal` in each rule
- Break-glass needs two operators who are each signed in. One runs `keyden
  breakglass request`, another `keyden breakglass confirm`. The request used to
  take the second operator's name as text, so one person could do it alone
- `POST /v1/proxy` is gone. It let a caller choose where a key was sent. Use a
  service: `/p/{service}/…`, or `call()` in the SDKs
- GitHub sign-in is off until `KEYDEN_GITHUB_OWNERS` lists accounts, and its
  audience defaults to `keyden`. OIDC issuers without audiences are refused
- Approvals also cover headers such as `Stripe-Account`
- Requests with a method override or a repeated JSON key get `400`
- When the audit log cannot be written, the broker answers `503`
- `GET /admin/v1/audit` returns the newest events first
- A loopback broker refuses unknown `Host` headers (`KEYDEN_ALLOWED_HOSTS`)
- `keyden run` hides `~/.keyden` from the command (`--no-isolation`) and removes
  more credential variables (`--keep-env NAME`)
- The broker rejects callers without a credential, on loopback too. The
  anonymous development identity needs `KEYDEN_DEV_MODE=1` and only works
  on loopback
- The broker refuses to listen beyond loopback without TLS (or an explicit
  `KEYDEN_ALLOW_PLAINTEXT=1`) and a persistent signing key
- `keyden approvals` shows the queue of pending requests by default.
  `--mine` shows your own; `--queue` is gone
- `keyden approve` and `keyden deny` ask for confirmation. Pass `--yes` in
  scripts
- `keyden policy lint` and `policy test` take the directory as an argument
  instead of the global `--policy-dir`
- `keyden get` always asks the broker; the offline `static/` fallback is gone
- `keyden receipt verify --json` is now the global `--json`
- `POST /admin/v1/policies/reload` rejects a policy that fails lint and
  keeps the running one. It used to activate it
- Client certificates are verified when presented and no longer required to
  connect, so probes, browsers, and provider callbacks work over TLS. Every
  call is still authenticated (ADR-0008)
- `examples/policies` replaces the top-level `policies` directory

### Added
- A call is in the audit log before it is sent (`secret.proxy.started`), and is
  refused if that fails. `secret.proxy` says how it ended: `answered`,
  `not_sent`, or `unknown`. Calls that were open when the broker stopped are
  marked when it starts again
- `keyden audit query --outcome unknown`, and the same filter in the console
- A receipt for calls that got no answer, and `receipt.failed` in the audit log
  if one cannot be signed
- `keyden receipt verify --body --query --header` checks that a receipt belongs
  to a request
- RFC-0006 defines what an approval covers and what a receipt proves, with test
  vectors
- A local install that needs no configuration: `keyden start` creates
  `~/.keyden` and runs the broker. `stop`, `status`, `logs`, `init`, `ui`,
  and `doctor` go with it
- Separate operator and agent credentials, so one person can approve what
  their agent asks for and an agent cannot approve itself
- `keyden service add|list|remove|set-key`, with a starter policy: reads
  allowed, writes approved one by one, deletes refused
- OS keychain backend (`keychain/`) for macOS and Linux
- Approvers see the request's query and body in the CLI and the console. The
  body is deleted once the request is decided or expires, and never enters
  the audit log, receipts, webhooks, or Slack
- `keyden watch`: a full-screen view of requests, sessions, services, and
  activity. Short ids, `keyden guide` for agents, shell
  completions, `--json` everywhere, and stable exit codes
- Agents get `KEYDEN_PROXY_URL` and `KEYDEN_SERVICES`, and every service has a
  base URL variable
- Console: one-time sign-in from `keyden ui`, first-run steps, adding a
  service with its key, replacing keys, removing services, editing policies,
  and a narrow-window layout
- Admin API: service catalog, removal, and keys; policy files
- `scripts/demo.sh`, a checksum-verified installer with tests, a `Makefile`,
  and both run in CI on Linux and macOS

### Security
- The broker does not start if it cannot read its list of disabled callers,
  revocations, approvals, or webhooks. It used to continue with an empty list
- Approval and webhook files are private from the moment they are created
- The session token, and a credential sent as a query parameter, no longer reach
  the API or an error message
- `deny` and `require_approval` rules match percent-encoded and other spellings
  of a path, form bodies, and bodies that cannot be read
- The CLI checks that it is talking to your broker before it sends a credential
- Failed sign-ins are audited and limited, and request ids are bounded
- Invisible and right-to-left characters are visible to approvers, and agents
  cannot add markup to Slack messages
- `jsonwebtoken` 10, which fixes a type confusion advisory

### Fixed
- The audit page, overview, and `keyden audit query` showed the oldest events
  once there was more than one page
- A line cut off by a crash no longer stops the broker from starting
- Console pages have their own addresses, so links and the back button work
- `keyden run` ends its session on Ctrl-C, SIGTERM, and hangup, and exits
  with the command's status
- Custom API-key services sent `Bearer` in front of the key for every header.
  Only `Authorization` gets it now
- Stopping the broker no longer waits for requests that are held for approval
- Requests held for approval wait two minutes by default instead of 30 seconds
- `keyden … | head` no longer prints a panic

### Changed
- The broker's entry point and gateway are split into focused modules
- A build from source includes the AWS, Vault, and keychain backends

### Added earlier in this cycle
- Credential injection types (RFC-0004): services can attach secrets as
  `cookie`, multi-header `headers`, and per-service `extra_headers`
  static headers alongside the credential; hop-by-hop and
  credential-colliding header names are rejected; cookie secrets accept
  paste-all strings and documented JSON pair shapes; injected header
  values with CR/LF/NUL fail closed
- Generic OAuth credential broker (RFC-0005): `oauth_providers` in
  services.yaml plus `credential: {type: oauth, provider}` run the
  authorization-code + PKCE flow in the customer connector, refresh
  expiring tokens on the proxy path, and fail closed on
  revocation/rotation. GitHub JSON accept, form-urlencoded token
  bodies, Slack/Notion account labels, and persisted
  `needs_reconnect` are handled. Console Integrations → Apps is an
  icon grid, Add service catalog, and a service pane with Connect
  (provider popup); `keyden oauth` covers
  status, connect, refresh, and disconnect. Connect opens
  `/oauth/start`, which binds an HttpOnly state cookie before the
  provider redirect. PKCE verifiers stay server-side. Refresh flags
  reconnect only on a dead grant, retries once after an upstream 401,
  and Vault disconnect deletes KV v2 metadata. Fixtures for GitHub,
  Google, Slack, Notion, and Linear live in
  `examples/oauth-providers.yaml`
- `Connector` trait gains `store`/`delete` so the broker can persist
  OAuth token sets in the customer's backend (posture change: the
  broker now has a write path for OAuth tokens only)
- Secretless agent sessions (RFC-0003): `POST /v1/sessions` mints a
  `kd_sess_` token that can call `/p/{service}`, `/r/{host}`,
  `GET /v1/sessions/me`, `GET /v1/sessions/me/services`,
  `DELETE /v1/sessions/me`, and `POST /v1/check`
- Sessions can be paused, renamed, shortened or extended within the
  8h cap, and narrowed by removing a service. They cannot gain a
  service after create. Lists are cursor-paginated and record
  request counts
- `keyden run -- cmd` starts a session, holds the token in a localhost
  run proxy, and gives the child `keyden-managed` placeholders
- Session tokens are stored as HMAC-SHA256 under a process pepper and
  held as `SecretValue` after mint; secretless run strips inherited
  vendor credential env vars and streams the run proxy
- GraphQL classification reads top-level operations only, so a field
  named `mutation` cannot change the policy path
- Console, CLI, and admin APIs can list, pause, rename, narrow, and
  end live agent sessions. Audit queries accept `session_id`
- `/r/{host}/...` address form, `POST /v1/check`, and GraphQL
  query/mutation classification on the reverse-proxy firewall
- `/p/{service}` accepts `X-Keyden-Token` so unmodified SDKs can keep
  sending a vendor or placeholder `Authorization` header

### Changed
- `keyden run --secret REF=ENV -- cmd` remains the explicit legacy
  inject path; omitting `--secret` is now the secretless default
- CI runs fmt, clippy, nextest, audit, deny, policy, web, SDK, and
  integration as parallel jobs; audit and deny install prebuilt
  binaries; integration rebuilds the broker image with Buildx layer
  cache
- Clippy and tests compile `--all-features --locked`, matching the
  Vault and AWS connectors shipped in release and Docker builds
- Web console builds with Vite 8, `@vitejs/plugin-react` 6,
  TypeScript 7, and lucide-react 1

## [0.1.0] - 2026-12-21

First tagged release. The repository stays private pending a security audit.

### Fixed
- Docker image builds the web console before `cargo build` so the
  embedded `/ui/` bundle is present in the container
- Release and Docker builds enable the `aws-sm` and `hashicorp-vault`
  connector features
- `install.sh` downloads `keyden-<version>-<os>-<arch>.tar.gz` from
  the `v<version>` GitHub release and installs binaries from the
  extracted package directory
- Release workflow builds macOS binaries on `macos-15` and
  `macos-15-intel` after the `macos-13` and `macos-14` runners retired
- Vault connector health probe lists `secret/metadata` when asked
  for an empty prefix, matching the default KV v2 mount
- Integration compose stack: Vault health check uses HTTP, AppRole
  login uses the issued role_id plus a read policy, secret-id
  generation uses `-force`, the fake upstream starts with `python3`,
  and the broker writes audit state to the image workdir owned by
  the non-root user

### Added
- CI builds the web console and TypeScript SDK, and runs the
  integration suite against the compose stack
- Release builds rebuild the web console before compiling binaries
- MCP credential firewall and typed JSON payload predicates
  (RFC-0002): Streamable HTTP MCP gateway, `when.body` checks,
  anti-smuggling, schema-drift detection, `GET /admin/v1/stats`
- Admin RBAC and DNS-pinned SSRF guards
- Embedded web console at `/ui/`
- Action-Bound Credential Firewall (RFC-0001, issues #23–#27):
  - `/p/{service}/{*path}` zero-rewrite service aliases
    (`KEYDEN_SERVICES_FILE`): unmodified SDKs route through Keyden
    with one base-URL env var; caller auth/credential-colliding
    headers stripped, backend credential injected broker-side
  - `access.actions` per-action capability attenuation
    (`"METHOD host/path-glob"`) + `approval_binding: exact_request`
    — approvals bound to `sha256(method+host+path+query+body)`,
    single-use, replayable via `X-Keyden-Approval-Id`
  - Live pause-and-approve on the wire: `Prefer: wait=N` holds the
    HTTP call until quorum, deny, or timeout (bounded by
    `KEYDEN_MAX_CONCURRENT_APPROVAL_WAITS`, default 64)
  - `X-Keyden-Receipt` Ed25519-signed action receipts on every
    authorized proxied call; `keyden receipt verify` validates
    offline against JWKS
  - `keyden policy test|explain --action` for action-aware dry runs
  - Secret-scoped approval grants can no longer bypass
    `exact_request` rules (break-glass excepted); bound approvals
    cannot be exchanged for reusable grants via `/v1/approvals/{id}/use`
  - `GET /admin/v1/services` service-alias listing (metadata only)
- Audit export (issue #18): `KEYDEN_AUDIT_EXPORT` sinks — `stdout`,
  `file:PATH[:max-bytes]` (rotating), `webhook:URL` (HMAC-signed
  `audit.batch` posts). At-least-once delivery: bounded queues,
  4-attempt backoff, `audit-dlq-*.jsonl` dead letters replayed on boot
- Integration test stack (issue #11): deploy/docker-compose.test.yml
  (Vault dev + AppRole init + broker + fake upstream),
  deploy/test-policies/, scripts/itest.sh covering availability,
  real-Vault inject, policy isolation, proxy+SSRF, failure injection,
  audit verify; docs/TESTING.md
- Observability (issue #10): `KEYDEN_LOG_FORMAT=json` structured
  logs, per-request tracing span (method/path/status/elapsed_ms),
  Prometheus alert rules (deploy/prometheus/keyden-alerts.yaml),
  docs/RUNBOOK.md, scripts/loadtest.sh — verified ~7k injects/min
  vs the 1k/min target (rate limiter correctly 429s past 600/min)
- Scheduled secret rotation (issue #4): `KEYDEN_ROTATION_JOBS` JSON
  env declares `{secret_ref, interval_secs}` jobs; per-secret in-flight
  locks prevent overlap; every attempt audited as `secret.rotate`
- Generic OIDC token exchange (issue #3): `POST /v1/token/oidc`
  verifies JWTs from configured issuers (`KEYDEN_OIDC_ISSUERS`) —
  K8s projected SA tokens map to `k8s:<ns>/<sa>` principals
- ADR-0009: broker-to-backend identity & credential lifecycle
  (per-connector auth model, credential refresh, rotation status)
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
- Admin plane (API.md §3): `POST /admin/v1/explain` dry-run policy
  evaluation with a per-rule match trace ("why was this denied?");
  `GET /admin/v1/audit` filterable cursor-paginated query
  (event/principal/decision/secret/since) + `GET
  /admin/v1/audit/verify` hash-chain check; `GET /admin/v1/policies`
  + `POST .../reload` (hot-swap, lint warnings returned) +
  `POST .../lint` (validate YAML without loading); `GET
  /admin/v1/connectors` live health probes; `GET/POST
  /admin/v1/principals[/disabled|/{id}/disable|/{id}/enable]`
  kill-switch — disabled principals are denied on every data-plane
  path before policy evaluation, audited + webhook-alerted like any
  deny; `POST /admin/v1/breakglass` dual-approved (caller +
  `second_approver`), justification-required, ≤4h non-renewable
  grant scoped to one secret_ref + delivery modes — refuses to mint
  when policy denies outright (deny stays absolute). Grant tokens
  carry `grant_kind` so uses audit as `access.breakglass` + fire the
  webhook alert
- `POST /admin/v1/revoke` + `GET /admin/v1/revocations`
  (API.md §2.6): `principal` → kill-switch disable; `approval` →
  pending force-denied, approved → grant token's jti denylisted so
  the bearer token dies on next request; `secret_ref` → quarantined
  for all principals including grant holders. Revocations persist
  (0600) in `KEYDEN_REVOCATIONS_FILE`
- `GET /admin/v1/agents` — principals observed in the audit log
  (id, type, first/last seen, request count), cursor-paginated.
  v1 has no enrollment registry; identities are cert/GitHub-derived
- `GET /metrics` — real Prometheus exposition: HTTP request counters
  by path+status class, secret-access decisions by op+outcome,
  proxy latency histogram, token-issuance and webhook-delivery
  counters, pending-approvals gauge
- Packaging: multi-stage `Dockerfile` (rust build → debian-slim,
  non-root uid 10001, state volume) + `deploy/helm/keyden` chart
  (Deployment/Service/PVC/ConfigMap policies, mTLS + signing-key
  secret mounts, probes, restricted pod security)
- CLI admin commands: `keyden explain`, `keyden breakglass`,
  `keyden revoke`, `keyden principal disable|enable|disabled`,
  `keyden audit query`
  (`--since/--event/--principal/--decision/--secret/--limit`) and
  `keyden audit verify-remote` — all via `KEYDEN_ADMIN_TOKEN`
- CLI: `whoami`, `get`, `list`, `request`, `approvals`, `approve`,
  `deny`, `run`, `auth github`, `webhook`, `ca init/issue`,
  `audit verify`,
  `policy lint`, `policy test` (with `--delivery`, `--at`, `--source-ip`)
- CI: fmt, clippy `-D warnings`, tests, `cargo audit`, `cargo deny`,
  policy lint + fixture checks

[Unreleased]: https://github.com/keyfort/keyden/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/keyfort/keyden/releases/tag/v0.1.0
