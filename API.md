# API Specification: Broker v1

**Status**: pre-alpha, may change between releases
**Transports**: REST (`/v1/*` data plane, `/admin/v1/*` control plane), CLI. gRPC deferred — see §2 note.
**Auth**: every call needs a credential, on loopback too. Workloads use an mTLS client certificate (primary, ADR-0008) or a broker JWT from `POST /v1/token/github` or `/v1/token/oidc`. A local install uses the operator and agent credentials in `~/.keyden/credentials.json` as bearer tokens. Admin calls need a role from `KEYDEN_ADMIN_RBAC_FILE`, the local operator credential, or `X-Admin-Token`. Open without a credential: `/healthz`, `/readyz`, `/.well-known/jwks.json`, the console files, OIDC token exchange, and signed provider callbacks. `/metrics` is open on a loopback bind only.

---

## 1. Conventions (Stripe-aligned)

- **API versioning**: path-versioned (`/v1/*`, `/admin/v1/*`). Breaking changes ship under a new version prefix; additive changes don't.
- **Idempotency**: all `POST` mutations accept `Idempotency-Key` (client-supplied, ≤255 chars). Keys are scoped to the caller, retained 24h; replays return the stored response with `Idempotent-Replayed: true`.
- **Pagination**: list endpoints use cursor pagination — `?limit=` (default 25, max 100) + `?starting_after=<id>`; responses are `{ "object": "list", "data": [...], "has_more": bool }`.
- **Object envelope**: every response object carries `"object": "<type>"` (e.g. `"approval"`, `"audit_event"`) for forward-compatible client parsing.
- **Timestamps**: RFC 3339 UTC everywhere.
- **IDs**: UUIDv7 (time-ordered, index-friendly).
- **Request IDs**: every response carries `Request-Id`; errors echo it in `error.request_id`.
- **Rate limits**: responses include `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset` (seconds until window reset). `429` responses include `Retry-After`.
- **Metadata**: mutable resources accept `metadata` — a string→string map (≤50 keys, values ≤500 chars) for caller bookkeeping. Never used for authz.
- Secret references use the form `backend/path/to/secret` — e.g. `aws-sm/prod/db/password`, `vault/secret/data/app/api-key`. `POST /v1/inject` returns a value where policy allows inject delivery. Admin endpoints accept a value to store and never return one.
- Errors follow a uniform envelope:

```json
{
  "error": {
    "code": "PERMISSION_DENIED | NOT_FOUND | BACKEND_ERROR | TOKEN_EXPIRED | APPROVAL_REQUIRED | VALIDATION",
    "message": "human-readable, never contains secret material",
    "request_id": "uuid",
    "details": {}
  }
}
```

## 2. Data Plane (workload-facing)

> **Transport note (revised)**: v1 exposes the data plane over **REST only** (`/v1/*`). gRPC is deferred until a measured performance need exists — proxy mode is naturally HTTP, and a single transport halves the spec surface for contributors. See ADR-0003 revision.

### 2.1 IssueToken

Exchange workload credentials for a broker access token.

```
POST /v1/token
```

Request body — one of the credential types:

```json
{
  "credentials": {
    "k8s": { "token": "eyJ...", "namespace": "default" },
    "aws": { "signed_request": "...", "region": "us-east-1" },
    "gcp": { "id_token": "eyJ..." },
    "azure": { "access_token": "eyJ..." },
    "oidc": { "jwt": "eyJ...", "issuer": "https://..." },
    "spiffe": { "svid": "..." },
    "static": { "token": "brk_..." }
  }
}
```

Response `200`:

```json
{
  "access_token": "brk_at_...",
  "token_type": "Bearer",
  "expires_at": 1734720000,
  "principal": {
    "id": "agent:deploy-bot",
    "type": "AGENT",
    "attributes": { "env": "prod", "team": "platform", "agent_id": "deploy-bot" }
  }
}
```

**Token format**: broker-issued JWT (RS256/ES256), `kid` header for key rotation, claims: `sub` (principal id), `principal_type`, `attributes`, `iat`, `exp` (≤15 min), `jti`, optional `cnf.x5t#S256` (RFC 8705 sender-constraining — when the token is issued over mTLS the JWT is bound to the client certificate's SHA-256 thumbprint and rejected on any other/no cert). Broker publishes `GET /.well-known/jwks.json` for verification — required so multiple broker instances / SDKs can verify tokens without shared state.

**Refresh**: tokens are short-lived by design; callers re-run `IssueToken` with fresh workload credentials. No refresh-token flow in v1 (workload identity is the refresh mechanism).

### 2.1a GitHub Actions OIDC

GitHub Actions jobs mint an OIDC JWT (`permissions: id-token: write`); the broker verifies it against GitHub's JWKS and issues a principal token — the Vault-JWT-auth pattern. This endpoint is **unauthenticated** (the GitHub signature is the credential) and rate-limited by source IP.

```
POST /v1/token/github
```

Request:

```json
{ "github_token": "eyJhbGciOiJSUzI1NiIs..." }
```

Response `200`:

```json
{
  "object": "token",
  "access_token": "<keyden JWT>",
  "token_type": "Bearer",
  "expires_in": 900,
  "principal": {
    "id": "github:myorg/myrepo",
    "type": "Workload",
    "attributes": {
      "repository": "myorg/myrepo",
      "repository_owner": "myorg",
      "environment": "production",
      "event_name": "push",
      "workflow_ref": "myorg/myrepo/.github/workflows/ci.yml@refs/heads/main",
      "git_ref": "refs/heads/main",
      "actor": "octocat",
      "run_id": "12345"
    }
  }
}
```

- Principal id is repo-scoped (`github:{owner}/{repo}`); workflow,
  environment, event, ref, actor, and run claims become **attributes**
  for `when.principal.match.attributes` policy matching.
- The exchange is off (`404`) until `KEYDEN_GITHUB_OWNERS` lists the
  accounts you trust, such as `myorg,myuser`. GitHub signs these tokens for
  every repository, and the caller picks the audience.
- `aud` must equal `KEYDEN_GITHUB_AUDIENCE` (default `keyden`).
- CLI: `keyden auth github` performs the whole exchange inside a job.

### 2.1b Generic OIDC exchange (Kubernetes SA tokens)

Workloads that can mint an OIDC JWT — Kubernetes projected
ServiceAccount tokens, SPIRE OIDC, corporate IdPs — exchange it for a
keyden principal token. Same unauthenticated-bootstrap + per-IP rate
limit model as §2.1a.

```
POST /v1/token/oidc
```

Request:

```json
{ "token": "eyJhbGciOiJSUzI1NiIs..." }
```

Configure trusted issuers at startup:

```
KEYDEN_OIDC_ISSUERS='[{"issuer":"https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE",
  "jwks_url":"https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE/keys",
  "audiences":["keyden"]}]'
```

- The token's `iss` must exactly match a configured issuer; `aud` must
  contain one of its `audiences`. The broker does not start with an issuer
  that lists none.
  JWKS documents are cached per `jwks_url` for 1h.
- K8s ServiceAccount tokens (`sub = "system:serviceaccount:<ns>:<sa>"`)
  map to principal `k8s:<ns>/<sa>` — identical shape to SPIFFE-derived
  identities, so policies treat both the same. The structured
  `kubernetes.io` claim contributes `namespace`, `service_account`,
  and `pod` attributes when present.
- Non-K8s subjects become `oidc:<issuer-host>:<sub>` with `subject`
  and `issuer` attributes.
- Errors: `UNAUTHENTICATED` (bad signature/untrusted issuer/audience),
  `TOKEN_EXPIRED`.

### 2.2 Inject

Fetch a secret and return it to the caller (Mode A). The caller decides what to do with it — set env before `exec`, write a file, use in-process.

```
POST /v1/inject
Idempotency-Key: <uuid>            # required on all mutating/fetch calls
```

Request:

```json
{
  "secret_ref": "aws-sm/prod/db/password",
  "format": "json"                // "json" | "raw" | "env" (KEY=VALUE lines)
}
```

Response `200`:

```json
{
  "ref": "aws-sm/prod/db/password",
  "version": "aws-sm-version-id-or-etag",
  "fetched_at": "2026-12-20T10:00:00Z",
  "value": { "password": "...", "username": "..." }
}
```

**Design correction**: there is no "inject into process env" RPC — a broker cannot mutate another process's environment. Injection happens caller-side: the CLI does it (`keyden run --secret REF=ENV -- cmd` sets env then execs), the SDK returns the value, sidecars write tmpfs files. The broker's job ends at authenticated, authorized, audited delivery over mTLS/TLS.

**Security notes**:
- `value` returned only over TLS, never logged, never cached broker-side.
- `format: "env"` exists for CLI convenience.
- Response carries `Cache-Control: no-store` and `X-Broker-Secret: ephemeral`.

### 2.3 Calling an API

Agents and services call an API through a **registered service** (§2.3a). The operator decides where each key may be sent and how it is attached. A caller never can. The earlier `POST /v1/proxy`, where the caller named the host and the header, is gone for that reason.

`credential.type` in services.yaml is one of: `header` (template with a `{secret}` placeholder), `query`, `basic` (a JSON secret with `username` and `password`), `cookie` (raw `name=value; …` string, `{"name","value"}`, `{"pairs":[…]}`, or `[{name,value}]`), `headers` (a JSON object or `[{name,value}]` array that maps several headers from one secret), and `oauth` (`{type: oauth, provider: <name>}`, resolved against `oauth_providers`, see below). Cookie JSON objects are never read as cookie-name maps. Services may also set `extra_headers: {Name: value}` for static headers sent beside the credential. Names that collide with credential or hop-by-hop headers, and values containing CR/LF/NUL, are rejected at load.

### 2.3a Service Gateway (`/p/{service}`)

Zero-rewrite credential brokering for registered services. Agents point an unmodified SDK at `https://keyden-host/p/{service}` and Keyden injects the credential, enforces `access.actions` capability attenuation, and returns a signed receipt.

```
ANY /p/{service}/{path...}
Authorization: Bearer <jwt>          # or mTLS client cert
X-Keyden-Token: <jwt|kd_sess_...>    # preferred when the SDK owns Authorization
```

- `{service}` resolves via `KEYDEN_SERVICES_FILE` (see `examples/services.yaml`) to `{upstream_base, credential_template, actions_enabled}`.
- The path is normalized before policy sees it, and the API gets that same path. The query is forwarded as sent. Caller-supplied headers and parameters that collide with the credential are stripped, and so are all `X-Keyden-*` headers.
- Refused with `400`: `X-HTTP-Method-Override` and similar headers, a `_method` parameter, and JSON bodies that repeat a key.
- OAuth-backed services (`credential.type: oauth`) resolve the token set from the named provider in `services.yaml` (`oauth_providers`: `authorize_url`, `token_url`, `client_id`, `client_secret`, `redirect_uri`, `scopes`, `token_auth`, `token_format`, `pkce`, `account_url`), refresh when expired, and fail closed when the stored token is rejected. Connect with `GET /admin/v1/oauth/{service}/authorize` or in the console under Services.
- Injected credentials + rendered values are scrubbed from upstream **response** bodies/headers before reaching the caller.
- Upstream host must satisfy global `egress.allow` (POLICY.md §4) — violations return `403` + signed `deny_egress` receipt.

**Live approvals** — when a request hits a `require_approval` + `approval_binding: exact_request` rule:

```
Prefer: wait=30                     # hold for up to N seconds (default and max 120)
```

The approval covers the method, host, path, query, body, and every header that can change what the request does, such as `Stripe-Account`. Tracing, caching, and client-identification headers and `Idempotency-Key` are left out, so an SDK can retry.

The gateway parks the request, fires `approval.requested` (webhook + Slack card), and resumes on quorum. An approved call's response carries `X-Keyden-Approval-Id`, and the approval works once.

If nobody decides while the call waits, it returns `403` with `APPROVAL_REQUIRED`. The request stays with the approvers for 24 hours. Send exactly the same request again to use the approval once it is given, within the rule's `ttl`. Naming it in `X-Keyden-Approval-Id` works too. A denied or expired request returns `403` with `APPROVAL_DENIED` or `APPROVAL_EXPIRED`.

For requests that Keyden knows, such as Stripe refunds, `bound_request.summary` says in words what the request does. It names every field that the words leave out, and it goes when the approval is decided.

**Receipts**: `X-Keyden-Receipt` is a compact JWS that says who called, what exactly was sent, which rule and which people allowed it, and what became of it. It holds hashes, never values. [RFC-0006](docs/rfc/0006-approvals-and-receipts.md) defines it, with test vectors.

```
keyden receipt verify <jws> [--jwks FILE|URL] [--audit-log audit.jsonl]
                            [--query TEXT] [--body TEXT|@FILE] [--header 'Name: value']
```

`--query`, `--body`, and `--header` check that the receipt belongs to that request. `--audit-log` checks the hash chain and finds the call in it.

When Keyden answers instead of the API, the receipt is in `error.details.receipt`: a refused call, an exceeded quota, or a call that got no answer. For the last one, `error.details.outcome` is `not_sent` or `unknown`. After `unknown`, the call may have taken effect, so do not simply repeat a write.

### 2.3d Git hosts

A service with `protocol: git` in `services.yaml` takes git's smart HTTP requests at `/p/{service}/{owner}/{repo}`, up to 64 MB each, and nothing else. [RFC-0003](docs/rfc/0003-secretless-agent-sessions.md) section 6 describes the actions, what an approval covers, and how `keyden run` sends `gh` and `git` here. `POST /v1/check` takes the method `GIT` with a path such as `/push/acme/app/heads/main`.

### 2.3c Agent sessions (RFC-0003)

Short-lived grants for secretless `keyden run`. The starter authenticates with mTLS or a broker JWT. The returned `kd_sess_` token can call `/p/{service}`, `/r/{host}/...`, `GET /v1/sessions/me`, `GET /v1/sessions/me/services`, `DELETE /v1/sessions/me`, and `POST /v1/check` only.

```
POST   /v1/sessions
GET    /v1/sessions
GET    /v1/sessions/{id}
PATCH  /v1/sessions/{id}
POST   /v1/sessions/{id}/pause
POST   /v1/sessions/{id}/resume
DELETE /v1/sessions/{id}/services/{service}
DELETE /v1/sessions/{id}
GET    /v1/sessions/me
GET    /v1/sessions/me/services
DELETE /v1/sessions/me
POST   /v1/check
ANY    /r/{host}/{path...}
```

`POST /v1/sessions` requires `Idempotency-Key`. Body: `{ "services": ["stripe"], "ttl": "1h", "label": "claude", "agent": "claude" }`. `agent` makes the caller `agent:local#claude` in policies, approvals, and the audit log. Only the local agent credential may send it. Empty `services` snapshots every registered alias. Response includes the token once and a `run_plan` of base-URL env vars and `keyden-managed` placeholders. The token is secret material and is not cached; replaying the same key returns `409`. Labels are at most 64 characters and reject control or invisible characters.

`GET /v1/sessions` lists sessions started by the caller (`limit`, `starting_after`, `status=live|active|paused|ended|expired|all`). `PATCH` accepts `{ "label": "..." }` and/or `{ "ttl": "15m" }` / `{ "expires_at": <unix> }`. Lifetime cannot pass 8h from create. Pause makes the token fail closed with `SESSION_PAUSED` until resume. A session may lose a service; it cannot gain one. Operators use the matching `/admin/v1/sessions` routes (`sessions:read` / `sessions:write`). `/r/{host}/...` is the address form of `/p/{service}`: Keyden maps the vendor host to the registered alias and runs the same firewall. `POST /v1/check` gives the answer that one service call would get now, including the kill switch, allowed hosts, and quotas. It never fetches the secret and counts against no limit. GraphQL bodies on a `graphql` path are classified as `/graphql/query` or `/graphql/mutation` for `access.actions`. `GET /admin/v1/audit` accepts `session_id`, and `exclude_event` with event names to leave out, separated by commas.

### 2.3b Admin: services & Slack

```
GET  /admin/v1/services             # ?verify=true also checks each key
GET  /admin/v1/services/catalog     # built-in apps
POST /admin/v1/services             # add a built-in app or custom API-key service
DELETE /admin/v1/services/{name}    # ?delete_secret=true also deletes the key
PUT  /admin/v1/services/{name}/secret  # replace the key: {"value": "..."}
POST /admin/v1/services/reload      # atomic services.yaml reload (X-Admin-Token)
GET  /admin/v1/oauth                # OAuth connection status; never returns tokens
GET  /admin/v1/oauth/providers      # configured providers and callback URLs
GET  /admin/v1/oauth/{service}/authorize
POST /admin/v1/oauth/{service}/refresh
DELETE /admin/v1/oauth/{service}
GET  /oauth/start                   # public; sets state cookie, redirects to provider
GET  /oauth/callback                # public provider redirect; HMAC state + cookie
POST /slack/interactions            # Slack v0-signed approval callbacks (public)
```

`POST /admin/v1/services` accepts `catalog_id`, or `name` with `upstream`, and optionally `header_name`, `header_template`, `secret_ref`, `secret_value`, `use_key`, `allow_private_ip`, `starter_policy`, and `dry_run`. `secret_ref` defaults to `keychain/{name}`. `starter_policy` also needs `policies:write`. A dry run returns the service and the policy text without writing anything.

### 2.3d Console sign-in (local install)

```
POST   /v1/console/code             # local operator: single-use code, 60 seconds
POST   /v1/console/login            # public: {"code"} for a console token, 12 hours
DELETE /v1/console/session          # sign out
```

Slack approval cards post to `KEYDEN_SLACK_CHANNEL` on `approval.requested`; `Approve`/`Deny` buttons hit `/slack/interactions` (HMAC-verified, 5-min replay window). Configure via `KEYDEN_SLACK_SIGNING_SECRET`, `KEYDEN_SLACK_BOT_TOKEN`, `KEYDEN_SLACK_USER_MAP`.

### 2.5 Approvals

```
POST /v1/approvals                # request a grant
GET  /v1/approvals                # list your own approval requests (?status= filter)
GET  /v1/approvals/{id}           # check status (requester or listed approver)
POST /v1/approvals/{id}/use       # exchange an approved request for its grant token
```

**Request** `POST /v1/approvals`:

```json
{
  "secret_ref": "aws-sm/prod/support-api-key",
  "justification": "Investigating customer ticket #4471",
  "ttl_seconds": 7200,
  "scopes": ["read"],
  "delivery_modes": ["proxy", "inject"]
}
```

Response `202`:

```json
{
  "approval_id": "01J...",
  "status": "pending",
  "expires_at": "2026-12-20T10:15:00Z",
  "poll_url": "/v1/approvals/01J..."
}
```

**Use** `POST /v1/approvals/{id}/use` — returns a short-lived **grant token** (≤ grant TTL, ≤ 1h hard cap) that the caller then uses on `/v1/inject` exactly like a normal access token but scoped to that one secret_ref. This fixes the earlier design flaw where approval was bound to inject only.

```json
{ "grant_token": "brk_gr_...", "expires_at": "...", "secret_ref": "..." }
```

**Decision** (admin plane, see §3): `POST /admin/v1/approvals/{id}/decision` with `{ "decision": "approved" | "denied", "note": "..." }`.

**Notification**: when an approval is decided, the broker emits a webhook event (see §5) to registered endpoints — this is how the agent learns its grant was approved without polling.

### 2.6 Revoke / Kill Switch

```
POST /admin/v1/revoke
Idempotency-Key: <uuid>
```

```json
{
  "target": { "type": "principal" | "approval" | "secret_ref", "value": "agent:deploy-bot" },
  "reason": "credential exposure incident INC-1234"
}
```

Revoking a `principal` invalidates all its outstanding tokens and grants immediately (token denylist checked on each request — see §6).

## 3. Control Plane (admin-facing, REST only)

Base path `/admin/v1/`, auth: OIDC bearer token (SSO), MFA-required for mutations.

| Endpoint | Method | Purpose |
|---|---|---|
| `/admin/v1/policies` | GET | List loaded policies |
| `/admin/v1/policies/files` | GET | Policy files with their text |
| `/admin/v1/policies/files/{file}` | PUT/DELETE | Change a file. Checked with every other policy before it is written |
| `/admin/v1/policies/reload` | POST | Load changes made on disk. Rejected if any policy fails lint |
| `/admin/v1/policies/lint` | POST | Validate a policy without loading (CI use) |
| `/admin/v1/explain` | POST | Dry-run: "would principal X be allowed secret Y?" — returns matched rules |
| `/admin/v1/approvals` | GET | List pending approvals (cursor-paginated) |
| `/admin/v1/approvals/{id}/decision` | POST | Approve/deny (idempotency-key required) |
| `/admin/v1/agents` | GET | List registered agent principals + attributes (cursor-paginated) |
| `/admin/v1/audit` | GET | Query audit events, newest first (filterable, cursor-paginated). `outcome=unknown` finds calls that got no answer, `outcome=open` calls that have not ended |
| `/admin/v1/audit/verify` | GET | Verify hash-chain integrity |
| `/admin/v1/connectors` | GET | Connector health/status |
| `/admin/v1/principals/{id}/disable` | POST | Disable a workload/agent identity |
| `/admin/v1/webhooks` | GET/POST | List/register webhook endpoints (secret shown once) |
| `/admin/v1/webhooks/{id}` | DELETE | Remove a webhook endpoint |
| `/admin/v1/webhooks/{id}/test` | POST | Send a signed `webhook.test` event |
| `/admin/v1/breakglass` | GET, POST | List or make emergency requests (see §10) |
| `/admin/v1/breakglass/{id}/confirm` | POST | Confirm as a second operator |

**Pagination**: all list endpoints use cursor pagination — `?limit=50&cursor=<opaque>` → response includes `next_cursor`. Never offset pagination (unstable under concurrent writes).

**`/admin/v1/explain` is mandatory, not optional.** Every policy engine eventually needs "why was this denied?" — building it in v1 costs little and prevents a support nightmare. Request: `{principal_id, secret_ref, operation, delivery_mode}` → response lists every rule evaluated, which matched, and the final decision with reason.

### Audit export

The JSONL audit log (`KEYDEN_AUDIT_LOG`) is the durable, hash-chained record. Each call to a service has two entries: `secret.proxy.started` before it is sent, and `secret.proxy` with its `outcome` when it ends. For SIEM/shipping, `KEYDEN_AUDIT_EXPORT` fans every sealed event out to additional sinks in near-real-time:

```
KEYDEN_AUDIT_EXPORT="stdout,file:/var/log/keyden/audit-export.jsonl:104857600,webhook:https://siem.example.com/keyden"
KEYDEN_AUDIT_WEBHOOK_SECRET="whsec_..."   # required for webhook: sinks
```

- `stdout` — one JSON event per line, for filebeat/fluent-bit/vector sidecars
- `file:PATH[:max-bytes]` — JSONL copy, rotates to `.1` at `max-bytes` (default 100 MiB)
- `webhook:URL` — POSTs `{type:"audit.batch", events:[…]}` batches (≤64 events or 1s flush) with `X-Broker-Signature: t=…,v1=…` HMAC (same scheme as §4); HTTPS required except loopback

Delivery is **at-least-once**: per-sink bounded queues (overflow → dead-letter, never dropped), 4 delivery attempts with 1s/2s/4s backoff, and persistent failures append `{sink, ts, events}` to `audit-dlq-<sink>.jsonl` next to the audit log. DLQ entries are **replayed automatically on broker startup**.

## 4. Webhooks

Async events are pushed to registered HTTPS endpoints (Stripe-style):

| Event | When |
|---|---|
| `approval.requested` | New approval enters queue |
| `approval.decided` | Grant approved/denied — includes grant_token for the requester |
| `access.denied` | (opt-in) Policy denials, for anomaly detection |
| `principal.disabled` | Identity revoked |
| `audit.chain.broken` | Hash-chain verification failure — page the on-call |

Delivery: HTTPS POST (http allowed for loopback only), JSON body `{id, type, created_at, data}`, `X-Broker-Signature: t=<unix>,v1=<HMAC-SHA256(secret, "{t}.{body}")>` — Stripe-style, verifiable with the per-endpoint `whsec_` secret returned once at registration. `X-Broker-Event-Id` carries the event id for dedup. Retries: exponential backoff (1s/2s/4s/8s), 5 attempts; final failures emit a `webhook.delivery_failed` audit event. Registration fires a signed `webhook.test` challenge automatically; `POST /admin/v1/webhooks/{id}/test` re-sends one on demand. Endpoints persist in `KEYDEN_WEBHOOKS_FILE` (0600).

## 5. Health, Metrics, CLI

Run `keyden --help` for every command. `--json` works on all of them, and exit codes are stable:

| Code | Meaning |
|---|---|
| 0 | Done. For `keyden check`: allowed, or would wait for approval |
| 1 | Something went wrong |
| 2 | Wrong usage |
| 3 | No broker is answering |
| 4 | The credential is missing or not allowed to do this |
| 5 | `keyden check`: policy would deny the call |

`keyden run` exits with the command's own status, or 128 plus the signal that ended it.

## 6. Observability Endpoints

| Endpoint | Purpose |
|---|---|
| `GET /healthz` | Liveness — process alive |
| `GET /readyz` | Readiness — policy loaded, connectors reachable, signing keys present |
| `GET /metrics` | Prometheus metrics (see ARCHITECTURE §12) |

## 7. SDK Surface (Phase 1: Rust + TypeScript)

```rust
// Rust SDK
let client = BrokerClient::new(std::env::var("BROKER_TOKEN")?);

// Inject mode
let secret = client.inject("aws-sm/prod/db/password").await?;

// Through a service — preferred, the key stays in the broker
let resp = client.call("stripe", Method::POST, "/v1/refunds", Some(&body)).await?;
```

```typescript
// TypeScript SDK — same surface
const client = new KeydenClient(url, process.env.KEYDEN_TOKEN!);
const resp = await client.call("stripe", "/v1/refunds", { method: "POST", body });
```

## 8. Versioning & Compatibility

- API versioned by URL namespace (`/v1/`). Breaking changes → `/v2/`; v1 supported for 12 months minimum. Additive changes (new optional fields, new endpoints) ship in-place — Stripe's model.
- Every request/response carries `X-Request-Id` (echoed in errors and audit events).
- `policyVersion` field required in every policy file; language versioned separately.
- Connector interface is internal — backends added without API changes.
- Spec changes require an RFC (`docs/rfc/`) merged before implementation — see ARCHITECTURE §13.

## 9. Rate Limiting & Abuse Controls

Limits enforced per principal and per source IP. Every response carries rate-limit headers:

```
RateLimit-Limit: 600
RateLimit-Remaining: 412
RateLimit-Reset: 1734720060
```

| Control | Default | Rationale |
|---|---|---|
| Requests per principal per minute | 600 | Legit workloads rarely exceed; scanners do |
| Inject calls per principal per hour | 1000 | Secrets shouldn't churn that fast |
| Approval requests per principal per day | 20 | Approval spam is a social-engineering vector |
| Failed authN per source IP | 10/min → exponential backoff | Rate-limit brute force |
| Exceeded → `429` + `Retry-After` header | — | Standard semantics |

All rate-limit events audited.

## 10. Break-Glass Access

Emergency access when normal authN/policy is broken (IdP outage, broker bug). Specified here because it was referenced but undefined:

- One operator asks with `POST /admin/v1/breakglass` and a written justification. A **different** operator confirms with `POST /admin/v1/breakglass/{id}/confirm` within 15 minutes and receives the grant. `GET /admin/v1/breakglass` lists what is waiting. Both must be signed in as themselves, so the shared admin token is refused, and a local install with one operator cannot use it.
- Grants a time-boxed (≤4h, non-renewable) token scoped to an explicit secret list.
- Every use emits `access.breakglass` audit events at `verbose` level + triggers webhook `access.denied`-class alert to all registered endpoints.
- Break-glass grants are listed on a dedicated admin dashboard section and reviewed in the next on-call retro — no exceptions.

## 11. What the API Deliberately Does NOT Have

- ❌ No endpoint returns a secret value in a list or bulk operation
- ❌ No admin endpoint returns a secret value. The service endpoints (§2.3b) accept one and write it to the configured backend
- ❌ No "get all secrets for environment" — forces least-privilege thinking
- ❌ No admin endpoint that bypasses policy — break-glass (§10) is separate, dual-approved, time-boxed, and hyper-audited
- ❌ No polling-only approval flow as the *only* option — webhooks exist, but `GET /v1/approvals/{id}` remains for simple clients
