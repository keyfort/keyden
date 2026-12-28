---
title: "Threat Model"
sidebarTitle: "Threat Model"
description: "Assets, trust boundaries, attack vectors, and mitigations for the Keyden credential broker."
icon: "shield-ban"
---

**Status**: Living document — update every release.
**Scope**: Phase 1 broker (connectors, policy engine, delivery, audit).

## Assets

| Asset | Sensitivity |
|---|---|
| Secret values in transit (backend → broker → consumer) | Critical |
| Broker-issued access tokens / grant tokens | High |
| Policy files + evaluation decisions | High (integrity) |
| Audit log | High (integrity + confidentiality of metadata) |
| Broker's own backend credentials | Critical |

## Trust boundaries

1. **Consumer → Broker**: workload identity token or access token. Broker never trusts client-supplied principal attributes.
2. **Broker → Backend**: broker's own IAM/token. Backend sees broker identity, not consumer identity.
3. **Broker → Audit sink**: append-only, hash-chained.
4. **Admin → Control plane**: OIDC + MFA, separate listener.

## Threats & mitigations (v1 status)

| Threat | Mitigation | Status |
|---|---|---|
| Secret in logs/errors | `SecretValue`/`SecretString` type; never `String`; never serialized/logged | Implemented |
| Credential echo / exfiltration via upstream response | Streaming byte-level credential scrubber across bodies & headers (`services/scrub.rs`), including base64, URL-encoded, and JSON-escaped forms, `Accept-Encoding: identity` forced upstream | Implemented |
| Header / cookie injection smuggling | Injected credential and `extra_headers` names/values validated per RFC 9110; CR/LF/NUL fail closed at load or render; caller values colliding with injected names are stripped | Implemented |
| OAuth token theft / stale inject | Tokens stored in the customer backend; callback authenticated by HMAC `state`; refresh fail-closed; `needs_reconnect` persisted; admin APIs never return token material | Implemented |
| Policy bypass / path smuggling | Fail-closed eval; deny-first; lint at load; default-deny; `canonicalize_action_path` rejects `..`, `%2e`, `%2f`, `%5c`, `\`, NULs and decodes other needless escapes; rules that restrict also match other spellings of a path; method overrides and repeated JSON keys are refused; a body that cannot be judged counts against the caller | Implemented |
| Token theft / replay | ≤15min TTL, `jti` revocation denylist, RFC 8705 sender-constrained `cnf.x5t#S256` mTLS cert binding | Implemented |
| Session token theft | Opaque `kd_sess_` tokens, HMAC-SHA256 stored under a process pepper, `/p`-only scope, pause/end fail closed, no mid-session service add, 8h cap, end-on-exit, starter principal kill switch | Implemented |
| Approval TOCTOU / spam / abuse | `approval_binding: exact_request` (method, host, path, query, body, and headers; single use), 20/day limit, M-of-N quorum, self-approval denied, bounded wait pool (64) | Implemented |
| Quota / rate-limit evasion | Per-principal request/inject/approval limits + rule-scoped `access.action_quotas` kept on disk | Implemented |
| Audit tampering | SHA-256 hash chain; persisted JSONL + `keyden audit verify` + `/admin/v1/audit/verify` + Ed25519 signed `X-Keyden-Receipt` linked to audit hash | Implemented |
| Backend credential leak | Env/mounted secrets only; never persisted to disk or DB. The console and CLI can write a key to the configured backend, and no endpoint returns it | Implemented |
| SSRF / DNS rebinding / redirect leakage | Redirects disabled (`Policy::none()`) on all upstream clients; DNS-pinning `SsrfSafeResolver` + IP-literal guard unconditionally blocking cloud metadata (`169.254.0.0/16`, `fd00:ec2::254`, `100.100.100.200`), link-local, unspecified, and (by default) RFC1918/loopback; per-rule `access.upstreams` + global `egress.allow` | Implemented |
| Admin plane takeover | Per-operator OIDC/mTLS RBAC (`KEYDEN_ADMIN_RBAC_FILE`) with least-privilege roles (`super_admin`, `auditor`, `approver`, `security_responder`, `policy_admin`), fine-grained permissions, kill-switch enforcement, grant-token rejection, operator-attributed audit logs, and hot-reload (`/admin/v1/rbac/reload`); legacy constant-time `X-Admin-Token` optional | Implemented |
| MCP batch/header smuggling, session hijacking, & tool-poisoning rug pulls | Streamable HTTP (`2025-03-26`..`2026-07-28`) MCP firewall (`keyden-core::mcp`, `mcp_gateway.rs`): single-message JSON-RPC enforcement (batches rejected `-32600`), SEP-2243 header↔body anti-smuggling (`-32020`), caller token stripping, bounded `Mcp-Session-Id`↔principal anti-hijacking, JSON & SSE discovery list filtering, canonical SHA-256 tool schema pinning (`tofu` by default, or `strict`/`off`; blocks rug pulls with `mcp.schema_drift`; accepted digests survive a restart), and strict typed `when.body` payload predicates (`keyden-core::predicate`) | Implemented |
| Web page attacks the local broker (DNS rebinding) | On loopback the `Host` header must be local or in `KEYDEN_ALLOWED_HOSTS` | Implemented |
| Acting without a trace | A request is refused with `503` when the audit log cannot be written. A call is recorded before it is sent, and its outcome afterwards. After a crash or a disconnect the outcome is recorded as unknown | Implemented |
| Strangers signing in with GitHub or OIDC | Off until `KEYDEN_GITHUB_OWNERS` is set; every OIDC issuer must list its audiences | Implemented |
| Someone with write access to the audit file rewrites all of it | The chain has no key, so a full rewrite verifies. Export events to another system (`KEYDEN_AUDIT_EXPORT`), or compare signed receipts | **Accepted** |
| Broker memory disclosure | Accepted residual risk v1; `mlock`/secrecy hardening Phase 2 | Accepted |
| Broker compromise | Self-hostable; open source; no secret persistence | Design property |

## Local install

`keyden start` runs the broker on loopback as the person's own user, with
credentials in `~/.keyden` (mode 0600).

| Threat | Mitigation | Status |
|---|---|---|
| Agent calls the broker directly instead of through its session | Every call needs a credential, on loopback too. `keyden run` gives the agent neither the operator nor the agent credential | Implemented |
| Agent approves its own request | Agents run as `agent:local#NAME` and decisions need `operator:local`. The CLI refuses operator commands inside a session | Implemented, except as below |
| A push carries more than someone approved | One ref per push. The approval covers the ref, the old commit, and the new one, and the commit id fixes the content. Commands that cannot be read completely are refused | Implemented |
| One agent claims to be another | The name comes from the local credential that started the session, which the agent does not hold. Remote callers cannot send one | Implemented |
| Approver cannot judge a request | The query, headers, and body are shown while the request is pending, then deleted. Control and invisible characters are made visible | Implemented |
| Console sign-in link leaks | The code is in the URL fragment, works once, and lasts 60 seconds. It reaches the browser through a private file, not a command line. Console tokens live in memory for up to 12 hours | Implemented |
| Local credentials sent to another host | The CLI only uses them for loopback addresses, and only after the program there proves that it knows them | Implemented |
| Agent runs as the same user and reads `~/.keyden` | `keyden run` hides it, with Seatbelt on macOS and bubblewrap on Linux. On macOS it also hides `keyden-server`, which the keychain trusts | Implemented. Where those are missing the command does not start, unless `--no-isolation` |
| **Agent escapes that isolation** | It can change files that run outside it later, such as shell startup scripts. On Linux it can ask the desktop keyring for keys. Use a container or another user for agents you do not trust | **Accepted** |

## Explicitly out of scope (v1)

- Protection against a fully compromised consumer after legitimate access
- Side-channel attacks on the broker host
- Backend-side breaches (AWS/GCP/Vault incidents)

## Review cadence

- Every release: diff this doc against shipped features.
- Before Phase 2 (custody): full rewrite for threshold-crypto threats.
- External audit before any public security claim.
