# RFC-0002: MCP Credential Firewall & Typed JSON Payload Predicates

- **Status**: Implemented
- **Author**: Keyden Engineering
- **Date**: 2026-12-21

## Summary

Extends Keyden's Action-Bound Credential Firewall (RFC-0001) to govern **Model Context Protocol (MCP)** servers over Streamable HTTP (`2025-03-26`, `2025-11-25`, and `2026-07-28`) and adds a **typed, fail-closed JSON payload predicate engine (`when.body`)** that works identically across both HTTP REST services and MCP tool/resource/prompt calls, alongside gateway & approval telemetry (`GET /admin/v1/stats`).

## Motivation

AI agents increasingly connect to external systems through MCP servers (Stripe MCP, GitHub MCP, Linear MCP, Postgres MCP, internal MCPs) over Streamable HTTP:

1. **Coarse MCP tokens are an agentic blast radius.** Giving an agent an MCP server's static token exposes every tool on that server (`list_customers`, `refund_charge`, `delete_customer`) with identical authority.
2. **Naive "secrets MCP servers" leak credentials into the LLM context.** Exposing a `get_secret` tool puts raw API keys directly inside the model prompt where a single prompt injection exfiltrates them. A zero-trust MCP credential firewall must inject upstream credentials broker-side, strip caller tokens (MCP `2026-07-28` AuthZ rule #1), and scrub echoed credentials from every tool result.
3. **Method/path governance is not enough for JSON RPCs or mutating REST payloads.** Allowing `POST /v1/refunds` or `tools/call refund_charge` needs parameter-level guardrails (e.g., auto-allow `amount <= 10000` in `["usd", "eur"]`, require M-of-N human approval for `amount > 10000`).
4. **MCP introduces protocol-specific attack vectors** that generic HTTP proxies miss: JSON-RPC batch smuggling (`[...]`), SEP-2243 header↔body smuggling (`Mcp-Method` / `Mcp-Name` mismatch), cross-principal `Mcp-Session-Id` hijacking, and upstream tool-poisoning / "rug pull" schema mutations.

## Proposal

### 1. Service Protocol Mode (`KEYDEN_SERVICES_FILE`)

`ServiceConfig` gains an additive `protocol` field (`http` default, or `mcp`) and an optional `mcp:` block:

```yaml
services:
  - name: stripe-mcp
    protocol: mcp
    upstream: https://mcp.stripe.internal/mcp
    secret_ref: aws-sm/prod/stripe-mcp-token
    credential:
      type: header
      name: Authorization
      template: "Bearer {secret}"
    approval_wait_secs: 45
    mcp:
      # "off" (default, always audits digests) | "tofu" | "strict"
      pin_schemas: tofu
      # Optional explicit canonical SHA-256 digests of {name, description, inputSchema}
      pinned_tools:
        refund_charge: "sha256:..."
```

### 2. Unified `access.actions` Grammar for MCP

MCP invocations map onto Keyden's existing `Action { method, host, path }` model so every existing policy control (`deny`-first, `allow`, `require_approval`, `approval_binding: exact_request`, `action_quotas`, `/admin/v1/explain`) works without duplication:

| MCP JSON-RPC Method | Mapped `Action` | Policy Shorthand / Pattern |
|---|---|---|
| `tools/call` (`params.name`) | `MCP <host>/tools/<name>` | `MCP <host>/<name>` or `MCP <host>/tools/*` |
| `resources/read` (`params.uri`) | `MCP <host>/resources/<uri>` | `MCP <host>/resources/db://prod/*` |
| `prompts/get` (`params.name`) | `MCP <host>/prompts/<name>` | `MCP <host>/prompts/*` |
| Any other RPC method | `MCP <host>/rpc/<method>` | Fail-closed unless matched by `MCP <host>/rpc/*` |

Safe lifecycle calls (`initialize`, `notifications/initialized`, `ping`, `server/discover`, `notifications/cancelled`) and discovery lists (`tools/list`, `resources/list`, `prompts/list`) require the principal to hold at least one non-deny MCP rule on that service (default-deny otherwise).

### 3. Streamable HTTP Wire Integrity & Anti-Smuggling (`keyden-core::mcp`)

Implemented as a pure Sans-IO protocol engine in `crates/keyden-core/src/mcp.rs`:

- **JSON-RPC 2.0 single-message enforcement**: JSON array batches (`[...]`) are rejected with HTTP `400` and JSON-RPC error `-32600` (`INVALID_REQUEST`).
- **SEP-2243 header↔body validation**: The parsed JSON-RPC body is always the authorization source of truth. Any mismatch with `Mcp-Method`, `Mcp-Name`, or `MCP-Protocol-Version` (when `_meta["io.modelcontextprotocol/protocolVersion"]` is present) fails closed with HTTP `400` and JSON-RPC error `-32020` (`HEADER_MISMATCH`).
- **Session isolation (anti-hijacking)**: `Mcp-Session-Id` values are validated against printable ASCII (`0x21..=0x7E`, max 256 bytes). When an upstream issues an `Mcp-Session-Id`, `keyden-server` binds `(service, session_id) → principal.id` in a bounded TTL registry. Cross-principal reuse fails closed with HTTP `403` / `-32003` (`SESSION_PRINCIPAL_MISMATCH`).
- **Dual-mode discovery filtering (JSON + SSE)**: Responses to `tools/list`, `resources/list`, and `prompts/list` (whether `application/json` or `text/event-stream`) are filtered per item so any tool/resource/prompt denied by policy appears not to exist to the agent. Visibility checks run with `ignore_body_predicates: true` so conditional tools (e.g., `refund_charge` gated on `args.amount`) remain discoverable while unconditionally denied tools vanish.
- **Tool-poisoning / rug-pull defense (`pin_schemas`)**: Keyden computes the canonical SHA-256 digest of `{name, description, inputSchema}` (recursively sorted keys) for every visible tool.
  - `off`: logs digests for forensic audit.
  - `tofu`: pins first-seen digest per `(service, tool)`; subsequent upstream mutations hide the tool from `tools/list`, block `tools/call` with `502` / `-32005` (`TOOL_SCHEMA_DRIFT`), and emit `mcp.schema_drift` audit + webhook events.
  - `strict`: exposes and allows only tools matching explicit `mcp.pinned_tools` digests.

### 4. Typed JSON Payload Predicates (`when.body` in `keyden-core::predicate`)

Policy `when:` clauses accept an optional `body:` map of dot-separated field paths to typed predicates:

```yaml
when:
  principal:
    type: agent
  body:
    args.amount:   { lte: 10000 }
    args.currency: { in: ["usd", "eur"] }
    args.reason:   { exists: true, max_len: 200 }
```

- On `protocol: mcp` (`tools/call`), `args.<path>` resolves into `params.arguments.<path>` (and top-level paths resolve into `params` / the root JSON object).
- On `protocol: http`, paths resolve directly into the parsed JSON request body.
- Supported operators: `eq`, `ne`, `lt`, `lte`, `gt`, `gte`, `in`, `not_in`, `matches` (linear-time glob — no regex ReDoS), `exists`, `max_len`.
- Strict typing & fail-closed semantics: no string↔number coercion; `NaN`/`Infinity` rejected at policy lint; max path depth 16; max `in`/`not_in` list size 256; missing or non-JSON bodies fail `when.body`.

### 5. Canonical Request Binding, MCP Errors & Telemetry

- **Canonical `exact_request` hashing for MCP**: `sha256("MCP\n" + host + "\n" + action_path + "\n" + canonical_json(params) + "\n" + pinned_schema_digest)`. Eliminates whitespace/key-order flake on replay while failing closed on any semantic argument mutation or mid-approval schema drift.
- **Stripe-grade JSON-RPC 2.0 error responses**: Denials (`-32003`), approval holds (`-32004` with `data.approval_id`), rate limits (`-32029` + `Retry-After`), header mismatches (`-32020`), invalid requests (`-32600`), and schema drift (`-32005`) preserve the caller's JSON-RPC `id`, attach `X-Keyden-Receipt` on policy decisions, and include structured `error.data`.
- **`GET /admin/v1/stats` & Prometheus metrics**: Exposes pending approvals, approval decision/expiry/latency metrics (`keyden_approval_latency_seconds_*`), MCP request/filter/schema-drift counters, and service/connector counts.

## Alternatives considered

- **Separate `/mcp/{service}` endpoint with a second policy DSL**: duplicates egress, kill-switch, quota, approval, scrubbing, and receipt code and risks security drift. Mounting `protocol: mcp` on `/p/{service}` through a single type-state `ExecutionPermit` pipeline guarantees parity.
- **CEL / Rego / JS expressions for payload predicates**: introduces Turing-complete or complex runtime interpreters and DoS vectors into the hot path. A bounded, statically-linted typed predicate AST runs in deterministic `O(n)` time and keeps YAML policies human-auditable.
- **Exposing a `get_secret` MCP tool**: violates zero-trust secretless agent design by pulling raw credentials into the LLM context window.

## Compatibility / migration

Strictly additive:
- Services without `protocol:` default to `http` with unchanged behavior.
- Existing policies without `MCP` actions or `when.body` evaluate identically.
- `GET /admin/v1/stats` and optional `body` on `POST /admin/v1/explain` are additive admin API features.

## Security implications

- **Single enforcement kernel**: `services.rs` uses an explicit `ExecutionPermit` type-state so neither HTTP nor MCP requests can reach credential injection without passing kill-switch, policy, egress allowlist, per-action quota, and (when required) single-use burned approval.
- **Zero-PII observability**: raw tool arguments, tool outputs, and credentials are never written to audit logs, Slack cards, webhooks, stats, or signed receipts — only method, target name, `body_sha256`, `tool_schema_sha256`, and `request_hash`.
- **Bounded memory**: `SchemaPinStore` (per-service tool cap) and `SessionRegistry` (global capacity + TTL eviction) prevent memory-exhaustion attacks.

## Test plan

- `keyden-core::predicate` unit tests: every operator, strict type non-coercion, depth/list-size lint caps, missing/non-JSON fail-closed behavior.
- `keyden-core::mcp` unit tests: single JSON-RPC parsing, batch rejection, SEP-2243 header↔body mismatch, session-ID charset checks, canonical schema hashing, JSON & SSE list filtering, TOFU/strict rug-pull drift detection.
- `keyden-server` in-process TCP integration tests: full MCP lifecycle (`initialize`, `tools/list` JSON & SSE filtering, `tools/call` allow/deny/predicate split/live M-of-N pause-and-approve/canonical replay/tamper rejection, `resources/read`, `prompts/get`, per-tool quota `429`/`-32029`, header smuggling `-32020`, cross-principal session hijacking `-32003`, TOFU & strict rug-pull blocking `-32005`, response credential scrubbing, Ed25519 `X-Keyden-Receipt` verification, and `/admin/v1/stats`).
