---
title: "RFC-0001: Action-Bound Credential Firewall"
sidebarTitle: "RFC-0001: Gateway"
description: "Zero-rewrite /p/{service}/* aliases, HTTP capability attenuation, live request-hash-bound approvals, and Ed25519 signed receipts."
icon: "file-text"
---

- **Status**: Implemented. The request hash and the receipt claims are replaced by [RFC-0006](0006-approvals-and-receipts.md)
- **Author**: Keyden Engineering
- **Date**: 2026-12-21

## Summary

Extends Keyden from secret-level credential brokering to an **Action-Bound Credential Firewall**:

1. **Zero-rewrite service aliases (`/p/{service}/*`)** mapped via `KEYDEN_SERVICES_FILE`, allowing unmodified SDKs and CLIs (Stripe, GitHub, OpenAI, internal APIs) to route through Keyden by overriding only their base URL.
2. **HTTP capability attenuation (`access.actions`)** in git-versioned YAML policies (`"METHOD host/path-glob"`), allowing read endpoints while denying destructive verbs or gating mutating endpoints on approval using the same backend credential.
3. **Request-hash-bound, single-use live pause-and-approve (`approval_binding: exact_request`)**, holding the HTTP call on the wire (`Prefer: wait=N`, capped at 120s) until quorum approves or denies, bound to `sha256(method\nhost\npath\nquery\nsha256(body))`.
4. **Offline-verifiable Ed25519-signed action receipts (`X-Keyden-Receipt`)**, verifiable via `keyden receipt verify` against `/.well-known/jwks.json`.

## Motivation

Static API keys and secret-scoped proxy grants are too coarse for autonomous AI agents:

- Granting an agent access to `aws-sm/prod/stripe-secret-key` lets it call `GET /v1/customers/*`, `POST /v1/refunds`, and `DELETE /v1/customers/*` interchangeably.
- Existing approval workflows approve *the secret* for a time window (e.g. 1 hour), creating a TOCTOU gap where an agent asks for a $10 refund and reuses the same grant to issue a $10,000 refund.
- Existing proxy endpoints (`/v1/proxy`) wrap requests in a custom JSON envelope, requiring SDK rewrites.
- Auditors and compliance teams have no standalone cryptographic artifact proving which principal, policy rule, and human approver quorum authorized a specific outbound API call.

## Proposal

### 1. Service Aliases (`KEYDEN_SERVICES_FILE`)

A YAML file defines named upstream services mounted under `/p/{service}/*`:

```yaml
services:
  - name: stripe
    upstream: https://api.stripe.com
    secret_ref: aws-sm/prod/stripe-secret-key
    credential:
      type: header
      name: Authorization
      template: "Bearer {secret}"
    approval_wait_secs: 30
```

Callers point their SDK at `https://keyden.internal/p/stripe` with their Keyden identity (mTLS or bearer JWT). Keyden strips the caller's `Authorization`, hop-by-hop headers, broker control headers, and any header/query parameter colliding with the injected credential, attaches the backend credential, forwards the raw HTTP request (redirects disabled), and returns the raw upstream status, headers, and body.

`GET /admin/v1/services` lists configured service metadata (never secret material).

### 2. Action Capability Rules (`access.actions`)

Policy rules accept an optional `access.actions` list of `"METHOD host/path-glob"` patterns (method `*` or verb, host glob, optional path glob):

```yaml
rules:
  - name: deny-stripe-deletes
    effect: deny
    when:
      principal:
        type: agent
        attributes:
          agent_id: ["support-bot"]
    access:
      secrets: ["aws-sm/prod/stripe-secret-key"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["DELETE api.stripe.com/*"]

  - name: allow-stripe-reads
    effect: allow
    when:
      principal:
        type: agent
        attributes:
          agent_id: ["support-bot"]
    access:
      secrets: ["aws-sm/prod/stripe-secret-key"]
      operations: ["read"]
      delivery: ["proxy"]
      upstreams: ["api.stripe.com"]
      actions: ["GET api.stripe.com/v1/customers/*"]

  - name: approve-stripe-refunds
    effect: require_approval
    when:
      principal:
        type: agent
        attributes:
          agent_id: ["support-bot"]
    access:
      secrets: ["aws-sm/prod/stripe-secret-key"]
      operations: ["read"]
      delivery: ["proxy"]
      upstreams: ["api.stripe.com"]
      actions: ["POST api.stripe.com/v1/refunds"]
      approvers: ["role:finance", "role:lead"]
      min_approvals: 2
      ttl: 5m
      approval_binding: exact_request
```

Request paths are canonicalized via `policy::canonicalize_action_path` before policy evaluation and upstream dispatch, rejecting `..`, `.`, `%2e`, `%2f`, `%5c`, `\`, `%00`, and control bytes with `400 VALIDATION`.

### 3. Request-Bound Live Pause-and-Approve (`approval_binding: exact_request`)

When a `/p/{service}/*` request hits a `require_approval` rule with `approval_binding: exact_request`:

1. Keyden computes `request_hash = sha256(METHOD \n host \n canonical_path \n raw_query \n sha256(body))`.
2. Keyden creates a single-use `Approval` bound to `(requester.id, secret_ref, request_hash)` with `max_uses = 1` and emits an `approval.requested` audit event + webhook containing `bound_request` (`method`, `host`, `path`, `body_sha256` — never body plaintext).
3. If `Prefer: wait=N` (or `service.approval_wait_secs`, default and hard cap 120s) is `> 0` and a slot is available in the bounded wait semaphore (`64` max concurrent waiters), Keyden holds the HTTP request open on `tokio::sync::Notify`.
4. The instant M-of-N quorum approves, Keyden wakes, atomically verifies and burns `uses = 1`, re-checks principal/secret revocation, forwards upstream, and returns the upstream response + `X-Keyden-Receipt`.
5. If denied, revoked/disabled mid-wait, or expired, Keyden wakes immediately and returns `403`.
6. If the wait times out or `Prefer: wait=0` is set, Keyden returns `403 APPROVAL_REQUIRED` with `error.details.approval_id`. Once approved, the caller replays the exact request with `X-Keyden-Approval-Id: <id>`. Any single-byte mutation changes `request_hash` and fails closed without burning the approval.

Secret-scoped approval grants (`POST /v1/approvals`) cannot bypass `exact_request` rules, and bound approvals cannot be exchanged for reusable grant JWTs via `POST /v1/approvals/{id}/use`.

### 4. Offline-Verifiable Signed Action Receipts (`X-Keyden-Receipt`)

Every authorized proxied call (`/v1/proxy` and `/p/{service}/*`) attaches an Ed25519 compact JWS header `X-Keyden-Receipt` (`typ: "keyden-receipt"`, `aud: "keyden-receipt"`, distinct from bearer tokens so receipts can never authenticate requests).

Claims bind: `principal`, `service`, `secret_ref`, `request` (`method`, `upstream` without query/creds, `query_sha256`, `request_hash`, `body_sha256`), `policy` (`decision`, `matched_rule`, `policy_file`), `approvals` (`approval_id`, `approver_ids`, `decisions`), `audit.event_hash`, `upstream.status`, and `latency_ms`.

Auditors verify receipts offline via:

```sh
keyden receipt verify <jws-or-@file> --jwks /path/to/jwks.json
```

## Alternatives considered

- **Wrapping every SDK in `/v1/proxy` JSON envelopes**: forces code rewrites across every agent framework and CLI; retained for programmatic callers while `/p/{service}/*` handles drop-in SDK routing.
- **Issuing short-lived JWTs for bound approvals**: even a 60s secret-scoped JWT allows arbitrary method/path/body reuse within the window. Single-use server-side burn keyed by `request_hash` eliminates replay and TOCTOU tampering.
- **HTTP Forward Proxy (`CONNECT`) with TLS MITM**: requires installing a custom MITM root CA in every container and breaks certificate pinning. Reverse-proxy service aliases preserve standard TLS to Keyden and standard TLS from Keyden to upstream.

## Compatibility / migration

Strictly additive:

- `KEYDEN_SERVICES_FILE` is optional; when unset, `/p/*` answers `404` and existing `/v1/inject`, `/v1/list`, `/v1/proxy`, and `/v1/approvals` behavior is unchanged.
- Existing policies without `access.actions` or `approval_binding` continue to evaluate identically.
- `X-Keyden-Receipt` is added as a response header on `/v1/proxy` and `/p/{service}/*`.

## Security implications

- **Path canonicalization**: rejects dot-segments, encoded slashes/dots (`%2e`, `%2f`, `%5c`), backslashes, NULs, and control characters before policy matching to prevent glob bypass.
- **Credential & header isolation**: caller `Authorization`, hop-by-hop headers, `X-Keyden-*`, `Prefer`, and any header or query parameter matching the injected credential are stripped prior to upstream dispatch. Upstream `X-Keyden-Receipt` headers are stripped to prevent receipt spoofing.
- **No grant confusion**: `decision_with_grant` blocks secret-scoped `GrantKind::Approval` JWTs on `exact_request` rules; `verify_receipt_with_jwks` enforces `typ == "keyden-receipt"` and `aud == "keyden-receipt"`, preventing cross-use with bearer access tokens (`aud == "keyden-api"`).
- **DoS bounds**: live-approval waits are bounded by a 64-permit semaphore, 120s max hold, 1MB request body cap, 4MB response cap, 20 approvals/principal/day rate limit, and Prometheus path-label normalization (`/p/{service}`).
- **Immediate kill switch**: disabling a principal or revoking a secret/approval notifies `approval_notify` to abort in-flight live waits immediately.

## Test plan

- `keyden-core` unit tests: path traversal/smuggling rejection, `approval_binding` lint checks, `try_consume_bound` mismatch/TTL/single-use checks, and offline receipt verification + bearer-token confusion rejection.
- `keyden-server` in-process TCP integration tests: `/p/stripe` allow + secret injection + auth stripping + `X-Keyden-Receipt` JWKS verification; `DELETE` deny; raw TCP `%2e%2e`/`..` traversal rejection; header smuggling prevention; grant-bypass prevention; live M-of-N pause-and-approve + single-use burn; `Prefer: wait=0` + body-tamper rejection + exact replay; live deny and mid-wait kill switch; `/admin/v1/services` metadata redaction.
