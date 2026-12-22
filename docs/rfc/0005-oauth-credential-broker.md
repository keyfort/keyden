# RFC-0005: OAuth credential broker for `/p/{service}`

- **Status**: Implemented
- **Author**: Keyden Engineering
- **Date**: 2026-12-22
- **Issue**: [#41](https://github.com/keyfort/keyden/issues/41)

## Summary

Adds a generic OAuth 2.0 authorization-code credential type. An
operator connects a service once through a browser consent flow; the
broker exchanges the code, stores the token set in the configured
secret backend (Vault / AWS Secrets Manager — never a Keyden vault),
refreshes the access token before expiry, and injects it on `/p`
exactly like a header credential. Agents never see a token.

Provider differences (authorize URL, token URL, scopes, client auth
style, PKCE) are config rows in `services.yaml`, not code. GitHub,
Google, Slack, Notion, and Linear ship as documented example configs.

## Motivation

OneCLI, AgentKeys, and Infisical all refresh OAuth tokens at the
gateway. Keyden can already proxy those APIs with a static token but
has no connect or refresh path, so the most common agent integrations
(Google, Slack, Notion, Linear) cannot be brokered. Tokens staying in
the customer's existing store keeps the "Keyden is the broker, not the
vault" posture.

## Proposal

### Config

`services.yaml` gains a top-level `oauth_providers` list and services
reference one by name:

```yaml
oauth_providers:
  - name: github
    authorize_url: https://github.com/login/oauth/authorize
    token_url: https://github.com/login/oauth/access_token
    client_id: env:GITHUB_OAUTH_CLIENT_ID
    client_secret: env:GITHUB_OAUTH_CLIENT_SECRET
    scopes: ["repo", "read:user"]
    scope_separator: " "
    redirect_uri: https://keyden.example.com/oauth/callback
    token_auth: post        # post | basic
    token_format: form      # form | json
    pkce: false

services:
  - name: github-oauth
    upstream: https://api.github.com
    secret_ref: vault/secret/data/oauth/github
    credential:
      type: oauth
      provider: github
```

- `client_id`: literal, `env:VAR`, or `secret:backend/path`.
- `client_secret`: literal, `env:VAR`, or `secret:backend/path`
  (resolved through the connector registry at use time — never logged).
- `redirect_uri`: the exact URI registered with the provider. May be
  `env:VAR`.
- `token_auth`: `post` (client creds in body, default) or `basic`
  (`Authorization: Basic` — Notion style).
- `token_format`: `form` (default) or `json` request body.
- `pkce`: adds an S256 `code_challenge`/`code_verifier` pair.
- `header_template`: optional, default `Bearer {secret}` — how the
  resolved access token is attached.
- `scope_separator`: default space; Linear uses commas.
- `extra_auth_params`: extra authorize query pairs. Google fixtures
  set `access_type=offline` and `prompt=consent` so a refresh token
  is issued.
- `account_url`: optional URL fetched after connect with the access
  token. Non-secret labels (`login`, `workspace_name`, Slack
  `team.name`) are stored for the console and never injected.

An `oauth` credential on a service requires a matching
`oauth_providers` entry; load fails otherwise. `/v1/proxy` rejects
`type: oauth` — providers only resolve inside the service registry.

### Connect flow (operator)

1. `GET /admin/v1/oauth/{service}/authorize` (admin, `services:write`)
   returns `{authorize_url, start_url}`. Console and CLI open
   `start_url`. The provider URL carries `client_id`, `redirect_uri`,
   `response_type=code`, joined scopes, and a signed `state`.
2. `state` = base64url(JSON `{service, provider, principal, redirect_uri,
   nonce, exp}`) + "." + HMAC-SHA256 under `KEYDEN_OAUTH_STATE_SECRET`
   (falls back to a per-process random key with a warning — state only
   needs to survive the redirect round-trip). TTL 10 minutes. PKCE
   verifier is HMAC(`pkce:{state}`) under the same key and never rides
   in `state`.
3. `GET /oauth/start?state` verifies state, sets an HttpOnly
   `keyden_oauth_state` cookie, and redirects to the provider. The
   operator's browser completes consent; the provider redirects to
   `GET /oauth/callback?code&state` — a public route, authenticated by
   the signed state plus the matching cookie.
4. The callback verifies state, checks `state.provider` still matches
   the service, exchanges `code` at `token_url`
   (form or JSON body, client creds per `token_auth`, PKCE verifier
   when enabled, `Accept: application/json` so GitHub returns JSON),
   and stores the token set via a new Connector `store` operation
   at the service's `secret_ref`. Token responses may be JSON or
   form-urlencoded. Slack `authed_user.access_token` is accepted
   when the top-level token is absent.
5. Success renders a minimal HTML page that `postMessage`s the
   opener and closes the consent window; failure renders an error
   page. Both outcomes are audited (`oauth.connect` /
   `oauth.connect_failed`) with the principal, service, and
   provider — never token material.

### Token storage format

One JSON string stored as the secret value:

```json
{"access_token":"…","refresh_token":"…","token_type":"Bearer",
 "expires_at":1735689600,"scope":"repo read:user"}
```

`expires_at` is Unix seconds; absent means the token does not expire
(provider returned no `expires_in`). Optional non-secret account
metadata (`username`, `account_id`) may be added by the exchange; it
is stored but never injected.

### Refresh at request time

When `/p/{service}` (or MCP) resolves an `oauth` credential:

1. Fetch the stored token set; if `access_token` exists and is not
   within 60s of `expires_at`, inject it (rendered through
   `header_template`).
2. Otherwise, under a per-`secret_ref` async lock (refresh tokens are
   single-use at rotating providers — GitLab, GitHub Apps), re-read
   the stored set (another request may have refreshed), then POST
   `grant_type=refresh_token` to `token_url`.
3. Merge the response (new `refresh_token` wins when present; absent
   `expires_in` preserves prior expiry semantics), store the merged
   set, inject the new access token. Audited as `oauth.refresh`.
4. A permanent grant refusal (`invalid_grant`, GitHub
   `bad_refresh_token`, Slack `token_revoked` /
   `invalid_refresh_token`) writes `needs_reconnect` into the stored
   token set, audits `oauth.refresh_failed`, and the request fails
   closed — the stale token is never injected. The flag survives a
   broker restart. `invalid_client`, 429, and 5xx stay retryable.

Refresh serialization is per broker process. Multi-replica
deployments can double-spend a rotating refresh token; deployments
that need multi-instance OAuth should pin one broker replica or use
non-rotating providers. Documented limitation, same class as the
single-node audit chain.

### Admin + console surface

- `GET /admin/v1/oauth` — every `oauth` service with status
  `connected | needs_reconnect | needs_setup | not_connected`,
  `expires_at`, provider, account label, callback URL, and scopes.
  Never returns token material.
- `GET /admin/v1/oauth/providers` — configured providers, redirect
  URI, and whether client id/secret resolve. Never returns secrets.
- `GET /admin/v1/oauth/{service}/authorize` — the connect URL.
- `DELETE /admin/v1/oauth/{service}` — disconnect: deletes the stored
  token set via the connector (`delete`), clears status, audits
  `oauth.disconnect`.
- `POST /admin/v1/oauth/{service}/refresh` — operator-triggered
  refresh for ops recovery.
- Console: Integrations → Services lists configured apps with icons.
  Add service opens a catalog grid with Search apps. Opening a
  service shows a pane with status, account, callback URL, Connect
  (provider popup), Reconnect, Refresh, and Disconnect. The consent
  window closes back into the console. Adding a later provider is a
  catalog row plus an icon.
- CLI: `keyden oauth status|connect|refresh|disconnect` against the
  admin API.

### Connector additions

`Connector` gains `store(ctx, ref, value)` and `delete(ctx, ref)`:

- **aws-sm**: `PutSecretValue` (falling back to `CreateSecret` on
  `ResourceNotFoundException`); `DeleteSecret` with
  `ForceDeleteWithoutRecovery`.
- **vault**: KV v2 paths (`…/data/…`) write
  `{"data":{"value":"<json>"}}` and delete via
  `DELETE /v1/{mount}/metadata/{path}` so every version is removed;
  other paths are treated as KV v1 raw writes. Uses the existing
  AppRole/static auth and retry-on-403 path.
- **static**: in-process overlay for local connect. Tokens last for
  the life of the broker process. Production uses Vault or AWS
  Secrets Manager.

## Non-goals

- A Keyden-owned encrypted vault or token cache beyond the in-memory
  status flags.
- Client-credentials or device-code grants (authorization-code only).
- Per-user "on behalf of" member OAuth (tracked in #47).
- Provider-specific quirks beyond `token_auth`, `token_format`,
  `scope_separator`, `pkce`, and `header_template` — anything else is
  an `extra_auth_params` escape hatch, not a new code path.

## Security notes

- Token endpoint URLs come from operator config (trusted), and client
  secrets resolve through `env:`/`secret:` refs — never from request
  input.
- The start and callback routes are unauthenticated by design; the
  HMAC-signed, expiring `state` plus the matching HttpOnly cookie
  bind the flow to one service, provider, and browser.
- Refresh failures fail closed; `needs_reconnect` never silently
  injects a stale or placeholder token.
- Audit records event names, service, provider, and principal only.

## Hardening notes (post-review vs OneCLI `proxy/src/refresh.rs`)

- Refresh runs as a **detached task** that owns the per-secret lock
  end-to-end: a cancelled `/p` request cannot lose a provider-issued
  token, and queued requests reuse the fresh set instead of spending
  the refresh token again.
- `needs_reconnect` is flagged **only on a permanent grant refusal**
  (`invalid_grant`, `bad_refresh_token`, Slack `token_revoked`).
  Transport errors, 5xx, `invalid_client`, and a bare 401 stay
  retryable — a transient outage or a wrong client secret never
  bricks a connection.
- Connect (callback store) and disconnect take the same per-secret
  lock as refresh, so a fresh connect can never be clobbered by an
  in-flight refresh of the old set, and a refresh cannot resurrect a
  deleted token set.
- `admin_create_service` serializes read-modify-write and writes
  `services.yaml` atomically (temp + rename).

### Known gaps vs OneCLI

- **Refresh-on-401**: if the upstream returns 401, Keyden spends the
  refresh token once (unless another request already replaced the
  refused access token) and retries the call.
- **Multi-replica**: the refresh lock is per broker process. Two
  replicas can double-spend a rotating refresh token. Single-binary
  self-hosted is the supported posture; HA needs connector-level CAS
  or a shared lock later.
