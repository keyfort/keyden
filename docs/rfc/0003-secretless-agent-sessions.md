# RFC-0003: Secretless agent sessions and `keyden run`

- **Status**: Implemented
- **Author**: Keyden Engineering
- **Date**: 2026-12-22

## Summary

Adds short-lived **agent sessions** and a secretless `keyden run` path so a
child process can call `/p/{service}` without receiving a vendor key or the
starter's Keyden credential.

`keyden run --secret REF=ENV -- cmd` remains the explicit legacy inject path.
`keyden run -- cmd` starts a session, points the child at a localhost run
proxy, and ends the session when the command exits.

## Motivation

OneCLI and Infisical Agent Vault both win adoption with the same loop: start
a time-bound session, let the agent call APIs, attach the real credential at
the gateway, end the session when the run is over. Keyden already has the
stronger data plane (`/p/{service}`, `access.actions`, `when.body`,
`exact_request` approvals, receipts, response scrubbing). The gap is the
launcher.

Today `keyden run` fetches secrets through `/v1/inject` and writes them into
the child's environment. That is the opposite of the product claim.

A second gap sits on `/p/{service}` itself. Unmodified SDKs send the vendor
key as `Authorization: Bearer …`. The gateway currently treats every
`Authorization` bearer as a Keyden JWT, so a Stripe or OpenAI client pointed
at `/p/stripe` fails authentication unless the caller also knows how to send
a Keyden identity. Session launchers cannot paper over that.

## Proposal

### 1. Session object

A session is a time-bound grant created by an authenticated principal
(mTLS or broker JWT). It is bound to that starter principal, a snapshot of
service names, and an expiry.

- Token: opaque `kd_sess_` + 32 random bytes (base64url). Shown once.
- Storage: HMAC-SHA256 of the token under a process-local pepper. The
  raw token is never logged or persisted.
- Default TTL 1h, hard cap 8h from create.
- Service list is snapshotted at create. Empty means every service
  registered at that moment. Operators and the starter may remove a
  service later. A session can never gain a service after create.
- Labels are trimmed, at most 64 characters, and reject control or
  invisible characters.
- Pause fails the token closed until resume. Rename and change-end
  stay inside the 8h cap.
- Ending a session, expiry, pause, or disabling the starter principal
  refuses the next request.

Session tokens are accepted only on `/p/{service}/*`, `/r/{host}/...`,
`GET /v1/sessions/me`, `GET /v1/sessions/me/services`,
`DELETE /v1/sessions/me`, and `POST /v1/check`. They cannot call
`/v1/inject`, `/v1/proxy`, `/v1/token`, session create, or any
`/admin/v1/*` route.

Policy still evaluates as the starter principal. The session only narrows
which `/p` aliases that run may reach.

### 2. HTTP API

```
POST   /v1/sessions                         # starter auth; returns token once
GET    /v1/sessions                         # starter auth; own sessions, no tokens
GET    /v1/sessions/{id}                    # starter auth
PATCH  /v1/sessions/{id}                    # rename or change end
POST   /v1/sessions/{id}/pause              # token fails closed
POST   /v1/sessions/{id}/resume
DELETE /v1/sessions/{id}/services/{service} # narrow only
DELETE /v1/sessions/{id}                    # starter auth
GET    /v1/sessions/me                      # session token
GET    /v1/sessions/me/services             # session token
DELETE /v1/sessions/me                      # session self-end
GET    /admin/v1/sessions                   # sessions:read
PATCH  /admin/v1/sessions/{id}              # sessions:write
POST   /admin/v1/sessions/{id}/pause
POST   /admin/v1/sessions/{id}/resume
DELETE /admin/v1/sessions/{id}/services/{service}
DELETE /admin/v1/sessions/{id}              # sessions:write kill switch
```

List endpoints use `limit` + `starting_after`. Status `live` means
active or paused.

`POST /v1/sessions` requires `Idempotency-Key`. The token is shown once
and is not cached, so a replay of the same key returns `409` instead of
the token.

`POST /v1/sessions` body:

```json
{
  "services": ["stripe", "github"],
  "ttl": "1h",
  "label": "claude"
}
```

Response includes the session, the token, and a **run plan**: per-service
`/p/{name}` mount, base-URL env vars, and placeholder env vars set to
`keyden-managed`.

### 3. `/p` identity carriage

On `/p/{service}/*` Keyden resolves identity in this order:

1. mTLS client certificate
2. `X-Keyden-Token` (broker JWT or session token)
3. `Authorization: Bearer` when the value is a Keyden JWT or `kd_sess_` token
4. plaintext dev fallback, only when no Keyden credential was presented

A vendor or placeholder `Authorization` header is ignored for identity and
stripped before upstream dispatch, same as today. SDKs can keep sending
`Authorization: Bearer keyden-managed` while the Keyden identity rides in
`X-Keyden-Token` or mTLS.

### 4. Secretless `keyden run`

```
keyden run -- claude
keyden run --service stripe --ttl 2h -- ./agent
keyden run --secret aws-sm/prod/api-key=API_KEY -- ./deploy.sh   # legacy
```

Secretless run:

1. Authenticates as the starter (`KEYDEN_TOKEN` or mTLS).
2. Creates a session and receives the run plan.
3. Starts a localhost reverse proxy on `127.0.0.1` with an unguessable
   `/r/{nonce}` prefix. The proxy holds the session token and sets
   `X-Keyden-Token` on forwarded `/p/*` calls. The child never sees the
   session token or the starter token.
4. Spawns the child with base-URL env vars pointed at the local proxy
   and placeholder credentials. Inherited Keyden tokens and vendor
   credential env vars are stripped, including keys for services outside
   this session.
5. Ends the session and stops the proxy when the child exits.

The run proxy forwards only `/p/*`. `/v1/inject` is unreachable through it.

### 5. Service run env

`services.yaml` may declare how a launcher should wire a child:

```yaml
env:
  base_url: ["STRIPE_API_BASE"]
  placeholders:
    STRIPE_API_KEY: keyden-managed
    STRIPE_SECRET_KEY: keyden-managed
```

When `env` is omitted, Keyden applies well-known defaults for `stripe`,
`github`, and `openai`. Placeholder values must be exactly `keyden-managed`.

### 6. Unmodified `gh` and `git`

*Added 2026-12-28.* Both tools have a fixed address, and both have a setting of
their own that sends their traffic elsewhere. `keyden run` uses those settings.
Keyden does not decrypt TLS, and no certificate authority is created or trusted.

**`gh`** reads `http_unix_socket` from its configuration. It then sends plain
HTTP over that socket and names the real host in `Host`. When a session has a
service for `api.github.com`, `keyden run`:

- listens on a socket in a new directory that only this user can open
- points `GH_CONFIG_DIR` at a copy of the user's `config.yml` with the socket
  set. `hosts.yml`, which can hold a token, is not copied
- sends calls for `api.github.com` to that service, like any other call
- fetches downloads from `codeload.github.com` and `*.githubusercontent.com`
  itself, without a credential. `gh` follows redirects there
- refuses every other host

**`git`** rewrites addresses with `url.<base>.insteadOf`. When a session has a
service with `protocol: git`, `keyden run` sets `GIT_CONFIG_GLOBAL` to a file
that rewrites `https://HOST/`, `git@HOST:`, and `ssh://git@HOST/` to the run
proxy, for fetches and pushes, and then includes the user's own file. The first
of two equal rules wins, so a user's rule cannot send a push around Keyden by
accident.

This is a convenience and not a boundary. A command can ignore both settings.
It then has no credential.

#### `protocol: git`

```yaml
- name: github-git
  protocol: git
  upstream: https://github.com
  secret_ref: keychain/github
  credential: { type: header, name: Authorization, template: "Bearer {secret}" }
```

The broker accepts the smart HTTP protocol and nothing else: `info/refs`,
`git-upload-pack`, and `git-receive-pack`. It sends the credential as the Basic
login that git hosts expect. Policy sees what the request does:

| Request | Action |
| --- | --- |
| Clone, fetch, or list refs | `GIT github.com/fetch/acme/app` |
| Create or update a branch or tag | `GIT github.com/push/acme/app/heads/main` |
| Delete one | `GIT github.com/delete/acme/app/heads/main` |

The operation comes first in the path. In any other order, a repository or
branch with a chosen name could match a pattern meant for another operation.

- A push may change one ref. With several, one approval or one rule would have
  to answer for all of them. The agent pushes them one at a time.
- An approval covers the command part of the push: the ref, the old commit, and
  the new commit. The commit id fixes the content. The pack is left out because
  git may pack the same commits differently when it retries.
- `body_sha256` in the receipt is the hash of that command part too.
- Before a large push, git sends an empty one to test the connection. It
  changes nothing and counts as a fetch.
- Signed pushes and compressed pushes are refused, because their commands
  cannot be read as they are.
- The protocol does not say whether a push discards commits. Protect branches
  at the host against that.
- Git LFS is not supported yet.

Refusals are sent in the way that git shows them, so the agent reads why.

## Alternatives considered

- **HTTPS CONNECT / TLS MITM** (OneCLI, Infisical): lets unmodified tools keep
  calling the real host. RFC-0001 already rejected this as the default: custom
  CA in every container, pinning breakage, CA private key as a new crown jewel.
  Section 6 covers `gh` and `git` without it. It remains a later opt-in for
  tools that have no setting for their address.
- **Give the child the session token**: simpler, but a prompt-injected agent
  can copy it. OneCLI's local forwarder exists specifically so the child
  never holds the token. Keyden does the same on localhost.
- **JWT session tokens**: Keyden JWTs are the human/CLI fallback. Opaque
  hashed tokens give immediate end-of-session without waiting for JWT
  expiry, matching OneCLI `oc_agent_` and Infisical session tokens.
- **Replace `keyden run --secret`**: legacy CI jobs still need inject.
  Secretless is the default when `--secret` is omitted; `--secret` stays
  explicit.

## Compatibility / migration

Additive. Existing `/p` callers that send a Keyden JWT in `Authorization`
keep working. `keyden run --secret` keeps working. New: session APIs,
`X-Keyden-Token`, secretless `keyden run`.

## Credential custody

Keyden is not a vault. Vendor keys stay in HashiCorp Vault, AWS Secrets
Manager, or the local `static/` backend. `services.yaml` maps
`/p/{name}` to a `secret_ref`. On an allowed `/p` call the broker fetches
that ref, injects the credential upstream, and scrubs it from the
response. The agent never receives the vendor key. Placeholders such as
`keyden-managed` are not credentials.

OneCLI stores pasted keys in its own AES-256-GCM vault, or fetches
1Password/Bitwarden at request time. Keyden leaves custody in the
operator's existing secret manager, so a broker compromise does not
yield a second copy of every vendor key at rest.

## Security implications

- Session token theft grants `/p` use as the starter principal until expiry
  or end. It does not grant inject, admin, or secret read.
- The localhost run proxy is bound to `127.0.0.1` and requires the run
  nonce in the path. Other local processes that do not know the nonce cannot
  use the session.
- Placeholder values are not credentials. The gateway injects the real key
  only after policy, session scope, and approval checks.
- Session store is in-memory. Broker restart fails outstanding session
  tokens closed.
- Audit events record `session_id` on session create/end/pause/update
  and on `/p` requests made with a session token. `GET /admin/v1/audit`
  accepts `session_id`.
- The `gh` socket has no nonce. Its directory is private to the user and has a
  random name, so other users cannot reach it. Another program of the same user
  could, as it could read the run proxy's address from the environment.
- `keyden run` relays downloads for `gh` from two GitHub hosts. The command can
  reach the network itself, so this gives it nothing new.
- Mid-session privilege expansion is rejected: services can only be
  removed, and lifetime cannot pass 8h from create.

## Test plan

- `keyden-core` session store: create, hash lookup, expiry, end, pause,
  rename, change end, remove service, label rules, request count,
  service snapshot, token prefix, constant-time miss.
- Server: create session; `/p` with session token; session token rejected
  on `/v1/inject`; session cannot reach a service outside its list; ended
  session fails closed; vendor `Authorization` plus `X-Keyden-Token`
  succeeds; placeholder stripped upstream.
- CLI: secretless env builder sets base URLs and placeholders, strips
  starter tokens; `--secret` still required for inject mode when requested.
- Git: every endpoint and command form, including malformed ones; one ref per
  push; the real `git` and `gh` against a local server.
