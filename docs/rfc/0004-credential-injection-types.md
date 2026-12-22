# RFC-0004: Credential injection types — cookie, multi-header, extra headers

- **Status**: Implemented
- **Author**: Keyden Engineering
- **Date**: 2026-12-22
- **Issue**: [#42](https://github.com/keyfort/keyden/issues/42)

## Summary

Widens how `/p/{service}` attaches a fetched secret. Keyden already
injects `header`, `query`, and `basic`. This RFC adds `cookie` and
`headers` credential types, plus operator-declared static `extra_headers`
on a service alias. The reverse-proxy model is unchanged: the agent
still never receives the stored secret.

The shapes follow AgentKeys (`CUSTOM_HEADER`, `COOKIE`: a stored JSON
array of `{name, value}` pairs) and Infisical Agent Vault (extra static
headers beside the credential, e.g. an org id or API version).

## Motivation

Real vendor APIs authenticate with more than `Authorization: Bearer`:

- Session-cookie services need a `Cookie` header built from several
  name/value pairs.
- Some vendors require two or more credential headers from one stored
  secret (e.g. `X-Api-Key` + `X-Account-Id`).
- Operators commonly must send static headers on every call (API
  version, org id, tenant) that are configuration, not secrets.

Without these shapes an operator cannot broker those services through
`/p/{service}` at all — the fallback is handing the agent the raw key,
which is the exact failure mode Keyden exists to remove.

## Proposal

### New credential types (`credential.type`)

Shared by `services.yaml` and the `/v1/proxy` JSON envelope.

**`cookie`** — no fields. The stored secret is one of:

- a JSON array of pairs: `[{"name":"session","value":"abc"}, ...]` →
  rendered as `Cookie: session=abc; …`
- a single pair object: `{"name":"session","value":"abc"}`
- a pairs wrapper: `{"pairs":[{"name":"session","value":"abc"}, ...]}`
- a plain string → used verbatim as the `Cookie` header value
  (AgentKeys paste-all / DevTools import)

A JSON object is never treated as a cookie-name map. That would
mis-render `{"name":"sid","value":"…"}` as `Cookie: name=sid; value=…`.
Structured cookie names must be RFC 6265 tokens. Structured cookie
values must not contain `;` or RFC 9110 forbidden octets.

**`headers`** — no fields. The stored secret is either:

- a JSON object map: `{"X-Api-Key":"…", "X-Org-Id":"…"}`, or
- a JSON array of pairs: `[{"name":"X-Api-Key","value":"…"}, ...]`.

Each entry becomes one upstream header. Header names must be valid
HTTP field-name tokens and must not collide with hop-by-hop headers,
`host`, `content-length`, `accept-encoding`, or Keyden control headers
(`x-keyden-*`, `x-admin-token`); violations fail closed at render time.
Values are literal — no `{secret}` templating (the stored secret *is*
the header material). Header values must satisfy RFC 9110 §5.5:
CR, LF, NUL, and other CTL octets except HTAB fail closed at render
time. Duplicate header or cookie names fail closed.

**`oauth`** is defined by RFC-0005 and is only valid on `/p/{service}`
aliases; `/v1/proxy` rejects it.

### `extra_headers` on a service alias

```yaml
services:
  - name: acme
    upstream: https://api.acme.example.com
    secret_ref: vault/secret/data/acme/key
    extra_headers:
      X-Acme-Version: "2026-01"
      X-Acme-Org: org_123
    credential:
      type: header
      name: Authorization
      template: "Bearer {secret}"
```

- Static, operator-declared, non-secret. Sent on every request.
- Load-time validation rejects names that are invalid header tokens,
  hop-by-hop, `host`/`content-length`/`accept-encoding`, Keyden
  control headers, or that collide with the credential type's
  statically known header name (`header.name`, `authorization` for
  `basic`/`oauth`, `cookie` for `cookie`). Values with CR, LF, NUL,
  or other CTL octets are rejected at load, matching Infisical Agent
  Vault's refusal to save a custom header the proxy cannot send.
- `headers`-type credential names come from the stored secret and are
  unknowable at load time; at request time the credential wins any
  collision (the extra header with that name is not sent).

### Caller-header stripping and scrubbing

- Caller-supplied headers colliding with *any* injected header —
  credential headers, `extra_headers`, and `Cookie` when a cookie
  credential is configured — are stripped before forwarding, exactly
  like today's credential-name stripping.
- Every rendered credential value (each `headers` entry, the joined
  `Cookie` value, each cookie pair value) joins the existing
  `NeedleSet` response scrubber, so an upstream that echoes injected
  material still cannot hand it back to the agent.
- `extra_headers` values are **not** scrubbed: they are plaintext
  operator config, and redacting them could corrupt legitimate
  upstream responses that echo the same value (e.g. an org id).

## Non-goals

- Per-entry `{secret}` templates inside `headers`/`cookie` secrets.
- Query-param arrays (the existing `query` type covers the common case;
  a structured variant can be added if a partner needs it).
- Changing `/v1/proxy` request/response semantics beyond accepting the
  two new `credential.type` values.

## Security notes

- `headers`/`cookie` secrets are `SecretValue` end to end; render
  failures (bad JSON, invalid header name) return `502 BACKEND_ERROR`
  and are audited like other credential failures — never the values.
- A `headers` secret naming `authorization` is legal (equivalent to
  `type: header`); it does not bypass the caller-strip, which keys off
  the rendered names.
- Cookie pair values and header values shorter than 8 bytes are not
  added as scrub needles (existing `NeedleSet` floor) — the joined
  rendered value still is.
- Injected names and values are applied through checked
  `HeaderValue` conversion. A value that still fails conversion
  returns `502 BACKEND_ERROR` and is never forwarded.

## Compatibility / migration

Strictly additive. Existing `header`, `query`, and `basic` aliases
keep working. Operators who stored a cookie as a raw
`name=value; name2=value2` string keep working. Structured cookie
secrets must use one of the documented JSON shapes.

## Test plan

- Unit: cookie render for raw string, `{name,value}`, `{pairs:[…]}`,
  and `[{name,value}]`; reject cookie-name maps and CRLF values;
  headers render for object and array; reject reserved names and
  CRLF values; `extra_headers` load rejects credential collisions,
  hop-by-hop names, and CRLF values.
- Server e2e: `/p/webapp` injects the cookie, strips a caller
  `Cookie`, attaches `extra_headers`, and scrubs the echoed secret;
  `/p/multi` injects every stored header, strips caller collisions,
  and scrubs echoed values. Admin service listing never returns
  secret material.
- Existing `/p/stripe` inject/strip/receipt tests stay green.
