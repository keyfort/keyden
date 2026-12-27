# RFC-0006: What an approval covers and what a receipt proves

- **Status**: Implemented
- **Author**: Keyden Engineering
- **Date**: 2026-12-27
- **Replaces**: the request hash and the receipt claims in RFC-0001

## Summary

This defines the hash that an approval is bound to, the receipt that a call
leaves, and the audit entries behind it. It is enough to write a verifier
without reading the code. [`0006-vectors.json`](0006-vectors.json) has examples
to test one against.

`keyden_core::receipt` is the implementation.

## Motivation

A receipt used to name a hash that covered some headers, but not which ones, so
nobody outside could recompute it. An approval of an MCP call did not
cover the query or the path at the server. And a call that got no answer left
neither a receipt nor an entry that said what had been sent.

## The request hash

The hash is SHA-256, in lowercase hex, of these lines, joined with a line feed
(`\n`) and encoded as UTF-8. There is no line feed at the end.

| Line | Content |
| --- | --- |
| 1 | `keyden-request-v1` |
| 2 | `method`: the HTTP method, in capitals |
| 3 | `upstream`: `scheme://host:port/path`. The port is always there, the query never |
| 4 | `action`: what policy judged. See below |
| 5 | `query_sha256`, or `-` for a request without a query |
| 6 | `body:` and `body_sha256`. For an MCP message, `params:` and `params_sha256` |
| 7 | `tool_schema`, or `-` |
| 8 and on | One line for each covered header, `name:hash`, sorted by name |

`hash` and every `…_sha256` is the SHA-256 of the bytes in question, in
lowercase hex. All of these values are in the receipt. So the hash can be
recomputed from a receipt alone, and any part can be compared with a request.

### The parts

**Path.** The path at the API, with the prefix from the service's address. It is
normalized before anything else looks at it, and the API gets the normalized
form:

- `%XX` for a letter, a digit, `-`, `.`, `_`, or `~` is decoded. The hex digits
  of any other escape are capitals.
- Repeated slashes become one. A slash at the end stays.
- A path is refused if it has a `.` or `..` segment, a control character, a
  backslash, `%00`, `%2F`, `%5C`, or an incomplete escape.

**Query.** The raw text after `?`, exactly as sent. An empty query counts as
none.

**Body.** The raw bytes, exactly as sent. JSON and form bodies are not
normalized. An absent body is zero bytes.

**Action.** For REST it repeats the method, host, and path:
`POST api.stripe.com/v1/refunds`. For GraphQL it goes on with the operation, as
in `POST api.linear.app/graphql/mutation/issueCreate`. For MCP it names the
target, as in `MCP mcp.example.com/tools/refund_charge`.

**MCP parameters.** Each retry of a JSON-RPC message has a new `id`, so the hash
covers `params` instead of the body. `params_sha256` is the hash of `params`
as [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) JSON (JCS). Missing
`params` count as `{}`.

RFC 8785 writes numbers as doubles, where large ones run together, and an
approval of one would fit another. So a call is refused if a number in `params`
is beyond ±(2^53 − 1). Send it as text.

**Tool definition.** When Keyden knows the definition of the tool, `tool_schema`
is `sha256:` and the hash of the RFC 8785 JSON with only `name`,
`description`, and `inputSchema`. If the definition changes, an approval no
longer fits.

**Headers.** Names are in lowercase. Values are hashed as bytes, without spaces
at either end. Repeated headers are joined with `, ` in the order sent.

### Headers that are not covered

A header is covered unless it is on one of these lists. A header that Keyden has
never heard of is covered.

Not sent to the API, so there is nothing to cover:

- `host`, `content-length`, `accept-encoding`, `authorization`, `prefer`,
  `x-admin-token`, `x-keyden-*`, and hop-by-hop headers

Sent, but different each time without a change in meaning:

- `accept*`, `sec-*`, `x-stainless-*`, `x-stripe-client-*`
- `user-agent`, `idempotency-key`, `x-request-id`, `traceparent`, `tracestate`,
  `baggage`, `sentry-trace`
- `cache-control`, `pragma`, `origin`, `referer`, `date`, `dnt`, `priority`

Headers from the service's own configuration, `extra_headers` and the
credential, are not covered either. The operator sets them, and the caller
cannot.

Requests that ask an API to treat them as another method or path are refused, so
they need no cover.

## An approval

An approval with `approval_binding: exact_request` is bound to the caller, the
secret, and the request hash. It works once, until it expires. If the hash
differs, the call is refused and the approval is not used up.

## The audit entries

A call has two entries:

1. `secret.proxy.started`, before anything is sent. It has the caller, the rule,
   the approval, the method, the path, and `request_hash`. If it cannot be
   written, the call is refused with `503 AUDIT_UNAVAILABLE`.
2. `secret.proxy`, when the call ends. It repeats those, and adds `started_hash`,
   the hash of the first entry, and `outcome`.

| `outcome` | Meaning |
| --- | --- |
| `answered` | The API answered. `status` is its status |
| `not_sent` | The key could not be read, or no connection was made |
| `unknown` | The call may have reached the API, but no answer was seen. It may have taken effect |

A caller that disconnects ends the call as `unknown`. If the broker itself stops,
it writes the missing entries as `unknown` when it starts again, before it
accepts a request.

## The receipt

A receipt is a compact JWS, signed with Ed25519. The header has `alg: EdDSA`,
`typ: keyden-receipt`, and the `kid` of a key in `/.well-known/jwks.json`.

| Claim | Content |
| --- | --- |
| `iss`, `aud` | `keyden`, `keyden-receipt` |
| `iat`, `jti` | When it was signed, and its own id |
| `receipt` | `keyden-action-v1` |
| `principal` | `id` and `type` of the caller |
| `service`, `secret_ref` | The service, and the name of its secret |
| `request` | The parts above, by the names used there, and `request_hash`. `headers` maps each covered name to its hash |
| `policy` | `decision`, `matched_rule`, `policy_file` |
| `approvals` | Each with `approval_id`, `approver_ids`, and `decisions` |
| `grant_kind` | `approval` or `breakglass` when a grant was used, otherwise `null` |
| `audit` | `started_hash` and `event_hash`: the hashes of the two entries. The first is `null` for a refused call. The second is `null` if it could not be written |
| `upstream` | `outcome` and `status`. `status` is `null` unless it answered |
| `latency_ms` | Time until the API answered |

It is in the `X-Keyden-Receipt` header of a reply that came from the API, and in
`error.details.receipt` when Keyden answers itself: a refused call, an exceeded
quota, or a call without an answer. A call that waits for approval has none yet.

### If signing fails

The call has already happened, so its answer is passed on without a receipt. The
audit log gets `receipt.failed` with `call_hash`, the hash of the entry it
belongs to, and `keyden_receipts_failed_total` goes up.

## Verifying

A verifier must:

1. Refuse any `alg` but `EdDSA`, and any `typ` but `keyden-receipt`.
2. Find the key by `kid` in a key set that it trusts, and check the signature.
3. Check `iss` and `aud`. There is no `exp`: a receipt describes the past.
4. Refuse any `receipt` but `keyden-action-v1`.
5. Compute the request hash from `request` and compare it with `request_hash`.
   Refuse a missing field, a line feed in any field, and a colon in a header
   name.

To check that a receipt belongs to a request, compare the parts:

```bash
keyden receipt verify @receipt.jws --jwks keys.json \
  --query 'expand=charge' --body @body.json --header 'Stripe-Account: acct_1'
```

To check it against the audit log, verify the chain and find `event_hash` in it
(`--audit-log`).

## What a receipt proves

That the broker holding this key says:

- this caller asked for exactly this request;
- this rule, and these people, allowed or refused it;
- it was sent or not, and this status came back.

It does not prove:

- **What the API replied**, beyond the status.
- **What the API did.** With `unknown`, nobody can tell from the receipt.
- **That the broker is honest.** Someone with the signing key can sign anything.
  Keep the key safe, and export the audit log to another system.
- **That a call is missing.** The audit log is where every call is.

Receipts hold hashes, not values. A hash hides a long random value, but someone
can guess a short one, such as an account id, and compare. Give receipts only to
people who may know that such a request was made.

## Alternatives considered

- **Hash the raw request text.** Simpler, but a receipt would have to contain
  the values to be checked.
- **A draft for agent receipts.** Several exist, with different formats, and none
  is a standard yet. The envelope here is: JWS (RFC 7515) with Ed25519, and keys
  as a JWK set (RFC 7517). An export to another format can be added when one
  settles.
- **SCITT (RFC 9943).** It registers signed statements in a transparency log. A
  receipt could be such a statement. That needs a log to run or to trust.
- **Refuse a call when signing could fail.** Signing happens in memory with a key
  that was loaded at the start. A refusal afterwards would hide a call that did
  happen.

## Compatibility / migration

There was no release before this, so earlier receipts and pending approvals are
not supported.

From here on, any change to the hash or the claims needs a new version and new test vectors.

## Security implications

An approval now covers more: the scheme, port, query, and path of an MCP call,
and header values that are not text. An MCP service has a single address, and
other paths below it are refused, because policy does not see them.

One more entry is written and flushed to disk for each call.
