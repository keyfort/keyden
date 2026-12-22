# Keyden roadmap

**Status**: Active  
**Tracker**: [GitHub issue #49](https://github.com/keyfort/keyden/issues/49)  
**Updated**: 2026-12-22

Keyden is an action-bound credential firewall. The agent calls `/p/{service}`.
Keyden checks method, path, payload, and quota, injects the credential at
egress, pauses high-risk writes for a request-hash-bound approval, and returns
an Ed25519 receipt. Keys stay in the customer's existing secret store.

This plan prioritizes core broker code. Named integrations are templates on
top of that core.

## What already ships

- `/p/{service}` aliases, `/r/{host}` address form, GraphQL query/mutation split
- Secretless `keyden run` and session lifecycle
- `access.actions`, `when.body`, `exact_request` M-of-N approvals, receipts
- MCP firewall with schema pinning
- Vault and AWS Secrets Manager connectors
- Header, query, and basic credential injection

Any HTTP API already works if an operator writes a `services.yaml` entry.
The missing core is credential types, OAuth refresh, response filtering, and
connectors. A large app catalog does not fix those gaps.

## Integrations

Do not add every competitor integration.

OneCLI's 78 app pages are mostly marketing. Google Workspace is one OAuth
client, not eighteen products. AgentKeys and Infisical win on auth types and
refresh, then list providers. Keyden should do the same:

1. Build the credential engine once: header, query, basic, cookie, multi-header,
   extra static headers, OAuth connect and refresh.
2. Keep tokens in Vault or AWS Secrets Manager. Keyden is the broker.
3. Ship a small set of templates with default action policy: Stripe, GitHub,
   OpenAI, Anthropic, plus a generic HTTP template.
4. Add Notion, Slack, Google, and Linear as OAuth provider config after the
   engine works. Each is a host, scopes, and default actions, not a new product.
5. Add another named template only when a design partner needs that API.

A catalog page without the engine is empty. An engine without a 78-page
catalog still proxies the API.

## Sequence

Work one core issue at a time. Spec changes need an RFC in `docs/rfc/`
before implementation. Issues use `priority/p0` for current core work,
`priority/p1` for the next adoption and governance items, `priority/p2`
for private release, and `priority/p3` for later coverage. Filter
[priority/p0](https://github.com/keyfort/keyden/issues?q=is%3Aissue+is%3Aopen+label%3Apriority%2Fp0)
to see what to implement first.

### Parallel

- [#1](https://github.com/keyfort/keyden/issues/1) Validation interviews.
  Ask whether OAuth, Python, or unmodified `gh` / `curl` block evaluation.

### Now: core broker code

| Order | Issue | Core code |
| --- | --- | --- |
| 1 | [#42](https://github.com/keyfort/keyden/issues/42) | Credential injection: cookie, multi-header, extra headers |
| 2 | [#41](https://github.com/keyfort/keyden/issues/41) | Generic OAuth connect, store, refresh, inject |
| 3 | [#28](https://github.com/keyfort/keyden/issues/28) | Response field filtering on HTTP and MCP |
| 4 | [#29](https://github.com/keyfort/keyden/issues/29) | GitHub App tokens, then GCP Secret Manager and Azure Key Vault |

### Next: adoption on top of the core

| Order | Issue | Work |
| --- | --- | --- |
| 5 | [#30](https://github.com/keyfort/keyden/issues/30) | Python SDK and agent examples |
| 6 | [#43](https://github.com/keyfort/keyden/issues/43) | Thin service templates, not a 78-app catalog |

### Then: governance moat

| Order | Issue | Work |
| --- | --- | --- |
| 7 | [#31](https://github.com/keyfort/keyden/issues/31) | Agent registry and blast-radius graph |

### Launch: private release

Demo and positioning wait until the core and the thin templates exist.

| Order | Issue | Work |
| --- | --- | --- |
| 8 | [#25](https://github.com/keyfort/keyden/issues/25) | One-command demo and recording |
| 9 | [#27](https://github.com/keyfort/keyden/issues/27) | Positioning versus OneCLI, AgentKeys, Infisical, Doppler |
| 10 | [#13](https://github.com/keyfort/keyden/issues/13) | Security audit and a new private release tag |

The repository stays private. Do not reuse the unpublished `v0.1.0` tag as-is.

### Later: only if interviews or design partners require it

| Issue | Work | Condition |
| --- | --- | --- |
| [#46](https://github.com/keyfort/keyden/issues/46) | Opt-in HTTPS intercept | Unmodified hosts still block after `/p` and `/r` |
| [#44](https://github.com/keyfort/keyden/issues/44) | Database and SSH brokering | After HTTP and OAuth core |
| [#47](https://github.com/keyfort/keyden/issues/47) | On-behalf-of member OAuth | After org-level OAuth works |
| [#48](https://github.com/keyfort/keyden/issues/48) | Read-only Doppler and Infisical connectors | A partner already stores keys there |
| [#45](https://github.com/keyfort/keyden/issues/45) | DPoP for non-mTLS clients | After the core gaps close |

## Leave unbuilt

- A Keyden-owned secret vault
- Vendor keys in the agent environment as the agent path
- TLS intercept as the default
- A 78-page app catalog
- A Doppler-style rotation and sync platform
- Phase 3 MPC custody before design partners

## Success

A Python agent can `keyden run -- claude`, call GitHub and Notion through
Keyden, get denied on `DELETE`, pause on a refund until a human approves that
exact request, and leave a receipt an auditor can verify offline. The vendor
key stays in Vault or AWS Secrets Manager.
