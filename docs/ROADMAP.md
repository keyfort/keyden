# Keyden roadmap

**Tracker**: [GitHub issue #49](https://github.com/keyfort/keyden/issues/49)
**Updated**: 2026-12-27

Keyden lets an agent use production APIs without holding their keys. A person
approves each exact change, and a signed receipt proves it afterwards.

## MVP: public launch

One operator on one machine can install Keyden, add a service, run an agent,
refuse a delete, approve an exact write, and verify the receipt.

| Issue | Work |
| --- | --- |
| [#52](https://github.com/keyfort/keyden/issues/52) | Separate agent and operator identities |
| [#53](https://github.com/keyfort/keyden/issues/53) | Show the request body to approvers |
| [#54](https://github.com/keyfort/keyden/issues/54) | `keyden init` and an OS keychain connector |
| [#43](https://github.com/keyfort/keyden/issues/43) | Add a service with a starter policy |
| [#55](https://github.com/keyfort/keyden/issues/55) | End the session on Ctrl-C |
| [#56](https://github.com/keyfort/keyden/issues/56) | Custom API-key headers |
| [#25](https://github.com/keyfort/keyden/issues/25) | One-command demo and recording |
| [#27](https://github.com/keyfort/keyden/issues/27) | Positioning, comparison, and stated limits |
| [#13](https://github.com/keyfort/keyden/issues/13) | Public release gate |

## Next: after launch

| Issue | Work |
| --- | --- |
| [#46](https://github.com/keyfort/keyden/issues/46) | Opt-in HTTPS intercept, so `gh`, `curl`, and `git` work unmodified |
| [#30](https://github.com/keyfort/keyden/issues/30) | Python SDK and agent examples |
| [#29](https://github.com/keyfort/keyden/issues/29) | GitHub App tokens, GCP Secret Manager, Azure Key Vault |
| [#28](https://github.com/keyfort/keyden/issues/28) | Response field filtering |

## Then: teams and governance

Operator login, members, and roles for a shared broker, and an agent registry
with a blast-radius view ([#31](https://github.com/keyfort/keyden/issues/31)).

## Later: only on demand

Database and SSH brokering ([#44](https://github.com/keyfort/keyden/issues/44)),
DPoP ([#45](https://github.com/keyfort/keyden/issues/45)), on-behalf-of OAuth
([#47](https://github.com/keyfort/keyden/issues/47)), and Doppler and Infisical
connectors ([#48](https://github.com/keyfort/keyden/issues/48)).

## Leave unbuilt

- A Keyden-owned secret vault
- Vendor keys in the agent's environment as the agent path
- TLS intercept as the default
- A large app catalog
- A rotation and sync platform
