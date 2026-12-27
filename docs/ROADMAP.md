# Keyden roadmap

**Tracker**: [GitHub issue #49](https://github.com/keyfort/keyden/issues/49)
**Updated**: 2026-12-27

Keyden is for teams whose agents write to production. It lets a person approve
the exact action, and proves afterwards what happened.

What works today is in the [README](../README.md) and the
[changelog](../CHANGELOG.md).

## 1. Foundation

Approvals and receipts are what Keyden is for. Settle and complete them before
others build on them.

| Issue | Work |
| --- | --- |
| [#60](https://github.com/keyfort/keyden/issues/60) | Define what an approval covers and what a receipt proves |
| [#61](https://github.com/keyfort/keyden/issues/61) | Make receipts complete |
| [#62](https://github.com/keyfort/keyden/issues/62) | Record a call before sending it |
| [#63](https://github.com/keyfort/keyden/issues/63) | Keep quotas across restarts |
| [#64](https://github.com/keyfort/keyden/issues/64) | Make break-glass work with starter policies |
| [#65](https://github.com/keyfort/keyden/issues/65) | Write down recent decisions |

## 2. Public launch

One person on one machine can install Keyden, add a service, run an agent,
refuse a delete, approve an exact write, and verify the receipt.

| Issue | Work |
| --- | --- |
| [#66](https://github.com/keyfort/keyden/issues/66) | Test with Stripe, a live OAuth sign-in, Claude Code, Codex, and Slack |
| [#43](https://github.com/keyfort/keyden/issues/43) | Add a service with a starter policy. Only the docs page is left |
| [#67](https://github.com/keyfort/keyden/issues/67) | Fix a wrong type in the TypeScript SDK |
| [#25](https://github.com/keyfort/keyden/issues/25) | Record the demo |
| [#27](https://github.com/keyfort/keyden/issues/27) | Comparison with other products |
| [#13](https://github.com/keyfort/keyden/issues/13) | Release gate: repository settings and the first release |

Interviews ([#1](https://github.com/keyfort/keyden/issues/1)) run beside this and can change the order of what follows.

## 3. After launch

The first item catches up with other products. The next four are what should set
Keyden apart.

| Issue | Work |
| --- | --- |
| [#46](https://github.com/keyfort/keyden/issues/46) | Let `gh`, `curl`, and `git` work unmodified, for services you choose |
| [#68](https://github.com/keyfort/keyden/issues/68) | Approvals that explain what a request does: "Refund $4,200 to Ada" |
| [#69](https://github.com/keyfort/keyden/issues/69) | Limits on totals, such as $10,000 of refunds a day |
| [#70](https://github.com/keyfort/keyden/issues/70) | Suggest policy from real use, and replay past calls against a change |
| [#71](https://github.com/keyfort/keyden/issues/71) | Receipts that outsiders can check, and a log that cannot be quietly rewritten |
| [#30](https://github.com/keyfort/keyden/issues/30) | Python SDK and agent examples |

## 4. Teams

| Issue | Work |
| --- | --- |
| [#72](https://github.com/keyfort/keyden/issues/72) | Operator accounts for a shared broker |
| [#31](https://github.com/keyfort/keyden/issues/31) | Agent registry: who owns each agent, and what it can reach |
| [#73](https://github.com/keyfort/keyden/issues/73) | External security audit |

## Later, when people ask

| Issue | Work |
| --- | --- |
| [#28](https://github.com/keyfort/keyden/issues/28) | Filter fields in replies |
| [#29](https://github.com/keyfort/keyden/issues/29) | GitHub App tokens, GCP Secret Manager, Azure Key Vault |
| [#44](https://github.com/keyfort/keyden/issues/44) | Databases and SSH |
| [#47](https://github.com/keyfort/keyden/issues/47) | OAuth on behalf of a member |
| [#48](https://github.com/keyfort/keyden/issues/48) | Doppler and Infisical connectors |
| [#45](https://github.com/keyfort/keyden/issues/45) | DPoP for clients without certificates |

## Leave unbuilt

- A Keyden-owned secret vault
- A sandbox. Keyden works beside one
- Routing between language models
- A large app catalog
- Vendor keys in the agent's environment as the way agents work
- TLS intercept as the default
- A rotation and sync platform
