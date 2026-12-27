# Contributing

Thanks for helping. Keyden handles credentials, so changes are small, tested,
and explained.

## Set up

You need stable Rust. Node 22 is only needed to change the console, and Docker
only for the Vault suite.

```bash
make build   # the CLI and the broker
make demo    # the whole flow against a mock API
make ci      # what CI checks, except Docker and the console
```

To try your build without touching your own setup:

```bash
export KEYDEN_HOME="$(mktemp -d)" PATH="$PWD/target/debug:$PATH"
keyden start --port 8499
```

On macOS, a rebuilt `keyden-server` is a new program to the keychain, so the
system asks again before it can read a stored key.

## Where things are

| Path | What it is |
| --- | --- |
| `crates/keyden-cli` | The `keyden` command: one file per command group in `src/commands` |
| `crates/keyden-server` | The broker. `router.rs` lists every endpoint, `authn.rs` decides who is calling, `authz.rs` who may administer (take `Admin<perm::…>` as an argument), `admin/` holds the operator endpoints, and `services/` is the path an agent's call takes: `gateway` and `mcp` authorize it, `credential` attaches the key, `forward` picks the headers, `scrub` cleans the reply, `receipts` records it before and after |
| `crates/keyden-core` | Policy, approvals, tokens, audit chain, and the `~/.keyden` layout. No network code |
| `crates/keyden-connectors` | Secret backends |
| `crates/keyden-types` | Shared types. `SecretValue` cannot be printed or serialized |
| `web` | The console. The built bundle in `web/dist` is committed because the broker embeds it, so run `make web` after a change |

## Ground rules

- **Secrets are `SecretValue`/`SecretString` only.** Never `String`, never logged,
  never in error messages.
- Every PR needs tests. A bug fix starts with a test that fails.
- Errors say what to do next. Output for people goes through `output.rs`.
- Spec/API changes require an RFC in `docs/rfc/` merged before implementation.
- Write an ADR in `docs/adr/` for any architectural decision.

## Issue labels

Use the same split as other infrastructure repos: kind, priority, area.
Milestones carry sequence. Do not invent one-off labels such as `now` or
`later`.

| Kind | Meaning |
| --- | --- |
| `bug` | Something is broken |
| `enhancement` | New feature or improvement |
| `documentation` | Docs, positioning, or process writing |
| `question` | Needs more information |

| Priority | Meaning |
| --- | --- |
| `priority/p0` | Required for the public MVP launch |
| `priority/p1` | First work after launch |
| `priority/p2` | Later product work, after the p1 items |
| `priority/p3` | Backlog, only if interviews or design partners require it |

| Area | Meaning |
| --- | --- |
| `area/proxy` | `/p/{service}` gateway, credential attach, filtering |
| `area/oauth` | OAuth connect and refresh |
| `area/connectors` | Secret backends |
| `area/sdk` | CLI, SDKs, agent examples |
| `area/policy` | Policy, approvals, receipts |
| `area/admin` | Admin API, registry, console |
| `area/docs` | Docs, demo, positioning |
| `area/release` | Packaging, audit, release |

Keep GitHub defaults `good first issue` and `help wanted` for contributor
invites. Dependabot keeps `dependencies`.

## Reporting security issues

Do NOT open a public issue. Email the maintainers (see SECURITY.md).
