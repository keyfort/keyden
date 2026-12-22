# Contributing

This project is in pre-alpha. The specs in `DESIGN.md`, `ARCHITECTURE.md`,
`API.md`, and `POLICY.md` are the source of truth — read them before writing code.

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
| `priority/p0` | Must-have for the current core milestone |
| `priority/p1` | Important after the current core work |
| `priority/p2` | Needed for private release |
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

## Ground rules

- **Secrets are `SecretValue`/`SecretString` only.** Never `String`, never logged,
  never in error messages.
- Every PR needs tests. Policy changes need `policy lint` + `policy test` fixtures.
- Spec/API changes require an RFC in `docs/rfc/` merged before implementation.
- Write an ADR in `docs/adr/` for any architectural decision.

## Setup

```bash
cargo build
cargo test
cargo clippy --workspace -- -D warnings
cargo fmt --check
```

## Reporting security issues

Do NOT open a public issue. Email the maintainers (see SECURITY.md).
