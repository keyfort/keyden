# Contributing

This project is in pre-alpha. The specs in `DESIGN.md`, `ARCHITECTURE.md`,
`API.md`, and `POLICY.md` are the source of truth — read them before writing code.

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
