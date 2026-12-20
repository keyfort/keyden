# Keyden

[![CI](https://github.com/keyfort/keyden/actions/workflows/ci.yml/badge.svg)](https://github.com/keyfort/keyden/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable-orange.svg)](rust-toolchain.toml)

**Credential governance for the agentic workforce.**

Keyden is an open-source credential broker: workloads and AI agents get scoped,
expiring access to secrets without ever holding raw credentials — and sensitive
keys can be placed under threshold-split custody so no single node, cloud, or
admin (including us) can ever reconstruct them.

- Product spec: [`DESIGN.md`](DESIGN.md)
- System architecture: [`ARCHITECTURE.md`](ARCHITECTURE.md)
- API spec: [`API.md`](API.md)
- Policy language: [`POLICY.md`](POLICY.md)

## Status

Pre-alpha, sprint 1. Currently implemented:

- `keyden` CLI: `whoami`, `get` (static backend), `policy lint`, `policy test`
- `keyden-server`: `/healthz`, `/readyz`, `/metrics`, `/v1/policy/status`
- Policy engine: YAML load, lint, fail-closed evaluation (deny → approval →
  allow → default-deny), glob matching
- Audit primitives: hash-chained event log with tamper-evidence verification
- `static/` connector for dev and tests

Coming in sprints 2–12: AWS/GCP/Azure/Vault connectors, `/v1/token`,
`/v1/inject`, `/v1/proxy`, approvals, webhooks, Helm chart.

## Quick start

```bash
cargo build --release

# Try the policy engine
./target/release/keyden policy lint --policy-dir policies
./target/release/keyden policy test \
  --principal-id test-agent --principal-type agent \
  --attr team=ml --secret aws-sm/prod/api-key --op read \
  --policy-dir policies

# Dev-mode secret fetch (static backend reads KEYDEN_STATIC_* env vars)
export KEYDEN_STATIC_DEV_TEST=hunter2
./target/release/keyden get static/dev/test

# Run the server
KEYDEN_POLICY_DIR=policies ./target/release/keyden-server
curl localhost:8400/healthz
```

## Layout

```
crates/
  broker-types/       # shared types — SecretValue can't be printed/serialized
  broker-core/        # policy engine + audit chain
  broker-connectors/  # secret backend connectors (trait + static)
  broker-cli/         # `keyden` CLI
  broker/             # `keyden-server` daemon
  broker-sdk/         # Rust SDK
docs/
  adr/                # architecture decision records
  rfc/                # spec-change proposals
policies/             # example policies
```

## Development rules (non-negotiable)

1. Secret values are `SecretValue`/`SecretString` — never `String`, never logged.
2. Policy changes ship via PR + `keyden policy lint` + `policy test` fixtures.
3. Spec changes need an RFC in `docs/rfc/` before implementation.
4. The security test suite is a release gate.

See [`ARCHITECTURE.md` §11](ARCHITECTURE.md) for the ADR list and §12 for open
design questions.

## License

Apache-2.0 — see [LICENSE](LICENSE).
