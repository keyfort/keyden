<div align="center">

<a href="https://keyden.io">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img src="assets/logo-light.svg" alt="Keyden" width="220">
  </picture>
</a>

**Action-bound credential firewall for workloads and autonomous AI agents.**

[![CI](https://github.com/keyfort/keyden/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/keyfort/keyden/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Status: pre-alpha](https://img.shields.io/badge/status-pre--alpha-orange.svg)](CHANGELOG.md)

[Website](https://keyden.io) ·
[Docs](https://docs.keyden.io) ·
[Quick start](#quick-start) ·
[Security](SECURITY.md) ·
[Contributing](CONTRIBUTING.md)

</div>

Keyden sits between agents, CI jobs, and the APIs they call. Workloads keep
AWS Secrets Manager or HashiCorp Vault as the source of truth. On the
`/p/{service}/*` path they change one base URL, send a Keyden identity, and
never receive the raw vendor key. Keyden checks git-versioned capability
policy, injects the credential at egress, pauses high-risk writes for
request-hash-bound M-of-N approval, and returns an offline-verifiable
Ed25519 receipt.

Vendor API keys are over-privileged. Keyden enforces what a caller may
**do** — HTTP method, path, payload, and quota — in addition to whether it
may read a secret.

## Features

- **Zero-rewrite service aliases.** Point an existing SDK at
  `/p/{service}/*`. Keyden strips caller credentials, injects the backend
  secret, and pins the upstream host.
- **Action policy.** `access.actions` splits one API key into rules such as
  allow `GET`, approve `POST /v1/refunds`, deny `DELETE`.
- **Live approvals.** `Prefer: wait=N` holds the HTTP call until quorum,
  deny, or timeout. `approval_binding: exact_request` binds the grant to
  `sha256(method + host + path + query + body)` and burns it after one use.
- **Signed receipts.** Authorized proxied calls return `X-Keyden-Receipt`.
  `keyden receipt verify` checks the JWS offline against JWKS.
- **MCP firewall.** Streamable HTTP MCP gateway with `when.body` payload
  predicates, anti-smuggling checks, and schema-drift detection.
- **Identity.** mTLS / SPIFFE is the primary workload identity. Bearer JWT,
  GitHub Actions OIDC, and generic OIDC issuers are also supported.
- **Audit.** Decisions append to a SHA-256 hash-chained JSONL log, with
  export to stdout, rotating files, or HMAC-signed webhooks.
- **Console.** The broker embeds the admin UI at `/ui/`.

`keyden run -- cmd` starts a short-lived session and points the child at
`/p/{service}` through a localhost proxy. The child gets `keyden-managed`
placeholders, never the vendor key. `POST /v1/inject` and
`keyden run --secret REF=ENV` still deliver secrets into a process
environment for legacy jobs.

## Quick start

Tagged binaries are published on the GitHub Release. The repository is
private pending a security audit, so download them with GitHub access or
build from source. You need a stable Rust toolchain.

```bash
cargo build --release

# Policy engine, no broker required
./target/release/keyden policy lint --policy-dir policies
./target/release/keyden policy test \
  --principal-id test-agent --principal-type agent \
  --attr team=ml --secret aws-sm/prod/api-key --op read \
  --policy-dir policies

# Dev-mode secret fetch. The static backend reads KEYDEN_STATIC_* env vars.
export KEYDEN_STATIC_DEV_TEST=hunter2
./target/release/keyden get static/dev/test

# Run the broker and open the console
KEYDEN_POLICY_DIR=policies ./target/release/keyden-server
curl localhost:8400/healthz
# http://localhost:8400/ui/
```

Against a running broker:

```bash
KEYDEN_URL=http://127.0.0.1:8400 KEYDEN_TOKEN=brk_at_... \
  ./target/release/keyden get aws-sm/prod/api-key

# Secretless agent run: session ends when the command exits
KEYDEN_URL=http://127.0.0.1:8400 KEYDEN_TOKEN=brk_at_... \
  ./target/release/keyden run -- claude
```

Build the container image with:

```bash
docker build -t keyden .
```

## GitHub Actions

Jobs authenticate with their OIDC token. The repository stores no vendor
secrets. See [`examples/ci/github-actions-keyden.yml`](examples/ci/github-actions-keyden.yml):

```yaml
permissions:
  id-token: write

- run: |
    KEYDEN_TOKEN="$(keyden auth github --audience keyden)"
    echo "KEYDEN_TOKEN=$KEYDEN_TOKEN" >> "$GITHUB_ENV"
- run: keyden run --secret aws-sm/prod/api-key=API_KEY -- ./deploy.sh
```

The broker verifies the token against GitHub's JWKS and maps claims to a
`github:{owner}/{repo}` principal. Policy can gate on `repository`,
`environment`, `workflow_ref`, and `event_name`. Set
`KEYDEN_GITHUB_AUDIENCE` on the broker to pin the audience.

## What a receipt proves

A receipt binds the authorization decision, request hash, and upstream
status. It does not attest upstream response content. Live-wait callers
need a client timeout of at least `approval_wait_secs`. `exact_request`
approvals still count toward daily approval rate limits. The broker holds
the secret in memory for the duration of the proxied call.

## Documentation

| Doc | Contents |
| --- | --- |
| [docs.keyden.io](https://docs.keyden.io) | Guides, API, CLI, SDKs, policy language |
| [`DESIGN.md`](DESIGN.md) | Product spec |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | Core-first product sequence |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | System architecture |
| [`API.md`](API.md) | HTTP API |
| [`POLICY.md`](POLICY.md) | Policy language |
| [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) | Threat model |
| [`docs/TESTING.md`](docs/TESTING.md) | Unit, integration, and load tests |
| [`CHANGELOG.md`](CHANGELOG.md) | Release notes |

## Layout

```
crates/
  keyden-types/        # shared types — SecretValue can't be printed/serialized
  keyden-core/         # policy engine, token issuer/verifier, audit chain
  keyden-pki/          # dev CA + SPIFFE identity
  keyden-connectors/   # secret backend connectors (trait + static/aws-sm/vault)
  keyden-cli/          # `keyden` CLI
  keyden-server/       # `keyden-server` daemon
  keyden-sdk/          # Rust SDK
sdks/
  typescript/          # TypeScript SDK (zero-dep, fetch-based)
web/                   # embedded console, served at /ui/
docs/                  # threat model, testing, ADRs, RFCs
policies/              # example policies
deploy/                # Helm chart, compose test stack, Prometheus alerts
```

## Development

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --check
```

Integration stack:

```bash
docker compose -f deploy/docker-compose.test.yml up -d --build
./scripts/itest.sh
docker compose -f deploy/docker-compose.test.yml down -v
```

Rules that stay in force:

1. Secret values are `SecretValue` / `SecretString` — never `String`, never logged.
2. Policy changes ship with `keyden policy lint` and `policy test` fixtures.
3. Spec changes need an RFC in `docs/rfc/` before implementation.
4. The security test suite is a release gate.

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).
Do not open a public issue for a suspected leak, policy bypass, or auth
bypass.

## Contributing

This project is pre-alpha. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the
specs before sending a change.

## License

Apache-2.0 — see [LICENSE](LICENSE).
