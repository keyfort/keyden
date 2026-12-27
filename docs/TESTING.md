---
title: "Testing Guide"
sidebarTitle: "Testing Guide"
description: "Unit tests, property tests, clippy/fmt checks, and live connector integration suites."
icon: "flask-conical"
---

## Everyday checks

`make ci` runs the formatter, lints, tests, the demo, and the installer test.
`make integration` runs the Docker suite below.

## Unit + property tests

```bash
cargo test --workspace --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo fmt --all -- --check
cargo audit
cargo deny check
```

## Live connector tests

- **Vault**: `cargo test -p keyden-connectors --features hashicorp-vault --test vault_live -- --ignored`
  with `KEYDEN_VAULT_ADDR/ROLE_ID/SECRET_ID` pointing at a dev server.
- **AWS SM**: unit tests only until live AWS creds are available
  (see issue #4).

## Integration suite (issue #11)

`deploy/docker-compose.test.yml` brings up the full stack: Vault dev
server + AppRole init, the broker image, and a fake echo upstream.

```bash
docker compose -f deploy/docker-compose.test.yml up -d --build
./scripts/itest.sh
docker compose -f deploy/docker-compose.test.yml down -v
```

Covered: availability endpoints, static + real-Vault inject, policy
isolation (human/agent/default-deny via `/admin/v1/explain`), proxy
credential injection verified by the echo upstream, denial of
an upstream the policy does not list, refused request tricks, dead-upstream failure injection,
audit hash-chain verify.

The compose file requires Docker. CI builds the broker image with
layer cache, starts the stack, and runs `scripts/itest.sh` on every
push and pull request. Run the same commands locally before a release.

## Load test

```bash
KEYDEN_URL=http://127.0.0.1:8400 KEYDEN_TOKEN=... ./scripts/loadtest.sh 1200 16
```

Sprint-9 target is 1k injects/min; measured ~7k/min on a dev laptop
against the static backend (real backends will be slower — Vault/AWS
round-trips dominate).
