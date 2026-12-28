<div align="center">

<a href="https://keyden.io">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img src="assets/logo-light.svg" alt="Keyden" width="220">
  </picture>
</a>

**Let agents use production APIs without giving them the keys.**

[![CI](https://github.com/keyfort/keyden/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/keyfort/keyden/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Status: pre-alpha](https://img.shields.io/badge/status-pre--alpha-orange.svg)](CHANGELOG.md)

[Website](https://keyden.io) ·
[Docs](https://docs.keyden.io) ·
[Quick start](#quick-start) ·
[Security](SECURITY.md) ·
[Contributing](CONTRIBUTING.md)

</div>

Your agent calls Stripe, GitHub, or your own API through Keyden. Keyden checks
each call against your policy, adds the key on the way out, and keeps the key
out of the agent's reach. When a call would change something, it waits until a
person approves **that exact request**, once. Every call leaves a signed receipt
you can check later.

```console
$ keyden run -- claude

$ keyden approvals
Refund 4200 (in the smallest currency unit) of ch_3Nx  pending
  POST api.stripe.com/v1/refunds
  id 6f1a53fa  from agent:local#claude  at 2026-12-27T06:17:22Z
    {
      "amount": 4200,
      "charge": "ch_3Nx"
    }

$ keyden approve
✓ Approved POST api.stripe.com/v1/refunds (6f1a53fa)
  This exact request runs once
```

## See it work

This runs the whole flow against a mock payments API. It needs Rust and
Python 3, and no accounts or keys.

```bash
git clone https://github.com/keyfort/keyden && cd keyden
./scripts/demo.sh
```

## Install

```bash
curl -fsSL https://keyden.io/install.sh | sh
```

The script checks the download against the release's checksums. It installs
`keyden` and `keyden-server` to `/usr/local/bin`, or to `~/.local/bin` when that
is not writable. There are builds for Macs with Apple silicon, and for Linux on
x86-64 and ARM with glibc 2.35 or later, as in Ubuntu 22.04 and Debian 12. On an
Intel Mac, build from source. On Windows, use WSL 2.

To check that a download was built from this repository by its release workflow:

```bash
gh attestation verify keyden-*.tar.gz --repo keyfort/keyden
```

### Build from source

You need a stable Rust toolchain.

```bash
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

## Quick start

**1. Start the broker.** The first run creates `~/.keyden` with its own
credentials and a policy that denies everything.

```bash
keyden start
```

**2. Add an API.** Paste the key at the hidden prompt. It goes to your operating
system's keychain.

```bash
keyden service add stripe
```

This also writes a starter policy: agents may read, each write waits for your
approval, and deletes are refused. Any HTTP API that takes a key works:

```bash
keyden service add billing --upstream https://billing.example.com --header x-api-key
```

**3. Run your agent.** Any command works.

```bash
keyden run -- claude
```

The command gets a base URL for each service, such as `STRIPE_API_BASE`, and
placeholder keys. The session ends when the command exits. `keyden guide` prints
instructions you can give the agent.

`keyden run` hides API keys in your shell from the command and names the ones it
hid. If the agent signs in with a key of its own, let that one through:

```bash
keyden run --keep-env ANTHROPIC_API_KEY -- claude
```

**4. Let it use `gh` and `git`.** Both work as they are, without a certificate
to install and without your own login:

```bash
keyden service add github
```

```bash
keyden service add github-git
```

Agents may then clone and read. Each push and each write waits for you, and says
what it is: `Push to branch main in acme/app, from 1a2b3c4d5e to 6f7a8b9c0d`. A
rule can let agents push to branches of their own:
[POLICY.md](POLICY.md#rules-for-git).

**5. Decide what it may change.** Follow your agents live in the terminal, or
use the console:

```bash
keyden watch
```

```bash
keyden ui
```

If something is off, `keyden doctor` says what is wrong and how to fix it. After
an upgrade, macOS may ask whether `keyden-server` may read a stored key. Choose
**Always Allow**.

## What it protects, and what it does not

Keyden keeps API keys away from an agent and controls what the agent does with
them. Know the limits:

- **It is not a sandbox.** `keyden run` stops the agent from reading
  `~/.keyden`, where the credential that approves requests is, and removes
  variables that look like credentials. On Linux this needs `bwrap`
  (bubblewrap), and without it the command does not start. The agent can still
  read and change your other files. To contain one you do not trust, use a
  container, another user, or a sandbox such as
  [nono](https://github.com/nolabs-ai/nono) as well.
- **Some tools bring their own sandbox**, and macOS does not allow one inside
  another. If a tool fails for that reason, pass `--no-isolation` and know that
  it can then read `~/.keyden`.
- **Calls must go through Keyden.** `gh` and `git` do, once you add them. SDKs
  that read a base URL from the environment, such as OpenAI's and Anthropic's,
  work as they are. Others, such as Stripe's, need the address from
  `STRIPE_API_BASE` passed in code. Other tools with a fixed address fail, or
  use a login of their own, which Keyden cannot see or control.
- **A receipt proves the decision, not the reply.** It covers who asked, what
  exactly was sent, who approved it, and the status that came back.
  [RFC-0006](docs/rfc/0006-approvals-and-receipts.md) says what it does not
  prove.
- **The broker holds a key in memory** while it makes a call.
- **`keyden run --secret` and `keyden get` hand out the real secret.** They exist
  for older jobs, and only work where a policy allows it.

The [threat model](docs/THREAT-MODEL.md) has the detail.

## How it works

```text
  agent ──► keyden run ──► broker ──► api.stripe.com
            placeholder    policy     real key added here
            keys only      approval
                           receipt
```

- **Policy** is YAML in `~/.keyden/policies`. Rules match the caller, method,
  path, and JSON body, and can set quotas. Deny wins, and anything unmatched is
  denied. See [POLICY.md](POLICY.md).
- **Approvals** are bound to a hash of the method, host, path, query, body, and
  the headers that matter.
  Changing any of it needs a new approval. A rule can require several approvers.
- **Receipts** are Ed25519 signatures linked to a hash-chained audit log.
  `keyden receipt verify` checks both. A call is in the log before it is sent, so
  one that got no answer is there too: `keyden audit query --outcome unknown`.
- **MCP** servers work the same way, with rules per tool and argument. A tool
  whose definition changes is blocked and raises an alert, until you accept it
  with `keyden service reload`.
- **Keys** stay where you keep them: the OS keychain, AWS Secrets Manager, or
  HashiCorp Vault. OAuth tokens refresh on their own.

## Run it for servers and CI

On a network, workloads identify themselves with a client certificate or an OIDC
token. The broker refuses to listen beyond this machine without TLS and a
persistent signing key.

| | |
| --- | --- |
| Container | [`Dockerfile`](Dockerfile) shows how to run it |
| Kubernetes | [`deploy/helm/keyden`](deploy/helm/keyden) |
| Keys from AWS | `keyden service add stripe --secret-ref aws-sm/prod/stripe` |
| Keys from Vault | `keyden service add stripe --secret-ref vault/secret/data/stripe` |
| Roles for operators | `KEYDEN_ADMIN_RBAC_FILE`, in [ARCHITECTURE.md](ARCHITECTURE.md) |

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
`KEYDEN_GITHUB_AUDIENCE` on the broker to change the audience. The exchange is
off until `KEYDEN_GITHUB_OWNERS` lists the GitHub accounts you trust.

## Documentation

| | |
| --- | --- |
| [docs.keyden.io](https://docs.keyden.io) | Guides and reference |
| [POLICY.md](POLICY.md) | Policy language |
| [API.md](API.md) | HTTP API |
| [ARCHITECTURE.md](ARCHITECTURE.md) | How the broker is built |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | What is defended, and what is not |
| [docs/RUNBOOK.md](docs/RUNBOOK.md) | Running it in production |
| [docs/ROADMAP.md](docs/ROADMAP.md) | What comes next |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |

## Contributing

`make` lists the common tasks, and `make ci` runs most of what CI checks. Read
[CONTRIBUTING.md](CONTRIBUTING.md) first. Keyden is pre-alpha, so APIs may still
change.

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
