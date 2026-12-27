# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Before 1.0, a minor version can contain breaking changes.

## [Unreleased]

## [0.1.0] - 2026-12-27

The first release. Keyden lets an AI agent use an API without holding its key.
It checks each call against your rules, waits for your approval when a rule asks
for it, adds the key, and signs a receipt.

### Run an agent
- `keyden start` sets up a broker on this machine, and `keyden run -- claude`
  starts any command with a local address and placeholder keys
- The command cannot read Keyden's own files, and credentials are removed from
  its environment
- `keyden service add` for Stripe, OpenAI, and Anthropic with a key, for GitHub,
  Google, Slack, Notion, and Linear with OAuth, and for any other HTTPS API
- Keys stay in the macOS or Linux keychain, AWS Secrets Manager, or HashiCorp
  Vault

### Decide what it may do
- Rules for the method, path, body, caller, address, and time, with limits per
  action. Anything that no rule allows is refused
- A starter policy for each service: reads are allowed, each write waits for
  you, and deletes are refused
- An approval covers one exact request, once. Decide in the terminal
  (`keyden watch`), the console (`keyden ui`), or Slack
- MCP servers, with rules per tool and argument, and pinned tool definitions
- A policy, services, or role file with a mistake is refused, not ignored

### See and prove what happened
- A hash-chained audit log that names each call before it is sent, and says how
  it ended
- A signed receipt for each call. RFC-0006 defines the format, with test vectors
- Audit export and signed webhooks

### Run it for a team
- TLS and client certificates, OIDC for people, GitHub Actions, and Kubernetes
- Operators with roles, a kill switch, and emergency access that needs two people
- A Dockerfile and a Helm chart to build and deploy it yourself

### Install
- Downloads for Macs with Apple silicon, and for Linux on x86-64 and ARM, with
  checksums and signed build provenance
- A Homebrew formula and an install script

### Known limits
- Tools with a fixed address, such as `gh`, do not go through Keyden yet
- `keyden run` is a guard rail, not a sandbox
- Limits per action are counted in memory, and a restart resets them
- Emergency access does not work with the starter policies
- The SDKs are not on npm or crates.io yet

[Unreleased]: https://github.com/keyfort/keyden/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/keyfort/keyden/releases/tag/v0.1.0
