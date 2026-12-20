# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial workspace scaffold: six crates (`broker-types`, `broker-core`,
  `broker-connectors`, `broker-cli`, `broker`, `broker-sdk`)
- Policy engine: YAML load, lint, fail-closed evaluation
  (deny → require_approval → allow → default-deny) with glob matching
- Hash-chained audit log with tamper-evidence verification
- `static/` dev connector
- CLI: `whoami`, `get`, `policy lint`, `policy test`
- Server: `/healthz`, `/readyz`, `/metrics`, `/v1/policy/status`
- CI: fmt, clippy `-D warnings`, tests, rustsec audit, policy checks

[Unreleased]: https://github.com/keyfort/keyden/commits/main
