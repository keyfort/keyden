---
title: "ADR-0001: Implementation Language — Rust"
sidebarTitle: "ADR-0001: Rust Runtime"
description: "Why Keyden is implemented in Rust for memory-safe credential handling and static binary distribution."
icon: "cpu"
---

- **Status**: Accepted
- **Date**: 2026-12-20

## Context

The broker handles plaintext credentials in memory. Language choice affects
(1) how safely secret material can be handled, (2) distribution (single static
binary), (3) ecosystem support for connectors/protocols, (4) hiring pool.

## Decision

Rust (stable toolchain, edition 2021, tokio runtime).

## Rationale

- `secrecy::SecretString` + `zeroize` give **compile-time** guarantees that
  secret values cannot be Debug-printed, serialized, or left in freed memory —
  stronger than convention-based approaches.
- `trybuild` compile-fail tests can prove misuse is impossible.
- Single static binary, no GC, no runtime — matches infra-tool distribution.
- Cost: ~30% slower early velocity vs Go/TS; thinner GCP/Azure SDKs
  (mitigated by using REST via `reqwest` for those connectors).

## Consequences

- Connector implementations for GCP/Azure use REST, not vendor SDKs.
- Hiring pool smaller than Go/TS — factor into Phase 3+ hiring.
- All workspace crates must respect the secret-handling rules in
  ARCHITECTURE.md §5.2.
