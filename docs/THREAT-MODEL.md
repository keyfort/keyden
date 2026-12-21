---
title: "Threat Model"
sidebarTitle: "Threat Model"
description: "Assets, trust boundaries, attack vectors, and mitigations for the Keyden credential broker."
icon: "shield-alert"
---

**Status**: Living document — update every release.
**Scope**: Phase 1 broker (connectors, policy engine, delivery, audit).

## Assets

| Asset | Sensitivity |
|---|---|
| Secret values in transit (backend → broker → consumer) | Critical |
| Broker-issued access tokens / grant tokens | High |
| Policy files + evaluation decisions | High (integrity) |
| Audit log | High (integrity + confidentiality of metadata) |
| Broker's own backend credentials | Critical |

## Trust boundaries

1. **Consumer → Broker**: workload identity token or access token. Broker never trusts client-supplied principal attributes.
2. **Broker → Backend**: broker's own IAM/token. Backend sees broker identity, not consumer identity.
3. **Broker → Audit sink**: append-only, hash-chained.
4. **Admin → Control plane**: OIDC + MFA, separate listener.

## Threats & mitigations (v1 status)

| Threat | Mitigation | Status |
|---|---|---|
| Secret in logs/errors | `SecretValue`/`SecretString` type; never `String`; CI grep test | Implemented (types) / TODO (log scrubber test) |
| Policy bypass | Fail-closed eval; deny-first; lint at load; default-deny | Implemented |
| Token theft/replay | ≤15min TTL, `jti`, denylist on revoke | TODO (sprint 3) |
| Approval abuse/spam | Rate limits, min_approvals, TTL caps, audit | TODO (sprint 7–8) |
| Audit tampering | SHA-256 hash chain; `verify` endpoint | Implemented (core) / TODO (persistence) |
| Backend credential leak | Env/mounted secrets only; never in DB | Implemented (design) |
| Broker memory disclosure | Accepted residual risk v1; `mlock`/secrecy hardening Phase 2 | Accepted |
| SSRF via proxy mode | Upstream allowlist per policy (planned) | TODO — must land before proxy ships |
| Broker compromise | Self-hostable; open source; no secret persistence | Design property |

## Explicitly out of scope (v1)

- Protection against a fully compromised consumer after legitimate access
- Side-channel attacks on the broker host
- Backend-side breaches (AWS/GCP/Vault incidents)

## Review cadence

- Every release: diff this doc against shipped features.
- Before Phase 2 (custody): full rewrite for threshold-crypto threats.
- External audit before any public security claim.
