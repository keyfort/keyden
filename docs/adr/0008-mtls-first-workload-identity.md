---
title: "ADR-0008: mTLS-First Workload Identity"
sidebarTitle: "ADR-0008: mTLS-First Identity"
description: "Why X.509 client certificates and SPIFFE IDs are the primary workload identity mechanism over bearer tokens."
icon: "lock"
---

- Status: Accepted
- Date: 2026-12-21

## Context

The original plan used bearer tokens (`/v1/token` → JWT) as the primary
workload auth mechanism, with mTLS deferred. For a security product whose
core claim is "agents never hold credentials," bearer tokens reintroduce
the exact problem we solve: a stolen token is a stolen identity.

## Decision

**Client certificates are the primary workload identity mechanism.**

- All data-plane endpoints require mTLS. The client certificate's
  SPIFFE ID / SAN maps directly to a `Principal` — no token exchange
  needed for workload auth.
- Bearer tokens remain only as a fallback for human/CLI access
  (`keyden login` device flow), never as the primary workload path.
- Certificate issuance is delegated, never built in-house:
  - Dev: `step-ca` / `cfssl` generated dev CA (`keyden ca init`)
  - Production K8s: cert-manager
  - Production agents: SPIFFE/SPIRE (Phase 2)

## Consequences

- Identity plane simplifies: cert → Principal resolution replaces most
  of the token-issuance surface.
- Transport security is production-grade from v1, not retrofitted.
- Ops cost: a CA must exist in every environment — mitigated by
  documented dev CA + managed CA paths.
- SPIFFE/SPIRE integration becomes a Phase 2 deliverable, not optional.
