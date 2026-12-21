---
title: "ADR-0009: Broker-to-Backend Identity & Lifecycle"
sidebarTitle: "ADR-0009: Backend Identity"
description: "How the Keyden broker authenticates to AWS Secrets Manager, HashiCorp Vault, GCP, and Azure backends."
icon: "key-round"
---

- **Status**: Accepted
- **Date**: 2026-12-21

## Context

ADR-0008 covers workload → broker identity (mTLS/SPIFFE). This ADR covers
the other half: the broker itself authenticates to secret backends (AWS
Secrets Manager, HashiCorp Vault, GCP Secret Manager, Azure Key Vault).
The broker's backend credentials are the highest-value target in the
system — compromise of the broker process yields every managed secret.

## Decision

Each connector authenticates with the **cloud-native workload identity
of the pod running the broker**, never with long-lived static keys when
an identity mechanism exists.

### Per-connector auth model

| Backend | Auth mechanism | Static-key policy |
|---|---|---|
| `aws-sm` | Default AWS credential chain — IRSA/web-identity token in EKS, instance profile on EC2, env vars only as last resort | No static keys stored by keyden; whatever the AWS SDK chain resolves is used |
| `vault` | AppRole (`role_id` + `secret_id`) preferred; `token` auth exists for dev/break-glass only | `KEYDEN_VAULT_TOKEN` documented as dev-only; AppRole secret_id should be short-TTL |
| `static` | N/A — secrets are plaintext config, dev/test only | Acceptable: there is no backend to authenticate to |
| `gcp-sm` (planned) | Workload Identity Federation — no SA key JSON | SA keys forbidden |
| `azure-kv` (planned) | Managed identity / workload identity | Connection strings forbidden |

### Credential refresh

- **Vault AppRole**: the connector caches the client token and
  re-authenticates at ~90% of its lease (`token_state` in
  `crates/keyden-connectors/src/vault.rs`). On any 403 from Vault it
  force-refreshes once before failing. Tokens are never persisted to
  disk — a broker restart re-authenticates.
- **AWS**: credential resolution is delegated to the AWS SDK default
  chain, which handles IRSA token refresh internally.
- **Secret values** fetched from backends live only in `SecretValue`
  (`secrecy::SecretString`, zeroized on drop) for the duration of one
  request. Nothing caches plaintext across requests.

### Rotation

- `Connector::rotate` is implemented for `aws-sm` (PutSecretValue) and
  is exposed via the CLI. Vault rotation is delegated to Vault's own
  lease/rotation machinery.
- Scheduled rotation and cross-replica locking are tracked in issue #4
  and are **not yet implemented** — today rotation is operator-initiated.

### Broker compromise containment

- Backend credentials are scoped as narrowly as the cloud allows
  (per-secret-path IAM policies, Vault policies per mount). The broker
  does not hold wildcard grants.
- All backend auth failures are audited (`access.denied` /
  connector error events) and rate-limited.
- mTLS is required for data-plane access, so a stolen bearer token
  alone cannot drive the broker to exfiltrate.

## Consequences

- Deployments MUST run the broker with IRSA (EKS) or equivalent
  workload identity; static AWS keys in env are an anti-pattern we
  explicitly do not document for production.
- Vault `secret_id` still needs distribution to the broker pod —
  mitigated by short TTLs and Kubernetes-secret or Vault-agent
  injection, never committed to git.
- Adding a new backend connector requires an ADR amendment if it
  introduces a new credential class.
