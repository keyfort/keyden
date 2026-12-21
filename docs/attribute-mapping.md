---
title: "Attribute Mapping"
sidebarTitle: "Attribute Mapping"
description: "How mTLS SPIFFE SANs, Kubernetes ServiceAccounts, cloud IAM, and OIDC claims map to policy Principal attributes."
icon: "tags"
---

How external identity claims become policy-matchable `Principal.attributes`.
POLICY.md §4 references this doc — keep it in sync with the identity plane.

## Sources

| Identity source | Attributes produced |
|---|---|
| **mTLS client cert (primary, ADR-0008)** | SPIFFE URI SAN → `trust_domain`, `namespace` (`ns/`), `service_account` (`sa/`); DNS/CN fallback → none |
| **K8s ServiceAccount token** | `namespace`, `service_account`, `pod_name` (if bound), `cluster` |
| **AWS IAM principal** | `aws_account`, `aws_principal_type`, `aws_arn_path` |
| **GCP service account** | `gcp_project`, `gcp_service_account` |
| **Azure managed identity** | `azure_tenant`, `azure_object_id` |
| **OIDC (human/CLI)** | `email`, `groups` (if mapped), `iss` |

## Rules

1. **Attribute names are lowercase snake_case.** Normalization happens at
   the identity plane, never in policy files.
2. **Values are strings only** in v1. Booleans/numbers are stringified
   (`"true"`, `"42"`).
3. **No PII beyond necessity.** Email is allowed for human principals;
   never store raw tokens or cert material in attributes.
4. **Unmapped claims are dropped**, not passed through — policy authors
   only see documented attributes.
5. **Attribute collisions across sources**: the strongest identity wins
   (mTLS > workload token > OIDC). Documented precedence, not merge.

## Adding a new attribute

1. Emit it in the identity plane with a unit test.
2. Document it here.
3. Reference it in POLICY.md examples if useful.
4. Attributes are additive-only in v1 — renaming/removing is a breaking
   policy change requiring an RFC.
