# Policy Language Specification: broker v1

**Status**: v0.1 — pre-implementation
**Format**: YAML, versioned, stored in git
**Design principle**: simple enough that a platform engineer writes correct policy on the first try; powerful enough to express real-world access patterns. (Conjur's policy language is the model to learn from — and to improve on.)

---

## 1. Design Goals

| Goal | Implication |
|---|---|
| **Readable** | A reviewer should understand a policy in 30 seconds without docs |
| **Git-native** | Policies are files in a repo — PR-reviewed, versioned, blame-able |
| **Fail-closed** | Any ambiguity → DENY, never ALLOW |
| **Composable** | Reuse rules across teams/environments via references |
| **Auditable** | Every decision logs which policy rule fired |

## 2. File Layout

```
policies/
├── policy.yaml              # root: version, imports, globals
├── teams/
│   ├── platform.yaml        # platform team's grants
│   ├── ml-eng.yaml          # ML team's grants
│   └── agents.yaml          # AI agent-specific policies
├── secrets/
│   └── classification.yaml  # secret tags → required approval level
└── approvals.yaml           # who can approve what
```

A policy file declares its `policyVersion` and can `import` others. The broker compiles the whole tree at load; conflicts are errors, not silent overrides.

## 3. Core Schema

```yaml
policyVersion: 1
name: platform-team
import:
  - ../secrets/classification.yaml

globals:
  environment: prod          # default env; rules can override

principals:                  # who this policy applies to
  - type: workload
    match:
      attributes:
        team: platform
        environment: [staging, prod]

rules:
  - name: read-db-creds
    effect: allow
    when:
      principal.type: workload
      principal.attributes.service: [api-server, worker-*]
    access:
      secrets:
        - ref: "aws-sm/prod/db/*"
        - ref: "vault/secret/data/db/*"
      operations: [read]
      delivery: [proxy]      # prefer proxy mode; inject requires approval

  - name: agent-jit-access
    effect: require_approval
    when:
      principal.type: agent
    access:
      secrets:
        - ref: "aws-sm/prod/*"
      operations: [read]
      ttl: 1h                # grant expires 1h after approval
      approvers:             # who must approve (from approvals.yaml)
        - role: security-oncall
        - role: team-lead
      min_approvals: 1

  - name: deny-public-internet
    effect: deny             # explicit deny beats allow
    when:
      source_cidr: ["0.0.0.0/0"]
    access:
      secrets: ["*"]
      operations: ["*"]      # "*" = all operations; valid in deny rules
```

## 4. Semantics

### Evaluation order

1. **Explicit `deny` rules evaluated first** — any match → DENY immediately.
2. **`require_approval` rules** — match → PENDING_APPROVAL (request goes to approver queue).
3. **`allow` rules** — match → ALLOW.
4. **No match** → DENY (default-deny, always).

### Matching

- `match.attributes` supports exact values, lists (OR), and glob patterns (`worker-*`).
- Secret `ref` supports glob (`aws-sm/prod/db/*`) and tag-based matching (`tag:pii`).
- All matching is **case-sensitive, exact-or-glob** — no regex in v1 (regex comes with Rego/CEL if ever needed; YAML+glob covers 95% of cases and is auditable).

### Rule fields

| Field | Values | Required |
|---|---|---|
| `name` | string | yes — appears in audit logs |
| `effect` | `allow` \| `deny` \| `require_approval` | yes |
| `when` | match conditions on principal, source, time | yes |
| `access.secrets` | list of refs/globs/tags | yes |
| `access.operations` | `read` \| `list` \| `write` \| `rotate` \| `*` | yes — `write`/`rotate` DENY until Phase 1.5 |
| `access.delivery` | `proxy` \| `inject` \| `any` | optional, default `any` |
| `access.ttl` | duration (e.g. `1h`, `30m`) | optional — max grant TTL for approval rules |
| `access.approvers` | list of roles/users | required for `require_approval` |
| `access.min_approvals` | int | optional, default 1 — must be ≤ len(approvers) |
| `access.upstreams` | list of host/`host:port` globs | optional — egress allowlist for `proxy` delivery; empty/absent = any host. The *first* matching rule governs, same as delivery |
| `access.actions` | list of `"METHOD host[/path/glob]"` strings | optional — HTTP method+host+path capability patterns (gateway `/p` calls). A rule whose `access.actions` is non-empty matches **only** requests satisfying at least one pattern |
| `access.action_quotas` | map of action pattern → `"N/unit"` | optional — per-principal fixed-window rate limits on matched actions (units: `second(s)`/`s`, `minute(s)`/`m`, `hour(s)`/`h`, `day(s)`/`d`). Most specific matching pattern wins; violations return `429 RATE_LIMITED` + signed `quota_exceeded` receipt |
| `approval_binding` | `none` \| `exact_request` | optional, default `none` — `exact_request` binds approval to the exact method, host, path, query, body, and headers; grant is single-use and request-specific |
| `when.time` | `"HH:MM-HH:MM"` daily window OR cron expression | optional |
| `when.source_cidr` | list of CIDRs | optional |
| `when.env` | environment name | optional — matches `principal.attributes.env` |

**Approval quorum semantics (M-of-N)**: `approvers` is a list of roles/users; `min_approvals` is how many *distinct* authenticated principals must approve. Approvals can come from any listed approver — there is no per-approver weighting in v1 (weighted quorum is Phase 2+, an explicit non-goal).

- **Distinct approvers**: the same principal approving twice does not count toward `min_approvals`. Each decision records the approver's authenticated identity (mTLS cert SPIFFE ID or JWT `sub`).
- **Approver authorization**: an approver must authenticate AND map to a role/user listed in `approvers` (via `approvals.yaml` or SPIFFE attributes). Unlisted approvers get `PERMISSION_DENIED`.
- **Self-approval**: a requester may approve their own request only if they hold `break_glass` (see §5a). Otherwise self-approval is denied and audited.
- **`min_approvals` must be ≤ len(approvers)** — lint rejects violations.

### Action-bound access (gateway `/p/{service}`)

When a request arrives through a service alias (`/p/stripe/v1/charges`), the policy rule may additionally constrain **which upstream calls** the secret may perform via `access.actions`:

```yaml
- name: stripe-read
  effect: allow
  when: { agent_id: support-bot }
  access:
    secrets: ["prod/stripe/sk_live_*"]
    operations: [read]
    actions: ["GET api.stripe.com/v1/charges*", "GET api.stripe.com/v1/customers*"]   # reads only
    action_quotas:
      "GET api.stripe.com/*": "100/hour"        # per-principal cap on Stripe reads
- name: stripe-refund
  effect: require_approval
  when: { agent_id: support-bot }
  approval_binding: exact_request                            # hash-bound, single-use
  access:
    secrets: ["prod/stripe/sk_live_*"]
    operations: [write]
    actions: ["POST api.stripe.com/v1/refunds"]
    approvers: ["role:finance"]
    min_approvals: 2
```

- **Pattern syntax**: `"METHOD host[/path/glob]"` where method may be `*` and the host may be `*` or a glob; the optional path supports `*`/`?` globs. Examples: `"GET api.stripe.com/v1/charges*"`, `"POST api.stripe.com/v1/refunds"`, `"DELETE *"` (any host/path). Method is case-insensitive. Paths are matched after normalization, and traversal and ambiguous encodings are rejected. An `allow` rule matches the path exactly as normalized. A `deny` or `require_approval` rule also matches other spellings that APIs often accept: another letter case, a trailing slash, and `;parameters`.
- **Fail-closed**: a rule with non-empty `access.actions` that does not match the request's action yields **no grant** — evaluation falls through to the next rule. A `deny` rule with matching `access.actions` denies only that action; `*` in `actions` covers all.
- **`approval_binding: exact_request`**: the approval is bound to the method, host, path, query, body, and the headers that can change what the request does. The bound grant is **single-use** — `POST /v1/approvals/{id}/use` consumes it atomically; tampered or replayed uses fail closed. `approval_binding` only applies to `require_approval` rules (lint warns otherwise).
- **Live approvals**: a request denied by `exact_request` binding can be approved in-band — the gateway holds the request for up to 120 seconds (`Prefer: wait=30` shortens it) until quorum reaches `min_approvals` or the approval expires. The granted request proceeds with the injected credential; the agent still never sees the secret.

### Rules about the body (`when.body`)

`when.body` tests fields of a JSON body, or of a form body such as Stripe's. `metadata[order]=7` is `metadata.order`, and plain numbers in a form count as numbers.

```yaml
- name: large-refunds-need-a-person
  effect: require_approval
  when:
    body:
      amount: { gt: 10000 }
```

Sometimes Keyden cannot tell: the body is not readable, a form repeats a field, or `amount` is the text `"5000"`, which the API may or may not turn into a number. Then the rule that restricts applies and the rule that allows does not.

### Global egress allowlist

A top-level `egress` block constrains **every** proxied upstream host regardless of which rule allowed the secret:

```yaml
egress:
  allow: ["api.stripe.com", "api.github.com:443", "*.internal.corp"]
```

- Patterns: `host`, `host:port`, or `*.domain` wildcard. All policy files' `egress.allow` lists are unioned at load time.
- Enforced on `/p/{service}/*` before any credential injection; violations are audited and return a signed `deny_egress` receipt.
- Secret connectors stay read-only for agent traffic; the broker's only write path is OAuth token persistence (`store`/`delete` on the `Connector` trait) under `oauth_providers` config, scoped to token-set paths only.
- Absent `egress` = unrestricted (backward compatible).

### 5a. Break-glass & escalation

Emergency access exists because a quorum that can't be reached becomes an outage — and outages create pressure to weaken policy permanently.

```yaml
# approvals.yaml
break_glass:
  principals: [role:oncall-admin, spiffe://keyden.dev/ns/prod/sa/incident-bot]
  post_hoc_review: 24h            # mandatory review window after use
  notify: [role:security-oncall]  # webhook targets
```

- **Break-glass self-approval**: a `break_glass` principal may approve their own `require_approval` request. The grant is flagged `break_glass: true` in audit + API responses, triggers immediate webhook notification, and requires post-hoc review within `post_hoc_review`.
- **Never overrides `deny`**: break-glass cannot bypass an explicit `deny` rule — deny is absolute. It only collapses the approval quorum to self-approval.
- **Escalation**: approvals pending beyond their classification SLA escalate to the next role in the approval chain. Pending beyond 24h auto-denies with an audit event.

### Principal attributes — where they come from

Policy matches on `principal.attributes`, which the Identity Plane populates from each provider's claims. The mapping is fixed per provider (documented in `docs/attribute-mapping.md`):

| Attribute | k8s SA token | AWS IAM | GCP SA | Generic OIDC |
|---|---|---|---|---|
| `service` | SA name | role name | SA name | `preferred_username` or `sub` |
| `namespace`/`env` | namespace label | tag `env` | namespace label | `env` claim |
| `team` | namespace label `team` | tag `team` | label `team` | `groups`/`team` claim |
| `agent_id` | label `agent-id` | tag `agent-id` | label `agent-id` | custom claim |

Attributes NOT present for a provider are absent — a rule matching `team: platform` simply won't match a principal lacking that attribute. **Missing attributes deny, never default-allow.**

## 5. Classification & Approval Chains

Secrets can carry **tags** (set at the backend) that interact with policy:

```yaml
# secrets/classification.yaml
classifications:
  pii:
    min_approval_role: security-oncall
    max_ttl: 30m
    require_proxy: true          # inject mode denied for PII secrets
  crown_jewel:
    min_approval_role: ciso
    min_approvals: 2
    require_proxy: true
    audit_level: verbose         # extra audit fields
```

A secret tagged `pii` can never be injected — only proxied — and its access requires approval regardless of other rules. **Classification overrides permissive rules.** This is how you enforce "no raw PII credentials in agent memory."

## 6. Policy Validation

The broker validates at load time:

- ✅ Schema check (JSON Schema generated from spec)
- ✅ No conflicting imports
- ✅ Every `require_approval` rule has approvers defined
- ✅ Every referenced classification exists
- ✅ No `allow` rule grants `inject` on `pii`/`crown_jewel` classified secrets (hard error)
- ✅ Globs don't overlap in ways that create ambiguity (warn)

**Invalid policy → broker refuses to start / hot-reload fails, keeps last-good policy, alerts.** Never runs on a broken policy.

## 7. Examples

### Example 1: CI pipeline reads staging secrets, no approval

```yaml
principals:
  - type: workload
    match:
      attributes:
        service: ci-runner
        environment: staging

rules:
  - name: ci-staging-read
    effect: allow
    access:
      secrets: ["aws-sm/staging/*", "vault/secret/data/staging/*"]
      operations: [read]
      delivery: [proxy]
```

### Example 2: AI agent needs prod API access — approval required

```yaml
principals:
  - type: agent
    match:
      attributes:
        agent_id: support-copilot

rules:
  - name: agent-prod-api
    effect: require_approval
    access:
      secrets: ["aws-sm/prod/support-api-key"]
      operations: [read]
      delivery: [proxy]
      ttl: 2h
      approvers: [role:ml-team-lead]
      min_approvals: 1
```

### Example 3: Kill switch — deny everything for a compromised agent

```yaml
principals:
  - type: agent
    match:
      attributes:
        agent_id: compromised-agent-42

rules:
  - name: kill-switch
    effect: deny
    access:
      secrets: ["*"]
      operations: ["*"]
```

Deployed via hot-reload in seconds — this is the incident-response policy.

## 8. Decision Audit Trail

Every evaluation logs:

```json
{
  "event": "policy.decision",
  "principal": "agent:support-copilot",
  "secret_ref": "aws-sm/prod/support-api-key",
  "decision": "require_approval",
  "matched_rule": "agent-prod-api",
  "policy_file": "policies/agents.yaml",
  "policy_hash": "sha256:abc...",
  "evaluated_at": "2026-12-20T10:00:00Z"
}
```

The `policy_hash` pins the exact policy version — you can always answer "what policy was in effect when this access happened?"

## 9. Tooling: lint, test, explain

The broker ships policy tooling so contributors and platform teams can validate without a running broker:

```
broker policy lint ./policies          # schema + semantic validation (same checks as load-time)
broker policy test ./policies --principal agent:x --secret aws-sm/prod/y --op read
                                         # dry-run evaluation, prints matched rules + decision
broker policy diff old.yaml new.yaml    # show effective access changes between versions
```

`policy test` and `/admin/v1/explain` share the same evaluation engine — what you test locally is exactly what runs in production. Policy changes ship via PR; CI runs `policy lint` + `policy test` fixtures (`policies/tests/*.yaml` with expected decisions).

## 10. Versioning & Migration

- `policyVersion: 1` is required; future versions are additive.
- Breaking changes to the schema → new `policyVersion`, old versions supported for 12 months.
- Policy repos are just git — `git log` IS the audit trail for policy changes.

## 11. What v1 Deliberately Excludes

- ❌ No Rego/CEL (too powerful, too opaque for security review) — YAML+glob covers the 95% case
- ❌ No attribute-based encryption or crypto inside policy (policy decides access; crypto is the custody layer's job)
- ❌ No dynamic policy generation — policies are static files; "dynamic" behavior comes from principals' runtime attributes, not generated rules
- ❌ No cross-broker federation — single policy domain per deployment in v1
