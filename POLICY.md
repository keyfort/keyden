# Policy reference

A policy is a YAML file with rules. Anything that no rule allows is refused.

A local install keeps its policies in `~/.keyden/policies`. On a server, set
`KEYDEN_POLICY_DIR` and keep the files in git. Every `*.yaml` and `*.yml` file
below that directory is loaded, so do not keep other YAML files there. Links to
other directories are not followed. If a file or directory cannot be read, no
policy is loaded.

## Order

1. A disabled caller or a revoked secret is refused.
2. If a `deny` rule matches, the call is refused. Neither an approval nor
   break-glass changes that.
3. If a `require_approval` rule matches, the call needs an approval.
4. If an `allow` rule matches, the call is allowed.
5. Everything else is refused.

The order of rules in a file does not matter.

## Example

```yaml
policyVersion: 1
name: support-agent
rules:
  - name: no-deletes
    effect: deny
    when:
      principal: { type: agent }
    access:
      secrets: ["keychain/stripe"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["DELETE *"]

  - name: customer-reads
    effect: allow
    when:
      principal: { type: agent }
    access:
      secrets: ["keychain/stripe"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["GET api.stripe.com/v1/customers/*"]

  - name: refunds
    effect: require_approval
    when:
      principal: { type: agent }
    access:
      secrets: ["keychain/stripe"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["POST api.stripe.com/v1/refunds"]
      approvers: ["role:operator"]
      ttl: 5m
      approval_binding: exact_request
```

`operations: ["read"]` means that the broker reads the key to use it. The HTTP
method is in `actions`.

## Every field

```yaml
policyVersion: 1
name: payments-policy
rules:
  - name: customer-updates
    effect: require_approval        # allow, deny, or require_approval
    when:
      principal:
        type: agent                 # workload, agent, or human
        attributes:
          team: ["support", "ops-*"]
      env: prod
      source_cidr: ["10.0.0.0/8"]
      time: "09:00-17:00"
      body:
        amount: { lte: 10000 }
    access:
      secrets: ["aws-sm/prod/stripe*"]
      operations: ["read"]
      delivery: ["proxy"]
      upstreams: ["api.stripe.com"]
      actions: ["POST api.stripe.com/v1/customers/*"]
      approvers: ["role:lead", "role:finance"]
      min_approvals: 2
      ttl: 15m
      approval_binding: exact_request
      action_quotas:
        "POST api.stripe.com/v1/customers/*": "5/hour"
egress:
  allow: ["api.stripe.com"]
```

### When a rule applies

Every condition in `when` has to match. A condition that cannot be checked,
such as an attribute that the caller does not have, does not match.

| Field | Meaning |
| --- | --- |
| `when.principal.type` | `workload`, `agent`, or `human` |
| `when.principal.attributes` | Every key has to match. In a key's list, any one pattern is enough |
| `when.env` | The caller's `env` attribute |
| `when.source_cidr` | The caller's address is in one of these ranges |
| `when.time` | A daily window in UTC, as `HH:MM-HH:MM`. `22:00-06:00` runs past midnight |
| `when.body` | Tests on fields of the body. See below |

### Rules for one agent

`keyden run` gives each agent an identity of its own, such as
`agent:local#claude`. The name is the command's, or the one you pass with
`--agent`. Policies see it as the attribute `agent`:

```yaml
- name: claude-reads-customers
  effect: allow
  when:
    principal: { type: agent, attributes: { agent: ["claude"] } }
  access:
    secrets: ["keychain/stripe"]
    operations: ["read"]
    delivery: ["proxy"]
    actions: ["GET api.stripe.com/v1/customers/*"]
```

Only the person at this machine can name an agent. On a shared broker, callers
have an identity from their certificate or token instead.

### What it covers

| Field | Meaning |
| --- | --- |
| `access.secrets` | Patterns for secret names, without a version |
| `access.operations` | `read`, `list`, or `*`. Calling a service is `read` |
| `access.delivery` | `proxy` to call a service, `inject` to hand out the secret, or `any` |
| `access.upstreams` | Hosts that a call may go to, as `host` or `host:port` patterns. Empty means any |
| `access.actions` | `"METHOD host/path"`, `"MCP host/tool"`, or `"GIT host/push/owner/repo/heads/branch"`. Empty means any. A rule with actions never matches `/v1/inject` or `/v1/list` |
| `access.action_quotas` | The most calls per caller for a pattern, such as `"5/hour"`. The most specific pattern counts. Counts survive a restart |
| `egress.allow` | Next to `rules`. Limits every call to these hosts, whichever rule allowed it. The lists of all files are combined |

### Approvals

| Field | Meaning |
| --- | --- |
| `access.approvers` | Who may approve: a caller's id, or `role:NAME`. Required for `require_approval` |
| `access.min_approvals` | How many different people have to agree. Default `1`, and at most the number of entries in `approvers` |
| `access.approval_binding` | `exact_request` approves one request, once. `secret`, the default, approves the use of the secret until the grant ends |
| `access.ttl` | The longest a grant may last, such as `30m` or `1h` |

A caller can never approve its own request. `exact_request` covers the method,
host, path, query, body, and the headers that can change what the request does.

## Actions

| Pattern | Matches | Does not match |
| --- | --- | --- |
| `GET api.stripe.com/v1/customers/*` | `GET /v1/customers/cus_123` | `POST /v1/customers/cus_123` |
| `POST api.stripe.com/v1/refunds` | `POST /v1/refunds` | `POST /v1/refunds/re_1/cancel` |
| `DELETE *` | Any `DELETE` | Other methods |
| `* internal.example.com` | Every call to that host | Other hosts |

Paths are normalized first, and traversal and ambiguous encodings are refused.
An `allow` rule matches the path exactly. A `deny` or `require_approval` rule
also matches spellings that many APIs accept: another letter case, a trailing
slash, and `;parameters`.

## Rules for git

A service with `protocol: git` sees what git does:

| Action | When |
| --- | --- |
| `GIT github.com/fetch/acme/app` | Clone, fetch, or list branches |
| `GIT github.com/push/acme/app/heads/main` | Create or update a branch. Tags are `tags/v1` |
| `GIT github.com/delete/acme/app/heads/main` | Delete one |

This lets agents push to branches that start with `agent/`:

```yaml
- name: own-branches
  effect: allow
  when: { principal: { type: agent } }
  access:
    secrets: ["keychain/github"]
    operations: ["read"]
    delivery: ["proxy"]
    actions: ["GIT github.com/push/acme/app/heads/agent/*"]
```

A rule that asks for approval wins over one that allows. So narrow the rule
`github-git-writes` in the starter policy too, for example to
`GIT github.com/push/acme/app/heads/main`.

An agent pushes one branch or tag at a time. git does not say whether a push
discards commits, so protect important branches at the host as well. Git LFS is
not supported.

## Rules about the body

`when.body` tests fields of a JSON body, of a form body such as Stripe's, or
of the arguments of an MCP tool under `args`. A dot reaches into nested fields.
`metadata[order]=7` in a form is `metadata.order`, and plain numbers in a form
count as numbers.

```yaml
- name: large-refunds-need-a-person
  effect: require_approval
  when:
    body:
      amount: { gt: 10000 }
  access:
    secrets: ["keychain/stripe"]
    operations: ["read"]
    delivery: ["proxy"]
    actions: ["POST api.stripe.com/v1/refunds"]
    approvers: ["role:operator"]
    approval_binding: exact_request
```

| Operator | True when the field |
| --- | --- |
| `eq`, `ne` | is, or is not, this value |
| `lt`, `lte`, `gt`, `gte` | is a smaller or larger number |
| `in`, `not_in` | is, or is not, in this list |
| `matches` | matches this pattern, where `*` stands for anything |
| `exists` | is there (`true`) or missing (`false`) |
| `max_len` | has at most this many characters or items |

Sometimes Keyden cannot tell: the body is not readable, a form repeats a field,
or `amount` is the JSON text `"5000"`, which the API may or may not turn into a
number. Then the rule that restricts applies and the rule that allows does not.

## Mistakes are refused

The broker does not load a policy that it could not enforce as written. It
does not start with one, and a reload or a save that contains one leaves the
running policy as it is. `keyden policy lint` makes the same checks:

- a field that does not exist, such as `action` instead of `actions`
- two rules with the same name in one file
- a `policyVersion` other than `1`
- `require_approval` without `approvers`, or with fewer of them than
  `min_approvals`
- `approval_binding` on a rule that needs no approval, or `exact_request` on a
  rule that cannot call a service
- a malformed range, time, duration, action, quota, or body test
- `principals`, `imports`, or `globals`, which are not supported

The services file and the operator roles file refuse fields that do not exist,
too.

## Tools

```bash
keyden policy lint ./policies
keyden policy test ./policies \
  --principal-id agent:local --principal-type agent \
  --secret keychain/stripe --delivery proxy \
  --action "POST api.stripe.com/v1/refunds"
keyden policy reload
```

`lint` and `test` need no broker. `keyden check SERVICE METHOD PATH` asks the
running broker about one call without sending it.
