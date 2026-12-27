---
title: "Operations Runbook"
sidebarTitle: "Operations Runbook"
description: "Production triage, Prometheus metrics, readiness checks, and incident recovery procedures for Keyden."
icon: "activity"
---

Operational guide for the keyden credential broker. Metrics are exposed
at `GET /metrics` (Prometheus text, needs a credential on a network bind); audit events at `GET /admin/v1/audit`;
logs via `RUST_LOG` (`KEYDEN_LOG_FORMAT=json` for structured output).

## KeydenDown

**Symptom**: `up{job="keyden"} == 0` for 2m.

1. Check the process/pod: `kubectl get pods -l app=keyden` or
   `systemctl status keyden`.
2. Readiness: `curl -k https://<broker>/readyz` — fails if policy
   loading or state init broke.
3. Common causes: bad policy YAML (fail-closed at boot), audit log
   unwritable, TLS cert expired, port conflict.
4. Logs: `journalctl -u keyden` / `kubectl logs`. Look for
   `cannot load policies`, `cannot open audit log`, TLS errors.

## KeydenHighErrorRate

**Symptom**: >5% of requests return 5xx for 10m.

1. Check connector health: `GET /admin/v1/connectors` — a dead Vault
   or AWS backend surfaces here first.
2. `GET /metrics` → `keyden_http_requests_total{status="5xx"}` by path:
   concentrated on `/v1/inject` = backend outage; on `/admin/*` = state
   store corruption.
3. Audit trail: `keyden audit query --event access.denied` (or
   `secret.rotate`/`webhook.delivery_failed`).

## KeydenDenySpike

**Symptom**: denies ≫ allows over 15m.

Likely causes, in order:

1. **Policy regression** — someone edited a policy; run
   `POST /admin/v1/explain` for the affected principal+secret to see
   the matched rules, then `GET /admin/v1/policies` + `/reload` to
   revert.
2. **Credential probing** — check `keyden audit query --principal <id>`
   for the source; disable the principal via
   `POST /admin/v1/principals/{id}/disable` if hostile.
3. **Rotation churn** — a backend returning stale creds can make
   agents retry with wrong refs.

## KeydenApprovalBacklog

**Symptom**: `keyden_approvals_pending > 50` for 30m.

- Approver queue: `GET /admin/v1/approvals?status=pending`.
- Approvals auto-expire after 24h — a persistent backlog means
  approvers aren't acting, not that requests are stuck.
- Check webhook delivery for `approval.requested` — if approvers rely
  on webhooks, check `webhook.delivery_failed` audit events and
  `GET /admin/v1/webhooks`.

## KeydenTokenIssueSpike

**Symptom**: >1 token/sec sustained.

- Tokens are 15-min JWTs; high issuance = many bootstrap exchanges.
- Check `token.issue` audit events for `auth_method` — `oidc` spikes
  may mean a leaked projected SA token being replayed, or a misconfigured
  `audiences` list accepting tokens it shouldn't.
- Revoke: `POST /admin/v1/revoke` with `target_type=principal` for the
  offending issuer-derived principal.

## KeydenProxyLatencyHigh

**Symptom**: p99 proxy latency >10s.

- Proxy has a 30s hard timeout and 1MB body cap — sustained slowness is
  the *upstream*, not keyden.
- `keyden_proxy_duration_seconds` histogram isolates broker vs upstream:
  if inject is fast but proxy is slow, upstream is the bottleneck.
- Check `access.upstreams` egress allowlist isn't forcing retries.

## KeydenRateLimited

**Symptom**: sustained HTTP 429s.

- Limits: 600 req/min per principal, 1000 injects/hour.
- `rate_limit.exceeded` audit events name the principal.
- Legitimate burst? Raise limits in code (constants in main.rs) — there
  is no runtime config yet. Abuse? Disable the principal.

## Audit export failing

**Symptom**: `audit-dlq-*.jsonl` files growing next to the audit log.

- Each file is named for its sink; entries are `{sink, ts, events}`.
- Fix the sink (SIEM endpoint down, bad webhook URL/secret), restart —
  **DLQ entries replay automatically on boot**.
- `audit-dlq-overflow.jsonl` has no owning sink: events that couldn't
  enter a full queue. Replay manually by POSTing `events` back through
  the sink or merging into the audit investigation.
- Never delete DLQ files before confirming delivery — they are the only
  copy of those events outside the hash-chained JSONL.

## Secret rotation failing

**Symptom**: `secret.rotate` audit events with `decision=error`.

- `KEYDEN_ROTATION_JOBS` schedules `{secret_ref, interval_secs}`.
- Errors are connector errors — check `GET /admin/v1/connectors` and
  backend IAM/AppRole credentials (see ADR-0009).
- Per-secret locks mean a stuck rotation blocks the next scheduled run
  for that secret only; other secrets keep rotating.
