#!/usr/bin/env bash
# keyden integration test suite (issue #11).
#
# Runs against the docker-compose stack:
#   docker compose -f deploy/docker-compose.test.yml up -d --build
#   ./scripts/itest.sh
#
# Env overrides: KEYDEN_URL (default http://127.0.0.1:18400),
#                KEYDEN_ADMIN (default test-admin-token),
#                KEYDEN_OPERATOR, KEYDEN_AGENT (tokens in the compose file)
set -uo pipefail

URL="${KEYDEN_URL:-http://127.0.0.1:18400}"
ADMIN="${KEYDEN_ADMIN:-test-admin-token}"
AGENT="${KEYDEN_AGENT:-kd_agent_integration-test-agent-0000000000}"
OPERATOR="${KEYDEN_OPERATOR:-kd_op_integration-test-operator-0000000000}"
PASS=0; FAIL=0

ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $1"; }
check(){ # check <desc> <expected_substring> <actual>
  if [[ "$3" == *"$2"* ]]; then ok "$1"; else bad "$1 — wanted '$2' in: ${3:0:160}"; fi
}
code(){ # code <desc> <expected> <curl args...>
  local desc="$1" want="$2"; shift 2
  local out http
  out=$(curl -s -w '\n%{http_code}' "$@")
  http=${out##*$'\n'}
  if [[ "$http" == "$want" ]]; then ok "$desc (HTTP $http)"; else bad "$desc — wanted HTTP $want got $http: $(echo "${out%$'\n'*}" | head -c 160)"; fi
}

post(){ # post <path> <json-body> [extra curl args...] -> body on stdout
  local path="$1" body="$2"; shift 2
  # Admin calls bring their own credential; everything else is the agent.
  local auth=(-H "authorization: Bearer $AGENT")
  [[ "$path" == /admin/* ]] && auth=()
  curl -s -X POST "$URL$path" ${auth[@]+"${auth[@]}"} -H 'content-type: application/json' "$@" -d "$body"
}

echo "== keyden integration tests =="
echo "target: $URL"

echo "-- wait for broker --"
ready=0
for _ in $(seq 1 60); do
  if curl -sf "$URL/healthz" >/dev/null; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  echo "broker did not become healthy at $URL" >&2
  exit 1
fi

echo "-- availability --"
code "GET /healthz" 200 "$URL/healthz"
code "GET /readyz" 200 "$URL/readyz"
code "GET /metrics needs a credential on a network bind" 401 "$URL/metrics"
check "GET /metrics exposes counters" "keyden_http_requests_total" "$(curl -s "$URL/metrics" -H "authorization: Bearer $OPERATOR")"

echo "-- identity --"
code "no credential is rejected" 401 "$URL/v1/whoami"
code "a wrong credential is rejected" 401 "$URL/v1/whoami" -H "authorization: Bearer ${AGENT}x"
check "agent token is an agent" '"id":"agent:local"' "$(curl -s "$URL/v1/whoami" -H "authorization: Bearer $AGENT")"
code "agent token has no admin rights" 401 "$URL/admin/v1/stats" -H "authorization: Bearer $AGENT"
code "operator token has admin rights" 200 "$URL/admin/v1/stats" -H "authorization: Bearer $OPERATOR"

echo "-- static backend --"
check "inject static/api-key" "static-dev-value" \
  "$(post /v1/inject '{"secret_ref":"static/api-key","delivery":{"mode":"env"}}' -H 'Idempotency-Key: itest-static-1')"
check "list static/" '"object"' \
  "$(post /v1/list '{"prefix":"static/api-key"}' -H 'Idempotency-Key: itest-list-1')"
check "rate-limit headers present" "ratelimit-limit" \
  "$(curl -s -D - -o /dev/null -X POST $URL/v1/list -H "authorization: Bearer $AGENT" -H 'content-type: application/json' -H 'Idempotency-Key: itest-list-2' -d '{"prefix":"static/api-key"}' | tr '[:upper:]' '[:lower:]')"

echo "-- vault backend (real connector, AppRole) --"
VAULT_OUT=$(post /v1/inject '{"secret_ref":"vault/secret/data/app/db","delivery":{"mode":"env"}}' -H 'Idempotency-Key: itest-vault-1')
check "inject vault KV v2 secret" "pg-s3cr3t" "$VAULT_OUT"

echo "-- policy isolation (via /admin/v1/explain) --"
check "human denied static (cross-tenant)" '"kind":"DENY"' \
  "$(post /admin/v1/explain '{"principal_id":"alice","principal_type":"human","secret_ref":"static/api-key","operation":"read"}' -H "x-admin-token: $ADMIN")"
check "agent read allowed" '"kind":"ALLOW"' \
  "$(post /admin/v1/explain '{"principal_id":"agent-1","principal_type":"agent","secret_ref":"static/api-key","operation":"read"}' -H "x-admin-token: $ADMIN")"
check "agent write denied" '"kind":"DENY"' \
  "$(post /admin/v1/explain '{"principal_id":"agent-1","principal_type":"agent","secret_ref":"static/api-key","operation":"write"}' -H "x-admin-token: $ADMIN")"
check "aws-sm ref denied (no rule)" '"kind":"DENY"' \
  "$(post /admin/v1/explain '{"principal_id":"dev","secret_ref":"aws-sm/prod/db","operation":"read"}' -H "x-admin-token: $ADMIN")"

echo "-- proxy + SSRF guards --"
PROXY_BODY='{"secret_ref":"static/api-key","upstream":{"scheme":"http","host":"fake-upstream","port":9000,"path":"/echo","credential":{"type":"header","name":"Authorization","template":"Bearer {secret}"}}}'
PROXY_OUT=$(post /v1/proxy "$PROXY_BODY" -H 'Idempotency-Key: itest-proxy-1')
check "proxy injects credential upstream" "[REDACTED]" "$PROXY_OUT"
if [[ "$PROXY_OUT" == *"static-dev-value"* ]]; then
  bad "proxy response leaked the secret"
else
  ok "proxy response does not echo the secret"
fi
SSRF_BODY='{"secret_ref":"static/api-key","upstream":{"scheme":"http","host":"169.254.169.254","path":"/latest","credential":{"type":"header","name":"Authorization","template":"Bearer {secret}"}}}'
check "SSRF: metadata endpoint denied" "PERMISSION_DENIED" \
  "$(post /v1/proxy "$SSRF_BODY" -H 'Idempotency-Key: itest-ssrf-1')"
VAULT_SSRF='{"secret_ref":"static/api-key","upstream":{"scheme":"http","host":"vault","port":8200,"path":"/v1/sys/health","credential":{"type":"header","name":"Authorization","template":"Bearer {secret}"}}}'
check "SSRF: vault admin port denied" "PERMISSION_DENIED" \
  "$(post /v1/proxy "$VAULT_SSRF" -H 'Idempotency-Key: itest-ssrf-2')"
DEAD_BODY='{"secret_ref":"static/api-key","upstream":{"scheme":"http","host":"fake-upstream","port":1,"path":"/x","credential":{"type":"header","name":"Authorization","template":"Bearer {secret}"}}}'
check "dead upstream -> error not crash" "BACKEND_ERROR" \
  "$(post /v1/proxy "$DEAD_BODY" -H 'Idempotency-Key: itest-dead-1')"
code "broker still healthy after upstream failure" 200 "$URL/healthz"

echo "-- connectors --"
CONN=$(curl -s "$URL/admin/v1/connectors" -H "x-admin-token: $ADMIN")
check "connector health lists vault" '"backend":"vault"' "$CONN"
if printf '%s' "$CONN" | grep -q 'vault list'; then
  bad "vault connector health probe — $CONN"
else
  ok "vault connector health probe"
fi

echo "-- audit --"
check "audit verify" '"valid":true' "$(curl -s "$URL/admin/v1/audit/verify" -H "x-admin-token: $ADMIN")"

echo ""
echo "== result: $PASS passed, $FAIL failed =="
[ "$FAIL" -eq 0 ]
