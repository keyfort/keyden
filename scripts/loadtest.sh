#!/usr/bin/env bash
# keyden load test — drives N injects against a running broker and
# reports throughput + status distribution. Targets the sprint-9 bar
# of 1k injects/min (~17 req/s sustained).
#
# Usage:
#   KEYDEN_URL=http://127.0.0.1:8400 KEYDEN_TOKEN=... \
#   ./scripts/loadtest.sh [total_requests] [concurrency]
#
# Defaults: 1200 requests, 16 concurrent — a ~1 minute run at the
# 1k/min target. Requires KEYDEN_LOAD_REF (default static/api-key —
# set KEYDEN_STATIC_API_KEY on the broker for the static backend).
set -euo pipefail

URL="${KEYDEN_URL:-http://127.0.0.1:8400}"
TOKEN="${KEYDEN_TOKEN:-}"
REF="${KEYDEN_LOAD_REF:-static/api-key}"
TOTAL="${1:-1200}"
CONC="${2:-16}"

WORKER=$(mktemp /tmp/keyden-loadtest-XXXX.sh)
trap 'rm -f "$WORKER"' EXIT
cat > "$WORKER" <<EOF
#!/usr/bin/env bash
n=\$1
curl -s -o /dev/null -w '%{http_code}\n' \\
  -X POST "$URL/v1/inject" \\
  -H 'content-type: application/json' \\
  -H "Idempotency-Key: loadtest-\$n-\$(date +%s%N)" \\
  ${TOKEN:+-H "Authorization: Bearer $TOKEN"} \\
  -d '{"secret_ref":"$REF","delivery":{"mode":"env"}}'
EOF
chmod +x "$WORKER"

echo "load test: $TOTAL injects, concurrency $CONC, ref $REF, url $URL"
START=$(python3 -c 'import time; print(time.time())')

seq 1 "$TOTAL" | xargs -P "$CONC" -n1 "$WORKER" | sort | uniq -c | sort -rn

END=$(python3 -c 'import time; print(time.time())')
python3 - "$START" "$END" "$TOTAL" <<'PY'
import sys
start, end, total = float(sys.argv[1]), float(sys.argv[2]), int(sys.argv[3])
elapsed = end - start
print(f"elapsed: {elapsed:.1f}s  total: {total}  rate: {total/elapsed*60:.0f} injects/min")
PY
