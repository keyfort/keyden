#!/usr/bin/env bash
# Keyden in one minute, against a mock payments API. No accounts or keys.
#
#   ./scripts/demo.sh          you approve the refund yourself
#   ./scripts/demo.sh --auto   approves for you (used in CI)
#
# Uses the same commands as a real setup, in a temporary directory that is
# removed at the end. Your own ~/.keyden is not touched.
set -euo pipefail

cd "$(dirname "$0")/.."
AUTO=${1:-}
command -v python3 >/dev/null || { echo "the mock API needs python3" >&2; exit 1; }
if [ -z "${KEYDEN_BIN:-}" ]; then
  echo "Building Keyden..."
  cargo build --quiet -p keyden-cli -p keyden-server
  KEYDEN_BIN="$PWD/target/debug"
fi
export PATH="$KEYDEN_BIN:$PATH"

WORK=$(mktemp -d)
export KEYDEN_HOME="$WORK/home"
unset KEYDEN_URL KEYDEN_TOKEN KEYDEN_ADMIN_TOKEN KEYDEN_POLICY_DIR KEYDEN_PROXY_URL
cleanup() {
  keyden stop >/dev/null 2>&1 || true
  if [ -n "${MOCK:-}" ]; then
    kill "$MOCK" 2>/dev/null || true
    wait "$MOCK" 2>/dev/null || true
  fi
  rm -rf "${WORK:?}"
}
trap cleanup EXIT

# `keyden run` hides ~/.keyden from the command. That needs bubblewrap on
# Linux, and this demo has nothing real to hide.
ISOLATION=""
if [ "$(uname -s)" = Linux ] && ! bwrap --dev-bind / / /usr/bin/true 2>/dev/null; then
  ISOLATION="--no-isolation"
fi

step() { printf '\n\033[1m%s\033[0m\n' "$*"; }
show() { printf '\033[36m$ %s\033[0m\n' "$*"; }
check() { # check <description> <expected text> <actual text>
  case "$3" in
    *"$2"*) ;;
    *) printf 'demo failed: %s\nexpected to find: %s\ngot: %s\n' "$1" "$2" "$3" >&2; exit 1 ;;
  esac
}

# A payments API that only accepts its real key.
KEY="demo_$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
DEMO_KEY="$KEY" python3 - "$WORK/port" <<'PY' &
import http.server, json, os, sys
KEY = "Bearer " + os.environ["DEMO_KEY"]
class Api(http.server.BaseHTTPRequestHandler):
    def handle_any(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        ok = self.headers.get("authorization") == KEY
        if not ok: status, out = 401, {"error": "bad key"}
        elif self.command == "POST": status, out = 200, {"refunded": json.loads(body)["amount"]}
        else: status, out = 200, {"customers": ["Ada", "Grace"]}
        data = json.dumps(out).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    do_GET = do_POST = do_DELETE = handle_any
    def log_message(self, *args): pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
with open(sys.argv[1] + ".tmp", "w") as f: f.write(str(server.server_port))
os.rename(sys.argv[1] + ".tmp", sys.argv[1])
server.serve_forever()
PY
MOCK=$!
for _ in $(seq 600); do [ -f "$WORK/port" ] && break; sleep 0.1; done
API="http://127.0.0.1:$(cat "$WORK/port")"
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')

step "1. Start the broker and add an API"
show "keyden start"
KEYDEN_STATIC_PAYMENTS="$KEY" keyden start --port "$PORT" >/dev/null
show "keyden service add payments --upstream $API"
keyden service add payments --upstream "$API" --allow-private --secret-ref static/payments --yes

step "2. An agent reads data. It has no key, only an address"
show "keyden run -- curl \$PAYMENTS_BASE_URL/customers"
OUT=$(keyden run $ISOLATION -- sh -c 'env; curl -s "$PAYMENTS_BASE_URL/customers"' 2>/dev/null)
check "a read is allowed" "Ada" "$OUT"
case "$OUT" in *"$KEY"*) echo "demo failed: the agent could see the key" >&2; exit 1 ;; esac
echo "$OUT" | tail -1

step "3. It tries to delete a customer. Policy refuses"
show "keyden run -- curl -X DELETE \$PAYMENTS_BASE_URL/customers/1"
OUT=$(keyden run $ISOLATION -- sh -c 'curl -s -X DELETE "$PAYMENTS_BASE_URL/customers/1"' 2>/dev/null)
check "a delete is denied" "PERMISSION_DENIED" "$OUT"
echo "denied by rule 'payments-deletes'"

step "4. It asks for a refund. The call waits for you"
show "keyden run -- curl -X POST \$PAYMENTS_BASE_URL/refunds -d '{\"amount\": 4200}'"
keyden run $ISOLATION --label refund-bot -- sh -c \
  'curl -s -D "$0/headers" -X POST "$PAYMENTS_BASE_URL/refunds" -H "content-type: application/json" -d "{\"amount\": 4200, \"customer\": \"Ada\"}"' \
  "$WORK" >"$WORK/refund" 2>/dev/null &
AGENT=$!
for _ in $(seq 50); do
  keyden approvals | grep -q refunds && break
  sleep 0.1
done
show "keyden approve"
if [ "$AUTO" = "--auto" ]; then
  keyden approvals | sed '/^$/,$d'
  # The id is after "id" in the listing.
  keyden approve --yes "$(keyden approvals | awk '$1 == "id" { print $2; exit }')"
else
  keyden approve
fi
wait "$AGENT"
if ! grep -q refunded "$WORK/refund"; then
  [ "$AUTO" != "--auto" ] || check "an approved refund goes through" "refunded" "$(cat "$WORK/refund")"
  echo "The refund was not sent."
  exit 0
fi
echo "agent got: $(cat "$WORK/refund")"

step "5. Prove afterwards what was approved, and by whom"
show "keyden receipt verify @receipt.jws --audit-log audit.jsonl"
awk 'tolower($1) == "x-keyden-receipt:" { print $2 }' "$WORK/headers" | tr -d '\r' >"$WORK/receipt.jws"
OUT=$(keyden receipt verify "@$WORK/receipt.jws" --audit-log "$KEYDEN_HOME/state/audit.jsonl")
check "the receipt names the approver" "operator:local" "$OUT"
check "the audit log is intact" "INTACT" "$OUT"
echo "$OUT"

step "Done. To do this with a real API:"
echo "  keyden start"
echo "  keyden service add stripe"
echo "  keyden run -- claude"
