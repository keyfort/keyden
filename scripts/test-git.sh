#!/usr/bin/env bash
# Runs the real `git` through Keyden against a local git server that only
# accepts its own token. Uses a temporary home. Your ~/.keyden is not touched.
set -euo pipefail

cd "$(dirname "$0")/.."
command -v python3 >/dev/null || { echo "this needs python3" >&2; exit 1; }
if [ -z "${KEYDEN_BIN:-}" ]; then
  cargo build --quiet -p keyden-cli -p keyden-server
  KEYDEN_BIN="$PWD/target/debug"
fi
export PATH="$KEYDEN_BIN:$PATH"

WORK=$(mktemp -d)
export KEYDEN_HOME="$WORK/home"
unset KEYDEN_URL KEYDEN_TOKEN KEYDEN_ADMIN_TOKEN KEYDEN_POLICY_DIR KEYDEN_PROXY_URL
# A person's own settings: a name, and a rule that would send pushes over SSH.
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$WORK/gitconfig"
git config --file "$GIT_CONFIG_GLOBAL" user.name Tester
git config --file "$GIT_CONFIG_GLOBAL" user.email tester@example.com
git config --file "$GIT_CONFIG_GLOBAL" init.defaultBranch main
git config --file "$GIT_CONFIG_GLOBAL" url.git@127.0.0.1:.pushInsteadOf https://127.0.0.1/
cleanup() {
  keyden stop >/dev/null 2>&1 || true
  if [ -n "${SERVER:-}" ]; then
    kill "$SERVER" 2>/dev/null || true
    wait "$SERVER" 2>/dev/null || true
  fi
  rm -rf "${WORK:?}"
}
trap cleanup EXIT

ISOLATION=""
if [ "$(uname -s)" = Linux ] && ! bwrap --dev-bind / / /usr/bin/true 2>/dev/null; then
  ISOLATION="--no-isolation"
fi
agent() { keyden run --agent tester $ISOLATION --workdir "$WORK" -- "$@"; }
fail() { printf 'failed: %s\n%s\n' "$1" "${2:-}" >&2; exit 1; }
ok() { printf 'ok  %s\n' "$1"; }
has() { case "$3" in *"$2"*) ok "$1" ;; *) fail "$1: no '$2' in" "$3" ;; esac; }
on_server() { git --git-dir "$WORK/repos/acme/app.git" "$@"; }

# A repository with one commit.
mkdir -p "$WORK/repos/acme"
git init --quiet --bare "$WORK/repos/acme/app.git"
on_server config http.receivepack true
git init --quiet "$WORK/seed"
git -C "$WORK/seed" commit --quiet --allow-empty -m first
git -C "$WORK/seed" push --quiet "$WORK/repos/acme/app.git" main

# git's own server program behind a login.
TOKEN="git_$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
GIT_TOKEN="$TOKEN" python3 - "$WORK/repos" "$WORK/port" <<'PY' &
import base64, http.server, os, subprocess, sys
LOGIN = "Basic " + base64.b64encode(b"x-access-token:" + os.environ.pop("GIT_TOKEN").encode()).decode()
class Git(http.server.BaseHTTPRequestHandler):
    def handle_any(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        if self.headers.get("authorization") != LOGIN:
            self.send_response(401)
            self.send_header("www-authenticate", "Basic")
            self.send_header("content-length", "0")
            self.end_headers()
            return
        path, _, query = self.path.partition("?")
        env = dict(os.environ, GIT_PROJECT_ROOT=sys.argv[1], GIT_HTTP_EXPORT_ALL="1", REMOTE_USER="keyden",
                   REQUEST_METHOD=self.command, PATH_INFO=path, QUERY_STRING=query,
                   CONTENT_TYPE=self.headers.get("content-type") or "", CONTENT_LENGTH=str(len(body)),
                   HTTP_CONTENT_ENCODING=self.headers.get("content-encoding") or "",
                   GIT_PROTOCOL=self.headers.get("git-protocol") or "")
        out = subprocess.run(["git", "http-backend"], input=body, env=env, stdout=subprocess.PIPE).stdout
        head, _, data = out.partition(b"\r\n\r\n")
        fields = [line.split(": ", 1) for line in head.decode().split("\r\n") if line]
        status = next((int(v.split()[0]) for k, v in fields if k == "Status"), 200)
        self.send_response(status)
        for k, v in fields:
            if k != "Status": self.send_header(k, v)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    do_GET = do_POST = handle_any
    def log_message(self, *args): pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Git)
with open(sys.argv[2] + ".tmp", "w") as f: f.write(str(server.server_port))
os.rename(sys.argv[2] + ".tmp", sys.argv[2])
server.serve_forever()
PY
SERVER=$!
for _ in $(seq 100); do [ -f "$WORK/port" ] && break; sleep 0.1; done

PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
keyden init >/dev/null
cat >"$KEYDEN_HOME/services.yaml" <<YAML
services:
  - name: git
    protocol: git
    upstream: http://127.0.0.1:$(cat "$WORK/port")
    secret_ref: static/git
    allow_private_ip: true
    approval_wait_secs: 20
    credential: { type: header, name: Authorization, template: "Bearer {secret}" }
YAML
rule() { # rule <name> <effect> <action> [more access fields]
  cat <<YAML
  - name: $1
    effect: $2
    when: { principal: { type: agent } }
    access:
      secrets: ["static/git"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["GIT 127.0.0.1/$3"]
YAML
  [ -z "${4:-}" ] || printf '      %s\n' "$4" 'approval_binding: exact_request'
}
{
  printf 'policyVersion: 1\nname: git\nrules:\n'
  rule fetch allow 'fetch/acme/*'
  rule own-branches allow 'push/acme/app/heads/agent/*'
  rule main-needs-a-person require_approval push/acme/app/heads/main 'approvers: ["role:operator"]'
  rule no-deletes deny 'delete/*'
} >"$KEYDEN_HOME/policies/git.yaml"
KEYDEN_STATIC_GIT="$TOKEN" keyden start --port "$PORT" >/dev/null

agent git clone --quiet https://127.0.0.1/acme/app.git app 2>"$WORK/err" || fail "clone" "$(cat "$WORK/err")"
ok "clones without a key"
agent git clone --quiet git@127.0.0.1:acme/app.git app-ssh 2>"$WORK/err" || fail "clone by SSH address" "$(cat "$WORK/err")"
ok "an SSH address goes through Keyden too"

REPO="$WORK/app"
has "the person's own settings still apply" "Tester" "$(agent git -C "$REPO" config user.name 2>/dev/null)"
git -C "$REPO" checkout --quiet -b agent/fix
git -C "$REPO" commit --quiet --allow-empty -m "a fix"
agent git -C "$REPO" push --quiet origin agent/fix 2>"$WORK/err" || fail "push" "$(cat "$WORK/err")"
[ "$(on_server rev-parse agent/fix)" = "$(git -C "$REPO" rev-parse agent/fix)" ] || fail "the push did not arrive"
ok "pushes to a branch that policy allows"

# Bigger than git's post buffer, so git tests the connection first.
head -c 3000000 /dev/urandom >"$REPO/data.bin"
git -C "$REPO" add data.bin && git -C "$REPO" commit --quiet -m data
agent git -C "$REPO" push --quiet origin agent/fix 2>"$WORK/err" || fail "large push" "$(cat "$WORK/err")"
[ "$(on_server rev-parse agent/fix)" = "$(git -C "$REPO" rev-parse agent/fix)" ] || fail "the large push did not arrive"
ok "pushes more than fits into one buffer"

OUT=$(agent git -C "$REPO" push origin agent/fix:other 2>&1 || true)
has "refuses other branches, and git says why" "remote: Keyden:" "$OUT"
OUT=$(agent git -C "$REPO" push origin :agent/fix 2>&1 || true)
has "refuses to delete a branch" "no-deletes" "$OUT"
OUT=$(agent git -C "$REPO" push origin agent/fix:agent/a agent/fix:agent/b 2>&1 || true)
has "takes one ref at a time" "one branch or tag at a time" "$OUT"
OUT=$(agent git -C "$REPO" ls-remote https://127.0.0.1/other/secret.git 2>&1 || true)
has "refuses a repository outside the policy" "Keyden:" "$OUT"
on_server rev-parse --quiet --verify other >/dev/null && fail "a refused push arrived"

agent git -C "$REPO" push origin agent/fix:main >"$WORK/push" 2>&1 &
PUSH=$!
for _ in $(seq 100); do keyden approvals | grep -q "Push to branch main" && break; sleep 0.1; done
has "an approver reads what the push does" "Push to branch main in acme/app" "$(keyden approvals)"
keyden approve --yes "$(keyden approvals | awk '$1 == "id" { print $2; exit }')" >/dev/null
wait "$PUSH" || fail "approved push" "$(cat "$WORK/push")"
[ "$(on_server rev-parse main)" = "$(git -C "$REPO" rev-parse agent/fix)" ] || fail "the approved push did not arrive"
ok "an approved push goes through"

grep -q "$TOKEN" -r "$KEYDEN_HOME" && fail "the token is on disk"
keyden audit verify >/dev/null
has "the audit log names the branch" "GIT git/push/acme/app/heads/main  200" "$(keyden audit query --event secret.proxy)"
