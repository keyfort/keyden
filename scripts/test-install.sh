#!/usr/bin/env bash
# Test install.sh against a release served from this machine.
set -euo pipefail
cd "$(dirname "$0")/.."
WORK=$(mktemp -d)
cleanup() {
  if [ -n "${WEB:-}" ]; then
    kill "$WEB" 2>/dev/null || true
    wait "$WEB" 2>/dev/null || true
  fi
  rm -rf "${WORK:?}"
}
trap cleanup EXIT

VERSION=9.9.9
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m | sed 's/arm64/aarch64/; s/amd64/x86_64/')
NAME="keyden-$VERSION-$OS-$ARCH"
REL="$WORK/www/v$VERSION"
mkdir -p "$REL" "$WORK/$NAME"
for bin in keyden keyden-server; do
  printf '#!/bin/sh\necho "%s %s"\n' "$bin" "$VERSION" >"$WORK/$NAME/$bin"
  chmod +x "$WORK/$NAME/$bin"
done
tar -czf "$REL/$NAME.tar.gz" -C "$WORK" "$NAME"
(cd "$REL" && { sha256sum "$NAME.tar.gz" 2>/dev/null || shasum -a 256 "$NAME.tar.gz"; } >SHA256SUMS)

python3 -u -m http.server 0 --bind 127.0.0.1 --directory "$WORK/www" >"$WORK/web.log" 2>&1 &
WEB=$!
# Python looks up its own host name first, which can take long on a CI machine.
for _ in $(seq 600); do grep -q port "$WORK/web.log" && break; sleep 0.1; done
PORT=$(sed -n 's/.*port \([0-9]*\).*/\1/p' "$WORK/web.log" | head -1)
[ -n "$PORT" ] || { echo "the local web server did not start" >&2; exit 1; }
run() { # run <install dir>
  KEYDEN_BASE_URL="http://127.0.0.1:$PORT" KEYDEN_VERSION="$VERSION" \
    KEYDEN_INSTALL_DIR="$1" sh ./install.sh
}

OUT=$(run "$WORK/bin")
[ "$("$WORK/bin/keyden")" = "keyden $VERSION" ]
[ -x "$WORK/bin/keyden-server" ]
grep -q "not on your PATH" <<<"$OUT"
run "$WORK/bin" >/dev/null # over an existing install
echo "ok  installs and upgrades"

echo tampered >>"$REL/$NAME.tar.gz"
if run "$WORK/bin2" >"$WORK/out" 2>&1; then
  echo "a tampered download was installed" >&2
  exit 1
fi
grep -q "does not match its checksum" "$WORK/out"
[ ! -e "$WORK/bin2/keyden" ]
echo "ok  refuses a tampered download"
