#!/usr/bin/env bash
# Install a built release with install.sh, as a user would, and run the demo
# with it.
#
#   ./scripts/test-release.sh DIST VERSION
#
# DIST holds the archives and SHA256SUMS.
set -euo pipefail
DIST=$(cd "$1" && pwd)
VERSION=$2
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

mkdir "$WORK/www"
ln -s "$DIST" "$WORK/www/v$VERSION"
python3 -u -m http.server 0 --bind 127.0.0.1 --directory "$WORK/www" >"$WORK/web.log" 2>&1 &
WEB=$!
# Python looks up its own host name first, which can take long on a CI machine.
for _ in $(seq 600); do grep -q port "$WORK/web.log" && break; sleep 0.1; done
PORT=$(sed -n 's/.*port \([0-9]*\).*/\1/p' "$WORK/web.log" | head -1)
[ -n "$PORT" ] || { echo "the local web server did not start" >&2; exit 1; }

KEYDEN_BASE_URL="http://127.0.0.1:$PORT" KEYDEN_VERSION="$VERSION" \
  KEYDEN_INSTALL_DIR="$WORK/bin" sh ./install.sh
for bin in keyden keyden-server; do
  "$WORK/bin/$bin" --version | grep -qF "$VERSION" || {
    echo "$bin does not say that it is $VERSION" >&2
    exit 1
  }
done
KEYDEN_BIN="$WORK/bin" ./scripts/demo.sh --auto
