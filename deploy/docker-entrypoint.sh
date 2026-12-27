#!/bin/sh
# Create the Keyden home on first run, then start the broker.
# Set KEYDEN_HOME to an empty value to configure everything yourself.
set -eu
if [ -n "${KEYDEN_HOME:-}" ] && [ ! -f "$KEYDEN_HOME/credentials.json" ]; then
  keyden init >/dev/null
fi
exec keyden-server "$@"
