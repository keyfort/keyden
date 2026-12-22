#!/bin/sh
# keyden installer — downloads the latest release binary for this
# platform from GitHub. Usage:
#
#   curl -fsSL https://raw.githubusercontent.com/keyfort/keyden/main/install.sh | sh
#
# Env overrides:
#   KEYDEN_VERSION   release tag (default: latest)
#   KEYDEN_INSTALL_DIR  install prefix (default: /usr/local/bin, falls
#                       back to ~/.local/bin without sudo)
set -eu

REPO="keyfort/keyden"
VERSION="${KEYDEN_VERSION:-latest}"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)  ARCH="x86_64" ;;
  arm64|aarch64) ARCH="aarch64" ;;
  *) echo "unsupported arch: $ARCH" >&2; exit 1 ;;
esac
case "$OS" in
  linux|darwin) ;;
  *) echo "unsupported OS: $OS (keyden needs Linux or macOS)" >&2; exit 1 ;;
esac

if [ "$VERSION" = "latest" ]; then
  VERSION=$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" \
    | grep -o '"tag_name": *"[^"]*"' | head -1 | cut -d'"' -f4)
fi
[ -n "$VERSION" ] || { echo "could not resolve latest release" >&2; exit 1; }

# Release tags are v0.1.0. Tarball names drop the leading v.
TAG="$VERSION"
case "$TAG" in
  v*) ;;
  *) TAG="v$TAG" ;;
esac
VER="${TAG#v}"

TARBALL="keyden-${VER}-${OS}-${ARCH}.tar.gz"
BASE="https://github.com/$REPO/releases/download/$TAG"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo "installing keyden $TAG ($OS/$ARCH)"
curl -fsSL "$BASE/$TARBALL" -o "$TMP/$TARBALL"
tar -xzf "$TMP/$TARBALL" -C "$TMP"
PKG="$TMP/keyden-${VER}-${OS}-${ARCH}"

if [ -n "${KEYDEN_INSTALL_DIR:-}" ]; then
  DIR="$KEYDEN_INSTALL_DIR"
elif [ -w /usr/local/bin ]; then
  DIR=/usr/local/bin
else
  DIR="$HOME/.local/bin"
fi
mkdir -p "$DIR"
install -m 0755 "$PKG/keyden" "$PKG/keyden-server" "$DIR/"
echo "installed to $DIR — run: keyden --version"
