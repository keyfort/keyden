#!/bin/sh
# Keyden installer.
#
#   curl -fsSL https://keyden.io/install.sh | sh
#
# Downloads the release for this machine from GitHub, checks it against the
# release's SHA256SUMS, and installs `keyden` and `keyden-server`.
#
#   KEYDEN_VERSION      release to install, such as 0.1.0 (default: latest)
#   KEYDEN_INSTALL_DIR  where to install (default: /usr/local/bin if writable,
#                       otherwise ~/.local/bin)
#   KEYDEN_BASE_URL     where to download from, for mirrors
set -eu

REPO="keyfort/keyden"

say() { printf '%s\n' "$*"; }
fail() {
  printf 'error: %s\n' "$1" >&2
  [ $# -lt 2 ] || printf ' help: %s\n' "$2" >&2
  exit 1
}
need() { command -v "$1" >/dev/null 2>&1 || fail "$1 is required but not installed"; }

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    fail "sha256sum or shasum is required to check the download"
  fi
}

# Everything runs from main, so a download cut short does nothing.
main() {
  need curl
  need tar

  case "$(uname -s)" in
    Darwin) os=darwin ;;
    Linux) os=linux ;;
    *) fail "Keyden runs on macOS and Linux" "on Windows, use WSL 2" ;;
  esac
  case "$(uname -m)" in
    x86_64 | amd64) arch=x86_64 ;;
    arm64 | aarch64) arch=aarch64 ;;
    *) fail "there is no build for $(uname -m)" "build from source: https://github.com/$REPO#build-from-source" ;;
  esac
  if [ "$os-$arch" = darwin-x86_64 ]; then
    # A terminal that runs under Rosetta calls Apple silicon x86_64.
    [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ] ||
      fail "there is no build for Intel Macs" "build from source: https://github.com/$REPO#build-from-source"
    arch=aarch64
  fi

  version="${KEYDEN_VERSION:-}"
  if [ -z "$version" ]; then
    # Follow the redirect: unlike the API, it has no rate limit.
    latest=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") ||
      fail "could not reach GitHub"
    case "$latest" in
      */tag/v*) version="${latest##*/tag/v}" ;;
      *) fail "there is no published release yet" "build from source: https://github.com/$REPO#build-from-source" ;;
    esac
  fi
  version="${version#v}"
  case "$version" in
    *[!0-9A-Za-z.-]* | "") fail "KEYDEN_VERSION should look like 0.1.0" ;;
  esac

  name="keyden-$version-$os-$arch"
  base="${KEYDEN_BASE_URL:-https://github.com/$REPO/releases/download}/v$version"
  tmp=$(mktemp -d)
  trap 'rm -rf "${tmp:?}"' EXIT
  trap 'exit 130' INT TERM

  say "Downloading Keyden $version for $os/$arch"
  curl -fsSL "$base/$name.tar.gz" -o "$tmp/$name.tar.gz" ||
    fail "could not download $name.tar.gz" "see https://github.com/$REPO/releases"
  curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS" ||
    fail "could not download SHA256SUMS, so the download cannot be checked"
  want=$(awk -v f="$name.tar.gz" '$2 == f { print $1 }' "$tmp/SHA256SUMS")
  [ -n "$want" ] || fail "SHA256SUMS does not list $name.tar.gz"
  [ "$(sha256 "$tmp/$name.tar.gz")" = "$want" ] ||
    fail "the download does not match its checksum; nothing was installed"
  tar -xzf "$tmp/$name.tar.gz" -C "$tmp"

  dir="${KEYDEN_INSTALL_DIR:-}"
  if [ -z "$dir" ]; then
    if [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
      dir=/usr/local/bin
    else
      dir="$HOME/.local/bin"
    fi
  fi
  mkdir -p "$dir" 2>/dev/null && [ -w "$dir" ] ||
    fail "cannot write to $dir" "choose another folder with KEYDEN_INSTALL_DIR"
  for bin in keyden-server keyden; do
    # Rename into place, so replacing a running program is safe.
    cp "$tmp/$name/$bin" "$dir/.$bin.new"
    chmod 755 "$dir/.$bin.new"
    mv -f "$dir/.$bin.new" "$dir/$bin"
  done
  "$dir/keyden" --version >/dev/null 2>&1 || fail "keyden was installed to $dir but does not run here"

  say "✓ Installed keyden $version to $dir"
  case ":$PATH:" in
    *":$dir:"*) ;;
    *)
      say ""
      say "$dir is not on your PATH. Add this line to your shell profile:"
      say "  export PATH=\"$dir:\$PATH\""
      ;;
  esac
  say ""
  say "Next"
  say "  keyden start               start the broker"
  say "  keyden service add stripe  add an API and paste its key"
  say "  keyden run -- claude       start an agent that never sees the key"
}

main "$@"
