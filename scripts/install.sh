#!/bin/sh
# edge installer: download the release binary for this machine, verify its
# SHA-256 against the release's SHA256SUMS, and run `edge install`.
#
#   curl -fsSL https://github.com/rkendel1/edge/releases/latest/download/install.sh | sudo sh
#
# Env: EDGE_VERSION (e.g. 0.1.0; default latest), EDGE_EMAIL (ACME contact),
#      EDGE_RELEASE_URL (default https://github.com/rkendel1/edge/releases)
set -eu
BASE=${EDGE_RELEASE_URL:-https://github.com/rkendel1/edge/releases}
if [ -n "${EDGE_VERSION:-}" ]; then DIR="$BASE/download/v${EDGE_VERSION#v}"; else DIR="$BASE/latest/download"; fi
case "$(uname -s)" in Linux) os=linux ;; *) echo "edge installer supports Linux only (got $(uname -s))" >&2; exit 1 ;; esac
case "$(uname -m)" in x86_64|amd64) arch=x86_64 ;; aarch64|arm64) arch=aarch64 ;; *) echo "unsupported CPU $(uname -m)" >&2; exit 1 ;; esac
[ "$(id -u)" = 0 ] || { echo "run as root (e.g. pipe to sudo sh)" >&2; exit 1; }
asset="edge-$arch-$os"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fetch() { if command -v curl >/dev/null; then curl -fsSL "$1" -o "$2"; else wget -qO "$2" "$1"; fi; }
echo "Downloading $DIR/$asset"
fetch "$DIR/$asset" "$tmp/edge"
fetch "$DIR/SHA256SUMS" "$tmp/SHA256SUMS"
want=$(awk -v a="$asset" '$2==a || $2=="*"a {print $1}' "$tmp/SHA256SUMS")
got=$(sha256sum "$tmp/edge" | awk '{print $1}')
[ -n "$want" ] && [ "$want" = "$got" ] || { echo "checksum mismatch for $asset (want '$want', got '$got'); aborting" >&2; exit 1; }
echo "Checksum OK ($got)"
chmod 0755 "$tmp/edge"
"$tmp/edge" version
if [ -n "${EDGE_EMAIL:-}" ]; then "$tmp/edge" install --email "$EDGE_EMAIL"; else "$tmp/edge" install; fi
