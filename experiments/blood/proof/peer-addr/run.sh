#!/usr/bin/env bash
# Reproduces the peer-address proof from scratch: a clean Blood v0.0.28 checkout, the patch, its
# tests, the proof proxy, and the end-to-end check against Rust edge.
#
# Usage: run.sh <rust edge binary> [WORKDIR]
# Needs: blood 0.0.28 on PATH, git, go, curl. WORKDIR defaults to a fresh temporary directory.
set -euo pipefail
RUST=$1
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${2:-$(mktemp -d)}
SRC="$WORK/blood"
[ "$(blood --version | cut -d' ' -f2)" = "0.0.28" ] || { echo "blood 0.0.28 required" >&2; exit 2; }

if [ ! -d "$SRC" ]; then
  git clone -q --depth 1 --branch v0.0.28 https://github.com/anomalyco/blood "$SRC"
fi
cd "$SRC"
if ! git log -1 --format=%s | grep -q "expose the client's address"; then
  git -c user.name=experiment -c user.email=experiment@localhost am -q "$HERE/blood-peer-addr.patch"
fi
rm -rf apps/xff-proxy && cp -r "$HERE/xff-proxy" apps/xff-proxy

echo "== new tests (real loopback sockets)"
blood test std/sys/net_tests.blood -k "peer_addr reports"
blood test pkg/http/server_tests.blood -k "client's address"
blood test apps/xff-proxy
echo "== existing suites (h3 tests are refused without system ngtcp2; that is unrelated)"
blood test std/sys/net_tests.blood
# Exits nonzero for refused tests too, so judge by the summary: any failure stops the run.
summary=$(blood test pkg/http --all-reaching 2>&1 | tail -1 || true)
echo "$summary"
case "$summary" in *" failed=0 "*) ;; *) echo "pkg/http suite failed" >&2; exit 1 ;; esac

blood build xff_proxy.main -o "$WORK/xff-proxy"
echo "== end to end"
"$HERE/e2e.sh" "$WORK/xff-proxy" "$RUST"
