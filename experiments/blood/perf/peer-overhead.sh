#!/usr/bin/env bash
# Cost of the peer-address patch (proof/peer-addr): the same program built from clean Blood v0.0.28
# and from the patched tree, alternated A/B/A/B. Worst case: one new connection per request.
# Usage: peer-overhead.sh <stock binary> <patched binary> [rounds]   (env: OHA, UPSTREAM_BIN, DURATION)
set -uo pipefail
STOCK=$1; PATCHED=$2; ROUNDS=${3:-3}; HERE=$(cd "$(dirname "$0")" && pwd)
echo -e "label\tconns\tpath\trps\tp50_ms\tp99_ms\tok_pct\tcpu_pct\tvol_cs\tinvol_cs\tupstream_time_wait\tupstream_est_peak"
for r in $(seq 1 "$ROUNDS"); do
  OHA_EXTRA=--disable-keepalive "$HERE/probe.sh" "stock, new connection per request"   "$STOCK"   64 /r
  OHA_EXTRA=--disable-keepalive "$HERE/probe.sh" "patched, new connection per request" "$PATCHED" 64 /r
  "$HERE/probe.sh" "stock, keep-alive"   "$STOCK"   64 /r
  "$HERE/probe.sh" "patched, keep-alive" "$PATCHED" 64 /r
done
