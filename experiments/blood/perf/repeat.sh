#!/usr/bin/env bash
# Repeats of the rows RUNTIME_AUDIT.md's conclusions rest on.
# Usage: repeat.sh <rust-edge> <blood-edge> [rounds]   (env: OHA, UPSTREAM_BIN, DURATION)
set -uo pipefail
RUST=$1; BLOOD=$2; ROUNDS=${3:-2}; HERE=$(cd "$(dirname "$0")" && pwd)
FIX="EDGE_IDLE_PER_HOST=1024 EDGE_IDLE_TOTAL=4096"
echo -e "label\tconns\tpath\trps\tp50_ms\tp99_ms\tok_pct\tcpu_pct\tvol_cs\tinvol_cs\tupstream_time_wait\tupstream_est_peak"
for r in $(seq 1 "$ROUNDS"); do
  "$HERE/probe.sh" "rust proxy"                         "$RUST"  1000 /
  "$HERE/probe.sh" "blood proxy (defaults)"             "$BLOOD" 1000 /
  "$HERE/probe.sh" "blood proxy, idle fix, 2 reactors"  "$BLOOD" 1000 / $FIX
  "$HERE/probe.sh" "blood proxy, idle fix, 4 reactors"  "$BLOOD" 1000 / $FIX EDGE_REACTORS=4
done
