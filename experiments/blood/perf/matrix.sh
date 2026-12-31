#!/usr/bin/env bash
# The controlled matrix behind RUNTIME_AUDIT.md "Performance". One variable per row.
# Usage: matrix.sh <rust-edge> <blood-edge>   (env: OHA, UPSTREAM_BIN, DURATION)
set -uo pipefail
RUST=$1; BLOOD=$2; HERE=$(cd "$(dirname "$0")" && pwd)
FIX="EDGE_IDLE_PER_HOST=1024 EDGE_IDLE_TOTAL=4096"
echo -e "label\tconns\tpath\trps\tp50_ms\tp99_ms\tok_pct\tcpu_pct\tvol_cs\tinvol_cs\tupstream_time_wait\tupstream_est_peak"
p() { "$HERE/probe.sh" "$@"; }
p "rust proxy"                       "$RUST"  1000 /
p "blood proxy (defaults)"           "$BLOOD" 1000 /
p "blood proxy, idle pool 1024/4096" "$BLOOD" 1000 / $FIX
p "rust fixed 200, no upstream"      "$RUST"  1000 /r
p "blood fixed 200, no upstream"     "$BLOOD" 1000 /r
p "blood static small file"          "$BLOOD" 1000 /static/index.html
p "blood proxy, 64 conns (defaults)" "$BLOOD" 64 /
p "blood proxy, 64 conns, idle fix"  "$BLOOD" 64 / $FIX
p "rust proxy, 64 conns"             "$RUST"  64 /
p "blood proxy, idle fix, 1 reactor" "$BLOOD" 1000 / $FIX EDGE_REACTORS=1
p "blood proxy, idle fix, 4 reactors" "$BLOOD" 1000 / $FIX EDGE_REACTORS=4
