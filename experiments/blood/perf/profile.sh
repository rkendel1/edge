#!/usr/bin/env bash
# CPU profile of Blood edge under a 1,000-connection proxy load (RUNTIME_AUDIT.md "Where the time goes").
# Usage: profile.sh <blood-edge built with `blood build --symbols`> <out.txt> [ENV=VALUE ...]
# Env: PERF (perf binary), OHA, UPSTREAM_BIN, CONNS (default 1000), URLPATH (default /)
set -uo pipefail
BIN=$1; OUT=$2; shift 2
PERF=${PERF:-perf}; OHA=${OHA:-oha}; CONNS=${CONNS:-1000}; URLPATH=${URLPATH:-/}
WORK=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$WORK"' EXIT
ulimit -n "$(ulimit -Hn)" 2>/dev/null || true
taskset -c 2 "$UPSTREAM_BIN" 19201 &
mkdir -p "$WORK/www"; printf 'hello world\n' > "$WORK/www/index.html"
cat > "$WORK/edge.toml" <<CFG
[server]
http_port = 19280
bind = "127.0.0.1"
[[route]]
name = "static"
path = "/static"
strip_path = true
root = "$WORK/www"
[[route]]
name = "fixed"
path = "/r"
respond = 200
[[route]]
name = "proxy"
upstreams = ["http://127.0.0.1:19201"]
CFG
env "$@" taskset -c 0,1 "$BIN" --config "$WORK/edge.toml" run > "$WORK/log" 2>&1 &
PID=$!
until curl -sf -o /dev/null http://127.0.0.1:19280/static/index.html; do sleep 0.01; done
taskset -c 3 "$OHA" --no-tui --output-format json -z 9s -c "$CONNS" "http://127.0.0.1:19280$URLPATH" > "$WORK/oha.json" &
sleep 1.5
"$PERF" record -F 499 -g -p $PID -o "$WORK/perf.data" -- sleep 6 > /dev/null 2>&1
wait %3 2>/dev/null; sleep 3
{
  echo "# $(jq -r '"\(.summary.requestsPerSec|floor) req/s, p99 \(.latencyPercentiles.p99*1000|floor) ms"' "$WORK/oha.json"); env: $*"
  "$PERF" report -i "$WORK/perf.data" --no-children --sort symbol --stdio 2>/dev/null | grep -E "^ +[0-9]+\.[0-9]+%" | head -40
  echo "## by dso"
  "$PERF" report -i "$WORK/perf.data" --no-children --sort dso --stdio 2>/dev/null | grep -E "^ +[0-9]+\.[0-9]+%" | head -8
} > "$OUT"
