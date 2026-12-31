#!/usr/bin/env bash
# Controlled probes for the runtime audit (RUNTIME_AUDIT.md): one variable at a time, the same
# pinning as ../bench.sh (server CPUs 0-1, upstream CPU 2, oha CPU 3).
#
# Usage: probe.sh <label> <binary> <conns> <path> [ENV=VALUE ...]
#   path is /, /r (fixed 200, no upstream) or /static/index.html
# Prints one TSV line:
#   label conns path rps p50 p99 cpu% vol_cs invol_cs upstream_time_wait upstream_established_peak
# Env: DURATION (default 8s), OHA, UPSTREAM_BIN, OHA_EXTRA (extra oha flags, e.g. --disable-keepalive)
set -uo pipefail
LABEL=$1; BIN=$2; CONNS=$3; URLPATH=$4; shift 4
DURATION=${DURATION:-8s}; OHA=${OHA:-oha}
SERVER_CPUS=0,1; UPSTREAM_CPUS=2; LOADGEN_CPUS=3
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT
ulimit -n "$(ulimit -Hn)" 2>/dev/null || true
UP=19201; HTTP=19280
UPSTREAM_BIN=${UPSTREAM_BIN:-$WORK/upstream}
[ -x "$UPSTREAM_BIN" ] || (cd "$HERE/../../../bench" && go build -o "$UPSTREAM_BIN" upstream.go)
taskset -c $UPSTREAM_CPUS "$UPSTREAM_BIN" $UP &
mkdir -p "$WORK/www"; printf 'hello world\n' > "$WORK/www/index.html"
cat > "$WORK/edge.toml" <<EOF
[server]
http_port = $HTTP
https_port = 19443
bind = "127.0.0.1"
state_dir = "$WORK/state"

[[route]]
name = "static"
path = "/static"
strip_path = true
root = "$WORK/www"
tls = "off"

[[route]]
name = "fixed"
path = "/r"
respond = 200
tls = "off"

[[route]]
name = "proxy"
upstreams = ["http://127.0.0.1:$UP"]
tls = "off"
EOF
# Wait for TIME_WAIT sockets from earlier probes to the upstream port to drain, so counts are ours.
tcp_count() { # $1 = state hex (06 TIME_WAIT, 01 ESTABLISHED); sockets whose remote port is the upstream
  local hexport; hexport=$(printf '%04X' $UP)
  cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk -v st="$1" -v p=":$hexport" '$4==st && substr($3, length($3)-4)==p' | wc -l
}
for _ in $(seq 1 120); do [ "$(tcp_count 06)" -lt 10 ] && break; sleep 1; done

env "$@" taskset -c $SERVER_CPUS "$BIN" --config "$WORK/edge.toml" run > "$WORK/server.log" 2>&1 &
PID=$!
until curl -sf -o /dev/null "http://127.0.0.1:$HTTP/static/index.html"; do
  kill -0 $PID 2>/dev/null || { cat "$WORK/server.log" >&2; exit 1; }
  sleep 0.01
done
curl -sf -o /dev/null "http://127.0.0.1:$HTTP/" || true
ticks() { awk '{print $14+$15}' /proc/$PID/stat; }
cs() { awk -v k="$1" '$1==k {print $2}' /proc/$PID/status; }
t0=$(ticks); v0=$(cs voluntary_ctxt_switches:); n0=$(cs nonvoluntary_ctxt_switches:); w0=$(date +%s%N)
taskset -c $LOADGEN_CPUS "$OHA" --no-tui --output-format json -z "$DURATION" -c "$CONNS" ${OHA_EXTRA:-} "http://127.0.0.1:$HTTP$URLPATH" > "$WORK/oha.json" &
OPID=$!
peak_est=0
while kill -0 $OPID 2>/dev/null; do e=$(tcp_count 01); if [ "$e" -gt "$peak_est" ]; then peak_est=$e; fi; sleep 0.5; done
wait $OPID
t1=$(ticks); v1=$(cs voluntary_ctxt_switches:); n1=$(cs nonvoluntary_ctxt_switches:); w1=$(date +%s%N)
tw=$(tcp_count 06)
hz=$(getconf CLK_TCK)
cpu=$(awk -v t=$((t1 - t0)) -v hz="$hz" -v ns=$((w1 - w0)) 'BEGIN { printf "%.0f", 100 * (t / hz) / (ns / 1e9) }')
read -r rps p50 p99 ok < <(jq -r '[(.summary.requestsPerSec|floor), (.latencyPercentiles.p50*1000*1000|floor/1000), (.latencyPercentiles.p99*1000*1000|floor/1000), (.summary.successRate*100|floor)] | @tsv' "$WORK/oha.json")
# Established sockets counted on both ends of loopback, so halve them.
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$LABEL" "$CONNS" "$URLPATH" "$rps" "$p50" "$p99" "$ok" "$cpu" $((v1 - v0)) $((n1 - n0)) "$tw" $((peak_est / 2))
kill $PID; wait $PID 2>/dev/null || true
