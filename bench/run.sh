#!/usr/bin/env bash
# Reproducible edge-vs-Caddy benchmark.
#
# Usage: bench/run.sh <edge-binary> [<edge-binary-2> ...]
# Env:   CADDY_BIN (required)  path to a caddy binary
#        UPSTREAM_BIN          prebuilt bench/upstream.go (built with `go build` if absent)
#        DURATION=10s  CONNS=64  HIGH_CONNS=1000  STREAM_MB=1024
#        SERVER_CPUS=0,1  UPSTREAM_CPUS=2  LOADGEN_CPUS=3
#
# Every server gets the same CPUs, the same upstream, and the same oha workloads.
# Results are printed as a Markdown table and saved under bench/results/.
set -euo pipefail

[ $# -ge 1 ] || { echo "usage: $0 <edge-binary> [...]" >&2; exit 2; }
: "${CADDY_BIN:?set CADDY_BIN to a caddy binary}"
DURATION=${DURATION:-10s}; CONNS=${CONNS:-64}; HIGH_CONNS=${HIGH_CONNS:-1000}; STREAM_MB=${STREAM_MB:-1024}
SERVER_CPUS=${SERVER_CPUS:-0,1}; UPSTREAM_CPUS=${UPSTREAM_CPUS:-2}; LOADGEN_CPUS=${LOADGEN_CPUS:-3}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT

for t in oha jq curl taskset; do command -v $t >/dev/null || { echo "missing tool: $t" >&2; exit 2; }; done
UPSTREAM_BIN=${UPSTREAM_BIN:-$WORK/upstream}
[ -x "$UPSTREAM_BIN" ] || (cd "$HERE" && go build -o "$UPSTREAM_BIN" upstream.go)

UP1=19201; UP2=19202; HTTP=19280; HTTPS=19443
taskset -c "$UPSTREAM_CPUS" "$UPSTREAM_BIN" $UP1 & taskset -c "$UPSTREAM_CPUS" "$UPSTREAM_BIN" $UP2 &
mkdir -p "$WORK/www"; printf 'hello world\n' > "$WORK/www/index.html"
# Realistic compressible text: the first 128 KiB of edge's own source (deterministic per commit).
cat "$HERE"/../src/*.rs > "$WORK/src.txt"; head -c 131072 "$WORK/src.txt" > "$WORK/www/page.html"
# Self-signed cert for the HTTPS scenarios (same cert for both servers).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=bench.local \
  -addext subjectAltName=DNS:bench.local -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null

caddy_config() { # $1 = scenario
  cat <<EOF
{
  admin off
  auto_https disable_redirects
  http_port $HTTP
  https_port $HTTPS
  log default {
    output discard
  }
}
http://:$HTTP {
  handle /static/* {
    uri strip_prefix /static
    root * $WORK/www
    encode gzip
    file_server
  }
  handle /two/* {
    reverse_proxy 127.0.0.1:$UP1 127.0.0.1:$UP2 {
      lb_policy round_robin
    }
  }
  handle {
    reverse_proxy 127.0.0.1:$UP1
  }
}
https://bench.local:$HTTPS {
  tls $WORK/cert.pem $WORK/key.pem
  reverse_proxy 127.0.0.1:$UP1
}
EOF
}

edge_config() {
  cat <<EOF
[server]
http_port = $HTTP
https_port = $HTTPS
bind = "127.0.0.1"
state_dir = "$WORK/edge-state"

[[route]]
name = "static"
path = "/static"
strip_path = true
root = "$WORK/www"
tls = "off"

[[route]]
name = "two"
path = "/two"
upstreams = ["http://127.0.0.1:$UP1", "http://127.0.0.1:$UP2"]
tls = "off"

[[route]]
name = "proxy"
upstreams = ["http://127.0.0.1:$UP1"]
tls = "off"

[[route]]
name = "secure"
domains = ["bench.local"]
tls = "manual"
cert_file = "$WORK/cert.pem"
key_file = "$WORK/key.pem"
upstreams = ["http://127.0.0.1:$UP1"]
EOF
}

rss_kb() { awk '/VmRSS/ {print $2}' "/proc/$1/status"; }
cpu_ticks() { awk '{print $14+$15}' "/proc/$1/stat"; }

start_server() { # $1 = name, $2 = binary; sets PID and STARTUP_MS
  local name=$1 bin=$2 t0
  t0=$(date +%s%N)
  if [ "$name" = caddy ]; then
    caddy_config > "$WORK/Caddyfile"
    taskset -c "$SERVER_CPUS" "$bin" run --config "$WORK/Caddyfile" --adapter caddyfile >"$WORK/$name.log" 2>&1 &
  else
    rm -rf "$WORK/edge-state"; edge_config > "$WORK/edge.toml"
    taskset -c "$SERVER_CPUS" "$bin" --config "$WORK/edge.toml" run >"$WORK/$name.log" 2>&1 &
  fi
  PID=$!
  until curl -sf -o /dev/null "http://127.0.0.1:$HTTP/static/index.html"; do
    kill -0 "$PID" 2>/dev/null || { echo "$name failed to start:" >&2; tail -20 "$WORK/$name.log" >&2; exit 1; }
    sleep 0.005
  done
  STARTUP_MS=$(( ($(date +%s%N) - t0) / 1000000 ))
}

stop_server() { kill "$PID"; wait "$PID" 2>/dev/null || true; }

oha_run() { # $1 = label, rest = oha args; prints "rps p50 p95 p99 success peak_rss_kb"
  local label=$1; shift
  local peak=0 out="$WORK/oha.json"
  taskset -c "$LOADGEN_CPUS" oha --no-tui --output-format json "$@" > "$out" &
  local opid=$!
  while kill -0 $opid 2>/dev/null; do r=$(rss_kb "$PID"); [ "$r" -gt "$peak" ] && peak=$r; sleep 0.2; done
  wait $opid
  jq -r --arg peak "$peak" '[(.summary.requestsPerSec|floor), (.latencyPercentiles.p50*1000*1000|floor/1000), (.latencyPercentiles.p95*1000*1000|floor/1000), (.latencyPercentiles.p99*1000*1000|floor/1000), (.summary.successRate*100|floor), $peak] | @tsv' "$out"
}

RESULTS="$WORK/results.tsv"
: > "$RESULTS"
bench_server() { # $1 = name, $2 = binary
  local name=$1 bin=$2
  local size; size=$(stat -c %s "$bin")
  start_server "$name" "$bin"
  sleep 3
  local idle_rss; idle_rss=$(rss_kb "$PID")
  local c0; c0=$(cpu_ticks "$PID"); sleep 10; local idle_ticks=$(( $(cpu_ticks "$PID") - c0 ))
  printf '%s\tmeta\t%s\t%s\t%s\t%s\n' "$name" "$size" "$STARTUP_MS" "$idle_rss" "$idle_ticks" >> "$RESULTS"
  run() { local label=$1; shift; printf '%s\t%s\t%s\n' "$name" "$label" "$(oha_run "$label" "$@")" >> "$RESULTS"; }
  run "static small file (h1)"      -z "$DURATION" -c "$CONNS" "http://127.0.0.1:$HTTP/static/index.html"
  run "static 128 KB text file (h1)"     -z "$DURATION" -c "$CONNS" "http://127.0.0.1:$HTTP/static/page.html"
  run "reverse proxy (h1)"          -z "$DURATION" -c "$CONNS" "http://127.0.0.1:$HTTP/"
  run "proxy, 2 upstreams (h1)"     -z "$DURATION" -c "$CONNS" "http://127.0.0.1:$HTTP/two/"
  run "proxy, $HIGH_CONNS conns (h1)" -z "$DURATION" -c "$HIGH_CONNS" "http://127.0.0.1:$HTTP/"
  run "HTTPS proxy (h2)"            -z "$DURATION" -c "$CONNS" --http2 --insecure --connect-to "bench.local:$HTTPS:127.0.0.1:$HTTPS" "https://bench.local:$HTTPS/"
  run "TLS handshake per request"   -z "$DURATION" -c 16 --disable-keepalive --insecure --connect-to "bench.local:$HTTPS:127.0.0.1:$HTTPS" "https://bench.local:$HTTPS/"
  # Large streaming transfer in a fresh process (RSS never shrinks, so earlier
  # high-concurrency runs would otherwise dominate the peak): time and peak RSS.
  stop_server
  start_server "$name" "$bin"
  local peak=0 t0; t0=$(date +%s%N)
  taskset -c "$LOADGEN_CPUS" curl -s -o /dev/null "http://127.0.0.1:$HTTP/big?mb=$STREAM_MB" &
  local cpid=$!
  while kill -0 $cpid 2>/dev/null; do r=$(rss_kb "$PID"); [ "$r" -gt "$peak" ] && peak=$r; sleep 0.1; done
  wait $cpid
  local ms=$(( ($(date +%s%N) - t0) / 1000000 ))
  printf '%s\tstream\t%s\t%s\t%s\n' "$name" "$STREAM_MB" "$ms" "$peak" >> "$RESULTS"
  stop_server
}

bench_server caddy "$CADDY_BIN"
i=0
for b in "$@"; do i=$((i+1)); bench_server "edge$( [ $# -gt 1 ] && echo "-$i" )" "$b"; done

# ---- report ----
{
  echo "# Benchmark results"
  echo
  echo "- Date: $(date -u +%Y-%m-%dT%H:%MZ); host: $(nproc) vCPU $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs), $(free -g | awk '/Mem/ {print $2}') GiB RAM"
  echo "- Caddy: $("$CADDY_BIN" version | cut -d' ' -f1); edge: $(for b in "$@"; do "$b" version; done | paste -sd';')"
  echo "- CPU pinning: servers on CPUs $SERVER_CPUS, upstreams (Go net/http) on $UPSTREAM_CPUS, oha $(oha --version | cut -d' ' -f2) on $LOADGEN_CPUS"
  echo "- Static files: both servers compress (Caddy \`encode gzip\`; edge default); oha sends Accept-Encoding: gzip."
  echo "- Each run: $DURATION, $CONNS connections unless stated. Latency in ms. Peak RSS sampled every 200 ms."
  [ $# -gt 1 ] && for j in $(seq 1 $#); do echo "- edge-$j = ${!j}"; done
  echo
  echo "| Server | Binary | Startup | Idle RSS | Idle CPU (10 s) |"
  echo "|---|---|---|---|---|"
  awk -F'\t' '$2=="meta" {printf "| %s | %.1f MB | %d ms | %.1f MB | %d ticks |\n", $1, $3/1e6, $4, $5/1024, $6}' "$RESULTS"
  echo
  echo "| Workload | Server | Req/s | p50 | p95 | p99 | Success % | Peak RSS |"
  echo "|---|---|---|---|---|---|---|---|"
  awk -F'\t' '$2!="meta" && $2!="stream" {printf "%s\t| %s | %s | %s | %s | %s | %s | %s | %.1f MB |\n", $2, $2, $1, $3, $4, $5, $6, $7, $8/1024}' "$RESULTS" | sort -s -t$'\t' -k1,1 | cut -f2
  echo
  echo "| Streaming ${STREAM_MB} MiB through proxy | Time | Peak RSS |"
  echo "|---|---|---|"
  awk -F'\t' '$2=="stream" {printf "| %s | %d ms | %.1f MB |\n", $1, $4, $5/1024}' "$RESULTS"
} | tee "$WORK/report.md"
mkdir -p "$HERE/results"
cp "$WORK/report.md" "$HERE/results/$(date -u +%Y%m%d-%H%M).md"
