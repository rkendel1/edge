#!/usr/bin/env bash
# End-to-end proof over real sockets: the patched Blood proxy reports the client address the same
# way Rust edge does. Prints PASS/FAIL per check; exit 1 on any failure.
#
# Usage: e2e.sh <xff-proxy binary> <rust edge binary>
# Env:   ECHO_BIN (prebuilt ../../parity/echo.go)
set -uo pipefail
XFF=$1; RUST=$2
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$WORK"' EXIT
ECHO_BIN=${ECHO_BIN:-$WORK/echo}
[ -x "$ECHO_BIN" ] || (cd "$HERE/../../parity" && go build -o "$ECHO_BIN" echo.go)
UP=19311; P_XFF=19390; P_RUST=19391
"$ECHO_BIN" $UP &
for _ in $(seq 1 200); do curl -sf -o /dev/null "http://127.0.0.1:$UP/" && break; sleep 0.02; done
"$XFF" $P_XFF "http://127.0.0.1:$UP" > "$WORK/xff.log" 2>&1 &
cat > "$WORK/edge.toml" <<EOF
[server]
http_port = $P_RUST
https_port = $((P_RUST + 1))
bind = "127.0.0.1"
state_dir = "$WORK/state"

[[route]]
name = "proxy"
upstreams = ["http://127.0.0.1:$UP"]
tls = "off"
EOF
"$RUST" --config "$WORK/edge.toml" run > "$WORK/rust.log" 2>&1 &
for p in $P_XFF $P_RUST; do
  for _ in $(seq 1 200); do curl -sf -o /dev/null "http://127.0.0.1:$p/" && break; sleep 0.02; done
done

fails=0
check() { # $1 = label, $2 = expected, $3 = actual
  if [ "$2" = "$3" ]; then echo "PASS  $1: $3"; else echo "FAIL  $1: expected [$2], got [$3]"; fails=$((fails + 1)); fi
}
xff_of() { grep '^X-Forwarded-For: ' | sed 's/^X-Forwarded-For: //'; }

check "blood: handler sees the client (/whoami)" "127.0.0.1" "$(curl -s "http://127.0.0.1:$P_XFF/whoami")"
check "blood: upstream receives X-Forwarded-For" "127.0.0.1" "$(curl -s "http://127.0.0.1:$P_XFF/h" | xff_of)"
check "rust:  upstream receives X-Forwarded-For" "127.0.0.1" "$(curl -s "http://127.0.0.1:$P_RUST/h" | xff_of)"
check "blood: a client-supplied value is replaced, not trusted" "127.0.0.1" \
  "$(curl -s -H 'X-Forwarded-For: 203.0.113.7' "http://127.0.0.1:$P_XFF/h" | xff_of)"
check "rust:  a client-supplied value is replaced, not trusted" "127.0.0.1" \
  "$(curl -s -H 'X-Forwarded-For: 203.0.113.7' "http://127.0.0.1:$P_RUST/h" | xff_of)"
# Each new connection reports its own peer: 20 curl processes, 20 connections.
got=$(for i in $(seq 1 20); do curl -s "http://127.0.0.1:$P_XFF/whoami"; done | sort | uniq -c | awk '{print $1" x "$2}')
check "blood: 20 separate connections each see their client" "20 x 127.0.0.1" "$got"
# Keep-alive: several requests on one connection keep reporting it.
got=$(curl -s "http://127.0.0.1:$P_XFF/whoami" "http://127.0.0.1:$P_XFF/whoami" "http://127.0.0.1:$P_XFF/whoami" | sort | uniq -c | awk '{print $1" x "$2}')
check "blood: 3 requests on one keep-alive connection" "3 x 127.0.0.1" "$got"
echo
[ $fails -eq 0 ] && echo "all checks passed" || echo "$fails check(s) failed"
[ $fails -eq 0 ]
