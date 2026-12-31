#!/usr/bin/env bash
# Behavioral parity: the same requests to Rust edge and Blood edge, with the same config and the
# same upstreams, compared on what a client can observe. A benchmark row only counts when its
# workload matches here (the same rule Blood's own benchmarks use: a parity mismatch fails a trial).
#
# Usage: parity.sh <rust-edge-binary> <blood-edge-binary>
# Needs: curl, go (or ECHO_BIN), sha256sum, python3. Prints a Markdown table; exit 1 on any mismatch.
set -uo pipefail
RUST=$1; BLOOD=$2
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$WORK"' EXIT
ECHO_BIN=${ECHO_BIN:-$WORK/echo}
[ -x "$ECHO_BIN" ] || (cd "$HERE" && go build -o "$ECHO_BIN" echo.go)
UP1=19211; UP2=19212; P_RUST=19380; P_BLOOD=19480

"$ECHO_BIN" $UP1 & "$ECHO_BIN" $UP2 &
mkdir -p "$WORK/www/sub" "$WORK/secret"
printf 'hello world\n' > "$WORK/www/index.html"
printf 'sub index\n' > "$WORK/www/sub/index.html"
printf 'body{color:red}\n' > "$WORK/www/site.css"
printf 'top secret\n' > "$WORK/secret/key.txt"
ln -s "$WORK/secret/key.txt" "$WORK/www/escape.txt"
cat "$HERE"/../../../src/*.rs | head -c 131072 > "$WORK/www/page.html"

config() { # $1 = port
  cat <<EOF
[server]
http_port = $1
https_port = $(( $1 + 1 ))
bind = "127.0.0.1"
state_dir = "$WORK/state-$1"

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
name = "old"
path = "/old"
redirect = "https://new.example{uri}"
redirect_status = 301
tls = "off"

[[route]]
name = "blocked"
path = "/admin"
respond = 403
tls = "off"

[[route]]
name = "api"
domains = ["api.test"]
upstreams = ["http://127.0.0.1:$UP2"]
tls = "off"

[[route]]
name = "proxy"
upstreams = ["http://127.0.0.1:$UP1"]
tls = "off"
EOF
}

start() { # $1 = binary, $2 = port, $3 = name
  config "$2" > "$WORK/$3.toml"
  "$1" --config "$WORK/$3.toml" run > "$WORK/$3.log" 2>&1 &
  for _ in $(seq 1 200); do curl -s -o /dev/null "http://127.0.0.1:$2/static/index.html" && return; sleep 0.02; done
  echo "$3 did not start:" >&2; cat "$WORK/$3.log" >&2; exit 2
}
start "$RUST" $P_RUST rust
start "$BLOOD" $P_BLOOD blood

# What a client observes, minus what legitimately differs per process (Date, ETag values).
observe() { # $1 = port, rest = curl args with URL path last
  local port=$1; shift
  local path=${*: -1}; local args=("${@:1:$#-1}")
  rm -f "$WORK/body" "$WORK/head"; : > "$WORK/body"; : > "$WORK/head"
  curl -s --path-as-is -o "$WORK/body" -D "$WORK/head" --max-time 10 "${args[@]}" "http://127.0.0.1:$port$path"
  [ "${args[0]:-}" = "-I" ] && : > "$WORK/body"
  python3 - "$WORK/head" "$WORK/body" "$port" <<'PY'
import sys, hashlib, gzip
head = open(sys.argv[1], 'rb').read().decode('latin1').split('\r\n')
body = open(sys.argv[2], 'rb').read()
# The servers listen on different ports, which upstreams see in X-Forwarded-Host.
body = body.replace(sys.argv[3].encode(), b'PORT')
status = head[0].split(' ')[1] if head and ' ' in head[0] else 'none'
h = {}
for line in head[1:]:
    if ':' in line:
        k, v = line.split(':', 1); h[k.strip().lower()] = v.strip()
keep = ['content-type', 'location', 'content-encoding', 'content-range', 'accept-ranges', 'x-upstream', 'upgrade', 'connection']
parts = [status]
parts += [f"{k}={h[k]}" for k in keep if k in h]
parts.append('framing=' + ('chunked' if h.get('transfer-encoding','').lower() == 'chunked' else ('length' if 'content-length' in h else 'close')))
parts.append('etag' if 'etag' in h else 'no-etag')
# gzip output differs between deflate implementations; compare what the client decodes.
if h.get('content-encoding') == 'gzip':
    body = gzip.decompress(body)
parts.append(f"body={len(body)}:{hashlib.sha256(body).hexdigest()[:12]}")
print(' | '.join(parts))
PY
}

rows=(); mismatches=0; total=0
case_() { # $1 = label, rest = curl args + path
  local label=$1; shift
  local a b; a=$(observe $P_RUST "$@"); b=$(observe $P_BLOOD "$@")
  total=$((total+1))
  if [ "$a" = "$b" ]; then rows+=("| $label | match | \`$a\` |")
  else mismatches=$((mismatches+1)); rows+=("| $label | **differs** | rust: \`$a\`<br>blood: \`$b\` |"); fi
}

case_ "static file"                        /static/index.html
case_ "static directory index"             /static/sub/
case_ "static dir without slash"           /static/sub
case_ "static 128 KB, gzip accepted"       -H 'Accept-Encoding: gzip' /static/page.html
case_ "static 128 KB, no gzip"             /static/page.html
case_ "static HEAD"                        -I /static/index.html
case_ "static Range"                       -H 'Range: bytes=0-4' /static/index.html
case_ "static missing file"                /static/nope.html
case_ "static traversal ../"               /static/../../../etc/passwd
case_ "static encoded traversal"           /static/%2e%2e/%2e%2e/etc/passwd
case_ "static symlink out of root"         /static/escape.txt
case_ "static percent-encoded name"        /static/%69ndex.html
case_ "static css type"                    /static/site.css
case_ "proxy GET /"                        /
case_ "proxy query string"                 '/q?a=1&b=two'
case_ "proxy POST body"                    -X POST --data-binary 'hello=1' /post
case_ "proxy PUT"                          -X PUT --data-binary 'x' /put
case_ "proxy DELETE"                       -X DELETE /item/7
case_ "proxy custom header"                -H 'X-Custom: yes' /h
case_ "proxy hop-by-hop stripped"          -H 'Connection: X-Drop' -H 'X-Drop: 1' /hop
case_ "proxy encoded slash"                /a%2Fb
case_ "proxy 1 MiB streamed"               '/big?mb=1'
case_ "round-robin request 1"              /two/x
case_ "round-robin request 2"              /two/x
case_ "host route api.test"                -H 'Host: api.test' /
case_ "host route with port"               -H 'Host: api.test:80' /
case_ "redirect with {uri}"                '/old/page?x=1'
case_ "respond 403"                        /admin
case_ "respond 403, other case"            /ADMIN/x
case_ "OPTIONS"                            -X OPTIONS /
case_ "WebSocket upgrade"                  -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' /ws
case_ "h2c prior knowledge (preface)"      --http2-prior-knowledge /

echo "| Case | Result | Observed (status, headers, framing, body length:sha256) |"
echo "|---|---|---|"
printf '%s\n' "${rows[@]}"
echo
echo "$((total - mismatches)) of $total cases match."
[ $mismatches -eq 0 ]
