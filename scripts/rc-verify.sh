#!/usr/bin/env bash
# Verify release artifacts the way a user receives them, before anything is published.
#
#   scripts/rc-verify.sh ARTIFACT_DIR VERSION [OLD_EDGE_BINARY]
#
# ARTIFACT_DIR is the output of scripts/release.sh. Checks, in order:
#   1. SHA256SUMS matches every artifact; tarballs contain the identical binary
#   2. each binary is static and built for its architecture
#   3. each binary actually serves (static site + reverse proxy + CLI over the admin
#      socket + graceful shutdown); aarch64 runs under qemu-user when the host is x86_64
#   4. install.sh installs from a release tree (EDGE_INSTALL_ROOT, no system changes)
#      and refuses a tampered binary
#   5. with OLD_EDGE_BINARY: that release upgrades itself to VERSION through the real
#      download + checksum path, the old config keeps working, and rollback restores it
# Needs: python3, curl, file; qemu-aarch64-static (or binfmt) for the aarch64 run.
set -euo pipefail
ART=$(realpath "$1"); VER=${2#v}; OLD=${3:-}
HERE=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d); PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$W"; }
trap cleanup EXIT
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*" >&2; exit 1; }
port() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
wait_port() { for _ in $(seq 1 100); do (echo >/dev/tcp/127.0.0.1/"$1") 2>/dev/null && return 0; sleep 0.1; done; return 1; }

# 1. checksums
(cd "$ART" && sha256sum --quiet -c SHA256SUMS) || fail "SHA256SUMS does not match the artifacts"
pass "SHA256SUMS matches $(wc -l < "$ART/SHA256SUMS") artifacts"
for a in x86_64 aarch64; do
  mkdir -p "$W/tar-$a" && tar -C "$W/tar-$a" -xzf "$ART/edge-$a-linux.tar.gz"
  inner="$W/tar-$a/edge-$a-linux"
  cmp -s "$inner" "$ART/edge-$a-linux" || fail "tarball for $a does not contain the released binary"
done
pass "tarballs contain the identical binaries"

# 2. static + architecture
file -b "$ART/edge-x86_64-linux" | grep -q "x86-64.*static" || fail "x86_64 binary: $(file -b "$ART/edge-x86_64-linux")"
file -b "$ART/edge-aarch64-linux" | grep -q "aarch64.*static" || fail "aarch64 binary: $(file -b "$ART/edge-aarch64-linux")"
pass "both binaries are static ELF for their architecture"

# 3. functional smoke per architecture
UP=$(port); mkdir -p "$W/upstream" && echo "from-upstream" > "$W/upstream/hello.txt"
python3 -m http.server "$UP" --bind 127.0.0.1 --directory "$W/upstream" >/dev/null 2>&1 & PIDS+=($!)
wait_port "$UP" || fail "test upstream did not start"
for a in x86_64 aarch64; do
  run=(); if [ "$a" = aarch64 ] && [ "$(uname -m)" != aarch64 ]; then
    command -v qemu-aarch64-static >/dev/null || fail "qemu-aarch64-static is needed to run the aarch64 binary"
    run=(qemu-aarch64-static)
  fi
  bin=("${run[@]}" "$ART/edge-$a-linux")
  got=$("${bin[@]}" version); case "$got" in "edge $VER "*) ;; *) fail "$a version: $got (want $VER)";; esac
  d="$W/smoke-$a"; mkdir -p "$d/site" "$d/state"; echo "static-$a" > "$d/site/index.html"
  HP=$(port); SP=$(port)
  cat > "$d/edge.toml" <<EOF
[server]
http_port = $HP
https_port = $SP
bind = "127.0.0.1"
state_dir = "$d/state"
ui_listen = ""

[[route]]
name = "site"
domains = ["site.test"]
root = "$d/site"
tls = "off"

[[route]]
name = "api"
domains = ["api.test"]
upstreams = ["http://127.0.0.1:$UP"]
tls = "off"
EOF
  "${bin[@]}" --config "$d/edge.toml" validate >/dev/null || fail "$a: validate"
  "${bin[@]}" run --config "$d/edge.toml" > "$d/log" 2>&1 & pid=$!; PIDS+=($pid)
  wait_port "$HP" || { cat "$d/log"; fail "$a: server did not start"; }
  [ "$(curl -fsS -H 'Host: site.test' "http://127.0.0.1:$HP/")" = "static-$a" ] || fail "$a: static site"
  [ "$(curl -fsS -H 'Host: api.test' "http://127.0.0.1:$HP/hello.txt")" = "from-upstream" ] || fail "$a: reverse proxy"
  [ "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: nope.test' "http://127.0.0.1:$HP/")" = 404 ] || fail "$a: unknown host"
  "${bin[@]}" --config "$d/edge.toml" route list | grep -q api || fail "$a: CLI over the admin socket"
  kill -TERM "$pid"; for _ in $(seq 1 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
  kill -0 "$pid" 2>/dev/null && fail "$a: did not shut down within 5s of SIGTERM"
  pass "$a binary serves static + proxy, CLI works, graceful shutdown${run[*]:+ (under ${run[*]})}"
done

# 4. install.sh from a release tree
REL="$W/releases"; mkdir -p "$REL/download/v$VER" "$REL/latest/download"
cp "$ART"/* "$REL/download/v$VER/"; cp "$ART"/* "$REL/latest/download/"
RP=$(port); python3 -m http.server "$RP" --bind 127.0.0.1 --directory "$REL" >/dev/null 2>&1 & PIDS+=($!)
wait_port "$RP" || fail "release server did not start"
EDGE_RELEASE_URL="http://127.0.0.1:$RP" EDGE_VERSION="$VER" EDGE_INSTALL_ROOT="$W/root" sh "$HERE/scripts/install.sh" > "$W/install.log" 2>&1 || { cat "$W/install.log"; fail "install.sh"; }
cmp -s "$W/root/usr/local/bin/edge" "$ART/edge-$(uname -m | sed 's/arm64/aarch64/')-linux" || fail "install.sh installed a different binary"
[ -f "$W/root/etc/edge/edge.toml" ] && [ -f "$W/root/etc/systemd/system/edge.service" ] || fail "install.sh did not lay out config and unit"
"$W/root/usr/local/bin/edge" --config "$W/root/etc/edge/edge.toml" validate >/dev/null || fail "installed default config is invalid"
pass "install.sh installs the released binary, config and units (root: $W/root)"
TAMP="$W/tampered"; mkdir -p "$TAMP/download/v$VER"; cp "$ART"/* "$TAMP/download/v$VER/"
printf 'X' | dd of="$TAMP/download/v$VER/edge-x86_64-linux" bs=1 seek=4096 conv=notrunc 2>/dev/null
printf 'X' | dd of="$TAMP/download/v$VER/edge-aarch64-linux" bs=1 seek=4096 conv=notrunc 2>/dev/null
TP=$(port); python3 -m http.server "$TP" --bind 127.0.0.1 --directory "$TAMP" >/dev/null 2>&1 & PIDS+=($!)
wait_port "$TP"
if EDGE_RELEASE_URL="http://127.0.0.1:$TP" EDGE_VERSION="$VER" EDGE_INSTALL_ROOT="$W/root2" sh "$HERE/scripts/install.sh" > "$W/tamper.log" 2>&1; then fail "install.sh accepted a tampered binary"; fi
grep -q "checksum mismatch" "$W/tamper.log" && [ ! -e "$W/root2" ] || fail "tampered install did not fail cleanly"
pass "install.sh refuses a tampered binary and changes nothing"

# 5. upgrade from an older release and roll back
if [ -n "$OLD" ]; then
  U="$W/upgrade"; mkdir -p "$U/state"; cp "$OLD" "$U/edge"; chmod 755 "$U/edge"
  old_ver=$("$U/edge" version | awk '{print $2}')
  # 0.1 read the release location from the config; 0.2 ignores it (EDGE_RELEASE_URL instead).
  printf '[server]\nstate_dir = "%s"\nui_listen = ""\nrelease_url = "http://127.0.0.1:%s"\n' "$U/state" "$RP" > "$U/edge.toml"
  EDGE_RELEASE_URL="http://127.0.0.1:$RP" "$U/edge" --config "$U/edge.toml" upgrade --version "$VER" --no-restart > "$U/up.log" 2>&1 || { cat "$U/up.log"; fail "upgrade $old_ver -> $VER"; }
  "$U/edge" version | grep -q "edge $VER " || fail "after upgrade: $("$U/edge" version)"
  "$U/edge" --config "$U/edge.toml" validate >/dev/null || fail "the $old_ver config does not load in $VER"
  doc=$("$U/edge" --config "$U/edge.toml" doctor --json 2>/dev/null || true)  # non-zero: no server runs here
  grep -q '"release_url"' <<<"$doc" || fail "doctor does not flag the ignored release_url"
  "$U/edge" --config "$U/edge.toml" rollback --no-restart > "$U/rb.log" 2>&1 || { cat "$U/rb.log"; fail "rollback"; }
  "$U/edge" version | grep -q "edge $old_ver " || fail "after rollback: $("$U/edge" version)"
  pass "upgrade $old_ver -> $VER via download + checksum, old config loads, rollback restores $old_ver"
fi
echo "All release checks passed for $VER."
