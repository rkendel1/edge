#!/usr/bin/env bash
# Real ACME test against Let's Encrypt STAGING. Run on a public server:
#   - DOMAIN must resolve (A/AAAA) to this machine
#   - ports 80 and 443 must be reachable from the internet and free locally
#   - run as root (binds 80/443)
#
#   sudo DOMAIN=test.example.com scripts/acme-staging-test.sh [path/to/edge]
#
# Verifies: account creation, HTTP-01 issuance, HTTPS serving with the issued chain,
# persistence across restart (no reissue), forced renewal (new serial), then
# TLS-ALPN-01 issuance for a second name if DOMAIN2 is set.
set -euo pipefail
: "${DOMAIN:?set DOMAIN to a name that resolves to this server}"
EDGE=${1:-edge}
WORK=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; echo "workdir kept: $WORK"' EXIT
python3 -m http.server 18999 --bind 127.0.0.1 --directory "$WORK" >/dev/null 2>&1 &
echo "edge staging test OK" > "$WORK/index.html"

cat > "$WORK/edge.toml" <<EOF
[server]
state_dir = "$WORK/state"
ui_listen = ""
acme_directory = "https://acme-staging-v02.api.letsencrypt.org/directory"
acme_challenge = "http-01"
cert_check_interval_secs = 5

[[route]]
name = "staging"
domains = ["$DOMAIN"]
upstreams = ["http://127.0.0.1:18999"]
EOF

run_edge() { "$EDGE" --config "$WORK/edge.toml" run >>"$WORK/edge.log" 2>&1 & EDGE_PID=$!; sleep 1; }
wait_valid() {
  for _ in $(seq 1 90); do
    if "$EDGE" --config "$WORK/edge.toml" cert list | grep -E "^$1 .* valid " >/dev/null; then return 0; fi
    sleep 2
  done
  "$EDGE" --config "$WORK/edge.toml" cert list; tail -30 "$WORK/edge.log"; return 1
}
serial() { echo | openssl s_client -connect 127.0.0.1:443 -servername "$1" 2>/dev/null | openssl x509 -noout -serial; }

echo "1. HTTP-01 issuance for $DOMAIN"
run_edge
wait_valid "$DOMAIN"
"$EDGE" --config "$WORK/edge.toml" cert list
echo | openssl s_client -connect 127.0.0.1:443 -servername "$DOMAIN" 2>/dev/null | openssl x509 -noout -issuer -dates
curl -sk --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/" | grep -q "edge staging test OK"
S1=$(serial "$DOMAIN"); echo "serial: $S1"

echo "2. Restart reuses the stored certificate"
kill "$EDGE_PID"; wait "$EDGE_PID" || true
run_edge; sleep 5
S2=$(serial "$DOMAIN")
[ "$S1" = "$S2" ] || { echo "FAIL: certificate changed across restart"; exit 1; }

echo "3. Forced renewal (renew_before_days = 365)"
kill "$EDGE_PID"; wait "$EDGE_PID" || true
sed -i 's/^cert_check_interval_secs = 5/cert_check_interval_secs = 5\nrenew_before_days = 365/' "$WORK/edge.toml"
run_edge
for _ in $(seq 1 60); do S3=$(serial "$DOMAIN"); [ "$S3" != "$S1" ] && break; sleep 3; done
[ "$S3" != "$S1" ] || { echo "FAIL: not renewed"; exit 1; }
echo "renewed: $S3"
kill "$EDGE_PID"; wait "$EDGE_PID" || true

if [ -n "${DOMAIN2:-}" ]; then
  echo "4. TLS-ALPN-01 issuance for $DOMAIN2"
  sed -i "s/acme_challenge = \"http-01\"/acme_challenge = \"tls-alpn-01\"/; s/^renew_before_days = 365//; s/domains = \[\"$DOMAIN\"\]/domains = [\"$DOMAIN2\"]/" "$WORK/edge.toml"
  run_edge
  wait_valid "$DOMAIN2"
  kill "$EDGE_PID"; wait "$EDGE_PID" || true
fi
echo "PASS: Let's Encrypt staging test for $DOMAIN ($("$EDGE" version))"
