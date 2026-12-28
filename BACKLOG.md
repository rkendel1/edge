# edge backlog

This file is the durable plan for the project. Each item is small enough to implement and verify on its own. Every session should:

1. Pick the first `todo` item whose dependencies are all `done`.
2. Implement it, run its tests, and record the evidence here.
3. Update the status, note any limitations left over, and move on to the next item.

**Status values:**

- `done`: implemented and verified by the tests listed.
- `done-weak`: implemented, but the tests are insufficient (the reason is stated).
- `partial`: some of it exists (what's missing is stated).
- `todo`: not started.
- `deferred`: not now (the reason is stated).
- `unsupported`: intentionally out of scope.

**Priority:** P0 is required for a credible v0.1, P1 for v0.2, and P2 is later.

Architecture decisions are recorded in [docs/adr/](docs/adr/). ADR-0001 covers Rust, hyper, rustls/ring, instant-acme, a TOML file as the config authority, and a Unix-socket admin interface.

---

## Milestone M0: foundations

| ID | P | Item | Deps | Status |
|---|---|---|---|---|
| B-001 | P0 | Repository, Cargo project, ADR-0001, this backlog | — | done |
| B-002 | P0 | Config model (TOML), structural validation, upstream address parsing | B-001 | done |
| B-003 | P0 | Durable config store: flock, atomic write, history archive, rollback | B-002 | done |
| B-004 | P0 | Certificate parsing/persistence: PEM bundle, key/cert match, validity, atomic store with `.prev` | B-001 | done |

**Evidence for B-002, B-003, B-004:** 17 unit tests in `config.rs`, `certs.rs` and `util.rs` pass (`cargo test`). They cover:

- round-trips that omit default values
- unknown fields being rejected
- duplicate names and host/path pairs, auto TLS for non-public names, and mixed TLS modes for one host
- invalid updates leaving the file byte-identical
- a corrupt file on disk being reported and never overwritten
- rollback that can itself be rolled back
- a mismatched key being rejected
- an invalid certificate never replacing a valid one
- bundle file mode 0600
- DER validity parsing (UTCTime and GeneralizedTime) checked against rcgen-generated certificates

## Milestone M1: serving traffic (P0)

| ID | P | Item | Deps | Status |
|---|---|---|---|---|
| B-101 | P0 | `edge run`: listeners on http/https ports, hyper auto (h1+h2), graceful shutdown on SIGTERM/SIGINT | B-002 | todo |
| B-102 | P0 | Router: host (exact and `*.` wildcard) + longest path prefix, compiled once per config | B-101 | todo |
| B-103 | P0 | Reverse proxy: streaming bodies both ways, hop-by-hop header stripping, X-Forwarded-For/Proto/Host, strip_path, request/response header sets | B-102 | todo |
| B-104 | P0 | WebSocket and HTTP upgrade pass-through (h1) | B-103 | todo |
| B-105 | P0 | Multiple upstreams: round-robin, passive failure marking, retry of bodiless requests on connect failure | B-103 | todo |
| B-106 | P0 | Active health checks (HTTP path or TCP connect), health state kept across reloads | B-105 | todo |
| B-107 | P0 | Timeouts: connect, upstream response header, client header read; 502/504 mapping | B-103 | todo |
| B-108 | P0 | Static files: secure path resolution (no `..`, symlink escape blocked, dotfiles hidden except `.well-known`), index.html, SPA fallback, directory listing (opt-in) | B-102 | todo |
| B-109 | P0 | Static: ETag/Last-Modified, If-None-Match/If-Modified-Since → 304, single Range requests, Cache-Control | B-108 | todo |
| B-110 | P0 | Static: precompressed `.br`/`.gz` sidecars + streaming on-the-fly gzip for compressible types | B-108 | todo |
| B-111 | P0 | Hot reload (SIGHUP and admin): atomic route-table swap, in-flight connections unaffected; reject invalid config and keep the old one | B-102 | todo |

**Acceptance and tests for M1.** Integration tests in `tests/` start the real binary with a temporary config on high ports and drive it with real HTTP clients. They must cover:

- GET/POST through the proxy
- a 100 MB streamed upload and download while asserting that edge's RSS stays bounded (under 64 MB)
- a WebSocket echo through the proxy
- round-robin distribution
- failover when one upstream is down
- 502 when all upstreams are down
- 504 on an upstream timeout
- static file serving including traversal attempts (`/../`, `%2e%2e`, encoded slashes, symlink out of the root)
- 304s and Range requests
- gzip negotiation
- reload while a long download is in flight (the download must complete)

## Milestone M2: HTTPS (P0)

| ID | P | Item | Deps | Status |
|---|---|---|---|---|
| B-201 | P0 | TLS listener with SNI resolver backed by CertStore; ALPN h2/http1.1; handshake rejected for unknown SNI | B-101, B-004 | todo |
| B-202 | P0 | Manual certificates (`tls = "manual"`), validated at load; reload picks up changed files | B-201 | todo |
| B-203 | P0 | HTTP→HTTPS redirect (308) for TLS hosts on the http port; plain serving for `tls = "off"` routes | B-201 | todo |
| B-204 | P0 | ACME account creation and persistence (`acme/account.json`, 0600); custom root for test CAs | B-201 | todo |
| B-205 | P0 | HTTP-01 challenge responder on the http port | B-204 | todo |
| B-206 | P0 | TLS-ALPN-01 challenge certs through the resolver (`acme-tls/1`) | B-204 | todo |
| B-207 | P0 | Issuance flow: order → challenge → finalize with our own key/CSR → validate → atomic store → hot-insert | B-205, B-206 | todo |
| B-208 | P0 | Renewal: check every `cert_check_interval_secs`, renew within `renew_before_days`; old cert keeps serving until the new one is stored | B-207 | todo |
| B-209 | P0 | Failure recovery: persisted per-domain status (`<domain>.json`), exponential backoff (1m → 12h cap), at least 1h after `rateLimited` problems, honor Retry-After, alternate challenge type in `auto` mode, resume after restart | B-207 | todo |

**Acceptance and tests for M2.** Integration tests against **Pebble** (the ACME test server maintained by Let's Encrypt, run locally with `pebble-challtestsrv` as DNS). They must cover:

- issuance via HTTP-01
- issuance via TLS-ALPN-01
- a certificate that persists across a restart (no reissue)
- forced renewal producing a new serial while serving continues
- failure backoff recorded to disk and honored after a restart
- an invalid certificate never replacing a valid one

Tests skip with an explicit message if the `pebble` binaries are missing; CI installs them.

**Real Let's Encrypt staging** needs a public DNS name and reachable ports 80/443, so it can't run in a sandbox. `scripts/acme-staging-test.sh` (B-210) runs it on a real VPS and records the result here.

| ID | P | Item | Deps | Status |
|---|---|---|---|---|
| B-210 | P0 | `scripts/acme-staging-test.sh` + one recorded run on a real host | B-207 | todo |

## Milestone M3: CLI and administration (P0)

The final CLI contract is documented in `docs/cli.md`. It has one way to do each thing.

| ID | P | Item | Deps | Status |
|---|---|---|---|---|
| B-301 | P0 | CLI skeleton (no clap: a hand-written parser to save binary size; revisit if UX suffers), global `--config` and `EDGE_CONFIG` | B-003 | todo |
| B-302 | P0 | `edge expose <name> <port\|host:port\|url\|dir> [--domain D]... [--path P] [--no-tls]` | B-301 | todo |
| B-303 | P0 | `edge route list`, `edge route update <name> [...]`, `edge route remove <name>` | B-301 | todo |
| B-304 | P0 | `edge validate`, `edge config history`, `edge config rollback [ID]` | B-301 | todo |
| B-305 | P0 | Admin Unix socket (0600): `/status`, `/health`, `/certs`, `/logs`, `/reload` | B-111 | todo |
| B-306 | P0 | `edge status`, `edge health`, `edge cert list`, `edge logs [-f] [-n N]`, `edge reload` | B-305 | todo |
| B-307 | P0 | CLI mutations reload the running daemon automatically and report the result; if the daemon is down, the config is still saved and that is said explicitly | B-302, B-305 | todo |
| B-308 | P0 | In-memory log ring buffer + stderr logging (journald under systemd); optional access log | B-101 | todo |

**Tests for M3:**

- CLI integration tests: expose → list → update → remove against a temp config, with the running daemon picking up each change
- an invalid mutation is rejected with the file unchanged
- the admin socket file mode is 0600
- the admin interface isn't bound on any TCP port (verified via `/proc/net/tcp`)

## Milestone M4: install, upgrade, operations (P0)

| ID | P | Item | Deps | Status |
|---|---|---|---|---|
| B-401 | P0 | `edge install [--email E]`: copy the binary to `/usr/local/bin`, create `/etc/edge/edge.toml` only if missing, write a hardened systemd unit (DynamicUser, StateDirectory, CAP_NET_BIND_SERVICE), enable and start; `--root DIR` for testing | B-301 | todo |
| B-402 | P0 | `edge upgrade [--version V \| --file PATH]`: download and verify SHA-256 against SHA256SUMS, run a sanity check on the new binary, keep the previous binary, atomically replace, restart, health-check, auto-rollback on failure | B-401 | todo |
| B-403 | P0 | `edge rollback`: restore the previous binary and restart | B-402 | todo |
| B-404 | P0 | `edge version` with build metadata (version, git commit, target) | B-301 | todo |

**Tests for M4:**

- install into a temp root: files, permissions, and that an existing config is not overwritten
- upgrade from a local file plus a local HTTP release server
- a checksum mismatch is rejected
- a broken new binary is rejected with the old binary untouched
- rollback restores the byte-identical previous binary
- a process restart test: kill -9, restart, and certificates and config intact

A real systemd test requires a VM. The unit is checked with `systemd-analyze verify` where available.

## Milestone M5: distribution (P0)

| ID | P | Item | Deps | Status |
|---|---|---|---|---|
| B-501 | P0 | Static musl builds for x86_64 and aarch64 via cargo-zigbuild; reproducible flags (`--locked`, `SOURCE_DATE_EPOCH`, `--remap-path-prefix`) | B-101 | todo |
| B-502 | P0 | `scripts/release.sh`: build all targets, SHA256SUMS, tarballs | B-501 | todo |
| B-503 | P0 | GitHub Actions: test on push and PR; release workflow on tag | B-502 | todo |
| B-504 | P0 | `install.sh`: detect arch, download, verify checksum, install, run `edge install` | B-502 | todo |
| B-505 | P1 | Minimal Docker image (FROM scratch + static binary), optional | B-501 | todo |
| B-506 | P1 | macOS builds (aarch64/x86_64): built in CI on macOS runners; systemd-specific commands report as unsupported there | B-503 | todo |
| B-507 | P1 | Reproducibility check: two clean builds produce the same SHA-256 | B-501 | todo |
| B-508 | P1 | Release signing (minisign or Sigstore) so `edge upgrade` verifies authenticity, not just integrity | B-502 | todo |

## Milestone M6: benchmarks (P0 for the baseline, P1 for targets)

| ID | P | Item | Deps | Status |
|---|---|---|---|---|
| B-601 | P0 | `bench/run.sh`: Caddy vs edge, equivalent configs, oha load generator, pinned versions; records binary size, idle RSS/CPU, startup time, RPS, p50/p95/p99 | M1 | todo |
| B-602 | P0 | Workloads: static small file, reverse proxy (h1), HTTPS reverse proxy (h2), WebSocket echo, 2 upstreams, high concurrency (1000 connections), large streaming transfer with RSS sampling | B-601 | todo |
| B-603 | P1 | Set targets from the baseline (initial hypothesis, to be confirmed: binary ≤ 25% of Caddy's size, idle RSS ≤ 25% of Caddy's, throughput ≥ Caddy's) | B-602 | todo |

## Milestone M7: documentation (P0)

| ID | P | Item | Deps | Status |
|---|---|---|---|---|
| B-701 | P0 | README with a quick start (install → expose → HTTPS in three commands) | M3, M4 | todo |
| B-702 | P0 | docs/: installation, configuration reference, CLI reference, HTTPS, reverse proxy, static, operations, security, troubleshooting, upgrades, architecture, benchmarks; only implemented behavior | all | todo |

---

## Deferred (with reasons)

| ID | Item | Why deferred |
|---|---|---|
| D-01 | HTTP/3 (QUIC) | Adds quinn/h3 and substantial binary size. HTTP/2 covers the target workloads. Revisit after benchmarks. |
| D-02 | DNS-01 challenge / wildcard ACME certs | Requires a DNS provider API per vendor, which means plugin-like surface area. Manual wildcard certificates are supported. |
| D-03 | Remote admin API (TCP + token auth) | The local Unix socket plus SSH covers the need with no new attack surface. |
| D-04 | Zero-downtime *binary* upgrade (socket handoff) | Config reloads are already zero-downtime. A binary restart drains gracefully but briefly stops accepting. Socket handoff adds complexity; revisit if users need it. |
| D-05 | Auto domains via sslip.io-style DNS for domain-less `expose` | Depends on a third-party DNS service and shared rate limits. |
| D-06 | On-the-fly compression of proxied responses | Most app frameworks compress themselves; adds CPU and buffering risk. |
| D-07 | OCSP stapling | Let's Encrypt ended OCSP in 2025. Low value. |
| D-08 | ACME profiles / short-lived certs, ARI-driven renewal timing | Supported by instant-acme; add once basic renewal is proven. |
| D-09 | Brotli on-the-fly | Precompressed `.br` files are served; an on-the-fly encoder adds size. |

## Intentionally unsupported

Plugin ecosystem, cloud control plane, hosted SaaS, web dashboard, Kubernetes orchestration, a proprietary CA, and dependencies on any specific application platform.

## Known limitations (kept current)

- Listener port or bind changes need a restart, not a reload. Reload reports this.
- When a host has no certificate yet (first issuance pending), HTTPS handshakes for it fail until issuance completes. The HTTP redirect is still served.

## Next task

**B-101**: `edge run` with listeners and graceful shutdown. Then B-102, B-103 and onward through M1.
