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

Decisions are recorded in [docs/adr/](docs/adr/):

- ADR-0001: Rust, hyper, rustls/aws-lc-rs, instant-acme; a TOML file is the config authority.
- ADR-0002: one management API serving both the CLI and the UI, the UI security model, and the service identity.

**How to verify everything locally:** `cargo test` (set `RESOLVER_BIN` and `EDGE_REQUIRE_RESOLVER=1` to require the real-Resolver tests) runs 34 unit tests and 34 integration tests. The ACME tests use Pebble; set `EDGE_REQUIRE_PEBBLE=1` to fail instead of skip when it's missing. For the browser test: `node scripts/ui-smoke.mjs target/debug/edge`.

**Last full run (2026-12-28):** all 68 tests pass, the browser smoke test passes, and `cargo clippy --all-targets -- -D warnings` is clean.

---

## M0: foundations

| ID | P | Item | Status | Evidence |
|---|---|---|---|---|
| B-001 | P0 | Repo, Cargo project, ADR-0001, backlog | done | This file; docs/adr/0001 |
| B-002 | P0 | Config model, validation, upstream parsing | done | `config::tests` (8 tests) |
| B-003 | P0 | Durable store: flock, atomic write, history, rollback | done | `config::tests::store_*`, `invalid_update_leaves_file_untouched`, `invalid_file_on_disk_is_reported_not_overwritten` |
| B-004 | P0 | Certificate persistence: key and chain in one atomic file, `.prev`, validity and issuer parsing, key match | done | `certs::tests` (5 tests: mismatched key rejected, invalid never replaces valid, mode 0600, UTCTime and GeneralizedTime, issuer CN) |

## M1: serving traffic

| ID | P | Item | Status | Evidence |
|---|---|---|---|---|
| B-101 | P0 | Listeners, hyper auto (h1+h2), graceful shutdown | done | tests/acme.rs restart tests, tests/proxy.rs reload test |
| B-102 | P0 | Router: exact > wildcard > any host; longest path prefix | done | `server::tests::routing_precedence`, `proxy::path_routing_and_strip_path` |
| B-103 | P0 | Streaming proxy, hop-by-hop stripping, X-Forwarded-*, strip_path, header rules | done | `proxies_with_forwarded_headers_and_strips_hop_by_hop`; 256 MiB upload and download with peak RSS of about 17 MB |
| B-104 | P0 | WebSocket / HTTP/1.1 upgrade tunnel | done | `websocket_round_trip` (20 messages plus a 1 MiB binary) |
| B-105 | P0 | Round-robin, passive failure marking, retry of bodiless requests | done | `round_robin_and_failover` |
| B-106 | P0 | Active health checks (HTTP path or TCP), state kept across reloads, immediate check after reload | done | `unknown_host_gets_404_and_health_check_path_is_used`, `management::ui_and_cli_share_state…` (health reported only after a real check) |
| B-107 | P0 | Timeouts and 502/504 | done-weak | 502 and 504 are tested. The client header-read timeout (30 s) is configured but has no dedicated test. |
| B-108 | P0 | Static: safe paths, index, SPA, listing | done | `blocks_traversal_dotfiles_and_symlink_escape` (10 vectors), `spa_fallback_and_directory_listing` |
| B-109 | P0 | ETag, Last-Modified, 304, Range, Cache-Control | done | `conditional_and_range_requests` |
| B-110 | P0 | gzip (cached, invalidated on change), precompressed sidecars, streaming for large files | done | `gzip_on_the_fly_and_precompressed`, `large_static_file_is_streamed` (300 MiB) |
| B-111 | P0 | Hot reload; invalid config rejected, old config kept | done | `reload_does_not_drop_inflight_requests`, `invalid_reload_keeps_running_config` |

## M2: HTTPS

| ID | P | Item | Status | Evidence |
|---|---|---|---|---|
| B-201 | P0 | SNI resolver, h2 ALPN, unknown SNI refused | done | `tls::manual_certificate_sni_alpn_and_redirect` |
| B-202 | P0 | Manual certificates, hot-swapped on reload | done | `reload_picks_up_replaced_certificate_and_rejects_broken_one` |
| B-203 | P0 | HTTP→HTTPS 308 redirect; plain-HTTP routes | done | tls and acme tests |
| B-204 | P0 | ACME account persisted (0600); custom CA root | done | `acme::http01_issuance_persists_across_restart` |
| B-205 | P0 | HTTP-01 | done | same test (against Pebble) |
| B-206 | P0 | TLS-ALPN-01 | done | `tls_alpn01_issuance` (against Pebble) |
| B-207 | P0 | Issuance → validate → atomic store → hot insert | done | Pebble tests; reused after graceful and kill -9 restarts |
| B-208 | P0 | Renewal while serving | done | `renewal_replaces_certificate_while_serving` (no failed requests during the swap) |
| B-209 | P0 | Persisted backoff, rate-limit floor, challenge alternation | done-weak | Backoff persistence across restart is tested against Pebble. Classifying `rateLimited` errors is code-reviewed only, because Pebble doesn't produce them. **Retry-After is not parsed**: a rate-limit error waits at least 1 h instead. |
| B-210 | P0 | Real Let's Encrypt staging run | partial | `scripts/acme-staging-test.sh` is written and syntax-checked. **It has never been run**, because this needs a public host with DNS and open ports 80/443. Next step: run it on a VPS and record the output here. |

## M3: CLI and administration

| ID | P | Item | Status | Evidence |
|---|---|---|---|---|
| B-301 | P0 | CLI parser, `--config`, `EDGE_CONFIG` | done | tests/cli.rs |
| B-302 | P0 | `expose` (port, host:port, URL, directory) | done | `expose_update_remove_with_running_server`, `static_expose_and_cli_without_running_server` |
| B-303 | P0 | `route list`, `update`, `remove`, `enable`, `disable`, `test` | done | tests/cli.rs, tests/management.rs |
| B-304 | P0 | `validate`, `config history`, `config rollback`, `config audit` | done | tests/cli.rs, tests/management.rs |
| B-305 | P0 | Admin Unix socket (0600) serving the `/api` router | done | `admin_interface_is_local_only` (mode 0600; only the configured TCP ports listen; UI on 127.0.0.1) |
| B-306 | P0 | `status`, `health`, `cert list`, `cert retry`, `logs` (filters, follow), `reload` | done | tests/cli.rs, tests/acme.rs (diagnostic hint asserted) |
| B-307 | P0 | Mutations go through the API when running, through the same `manage.rs` ops when stopped | done | `static_expose_and_cli_without_running_server`, parity tests |
| B-308 | P0 | Structured event log: levels, categories, per-route filter, long-poll | done | `log::tests::filtering`, management log tests |

## M4: install, upgrade, operations

| ID | P | Item | Status | Evidence |
|---|---|---|---|---|
| B-401 | P0 | `edge install`: binary, config (never overwritten), hardened units, `edge` user, ownership | done-weak | `install_into_root_is_idempotent_and_preserves_config` covers file layout, unit contents and config preservation (`--root` mode). **Not run on a real systemd host:** user creation, chown, `systemctl enable --now`, and the unit hardening actually working. Next: VM test (B-410). |
| B-402 | P0 | `edge upgrade`: SHA-256 check, self-check, `.prev` kept, restart, auto-rollback | done-weak | `upgrade_verifies_and_rollback_restores` covers a checksum mismatch, a broken binary, a good upgrade, and byte-identical `.prev`. **Not tested:** download from a release server (no release exists yet; redirects are handled in code), and restart with health-check-driven auto-rollback under systemd. |
| B-403 | P0 | `edge rollback` | done-weak | Swap tested, including rolling back the rollback. systemd restart not tested. |
| B-404 | P0 | `edge version` with commit and platform | done | `version_and_help` |
| B-405 | P0 | Process restart: config and certificates intact | done | `http01_issuance_persists_across_restart` (graceful and kill -9) |
| B-406 | P1 | `max_connections` limit | done-weak | Implemented with a semaphore at accept time. No test saturates it. |
| B-410 | P0 | Real-systemd install, upgrade and rollback test in a VM | todo | Needs a VM or a systemd container. Not possible in the build sandbox. |

## M5: distribution

| ID | P | Item | Status | Evidence |
|---|---|---|---|---|
| B-501 | P0 | Static musl builds for x86_64 and aarch64 (cargo-zigbuild) | done-weak | Both built in this environment: x86_64 is 7.5 MB, aarch64 is 6.0 MB, both `statically linked` per `file`. The aarch64 binary **hasn't been executed** here (no ARM host or qemu). |
| B-502 | P0 | `scripts/release.sh` (both targets, tarballs, SHA256SUMS) | done | Ran end to end in GitHub Actions (`cross` job, run 52213147609, success): both static binaries, tarballs and SHA256SUMS produced; x86_64 binary executed. |
| B-503 | P0 | CI workflow (fmt, clippy -D warnings, tests with Pebble required, browser test, cross builds, macOS) and tag-triggered release workflow | done-weak | The CI workflow is green on PR rkendel1/edge#1 (run 52213147609: test, cross, macos and ui jobs all succeed). The **release workflow** (on tag) hasn't run yet (B-509). |
| B-504 | P0 | `install.sh` (arch detection, checksum, `edge install`) | done-weak | Syntax only. There's no published release to install from yet. |
| B-505 | P1 | Optional FROM-scratch Docker image | done-weak | `dist/Dockerfile` is written but not built (no Docker daemon available here). |
| B-506 | P1 | macOS builds | done-weak | Builds and passes unit tests on GitHub's macOS runner (run 52213147609). Integration tests aren't run on macOS. Linux-only features (`/proc` metrics, systemd) report as unavailable. No macOS binaries are published yet. |
| B-507 | P1 | Reproducible builds (two clean builds have the same SHA-256) | done-weak | Identical on the same host (see "Reproducibility" below). Cross-machine reproducibility is untested. |
| B-508 | P1 | Signed releases (minisign or Sigstore), verified by `edge upgrade` | todo | SHA-256 from the same origin detects corruption, not a compromised release host. |
| B-509 | P0 | First tagged release v0.1.0 | todo | **Needs the owner's go-ahead:** it publishes artifacts. |

## M6: benchmarks

| ID | P | Item | Status | Evidence |
|---|---|---|---|---|
| B-601 | P0 | `bench/run.sh`: reproducible Caddy-vs-edge comparison | done | Pinned CPUs, same upstream, equivalent configs (gzip on both), fails fast on a startup error |
| B-602 | P0 | Workloads: static, proxy, 2 upstreams, 1,000 connections, HTTPS h2, TLS handshakes, 1 GiB streaming, idle, startup | done | `bench/results/20261228-0250.md`, summarized in `docs/benchmarks.md` |
| B-603 | P1 | Targets from the baseline | done | Measured, so these are targets to keep from now on, checked against Caddy 2.10.2: binary ≤ 20% of Caddy's (now 17%); idle RSS ≤ 20% (now 14%); proxy throughput ≥ 2× (now 2.9×); TLS handshake rate ≥ 1× (now 1.09×); streaming RSS stays flat (6 MB for 1 GiB). |
| B-604 | P1 | Not yet measured: WebSocket throughput, multi-hour soak, ARM64 performance | todo | |

## M7: documentation

| ID | P | Item | Status |
|---|---|---|---|
| B-701 | P0 | README with quick start | done |
| B-702 | P0 | docs: install, configuration, CLI, management UI, operations, security, architecture, benchmarks | done (describes implemented behavior only, with limitations stated) |

## M8: management API and web UI (core feature, ADR-0002)

| ID | P | Item | Status | Evidence |
|---|---|---|---|---|
| B-801 | P0 | `manage.rs` shared ops (validated, atomic, audited) and the `/api` router used by both CLI and UI | done | `manage::tests` (4), tests/management.rs |
| B-802 | P0 | Auth: one-time login links (`edge ui`), PBKDF2 password (`edge ui password`), sessions, CSRF, Origin and Host checks, lockout, CSP | done | `ui_is_served_and_requires_authentication`, `csrf_and_origin_are_enforced`, `password_login_lockout_settings_and_system`, `ui::tests` |
| B-803 | P0 | Screens: Overview, Routes (add, edit, enable/disable, remove, test, logs), Certificates, Logs (live, filters), Settings (form, editor, history, audit), System | done | `scripts/ui-smoke.mjs` drives every screen in Chromium and checks each change with the CLI, with zero console or CSP errors; also checked visually on desktop and mobile |
| B-804 | P0 | Remote access only via `ui_domain` (HTTPS, ACME) with a password; loopback-only `ui_listen` | done | `acme::remote_ui_requires_https_domain_and_password`, `manage::tests::settings_validation…` |
| B-805 | P0 | Audit trail (actor, action, outcome) in CLI and UI | done | management tests, smoke test |
| B-806 | P0 | Real runtime state: CPU and memory from `/proc`, connections, health only after real checks | done | `overview_reports_real_state` |
| B-807 | P1 | UI-triggered upgrade and rollback via a root systemd path unit | partial | The request file, the refusal without the helper (409 with hint), and `edge upgrade --from-request` are implemented. **The systemd trigger hasn't been exercised on a real host** (B-410). |
| B-808 | P1 | Update check (`<release_url>/latest` redirect) | done-weak | Version comparison is unit-tested. There's no published release to check against yet. |
| B-809 | P1 | Route-specific logs beyond access lines | done-weak | Filtering covers entries tagged with the route and messages that mention its upstreams, domains or root. That heuristic can include unrelated lines that mention the same upstream. |


## M9: centralized variables via @appport/resolver (optional integration, ADR-0003)

**Architecture:**

- **Resolver owns** values, secrets, revisions, grants, authorization and live resolution.
- **Edge owns** the management interface, the mapping convention (`ref://<env>/vars/<app>`, schema-restricted to `ref://` strings), status views, an export contract, and a process-start launcher.
- **Applications own** their variable names.
- **Independence:** no `[resolver]` section means no Resolver code path runs. No Node.js, AppPort or Boundry code is linked; the client is Rust over the existing hyper and rustls stack.

**Security requirements** (all tested in `tests/vars.rs` against a real Resolver 0.4.3):

- Edge never shows, returns, logs, audits or persists values or secret material, including `value` references.
- Edge has no reveal operation, and its own key needs no `reveal` grant.
- Mutations require the authenticated management API (session plus CSRF, or the root-only socket) and are audited without values.
- Resolver's grants enforce environment separation.
- Mistaken input, such as a value instead of a `ref://`, is never echoed.
- If Resolver is unavailable, Edge reports it explicitly and never substitutes stale values.

**Discovery evidence:** ADR-0003, docs/integrations/resolver-protocol.md. The wire protocol, authorization, schema enforcement and secret metadata were all observed on a real instance.

| ID | P | Item | Deps | Status | Evidence |
|---|---|---|---|---|---|
| B-901 | P0 | Integration discovery and ADR-0003 (protocol, authorization, consumers, remote management, gaps) | — | done | ADR-0003; protocol doc |
| B-902 | P0 | `[resolver]` config (url, api_key_file, environments, vars_prefix, timeout), validated; a missing key file is health, not a startup failure | B-901 | done | config validation; `unreachable_resolver_degrades_gracefully` |
| B-903 | P0 | Rust AppPort HTTP client (`src/resolver.rs`): envelopes, error classification, hints, no body logging, no caching | B-902 | done | e2e test against real Resolver |
| B-904 | P0 | Variables operations (`src/vars.rs`): overview, inspect, set/unset, mapping and reference history, rollback, list refs, set target, rotate secret, grants, access test, export, exec resolution; values stripped by `meta()` | B-903 | done | `vars::tests` (2), `real_resolver_end_to_end` |
| B-905 | P0 | Management API `/api/vars/*` via one `vars_dispatch`, shared by the API and the offline CLI; audit without values | B-904 | done | e2e (UI-API writes, CLI writes and audit contents) |
| B-906 | P0 | CLI `edge vars …` (status, list, inspect, set, unset, history, rollback, validate, export, exec, refs, target, rotate, grants) | B-905 | done | e2e test; manual run against a real Resolver (exec fails closed on a missing reference; the prod key is denied dev) |
| B-907 | P0 | UI Variables screen: Applications matrix, References, Grants; not-configured and unhealthy states | B-905 | done-weak | Browser smoke test covers the not-configured state. The configured screens were checked visually in Chromium against a real Resolver (no console errors other than the expected 403 on Grants without `admin`), but **the configured-state UI flows aren't automated yet** (B-912). |
| B-908 | P0 | Environment-specific mappings, with Resolver-enforced separation | B-904 | done | e2e: dev and prod refs differ; a dev-only key is `forbidden` on prod; the prod app key is refused the dev mapping |
| B-909 | P0 | Graceful degradation: no config; configured but unreachable; Resolver stops mid-run | B-905 | done | `works_without_resolver`, `unreachable_resolver_degrades_gracefully`, e2e tail |
| B-910 | P0 | No-leak guarantee | B-904 | done | e2e asserts that sentinel secrets, a password-bearing value and all API keys appear in none of: CLI and API output, server log, audit trail, config, state files. **This test found and fixed a real leak:** a rejected mistaken input was echoed into the audit trail and log. |
| B-911 | P1 | Persistence across Edge restart | B-905 | done | e2e (mappings live in Resolver) |
| B-912 | P1 | Automate configured-state Variables UI flows in the browser test (needs Node Resolver in the UI CI job) | B-907 | todo | |
| B-913 | P1 | Edit grants from Edge (`resolver.grant` / `ungrant`) | B-904 | deferred | Grants are Resolver's security model; viewing is enough for v1 (ADR-0003 RQ-4) |
| B-914 | P2 | Live-update helper for apps that can't embed the resolver client (e.g. restart on mapping change via `resolver.watch`) | B-906 | todo | Watch is available over HTTP as an SSE subscription (AppPort `/events`), but Edge doesn't use it yet. Must never claim live OS-env mutation. |

**Integration requirements for Resolver** (not worked around in Edge):

- **RQ-1:** test `reveal` permission without revealing.
- **RQ-2:** paging for `resolver.list`.
- **RQ-3:** dry-run `put`.
- **RQ-4:** roles or groups for grants.

## Reproducibility (B-507)

Two clean `cargo zigbuild --locked --release --target x86_64-unknown-linux-musl` builds of the same commit, in separate target directories, with the `release.sh` flags (`SOURCE_DATE_EPOCH`, `--remap-path-prefix`):

- Result (2026-12-28): **both builds are byte-identical**, SHA-256 `5907e04e6799957741024018bd69a412286220afd7d15ea910503c4c6e787b85`.
- Limitation: same machine and same toolchain (Rust 1.100.1, zig from the `ziglang` pip package). Reproducing across machines hasn't been tested; a pinned toolchain in CI is the next step.

---

## Deferred (with reasons)

| ID | Item | Why deferred |
|---|---|---|
| D-01 | HTTP/3 (QUIC) | Adds quinn/h3 and substantial binary size. HTTP/2 covers the target workloads. Revisit after real-world use. |
| D-02 | DNS-01 / wildcard ACME | Needs a DNS provider API per vendor, which means plugin-like surface area. Manual wildcard certificates are supported. |
| D-04 | Zero-downtime *binary* upgrade (socket handoff) | Config reloads are already zero-downtime. A binary restart drains gracefully but briefly refuses new connections. |
| D-05 | Automatic domains (sslip.io-style) for domain-less `expose` | Depends on a third-party DNS service and shared rate limits. |
| D-06 | Compressing proxied responses | Most apps compress themselves. It adds CPU and buffering risk. |
| D-07 | OCSP stapling | Let's Encrypt ended OCSP in 2025. |
| D-08 | ARI-driven renewal timing, ACME profiles | instant-acme supports them; add once fixed-window renewal is proven in production. |
| D-09 | Brotli on the fly | Precompressed `.br` files are served; an on-the-fly encoder adds size. |
| D-10 | Fast path for incompressible data in on-the-fly gzip | Caddy's compressor detects incompressible input quickly; edge's doesn't. It only matters for odd content types marked compressible. |
| D-11 | Remote admin over plain TCP with tokens | Replaced by the loopback UI plus SSH tunnel, or `ui_domain` with HTTPS and a password. No unauthenticated or plaintext path is planned. |

## Intentionally unsupported

Plugin ecosystem, cloud control plane, hosted SaaS, Kubernetes orchestration, a proprietary CA, and dependencies on any specific application platform. The management UI is deliberately not a dashboard product: no charts, no multi-server management.

## Known limitations (current)

- **Restart-only settings.** Changing listener ports, `bind`, `state_dir`, `max_connections` or `ui_listen` needs a restart; the CLI and UI say so.
- **First issuance.** While a host's first certificate is pending, HTTPS handshakes for it fail; the HTTP redirect still works.
- **Sessions.** UI sessions are in memory, so a restart logs everyone out.
- **Logs.** The log ring holds 5,000 events in memory. journald has the full history under systemd.
- **Metrics.** CPU and memory metrics are Linux-only (`/proc`).
- **Upgrade helper path.** It watches `/var/lib/edge/upgrade-request.json`. A custom `state_dir` breaks UI-triggered upgrades.
- **Validation scope.** Each config change is validated against the whole file. If an unrelated route's static root was deleted, changes are refused until it's fixed (the error names the route).

## Next tasks (in order)

0. **B-509:** publishing v0.1.0 was approved by the owner on 2026-12-28. The tag push was refused by this session's git proxy (HTTP 403), and creating it through the GitHub API needs explicit permission in the session. `d769f42` is CI-green and ready to tag.

1. **B-509:** first tagged release, v0.1.0. This needs the owner's go-ahead because it publishes artifacts. It unblocks verifying B-504, B-808 and B-402's download path.
2. **B-410:** real systemd VM test of install, upgrade, rollback, the UI upgrade helper (B-807) and the unit hardening.
3. **B-210:** Let's Encrypt staging run on a public VPS (`scripts/acme-staging-test.sh`).
4. **B-508:** signed releases.
5. **B-604:** soak test, WebSocket throughput, ARM64 benchmark.
