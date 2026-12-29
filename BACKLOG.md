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

**How to verify everything locally:**

```bash
RESOLVER_BIN=/path/to/resolver EDGE_REQUIRE_RESOLVER=1 EDGE_REQUIRE_PEBBLE=1 cargo test
```

```bash
sudo env "PATH=$PATH" EDGE_REQUIRE_ROOT=1 cargo test --test root_hardening
```

```bash
node scripts/ui-smoke.mjs
```

```bash
RESOLVER_BIN=/path/to/resolver node scripts/ui-vars-smoke.mjs
```

```bash
scripts/release.sh dist/out && scripts/rc-verify.sh dist/out <version> [old-edge-binary]
```

With the `REQUIRE` flags, missing Pebble, Resolver or root fails the tests instead of skipping them.

**Last full run (2026-12-28, 0.2.0-rc.3):** 103 tests pass (40 unit, 63 integration, as root with Pebble and a real Resolver 0.4.3). Both browser tests pass, `cargo clippy --all-targets -- -D warnings` is clean, `cargo audit` is clean, and `rc-verify` passes.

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
| B-508 | P0 | Signed releases (minisign or Sigstore), verified by `edge upgrade` | todo | Raised to P0 in M10 (now B-1019). SHA-256 from the same origin detects corruption, not a compromised release host. |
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
| B-907 | P0 | UI Variables screen: Applications matrix, References, Grants; not-configured and unhealthy states | B-905 | done | The browser smoke test covers the not-configured state; `scripts/ui-vars-smoke.mjs` automates the configured flows against a real Resolver (B-912). |
| B-908 | P0 | Environment-specific mappings, with Resolver-enforced separation | B-904 | done | e2e: dev and prod refs differ; a dev-only key is `forbidden` on prod; the prod app key is refused the dev mapping |
| B-909 | P0 | Graceful degradation: no config; configured but unreachable; Resolver stops mid-run | B-905 | done | `works_without_resolver`, `unreachable_resolver_degrades_gracefully`, e2e tail |
| B-910 | P0 | No-leak guarantee | B-904 | done | e2e asserts that sentinel secrets, a password-bearing value and all API keys appear in none of: CLI and API output, server log, audit trail, config, state files. **This test found and fixed a real leak:** a rejected mistaken input was echoed into the audit trail and log. |
| B-911 | P1 | Persistence across Edge restart | B-905 | done | e2e (mappings live in Resolver) |
| B-912 | P1 | Automate configured-state Variables UI flows in the browser test (needs Node Resolver in the UI CI job) | B-907 | done | `scripts/ui-vars-smoke.mjs` runs in the CI UI job with a real Resolver and checks 32 responses for leaks |
| B-913 | P1 | Edit grants from Edge (`resolver.grant` / `ungrant`) | B-904 | deferred | Decided in M10: Grants are Resolver's authorization model, and Edge won't be a second one |
| B-914 | P2 | Live-update helper for apps that can't embed the resolver client (e.g. restart on mapping change via `resolver.watch`) | B-906 | deferred | Decided in M10: it would make Edge a process supervisor. A running process's environment can't change; restart to pick up new values. |

**Integration requirements for Resolver** (not worked around in Edge):

- **RQ-1:** test `reveal` permission without revealing.
- **RQ-2:** paging for `resolver.list`.
- **RQ-3:** dry-run `put`.
- **RQ-4:** roles or groups for grants.

## M10: production readiness (v0.2.0)

This milestone proves readiness rather than adding features. Baseline: `claude/edge-initial` at `0c45265`, which contains v0.1, the port-race fix `d769f42` and the Resolver integration. `main` (`f07f926`) lacks those, and no tags exist (B-509). Work is on `claude/edge-readiness-v0.2`. The release candidate is **0.2.0-rc.3**.

| ID | Pri | Item | Status | Evidence / decision |
|---|---|---|---|---|
| B-1001 | P0 | `edge doctor [--json] [--strict]`: PASS/INFO/WARN/FAIL per check with a remedy. Edge health is kept separate from the optional Resolver integration. | done | `tests/doctor.rs` (3). Regression fixed: the UI check reported PASS when another process held the UI port (`tests/resilience.rs`). |
| B-1002 | P0 | `edge preflight [--external]`: ports, permissions, DNS, backups. Never claims inbound reachability (`UNTESTED`). | done | `tests/doctor.rs` |
| B-1003 | P0 | Resolver over real HTTPS: chain and hostname verification, private CA (`ca_file`, fails closed), DNS failure, timeout, malformed responses, restart recovery | done | `tests/resolver_https.rs` (real Resolver behind a TLS-terminating Edge, loopback). Not verified across the internet (needs a VPS). |
| B-1004 | P0 | Authority boundaries and no-leak, with sentinel secrets in every sink (API, browser, CLI, logs, config, state) | done | `tests/security_boundaries.rs`, `scripts/ui-vars-smoke.mjs` (32 responses checked) |
| B-1005 | P0 | `vars exec` scrutiny: app key only, no values on argv or disk, exit code and signals pass through, fail-closed start, pinned Resolver | done | `tests/security_boundaries.rs`, `tests/vars.rs`, `tests/root_hardening.rs` |
| B-1006 | P0 | Backup and restore of Edge-owned state with full disaster recovery | done | `tests/backup.rs`: real Pebble certificate, real Resolver. The installation and the CA are destroyed, then restored: same certificate, history, audit and UI password. Privilege-separated as root (`tests/root_hardening.rs`). |
| B-1007 | P0 | Failure injection: concurrent writers, connection limit, disk full, crash debris, truncated bundle, DNS failure, UI port conflict | done-weak | `tests/resilience.rs` (6). The disk-full case needs root and a tmpfs; it runs where the suite runs as root. |
| B-1008 | P0 | Independent security review, fix critical and high findings | done | Three rounds (review, adversarial re-verification, third pass). C1/C2/H1/H2/H4/M1–M4 fixed; H3 mitigated. See [docs/SECURITY.md](docs/SECURITY.md#02-security-review). Tests: `tests/root_hardening.rs` (6, as root), `tests/review_fixes.rs` (5). |
| B-1009 | P0 | Dependency audit | done | `cargo audit` in CI. RUSTSEC-2026-0009 (`time`) fixed; MSRV 1.88. |
| B-1010 | P1 | Tamper-evident audit trail (hash chain or append-only sink); audit reload and route tests | todo | M5 residual: the edge process can rewrite its own audit file. |
| B-1011 | P2 | Directory redirect with `strip_path` drops the route prefix (could emit `//name/`) | todo | L4 from the review; reported, not yet reproduced. |
| B-1012 | P2 | Drop or overwrite client `Forwarded` / `X-Real-IP` | todo | L5 |
| B-1013 | P1 | Per-application allowlist of variable names for `vars exec` | todo | H3 residual: the deny-list can't be complete. |
| B-1014 | P0 | Release engineering: reproducible artifacts, artifact verification, upgrade from v0.1.0, aarch64 run | done | Two builds of the same commit from different directories were bit-identical (all 4 SHA-256s). `scripts/rc-verify.sh` passed for rc.2 and rc.3: checksums, tarballs, static ELF, both binaries serve (aarch64 under qemu-user), `install.sh` from a release tree and refusal of a tampered binary, upgrade 0.1.0 → RC via download and checksum, then rollback. Also fixed: `release.sh` ignored `CARGO_TARGET_DIR`. |
| B-1015 | P0 | Performance regression against v0.1.0 | done | `bench/results/20261228-0530.md`: all workloads within ±4 %. Binary 7.5 → 8.2 MB, idle RSS +0.5 MB. Resolver configured but idle costs +120 kB, 0 CPU, no connections. |
| B-1016 | P0 | ACME CA switch (staging → production) replaces certificates immediately | done | Found while writing the deployment checklist. `tests/acme.rs` `switching_acme_directory_replaces_certificates_now` fails without the fix. |
| B-1017 | P0 | Production docs: DEPLOYMENT (checklist with commands and expected output), OPERATIONS, SECURITY, BACKUP-RESTORE, RESOLVER-INTEGRATION | done | [docs/](docs/) |
| B-1018 | P0 | Real-server verification: systemd lifecycle, `edge` user and sandbox, public DNS and firewall, Let's Encrypt staging then production, remote Resolver over the internet, reboot | todo | **Needs a public VPS.** None of these can be proven in a container. Steps are in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). Includes B-410 and B-210. |
| B-1019 | P0 | Signed releases (was B-508), verified by `install.sh` and `edge upgrade` | todo | The largest remaining supply-chain gap. |
| B-1020 | P2 | Layout with a root-owned config directory and an edge-owned state directory: management commands switch to the service user, who can't write the config | todo | Found in review round 3. The standard install isn't affected. |

**Decisions:**

- **B-913 (edit grants in Edge): deferred permanently.** Grants are Resolver's authorization model, and Resolver already provides `resolver grant` / `ungrant`. Edge would become a second authorization system.
- **B-914 (live-restart helper): deferred.** `vars exec` replaces the process, so restarting on mapping changes would make Edge a process supervisor (new architecture). Applications that need live values use the resolver client's `watch`.
- **Rollback:** binary rollback is root-CLI only. The UI may only request upgrades to newer releases.
- **Release location:** `release_url` is no longer read from the config, where it is ignored with a warning. A mirror is set with `EDGE_RELEASE_URL` in root's service environment.

## Reproducibility (B-507)

Two clean `cargo zigbuild --locked --release --target x86_64-unknown-linux-musl` builds of the same commit, in separate target directories, with the `release.sh` flags (`SOURCE_DATE_EPOCH`, `--remap-path-prefix`):

- Result (2026-12-28): **both builds are byte-identical**, SHA-256 `5907e04e6799957741024018bd69a412286220afd7d15ea910503c4c6e787b85`.
- Limitation: same machine and same toolchain (Rust 1.100.1, zig from the `ziglang` pip package). Reproducing across machines hasn't been tested; a pinned toolchain in CI is the next step.

---

## Deferred (with reasons)

| ID | Item | Why deferred |
|---|---|---|
| D-01 | HTTP/3 (QUIC) | Adds quinn/h3 and substantial binary size. HTTP/2 covers the target workloads. Revisit after real-world use. |
| D-02 | DNS-01 through providers other than Cloudflare | Each provider is its own API, which means plugin-like surface area. Cloudflare DNS-01 and wildcards are implemented (B-1105). |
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
- **Upgrade helper path.** It watches `/var/lib/edge/upgrade-request.json`. A custom `state_dir` breaks UI-triggered upgrades, and the helper's health check always uses `/var/lib/edge/admin.sock`.
- **Validation scope.** Each config change is validated against the whole file. If an unrelated route's static root was deleted, changes are refused until it's fixed (the error names the route).

## Next tasks (in order)

1. **B-1018:** run [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) end to end on a public VPS (x86_64 and arm64): the systemd lifecycle, Let's Encrypt staging then production, reboot, a remote Resolver, UI upgrade through the helper. Record the results here.
2. **B-509:** tag and publish. v0.1.0 at `d769f42` was approved, but the tag push was refused by this session's git proxy (HTTP 403). Publishing 0.2.0 needs the owner's go-ahead. Merging `claude/edge-initial` into `main` is also the owner's call.
3. **B-1019:** signed releases.
4. **B-1010, B-1013:** tamper-evident audit; per-application variable allowlist.
5. **B-604:** soak test, WebSocket throughput, benchmark on real arm64 hardware.

## M11: Caddy parity for the first production migration (0.2.0-rc.4)

| ID | P | Item | Status | Evidence |
|---|---|---|---|---|
| B-1101 | P0 | Route matching on the normalized path (percent-encoding, `//`, dot segments could bypass a path block) | done | `urlpath::tests`, `proxy::blocked_paths_cannot_be_disguised` |
| B-1102 | P0 | `redirect` and `respond` routes | done | `proxy::redirect_body_limit_and_compression`, blocked-path test |
| B-1103 | P0 | `max_body_bytes` (declared and chunked bodies) | done | same test |
| B-1104 | P0 | `compress` for proxied responses | done-weak | `proxy::proxied_responses_are_compressed_when_asked`; streaming flush has no dedicated test; gzip only (Caddy also offers zstd) |
| B-1105 | P0 | DNS-01 through Cloudflare, wildcard `tls = "auto"` | done-weak | `acme::dns01_issues_a_wildcard_and_removes_the_record` (Pebble and a fake Cloudflare API). Not run against real Cloudflare. Propagation is a fixed wait. |

## M12: environment files (0.2.0-rc.5)

| ID | P | Item | Status | Evidence |
|---|---|---|---|---|
| B-1201 | P0 | Byte-preserving `.env` parser and editor | done | `envfile::tests` |
| B-1202 | P0 | Root helper with allowlist, stale-write refusal, backups, audit (ADR-0004) | done | `tests/env.rs` |
| B-1203 | P0 | CLI, API and Environment screen | done-weak | CLI and API in `tests/env.rs`; remote-session refusal in `tests/acme.rs` (`remote_ui_requires_https_domain_and_password`). The screen was driven once in Chromium, not yet in `ui-smoke.mjs`. |
| B-1204 | P0 | Discovery of files and apply commands | done-weak | Parsing is unit-tested; apply commands have not been run against a real host. |
| B-1205 | P0 | No host-specific discovery defaults: `/opt` and `/srv`, plus systemd and compose; other directories as `roots` in `env.toml` (`--root` is recorded) | done | `tests/env.rs` `discover_remembers_roots`. Hosts that relied on the old `/etc/<stack>` defaults add them once as `roots`. |

## M13: authority fixes found by code review

| ID | P | Item | Status | Evidence |
|---|---|---|---|---|
| B-1301 | P0 | Remote UI sessions could repoint `[resolver]` or move `state_dir` (guard matched only `ui:`); now only `cli`/`cli-offline` may | done | `manage::tests::only_the_host_operator_moves_state_or_resolver`, `tests/acme.rs` remote case |
| B-1302 | P0 | `dns_api_token_file` is host-operator only: the UI could make Edge send any file it can read to Cloudflare as a bearer token | done | same unit test |
| B-1303 | P1 | Secret locations of pruned config versions are kept in `history/secret-paths`, so ageing a key's location out of the 50-version history and restarting cannot make it servable | done | `config::tests::pruned_history_keeps_secret_locations` |
