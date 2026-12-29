# edge

A small, single-binary web server and reverse proxy with automatic HTTPS and a built-in management UI.

It runs as one static executable of about 7.5 MB, using about 6 MB of memory when idle. There's no runtime, no database and no control plane. You expose an application with one command, and edge obtains and renews its certificate.

```
sudo edge install
sudo edge expose myapp 3000 --domain example.com
```

That's the whole setup:

- `https://example.com` now proxies to `127.0.0.1:3000`.
- Plain HTTP redirects to HTTPS.
- The certificate renews automatically.
- The configuration survives restarts and upgrades.

> **Status:** 0.2.0 release candidate (`0.2.0-rc.5`), not yet tagged. Everything below is implemented and covered by automated tests unless marked otherwise. [BACKLOG.md](BACKLOG.md) is the authoritative list of what is verified, partial, deferred or unsupported, with evidence.

## Quick start

1. **Install** on a Linux server (x86_64 or arm64):

   ```
   curl -fsSL https://github.com/rkendel1/edge/releases/latest/download/install.sh | sudo sh
   ```

   This downloads the binary, verifies its SHA-256, and runs `edge install`. That command creates the `edge` system user, writes `/etc/edge/edge.toml` and systemd units, and starts the service. (Alternatively, download a binary from Releases and run `sudo ./edge install`.)

2. **Point DNS** for your domain at the server, and open ports 80 and 443.

3. **Expose your app:**

   ```
   sudo edge expose myapp 3000 --domain example.com
   ```

4. **Check it:**

   ```
   edge status
   sudo edge cert list
   ```

   Want to see it in a browser? Run `sudo edge ui` for a one-time login link to the management UI. From your laptop, tunnel first: `ssh -L 9180:127.0.0.1:9180 you@server`.

Try the Let's Encrypt staging CA first with `sudo edge install --staging`, to avoid production rate limits while testing.

## What it does

| Area | Capabilities |
|---|---|
| HTTPS | ACME (Let's Encrypt or any RFC 8555 CA) with HTTP-01, TLS-ALPN-01 and DNS-01 (Cloudflare, for wildcards); automatic issuance and renewal; HTTP→HTTPS redirects; persisted backoff and rate-limit awareness; manually supplied certificates; SNI; HTTP/2; post-quantum key exchange (X25519MLKEM768) |
| Reverse proxy | Streaming in both directions (no body buffering), WebSockets, host and path routing, path stripping, redirects, path blocking, request size limits, gzip, multiple upstreams (round-robin), active and passive health checks, retries for bodiless requests, timeouts (502/504), header rules, HTTPS upstreams |
| Static files | Index files, SPA fallback, optional directory listings, ETag/Last-Modified/304, Range requests, gzip (on the fly, cached) and precompressed `.br`/`.gz`, traversal and symlink-escape protection |
| Operations | Zero-downtime config reload, graceful shutdown, versioned config with rollback, audit trail, health/status/logs, verified binary upgrade with automatic rollback, systemd hardening |
| Management | CLI and embedded web UI over the **same** management API; the UI listens on localhost only, needs authentication, and allows remote access only through an explicit HTTPS domain plus a password |
| Variables (optional) | Central per-application, per-environment variable mappings stored in [@appport/resolver](https://github.com/rkendel1/resolver): browse, set, history, rollback, secret rotation and permission tests. Values and secrets never pass through Edge's UI, logs or storage. Edge works fully without it ([docs/variables.md](docs/variables.md)) |
| Environment files (optional) | Read and change the host's `.env` files from the CLI or UI through a separate, opt-in root helper with a root-owned allowlist, stale-write refusal, backups and audit; found through systemd units, compose projects and configurable search directories. Values do pass through Edge here, so it is off unless installed ([docs/environment.md](docs/environment.md)) |

## Management UI

The UI is compiled into the binary: plain HTML, CSS and JavaScript, with no Node.js on the server. It covers eight screens:

- **Overview:** health, version, uptime, CPU and memory, routes, upstreams, certificates, recent errors and events.
- **Routes:** add, edit, enable, disable, remove and connectivity-test routes, and view each route's logs.
- **Certificates:** issuer, expiry, renewal attempts, errors with concrete fixes, and retry.
- **Variables:** Resolver mappings per application and environment, when `[resolver]` is configured.
- **Environment:** the host's `.env` files, when the root helper is installed; never over a remote session.
- **Logs:** live, with filters by level, category, route and text.
- **Settings:** common settings as a form, plus a validated config editor, history with restore, and the audit trail.
- **System:** version and build, resources, update check, upgrade and rollback.

See [docs/management-ui.md](docs/management-ui.md).

## Performance

Measured against Caddy 2.10.2 on the same 4-vCPU host, with identical workloads and pinned CPUs (`bench/run.sh`). Full results and method are in [docs/benchmarks.md](docs/benchmarks.md).

| | Caddy 2.10.2 | edge 0.1 |
|---|---|---|
| Binary | 44.4 MB | 7.5 MB |
| Idle memory | 41.4 MB | 5.8 MB |
| Startup | 162 ms | 15 ms |
| Reverse proxy, HTTP/1.1, 64 connections | 21.1k req/s, p99 9.9 ms | 61.6k req/s, p99 2.1 ms |
| HTTPS proxy, HTTP/2 | 15.3k req/s | 48.4k req/s |
| 1 GiB streamed through the proxy, peak memory | 44.8 MB | 6.3 MB |

These are numbers from one machine, not universal claims. Run `bench/run.sh` on your hardware.

## Documentation

- [Production deployment and checklist](docs/DEPLOYMENT.md)
- [Installation, first deployment, upgrades](docs/install.md)
- [Configuration reference](docs/configuration.md), including reverse proxy, static files, domains and HTTPS
- [CLI reference](docs/cli.md)
- [Management UI](docs/management-ui.md)
- [Variables via @appport/resolver (optional)](docs/variables.md)
- [Environment files (optional root helper)](docs/environment.md)
- [Operations and troubleshooting](docs/OPERATIONS.md)
- [Backup and restore](docs/BACKUP-RESTORE.md)
- [Security](docs/SECURITY.md)
- [Resolver integration in production](docs/RESOLVER-INTEGRATION.md)
- [Architecture](docs/architecture.md) and decision records in [docs/adr/](docs/adr/)
- [Benchmarks](docs/benchmarks.md)

## Not goals

edge doesn't try to reproduce all of Caddy. It deliberately has:

- no plugin system
- no cloud control plane
- no Kubernetes integration
- DNS-01 (wildcard certificates) through Cloudflare only
- no HTTP/3 yet

The reasons are recorded in [BACKLOG.md](BACKLOG.md#deferred-with-reasons).

## Building

You need Rust stable. Then:

```
cargo build --release
```

Static Linux release binaries for both architectures come from `scripts/release.sh` (cargo-zigbuild).

Tests:

```
cargo test
```

The ACME tests need Pebble; see `tests/acme.rs`. For the browser test:

```
node scripts/ui-smoke.mjs target/debug/edge
```

License: Apache-2.0.
