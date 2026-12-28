# Architecture

One process, one binary, one config file. Decisions are recorded in [adr/](adr/):

- [0001: Rust, hyper and rustls on proven libraries](adr/0001-implementation-approach.md)
- [0002: management API and UI](adr/0002-management-api-and-ui.md)

```
                    ┌────────────────────────── edge (one process) ──────────────────────────┐
 :80  ───────────▶  │ HTTP listener ── ACME HTTP-01 responder ── redirect to HTTPS ─┐          │
 :443 ───────────▶  │ TLS listener (rustls, SNI resolver, TLS-ALPN-01) ─────────────┤          │
                    │                                                               ▼          │
                    │            Router (host: exact > wildcard > any; longest path)          │
                    │               │                         │                                │
                    │        Reverse proxy                Static files                         │
                    │  (pooled hyper client, health,   (single blocking hop,                   │
                    │   round-robin, WebSocket tunnel)   gzip cache, ranges)                   │
                    │                                                                         │
                    │  Background: certificate manager · health checker · metrics sampler    │
                    │                                                                         │
 admin.sock (CLI) ▶ │ Management API /api ──▶ manage.rs ──▶ edge.toml (lock, atomic, history) │
 127.0.0.1:9180  ▶  │   ▲ (UI: session + CSRF)          └──▶ audit.jsonl                      │
                    │   └ embedded UI assets                         reload ──▶ new Runtime   │
                    └─────────────────────────────────────────────────────────────────────────┘
```

## Modules (`src/`)

| Module | Responsibility |
|---|---|
| `config.rs` | Config model, validation, `ConfigStore` (flock, atomic write, history, rollback) |
| `manage.rs` | The management operations (create, update, enable, remove routes; settings; config text; rollback) and the audit trail. These are shared by every interface. |
| `api.rs` | The `/api` router and read models (overview, routes, certificates, logs, system) |
| `admin.rs` | Unix-socket transport for the API, and the client used by the CLI |
| `ui.rs` | UI transport: assets, login links, passwords, sessions, CSRF, Host checks |
| `server.rs` | Listeners, TLS acceptor, request dispatch, reload, connection limit, health and metrics loops, graceful shutdown |
| `proxy.rs` | Upstream pools and health state (kept across reloads), forwarding, upgrades |
| `files.rs` | Static file resolution and serving |
| `certs.rs` | PEM and DER handling, the atomic certificate store, the SNI resolver |
| `acme.rs` | Issuance and renewal, persisted per-domain status, backoff |
| `log.rs` | Structured event ring buffer (with long-poll) and stderr output |
| `ops.rs` | install, upgrade, rollback, update check, UI upgrade requests |
| `cli.rs` | Argument parsing and commands |

## State and authority

- **Routing intent** lives only in `edge.toml`. The daemon and the offline CLI both write it, always through `ConfigStore::update`, which takes an exclusive flock, validates fully, archives the previous version and replaces the file atomically.
- **The running configuration** is an immutable `Runtime` snapshot behind an `ArcSwap`. A reload builds a new snapshot and swaps the pointer. Requests already holding the old snapshot finish with it. Upstream health state is keyed by URL and health path, and carries over between snapshots.
- **Certificates** live in `/var/lib/edge/certs`. In memory they're an `ArcSwap<HashMap>`; disk is the source of truth when the process starts.
- **Transient state** stays in memory: logs ring, sessions, metrics, health. It's lost on restart by design.

## Dependencies

All are established crates, and all are in `Cargo.toml`:

- **Async runtime and HTTP:** tokio, hyper, hyper-util, hyper-rustls
- **TLS and crypto:** rustls, aws-lc-rs, webpki-roots
- **Certificates and ACME:** instant-acme, rcgen
- **Config and data:** serde, serde_json, toml, arc-swap
- **Compression and HTTP dates:** flate2 (zlib-rs backend), httpdate
- **System calls:** libc

There's no CLI framework: the parser is about 50 lines. There's no logging framework and no frontend framework.
