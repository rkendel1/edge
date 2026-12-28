# ADR 0001: Implementation approach for `edge`

Status: Accepted, 2026-12-28.

## Context

`edge` aims to give people the everyday Caddy experience (automatic HTTPS, a reverse proxy, static files) as one small precompiled binary. The CLI should do the config work, so nobody has to write proxy configuration by hand. The project is standalone and has no dependency on any other product.

The repository was empty when work started, so there was no existing code to extend.

## Evidence gathered (measured in this session unless noted)

Measurement host: 4 vCPU Linux x86_64 container, 15 GiB RAM. Idle RSS means the process listening with one reverse-proxy site configured, read from `/proc/<pid>/status` 4 s after start.

| Candidate | Language | License | Binary (linux/amd64) | Idle RSS | ACME | Static files | Notes |
|---|---|---|---|---|---|---|---|
| Caddy 2.10.2 (official release) | Go | Apache-2.0 | 44.4 MB | 44.5 MB, 10 threads | HTTP-01, TLS-ALPN-01, DNS-01 | yes | Functional baseline. Caddyfile + JSON config + admin API. |
| rpxy 0.14.1 (built from source, default features) | Rust (hyper, rustls, aws-lc-rs, quinn) | MIT | 10.9 MB | 19.1 MB, 7 threads | TLS-ALPN-01 only | **no** | Proxy only. TOML config, no route-management CLI. Not on crates.io. |
| Sōzu 2.3.8 | Rust (custom mio parser) | **AGPL-3.0** | not measured yet: build additionally requires `protoc` | — | none built in (separate tool) | no | Multi-process worker model with a protobuf command channel. |
| Pingora 0.9.1 | Rust | Apache-2.0 | n/a (a library, not a server) | — | none | no | A framework for building proxies. BoringSSL/OpenSSL first, rustls experimental. |

Caddy features checked from its documentation and from experience with it: the Caddyfile, the JSON admin API on `localhost:2019`, CertMagic, and a plugin system that requires custom builds (`xcaddy`).

## Options considered

1. **Extend rpxy.** It already has the closest feature set. But it has no static file serving, only supports the TLS-ALPN-01 challenge, ships no route-management CLI, isn't published on crates.io, and pulls in HTTP/3, caching and post-quantum features by default. We'd have to change its config model, add a CLI, add static serving and HTTP-01 support, and carry a fork. We'd end up owning most of a fork anyway, while still carrying features we don't need.
2. **Build on Pingora.** It's a framework rather than a product: no ACME, no static serving, no config UX, and its TLS stack defaults to BoringSSL/OpenSSL. That conflicts with "small, minimal dependencies".
3. **Fork or extend Sōzu.** AGPL licensing, no ACME, and an operational model (worker processes plus a command socket using protobuf) that is the opposite of "less operational burden".
4. **New Rust binary on proven libraries** (tokio, hyper 1.x, hyper-util, rustls with *ring*, instant-acme, rcgen). These are the same building blocks rpxy uses, without its feature surface. **Chosen.**
5. **Go** (net/http, autocert). Mature, but it would produce a binary of the same class as Caddy (Go runtime plus GC, 20 MB+ RSS), which removes the main resource advantage. Caddy already exists in Go.

## Decision

- **Language/runtime:** Rust stable, tokio multi-thread runtime. No GC, a small idle footprint, and a single static binary.
- **HTTP:** hyper 1.x with hyper-util's auto server (HTTP/1.1 + HTTP/2 via ALPN) and its legacy pooled client for upstreams. No custom HTTP parser.
- **TLS:** rustls with the *ring* provider, chosen over aws-lc-rs because ring builds without cmake or a C toolchain beyond `cc`, which keeps cross-compilation simple. No custom crypto. Certificates are selected per SNI by our resolver, which also serves TLS-ALPN-01 challenge certificates.
- **ACME:** instant-acme (RFC 8555 client, ARI support) on our own hyper/rustls client with embedded Mozilla roots (webpki-roots), so we don't depend on the host's trust store. rcgen for CSRs and challenge certificates. HTTP-01 and TLS-ALPN-01. DNS-01 is deferred (see backlog).
- **Config:** a single TOML file (`/etc/edge/edge.toml`) is the only authority for routing intent. The CLI edits it under an flock, validates before writing, writes atomically, and archives every previous version for rollback. The daemon only reads it.
- **Runtime state** lives separately under `/var/lib/edge`: certificates, the ACME account, issuance status, and the admin socket.
- **Administration:** a Unix domain socket (mode 0600) speaking HTTP/JSON. It can't be reached from the network at all. Remote administration is intentionally unsupported in v1 (use SSH). That satisfies "no unauthenticated remote admin" without adding an authentication system.
- **No plugin system, no database, no control plane, no container requirement.**
- **HTTP/3:** deferred. It adds a QUIC stack (quinn) and significant binary size, and HTTP/1.1 + HTTP/2 covers the target workloads. We'll revisit once the core is proven.

## Consequences

- We own a small amount of integration code (routing, proxy glue, static serving, cert lifecycle) and rely on audited libraries for every protocol and all crypto.
- Feature parity with Caddy is explicitly not a goal. What is unsupported is listed in BACKLOG.md.
- Binary size and memory targets are set in BACKLOG.md once we've measured our own build. We make no performance claims ahead of measurement.
