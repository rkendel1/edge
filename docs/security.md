# Security

## TLS

- **Library and crypto.** rustls with the aws-lc-rs crypto provider. There is no custom cryptography and no OpenSSL.
- **Protocols and key exchange.** TLS 1.2 and 1.3 with rustls's safe defaults. Hybrid post-quantum key exchange (X25519MLKEM768) is preferred when the client supports it.
- **Unknown host names.** A handshake for a host name with no certificate is refused (`unrecognized_name`), so there's no default certificate that would reveal which other names the server hosts.
- **Upstream verification.** HTTPS upstreams and the ACME server are verified against Mozilla's root store compiled into the binary, so trust doesn't depend on the host's CA bundle.

## Keys and certificates

- Private keys are stored with mode 0600 in `/var/lib/edge` (mode 0700), owned by the `edge` user.
- A key and its chain are written atomically as one file. A new certificate is stored only after it parses, matches its key, and is currently valid, so an invalid result can never replace a working certificate. The previous bundle is kept as `.prev`.
- The management API and UI never return key material. This is tested.

## Process isolation (systemd unit written by `edge install`)

- Runs as the unprivileged `edge` user with only `CAP_NET_BIND_SERVICE`.
- Hardening: `NoNewPrivileges`, `ProtectSystem=strict` (writable: `/etc/edge` and `/var/lib/edge` only), `ProtectHome`, `PrivateTmp`, `PrivateDevices`, kernel tunable/module/cgroup protection, and only inet and unix socket families.
- The server can't modify its own binary. UI-requested upgrades go through a separate root-run oneshot unit, with checksum verification and automatic rollback.

## Management interface

| Interface | Reachable from | Authentication |
|---|---|---|
| Admin socket `/var/lib/edge/admin.sock` (CLI) | The local machine only (Unix socket, mode 0600) | OS permissions: root or the `edge` user |
| UI listener `127.0.0.1:9180` | Loopback only. Validation rejects non-loopback addresses | Session (one-time link from `edge ui`, or password) |
| `ui_domain` over HTTPS | The network, only if you configure it | Password required; sessions are HTTPS-only |

**Login links and passwords**

- One-time login links are 256-bit random tokens, valid for 10 minutes, single use, and minted only through the admin socket.
- Passwords are stored as PBKDF2-HMAC-SHA256 hashes (600,000 iterations, random 16-byte salt) and verified in constant time.
- After 5 failures from one IP, logins are locked for 60 seconds.

**Sessions and request protections**

- **Sessions:** 256-bit random IDs held in memory, never on disk. They expire after 8 h idle or 24 h in total, and a remote session isn't valid on the local listener (or vice versa).
- **Cookies:** `HttpOnly`, `SameSite=Strict`, plus `Secure` over HTTPS.
- **CSRF:** every state-changing request needs a per-session token in the `X-Edge-CSRF` header. If the browser sends an `Origin` header, it must match the host.
- **DNS rebinding:** the `Host` header must be the UI's own address (or `ui_domain`); anything else gets 421.
- **Response headers:** `Content-Security-Policy: default-src 'self'` (no inline script or style), `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, and `no-store` for API responses.
- **Isolation from public traffic:** the management API is never served on public application routes. `ui_domain` must be a dedicated name, and validation rejects one shared with a route.

**Audit trail.** Every configuration change, including rejected attempts, is appended to `/var/lib/edge/audit.jsonl` (0600) with the time, actor, action, target and outcome.

Tests: `tests/management.rs`, `tests/acme.rs` (remote UI), and `tests/cli.rs` (admin socket mode, no unexpected TCP listeners).

## Reverse proxy

- `X-Forwarded-For` is replaced with the real client address rather than appended, because edge doesn't trust incoming forwarding headers. `X-Forwarded-Proto` and `X-Forwarded-Host` are also set.
- Hop-by-hop headers are removed in both directions, including headers listed in `Connection`.
- Static files:
  - **Rejected paths:** traversal (`..`, encoded forms, backslashes, NUL) and symlinks that escape the root.
  - **Hidden files:** dot-files are hidden, except `/.well-known/`.

## Known gaps

- Release artifacts are checksummed but not yet signed (B-508).
- There's no built-in rate limiting or WAF for application traffic. `max_connections` caps concurrent connections.
- Access logs, when enabled, include client IPs and paths. Treat logs as personal data where that applies.
