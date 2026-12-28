# ADR 0002: Management API and embedded web UI

Status: Accepted, 2026-12-28.

## Context

The management UI is part of the core product. It's an alternative interface to the same local management capabilities as the CLI, not a separate service. It must:

- show real runtime state
- add, edit, enable, disable and remove routes without file editing
- diagnose certificate failures
- show health and logs
- support upgrades and rollback

It must not be reachable remotely without explicit, secure configuration.

## Decisions

### One API, two transports

All management operations live in one module, `manage.rs`. One HTTP router (`api.rs`) exposes them under `/api/…`, over two transports:

| Transport | Who uses it | Authentication |
|---|---|---|
| Unix socket `<state_dir>/admin.sock`, mode 0600 | CLI | OS file permissions (root or the service user) |
| Loopback TCP listener `ui_listen`, default `127.0.0.1:9180` | Browser UI | Session cookie and CSRF token |
| HTTPS on `ui_domain` via the main listener (off by default) | Remote browser UI | Session cookie, CSRF token, and a password that must be set |

The CLI uses the API when the server is running. When it isn't, the CLI calls the same `manage.rs` functions directly against the config file. Either way, one code path validates, writes atomically, audits and reloads, so UI changes show up in CLI output and vice versa.

### Authentication is always required, even on localhost

Any local user can connect to a loopback port, so loopback alone isn't authorization. There are two ways to log in:

- **One-time login link.** `edge ui` asks the daemon over the root-only socket for a single-use token valid for 10 minutes, and prints the URL. This proves the user can administer the machine, and needs no stored secret.
- **Password.** `edge ui password` stores a PBKDF2-HMAC-SHA256 hash (600,000 iterations, 16-byte random salt) in `<state_dir>/ui-password.json` with mode 0600. Remote access requires a password.

### Session security

- Sessions are 256-bit random IDs held in memory. A restart logs everyone out, which is acceptable for an admin UI and avoids storing session secrets.
- Sessions expire after 8 hours idle or 24 hours in total.
- The cookie is `HttpOnly`, `SameSite=Strict`, `Path=/`, and `Secure` over HTTPS.
- **CSRF:** every state-changing request must carry `X-Edge-CSRF` matching the session's token. The `Origin` header, when present, must match the host.
- **DNS rebinding:** the `Host` header must be the loopback listener address, `localhost:<port>`, or the configured `ui_domain`. Anything else is rejected.
- Failed logins from the same IP are delayed and limited (5 failures, then a 60-second lockout).
- Responses send `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'` (no inline scripts), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on API responses.
- The UI and API never return private key material.

### Remote access needs explicit configuration

`ui_listen` must be a loopback address; validation rejects anything else. Remote access is enabled only by setting `ui_domain`. The UI is then served on that host name over HTTPS, using the normal certificate machinery and redirecting from HTTP, and logging in requires a password.

### Service identity

The daemon has to write its config so UI changes persist. My earlier systemd design (`DynamicUser` with `ProtectSystem=strict`) would have made `/etc/edge` read-only to it, so it's replaced:

- The service runs as a dedicated system user, `edge`, created by `edge install`.
- That user owns `/etc/edge` and `/var/lib/edge`, and `ReadWritePaths` covers both.
- Files written by root through the CLI are re-owned to the owner of their directory, so the daemon can still update them afterwards.

### Upgrades from the UI

The sandboxed daemon can't replace `/usr/local/bin/edge`, and it shouldn't be able to. Instead:

1. The UI writes `<state_dir>/upgrade-request.json`.
2. A root-run systemd path unit, `edge-upgrade.path`, triggers a oneshot `edge-upgrade.service`.
3. That service runs `edge upgrade --from-request`, with the same verification and automatic rollback as the CLI.
4. The result is written to `<state_dir>/upgrade-result.json`.

This adds no resident service. Without the helper installed, the UI explains how to upgrade from the shell.

### Frontend

- Hand-written HTML, CSS and vanilla JavaScript: one file each, about 1,000 lines in total. They're embedded with `include_str!`, so there's no Node.js or bundler at build time or at runtime.
- TypeScript was considered and rejected for now. It would add a compiler toolchain to the build for a UI this size.
- No framework.
- Hash routing between six screens.
- Live updates by long-polling `/api/logs?wait=25`, with no WebSocket or SSE infrastructure.

### Audit trail

Every configuration change appends one JSON line to `<state_dir>/audit.jsonl` (mode 0600): time, actor (`cli`, `cli-offline`, `ui:<session>`), action, target, and outcome. The audit trail is also visible in the UI.

## Consequences

- The binary grows by the size of the embedded assets (tens of KB).
- The daemon now writes the config file. That's still a single writer at a time, because writes happen under the existing flock.
- UI-triggered upgrades depend on systemd path units. On non-systemd hosts the UI shows the CLI command instead.
