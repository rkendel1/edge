# ADR 0004: Managing environment files through a root helper

Status: Accepted, 2026-12-28.

## Context

The host's applications are configured by `.env` files, mostly `root:root 0600`, spread over `/etc` and `/opt`. The operator wants to read and change all of them from edge, in both directions. ADR-0003 (Resolver variables) deliberately keeps values out of edge; it does not cover these files.

## Decision

- A separate process, `edge env agent`, runs as root. The server that faces the internet stays unprivileged and talks to it over a Unix socket (root and group `edge`).
- The helper touches only files in `/etc/edge-env/env.toml`, which only root can write. The directory is outside `/etc/edge`, which the `edge` user owns. Apply commands come only from that file.
- The env file is the source of truth. Every write carries the revision (content hash) it was read at; edits keep all other bytes, the owner and the mode, and are atomic with a backup.
- Values are returned one at a time, on request, and audited by name. Remote UI sessions are refused.

## Consequences

- Unlike ADR-0003, values pass through edge and reach the browser when revealed.
- Code execution in the edge service gives access to every listed secret, and through writes plus apply it is effectively root. The helper is opt-in for this reason.
- Rejected: running edge as root (far larger attack surface), and group-readable env files (deploys reset permissions, and it still exposes everything, without an allowlist or audit).
