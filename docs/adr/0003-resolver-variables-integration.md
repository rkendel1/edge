# ADR 0003: Centralized variables through @appport/resolver (optional integration)

Status: Accepted, 2026-12-28.

## Context

Boundry infrastructure configures applications with per-server `.env` files. Operators want one place to see and manage which variables each application uses in each environment, without copying secret values around.

[`@appport/resolver`](https://github.com/rkendel1/resolver) already owns references, revisions, grants, secret custody and live resolution. Edge must use it rather than recreate it. Edge must also stay a fully independent product: no Resolver, no Boundry dependency, no startup failure without it.

## Discovery (evidence, not assumptions)

The facts below were inspected in `rkendel1/resolver` at `6f2a5fd` and verified against a **real Resolver 0.4.3** (`npm i @appport/resolver@0.4.3`, `resolver init`, `resolver serve`) on 2026-12-28. Wire examples are in [docs/integrations/resolver-protocol.md](../integrations/resolver-protocol.md).

| Question | Finding |
|---|---|
| Packages | `@appport/resolver` 0.4.3 (server and CLI, Node ≥ 22.13), `@appport/resolver-client` 0.3.2 (TypeScript client), `@appport/resolver-core` 0.2.0 (shared types) |
| Transport | An AppPort application. `GET /.well-known/appport` advertises `http` at `/appport` and `websocket` at `/appport/ws`. The HTTP transport is one `POST /appport` endpoint carrying a JSON envelope: `{protocol:"appport/1", type:"request", requestId, capability:{name, version:1}, input}`. The response is `{ok, output}` or `{ok:false, error:{code, message, details:{reason, decisionId?}}}`. **A non-Node client can call it directly.** |
| Capabilities used by Edge | `resolver.list {prefix?}`, `resolver.resolve {ref, reveal?}`, `resolver.put {ref, kind?, schema?, binding?, secret?, expectedRevision, reason?}`, `resolver.history {ref}`, `resolver.rollback {ref, toRevision, expectedRevision, reason?}`, `resolver.grants {}` |
| Authentication | `Authorization: Bearer <API key>`; anonymous calls get `UNAUTHORIZED` |
| Authorization | Deny-by-default grants (`read`, `reveal`, `write`, `admin`) on patterns. **Verified:** a key granted `read` on `ref://dev/*` lists only dev references, gets `FORBIDDEN` (with a decision ID) on `ref://prod/…`, and can neither write nor read grants |
| Secrets | `resolve` without `reveal` returns only custody metadata (`credentialRef`, `version`, `seal`), never material. Material needs the `reveal` action, and every reveal is recorded by Resolver |
| Concurrency | Every write is conditional on `expectedRevision` (0 creates). A stale write gets `CONFLICT` with `currentRevision` |
| History and rollback | `history` returns revisions with actor, reason and time; `rollback` creates a new revision equal to an old one |
| Schemas | A `value` reference may fix a JSON Schema at creation. Verified: a mapping schema that only allows `^ref://` strings makes Resolver refuse `{"DATABASE_URL":"postgres://user:pw@…"}` with `schema-mismatch` |
| Live resolution | In `@appport/resolver-client`: watch stream, TTL (default 30 s), `maxStaleSeconds` (default 300; 0 fails closed), and authoritative errors never cached |
| How Boundry apps consume today | Through `@appport/resolver-client` with `RESOLVER_URL` and a per-deployment key ([Resolver docs §4](https://github.com/rkendel1/resolver/blob/main/docs/appport-services-integration.md)). Environments are reference namespaces (`ref://prod/…`), one key per deployment |
| Managing a remote Resolver securely | Yes, over HTTPS with a dedicated API key whose grants bound what Edge can do. Resolver records Edge's principal as the actor on every revision |

## Decision

### Ownership

| Owner | Owns |
|---|---|
| **Resolver** | References, values and secret material, revisions, grants, authorization, reveal records, live resolution |
| **Edge** | A management interface (UI, CLI, API), the mapping convention, status views, an export contract, and a process-start launcher |
| **Applications and runtimes** | Their variable *names*, and how they consume resolved values (the resolver client, or an environment at process start) |

### Mappings are Resolver references

An application's variables for one environment are a Resolver `value` reference:

```
ref://<environment>/<vars_prefix>/<application>        (default vars_prefix: "vars")
  value  = { "DATABASE_URL": "ref://prod/database/url", "OPENAI_API_KEY": "ref://prod/ai/api-key" }
  schema = { type: object, propertyNames: ^[A-Za-z_][A-Za-z0-9_]*$, additionalProperties: string ^ref:// }
```

Why it's stored in Resolver rather than in `edge.toml`:

- **One copy for every server.** That removes the per-server `.env` problem.
- **Environment authorization applies to mappings too.** A prod mapping sits under `ref://prod/…`, so prod grants protect it.
- **Revision history, rollback and actor attribution** come from Resolver's existing capabilities.
- **No values in mappings.** Resolver's schema check, not Edge, guarantees a mapping holds only references.
- Any runtime with a key can read a mapping, so other runtimes can consume it without Edge.

The variable name lives in the mapping, inside the application's environment namespace. The reference it points to lives wherever its owner put it.

Alternative rejected: storing mappings in `edge.toml`. That's simpler, but it's per server, has no environment authorization, and duplicates history Resolver already keeps.

### What Edge never does

- **Never reveals material.** There's no reveal operation in the Edge API or UI. Edge's own key needs no `reveal` grant.
- **Never returns or shows reference *values*.** For every kind, Edge shows metadata only (kind, revision, state, strategy, number of targets, updated time, history actor and reason).

  `value` references can hold credentials (a database URL with a password), so Edge treats all values as sensitive. Operators who need a value use Resolver's own tools, with Resolver's audit.
- **Never persists Resolver data.** Nothing is cached on disk, and nothing is served stale. If Resolver is unreachable, operations fail with an explanation.
- **Never logs request bodies sent to Resolver.** These can contain new secret material during a rotation. Edge's audit trail records operation, reference and resulting revision only.
- **Never logs secrets in the launcher.** `edge vars exec` puts values into the child process's environment, never into a log or file.

### Writes that carry material

Rotating a secret or setting a value from the Edge UI or CLI transits Edge in memory only, on its way to Resolver's `put`. That's the same exposure as Resolver's own CLI. It's documented and never stored.

### Edge's credentials

`[resolver] api_key_file` points to a file that only the `edge` user can read, like the ACME account key. The recommended grant is `read` and `write` on the environments Edge manages, plus optional `admin` to *view* grants. Never `reveal`.

### Runtime integration (no false "live env" claims)

| Consumer | Integration |
|---|---|
| Apps using `@appport/resolver-client` | Unchanged. They keep resolving `ref://…` live, with watch, TTL and stale semantics. Edge only manages the references and mappings they read. |
| Processes started through Edge | `edge vars exec --app A --env E --key-file APP_KEY -- cmd`. This resolves the mapping **with the application's own key** (reveal for secrets, authorized and recorded by Resolver) at process start, then `exec`s. Values are fixed for the process lifetime, as with any OS environment, and a restart picks up changes. |
| Other runtimes (systemd units, containers, PaaS) | `edge vars export --app A --env E [--format json\|dotenv]` prints the **mapping** (names to `ref://` references, never values). The runtime resolves each reference with its own key at its own boundary. |

### Independence

The `[resolver]` section is optional, and so is everything about it:

- Without it, no Resolver code path runs. The Variables screen explains how to enable the integration, and the CLI does the same.
- With it configured but unreachable, Edge starts normally and reports integration health. Variables operations fail with an explanation of which operations are unavailable. The proxy, TLS, static files and the rest of management are unaffected.
- No Node.js, no AppPort package, and no Boundry code are needed by Edge. The client is about 150 lines of Rust over the existing hyper and rustls stack.

## Gaps (separate integration requirements, not worked around)

| ID | Gap | Impact |
|---|---|---|
| RQ-1 | No capability tests whether *another* principal may `reveal`, short of actually revealing | Edge's "test permissions" checks `read` only, with the application's key, and says so |
| RQ-2 | `resolver.list` has no paging; prefix only | Fine for hundreds of references; large tenants need paging |
| RQ-3 | No dry-run or validate-only `put` | Edge validates locally (name syntax, reference syntax) and relies on Resolver's real validation at write time |
| RQ-4 | Grants are per API key, with no role or group layer (Resolver limit) | The grants view lists raw grants |
| RQ-5 | Live updates to OS environment variables are impossible by design | Documented. Live behavior requires the resolver client in the application |

## Consequences

- Edge gains `src/resolver.rs` (the AppPort HTTP client) and `src/vars.rs` (operations), plus API, CLI and UI surfaces.
- Mapping changes are attributed in Resolver to Edge's principal, with the Edge actor (`ui:<session>` or `cli`) in the revision `reason`. Edge's audit trail records the same change without values.
- Tests run against a real Resolver when the `resolver` CLI is installed (CI installs `@appport/resolver@0.4.3`), and skip with an explicit message otherwise.
