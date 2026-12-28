# Variables (optional @appport/resolver integration)

Edge can serve as the operational interface for the variables your applications use in each environment. [@appport/resolver](https://github.com/rkendel1/resolver) stores them and decides who may read them. Edge doesn't need this feature. Without a `[resolver]` section, no Resolver code runs, and the Variables screen and `edge vars status` say so.

Design and evidence: [ADR-0003](adr/0003-resolver-variables-integration.md). Wire protocol as observed: [integrations/resolver-protocol.md](integrations/resolver-protocol.md).

## The model

```
           application's variable name           Resolver reference                value / secret
storefront  DATABASE_URL  ── prod ──▶  ref://prod/database/url  ──▶  (in Resolver; never in Edge)
                          ── dev  ──▶  ref://dev/database/url
            OPENAI_API_KEY ─ prod ──▶  ref://prod/ai/api-key    ──▶  (secret, in Resolver's vault)
```

- Each application's variables for one environment form a **mapping**: a Resolver `value` reference at `ref://<env>/vars/<application>`, holding `{"DATABASE_URL": "ref://prod/database/url", …}`.
- Resolver enforces a schema on every mapping Edge creates, so a mapping can hold **only** `ref://` strings. A value or secret pasted by mistake is rejected by Resolver, whoever writes it.
- Environments are reference namespaces. A prod mapping is protected by Resolver's prod grants, so environment separation is enforced by Resolver, not by filtering in the UI.
- History, rollback and actor attribution are Resolver's own. Edge records its actor (`ui:<session>` or `cli`) in each revision's reason, and in Edge's audit trail without values.

## Setup

If Resolver is already running, connect in one step, from the **Variables** screen or:

```
edge vars connect --url http://127.0.0.1:21020
```

It asks for a Resolver admin key, uses it once to create Edge's own key with `read` and `write` on each environment (no `reveal`, no `admin`), saves that key to `resolver.key` beside `edge.toml`, and writes the `[resolver]` section. The admin key is not stored or logged. Without `admin`, the Grants tab can't list grants; grant it by hand only if you accept that an admin key can grant itself `reveal`.

To do the same by hand:

1. Create an API key in Resolver for Edge. Grant it `read` and `write` on the environments it should manage, and optionally `admin` so it can *view* grants. **Never `reveal`.**

   ```
   resolver keys create edge --grant read,write:ref://dev/* --grant read,write:ref://prod/*
   ```

2. Put the key in a file only the `edge` user can read:

   ```
   sudo install -m 600 -o edge -g edge /dev/stdin /etc/edge/resolver.key
   ```

   Paste the key, then press Ctrl-D.

3. Add the section to `/etc/edge/edge.toml` (or Settings → Advanced in the UI), then run `edge reload`:

   ```toml
   [resolver]
   url = "https://resolver.internal:4300"
   api_key_file = "/etc/edge/resolver.key"
   environments = ["dev", "staging", "prod"]   # default
   # vars_prefix = "vars"                      # mappings at ref://<env>/vars/<app>
   # timeout_secs = 10
   ```

4. `edge vars status` should report `reachable: true` and `authenticated: true`.

## Everyday use

```
edge vars list                                   # all applications × environments
edge vars set DATABASE_URL ref://prod/database/url --app storefront --env prod
edge vars set DATABASE_URL ref://dev/database/url  --app storefront --env dev
edge vars inspect DATABASE_URL --app storefront   # one variable in every environment
edge vars history DATABASE_URL --app storefront --env prod   # the reference's revisions
edge vars history --app storefront --env prod     # the mapping's revisions
edge vars rollback ref://prod/vars/storefront 3   # any reference, via Resolver
edge vars validate                                # anything missing, forbidden or revoked?
printf '%s' "$NEW_KEY" | edge vars rotate ref://prod/ai/api-key   # never echoed or stored by Edge
```

The UI's **Variables** screen does the same, with three tabs:

- **Applications:** an environment matrix with set, change, remove, mapping history and rollback, and a test of an application key.
- **References:** browse references, view history, roll back, set a target, and rotate a secret.
- **Grants:** Resolver's grants (read-only).

## How applications receive the values

| Your application | What to do |
|---|---|
| Already uses `@appport/resolver-client` | Nothing changes. It keeps resolving references live: changes arrive through Resolver's watch stream or TTL, with no restart. Edge only manages the references and mappings. |
| Started with a plain environment | `edge vars exec --app storefront --env prod --key-file /etc/storefront/resolver.key --resolver-url https://resolver.example.com -- ./server`. This resolves every mapped reference **with the application's own key** at start, then runs the program. When the application's user doesn't own Edge's config (the normal case), add `--resolver-url https://resolver.example.com` and, for a private CA, `--ca-file`. See [RESOLVER-INTEGRATION.md](RESOLVER-INTEGRATION.md#starting-applications-edge-vars-exec). Secrets are revealed by Resolver under that key's `reveal` grant, and every reveal is recorded by Resolver. It refuses to start if any reference can't be resolved. |
| Managed by another runtime (systemd, containers, a PaaS) | `edge vars export --app storefront --env prod` prints the mapping (`NAME=ref://…`, never values) for that runtime to resolve with its own key. |

**Environment variables are fixed when a process starts.** That's how operating systems work, and Edge doesn't claim otherwise. With `exec` or `export`, a change takes effect at the next restart. Live updates need the application to resolve references itself through the Resolver client.

## Security guarantees (tested in `tests/vars.rs` against a real Resolver)

- Edge never shows, returns, logs, audits or stores reference values or secret material. That includes `value` references, which may contain credentials. Edge shows kind, revision, state and history metadata only. When you need a value, use Resolver's tools, which record every reveal.
- Edge has no reveal operation, and its own key needs no `reveal` grant.
- Rotating a secret through Edge passes the material, in memory only, to Resolver's `put`.
- Mistaken input, such as a value instead of a `ref://`, is rejected and not echoed into logs, audit records or error messages.
- The key used to test an application's access is used once and discarded.
- If Resolver is unreachable or refuses, Edge reports it and changes nothing. It never substitutes cached or stale values.

## Limitations

- **Read access only.** Testing an application key checks `read`, not `reveal`, because Resolver can't test reveal without revealing (ADR-0003 RQ-1).
- **No paging.** `resolver.list` doesn't page; very large tenants list slowly (RQ-2).
- **Basic grant management.** Grants are viewed, not edited, in Edge. Manage them with `resolver grant` / `ungrant` (RQ-4).
- **Tested version.** Tested with `@appport/resolver` 0.4.3.
