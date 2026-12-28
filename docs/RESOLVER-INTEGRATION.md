# Resolver integration in production

This page is about running Edge with [@appport/resolver](https://github.com/rkendel1/resolver) in production: trust, keys, failure behavior and what was verified. The feature itself is described in [variables.md](variables.md), and the design in [ADR-0003](adr/0003-resolver-variables-integration.md).

The integration is **optional**. Without a `[resolver]` section no Resolver code runs, and Edge serves traffic, issues certificates and runs its UI exactly the same. With one, a Resolver outage affects only the Variables screen, `edge vars`, and applications started with `edge vars exec`. It never affects routing, TLS or the rest of the UI (tested; see below).

## Who holds which authority

| Party | Holds | Can | Cannot |
|---|---|---|---|
| Resolver administrator | Resolver admin key | Create keys and grants, reveal, back up Resolver | Nothing on Edge's host is required |
| Edge (the `edge` service user) | Edge's Resolver key, grant `read,write` (optionally `admin` to *view* grants) | Read and write references and mappings, view metadata and history | **Reveal values or secrets.** Edge has no reveal operation and its key needs no `reveal` grant. |
| Edge administrator (CLI, web UI) | Edge's admin socket or a UI session | Manage mappings and references through Edge's key; test whether an application key can *read* a reference | Obtain secret values, Edge's Resolver key, or an application's key. The UI never returns them. |
| Application | Its own Resolver key, grant `read` on its mapping plus `read,reveal` on its references | Resolve its variables at start (`edge vars exec`) | Read other applications' or environments' references, unless granted |

Grants are managed in Resolver (`resolver grant` / `ungrant`). Edge only shows them. Editing grants in Edge was considered and deliberately not built (B-913): it would make Edge a second authorization system for Resolver.

**Recommended keys:**

```bash
resolver keys create edge --grant read,write:ref://prod/* --grant read,write:ref://staging/*
```

```bash
resolver keys create storefront-prod --grant read:ref://prod/vars/storefront --grant read,reveal:ref://prod/storefront/*
```

Install Edge's key so only the service user can read it:

```bash
sudo install -m 600 -o edge -g edge /dev/stdin /etc/edge/resolver.key
```

Paste the key, then press Ctrl-D. The application's key belongs to the application's user, not to `edge`.

## Transport and trust

| Setting | Behavior |
|---|---|
| `url = "https://…"` | Required for any non-loopback Resolver. The URL is parsed, not prefix-matched: user information (`http://127.0.0.1@evil.example`) and look-alike hosts (`http://127.evil.example`) are refused. Plain `http://` is accepted only for `localhost` or a loopback IP. |
| Certificate verification | Always on: chain and hostname. There is no option to turn it off. |
| `ca_file = "/etc/edge/resolver-ca.pem"` | For a private CA. When set, **only** that CA is trusted, not the public roots. If the file can't be read, Edge trusts nothing and every call fails closed. |
| `timeout_secs` (default 10) | Per call. A hung Resolver produces a timeout error; requests never wait indefinitely. |
| Response size | Capped at 8 MiB. |

The `[resolver]` section and `server.state_dir` can't be changed from the web UI's config editor or by a UI config rollback; they are host-operator settings. This stops a UI session from pointing Edge's key at another server.

## Starting applications: `edge vars exec`

```bash
edge vars exec --app storefront --env prod --key-file /etc/storefront/resolver.key --resolver-url https://resolver.example.com -- ./server
```

What happens:

1. Edge reads the application's mapping and every referenced value **with the application's key only**. Edge's own key is never used, and the application doesn't need to read it.
2. If anything is missing, forbidden or unreachable, the program is **not started**: the command exits with an error that names the variable and the remedy.
3. Otherwise the process **replaces itself** with the program (same PID, so signals and exit codes behave as if you'd started the program directly). The values exist only in the program's environment. They aren't written to disk or argv, and Edge doesn't log them.

**Pinning the Resolver.**

- `/etc/edge/edge.toml` belongs to the `edge` user. An application started by any other user must therefore pass `--resolver-url`, and `--ca-file` for a private CA; otherwise `vars exec` refuses to run. Without the pin, whoever controls Edge's config could redirect the application's key, or choose which mapping it reads.
- With `--resolver-url`, **nothing** is read from Edge's config: not the CA, the environment list, or the mapping prefix (`--vars-prefix`, default `vars`). The command works on hosts without Edge's config.
- Without a pin, the config is read once, from a regular file owned by the caller. Ownership is checked on the same open file, so it can't be swapped between the check and the read.

**Names that can never be mapped.**

- Mappings may not set variables that make programs load or run code, redirect traffic, or change trust. Examples:
  - `LD_*`, `PATH`, `NODE_OPTIONS` (any `NODE_*` except `NODE_ENV`), `PYTHON*`,
  - `SHELLOPTS`, `PS4`, `BASH_*`, `GIT_*`, `JAVA*`, `*_PROXY`, `SSL_*`/`OPENSSL_*`,
  - `GOFLAGS`, `DOTNET_*`, `XDG_*`, `PAGER`, `EDITOR` and others.
- Both checks apply: writing such a mapping is refused, and `vars exec` refuses to start a program whose mapping contains one.
- This is a deny-list: it covers the known code-loading and trust variables of common runtimes, not every program's private options. Anyone who can write an application's mapping is still configuring that application, so grant `write` on `ref://<env>/vars/<app>` accordingly.

**Changes need a restart.** Changing a mapping or a referenced value does **not** change a running process's environment; nothing can. Restart the program (for example `systemctl restart storefront`) to pick up new values. Applications that need live updates should use Resolver's client library and `watch`, not environment variables. A restart helper in Edge was considered and deferred (B-914): it would make Edge a process supervisor.

**Environment visibility.** A process's environment can be read by root and by processes running as the same user (`/proc/<pid>/environ`). Run each application as its own user. Treat a compromise of that user as a compromise of its secrets; this is true of any environment-variable delivery.

## Failure behavior (tested)

| Situation | Result |
|---|---|
| Resolver down or unreachable | Serving and certificates continue. Variables screen and `edge vars` report `unavailable` with the cause. `edge doctor` reports it under **resolver integration**, separate from Edge's own health (`--strict` fails on it). `vars exec` doesn't start the program. |
| Untrusted certificate, wrong host name, unknown CA | Refused. The error names the TLS problem (e.g. `invalid peer certificate: UnknownIssuer`). |
| DNS failure | Refused with the resolver error. Nothing else is affected. |
| Slow Resolver | Times out after `timeout_secs`. |
| Malformed or oversized response | Rejected; nothing is applied. |
| Resolver restarted | The next call succeeds; there's no stale connection failure. |
| Edge's key invalid or revoked | `unauthenticated`: every call fails, nothing is shown as empty or OK. |
| Edge's key lacks a grant | `forbidden` for that environment only, with Resolver's decision ID. |
| Application key lacks access | `vars exec` refuses to start, naming the reference. The UI's access test reports it (the test key is never stored or audited). |

## What was verified, and what still needs your environment

**Verified against a real Resolver (0.4.3)** in `tests/vars.rs`, `tests/resolver_https.rs`, `tests/security_boundaries.rs`, `tests/backup.rs` and `scripts/ui-vars-smoke.mjs`:

- Resolver served over HTTPS by a TLS-terminating Edge with a private CA, on the same host.
- The transport cases above.
- Authorization boundaries:
  - a dev key can't read prod,
  - an application key can't administer,
  - Edge's key can't reveal,
  - missing grants fail closed.
- No-leak checks. Sentinel secrets (a password URL, API keys, a token and a private key PEM) never appeared in any API or browser response, CLI output, log, config or state file. That held on error paths and during a Resolver outage.
- `vars exec` with real values: exit codes and signals pass through, it doesn't start without access, and a running process keeps its values.

**Not verified here:** a Resolver on another host across the internet: real DNS, a public CA, network latency and middleboxes. Before relying on it, run this from the Edge host:

```bash
sudo edge doctor
```

**Expected:** `[resolver integration]` shows `PASS reachable … (version)` and `PASS authenticated`, with the grants Edge's key has. Then start one application with `edge vars exec` and confirm it sees its variables.

## Backups

Resolver data (references, mappings, history, secrets, grants) is backed up by Resolver (`resolver backup`), not by `edge backup`. Edge's Resolver key lives in your secret manager. See [BACKUP-RESTORE.md](BACKUP-RESTORE.md).
