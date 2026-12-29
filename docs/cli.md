# CLI reference

```
edge [--config PATH] <command> [args]
```

The config file is `--config PATH`, else `$EDGE_CONFIG`, else `/etc/edge/edge.toml`. Every command that changes routes:

1. sends the change to the management API, the same API the web UI uses,
2. which validates it fully (nothing is written if it's invalid),
3. writes the file atomically under a lock,
4. archives the previous version and records the change in the audit trail,
5. and reloads gracefully.

If the server isn't running, the CLI applies the same operation to the file directly and says so.

There is one way to do each thing:

- `expose` creates routes.
- `route update` changes them.
- `route remove` deletes them.

For settings the CLI doesn't cover (manual certificates, headers, cache control, server ports), edit the file, then run `edge validate` and `edge reload`.

## Getting started

### `edge install [--email ADDR] [--staging] [--no-start] [--root DIR]`

Run as root. It does the following:

- Copies the running binary to `/usr/local/bin/edge`.
- Creates `/etc/edge/edge.toml` if it doesn't exist. An existing config is validated and kept, never overwritten.
- Writes `/etc/systemd/system/edge.service`.
- Enables and starts the service, then waits until the server answers.

Options:

- `--email` sets the ACME contact address.
- `--staging` uses the Let's Encrypt staging CA, which is useful for a first trial.
- `--root DIR` installs into a directory tree instead of `/` and doesn't touch systemd. It's for testing and image building.

Without systemd, it prints how to run `edge run` yourself.

### `edge expose <name> <target> [options]`

Publishes an application.

`<name>` is 1–63 characters of `a-z`, `0-9`, `-` or `_`.

`<target>` is one of:

| Target | Meaning |
|---|---|
| `3000` | `http://127.0.0.1:3000` |
| `10.0.0.5:8080` | `http://10.0.0.5:8080` |
| `http://host:port`, `https://host[:port]` | upstream over HTTP or HTTPS |
| `/srv/site`, `./public`, an existing directory | static files from that directory |

| Option | Effect |
|---|---|
| `--domain D` | Serve this host name (repeatable). With a domain, HTTPS is automatic. |
| `--path P` | Only requests under this path prefix (default `/`). |
| `--strip-path` | Remove the prefix before forwarding or file lookup. |
| `--health-path P` | Use `GET P` (expecting a status below 400) as the health check instead of a TCP connect. |
| `--spa` | Directories only: unknown paths serve `index.html`. |
| `--browse` | Directories only: list directories that have no `index.html`. |
| `--no-tls` | Plain HTTP even with a domain. |

Without `--domain`, the route answers any host over plain HTTP. A public certificate needs a domain name.

Examples:

```
edge expose myapp 3000 --domain example.com
edge expose api 4000 --domain api.example.com --health-path /healthz
edge expose docs ./site --domain docs.example.com --spa
edge expose admin 9000 --domain example.com --path /admin --strip-path
```

## Routes and certificates

### `edge route list [--json]`

Shows name, URLs, target, and health (healthy/total upstreams) when the server is running.

### `edge route update <name> [options]`

| Option | Effect |
|---|---|
| `--port P` | Replace upstreams with `127.0.0.1:P`. |
| `--upstream U` | Replace upstreams (repeatable; enables load balancing). |
| `--domain D` | Replace domains (repeatable). |
| `--path P`, `--health-path P`, `--strip-path` | As for `expose`. |
| `--tls auto\|off` | Switch automatic HTTPS on or off. |

Changing upstreams is a graceful reload. Requests already in flight finish against the old upstream.

### `edge route enable <name>` / `edge route disable <name>`

A disabled route stays in the configuration but isn't served.

### `edge route test <name>`

Connects to each upstream now: TCP connect, then an HTTP request to the health path (or `/`), with timings. For static routes it checks that the directory is readable. Exits non-zero if any target fails.

### `edge route remove <name>`

### `edge cert list [--json]`

For every certificate, shows:

- domain and source (`acme` or `manual`)
- state: `valid`, `pending`, `failed`, `renewal-failing` or `expired`
- issuer and expiry
- the last attempt and challenge type
- for failures: the error, when it will retry, and a hint with the most likely fix

### `edge cert retry <domain>`

Skips the backoff and tries to obtain the certificate now.

## Variables (optional Resolver integration)

`edge vars status | list | inspect | set | unset | history | rollback | validate | export | exec | refs | target | rotate | grants`. `edge vars exec` takes `--resolver-url URL` and `--ca-file PEM` to pin the Resolver; they are required when the caller does not own the config file (see [RESOLVER-INTEGRATION.md](RESOLVER-INTEGRATION.md)). These never print values or secrets. The full guide is [variables.md](variables.md). Commands go through the running server's API, or call Resolver directly with the same operations when the server isn't running.

## Environment files (optional root helper)

The host's `.env` files, through `edge-env.service` (ADR-0004). All need root; values are read from stdin and printed only by `get`. See [environment.md](environment.md).

| Command | What it does |
|---|---|
| `edge env install [--root DIR]…` | Discover the files, write `/etc/edge-env/env.toml`, install and start `edge-env.service`. |
| `edge env discover [--root DIR]… [--dry-run]` | Add newly appeared files to `env.toml`. `--root` directories are recorded in its `roots` and searched again next time. |
| `edge env check` | Prove every listed file can be read and rewritten byte for byte. Prints no values. |
| `edge env list` / `edge env show <file>` | The listed files / the variable names in one file. |
| `edge env get <file> <NAME>` | Print one value (recorded in the audit log). |
| `edge env set <file> <NAME>` / `edge env unset <file> <NAME>` | Change one variable; `set` reads the value from stdin. |
| `edge env history <file>` / `edge env restore <file> <ID>` | Earlier versions of the file, and restoring one. |
| `edge env apply <file> [--dry-run]` | Run the file's apply command, so what reads it restarts. |

## Management UI

| Command | What it does |
|---|---|
| `edge ui` | Prints a single-use login link (valid 10 minutes) for the web UI, plus the SSH tunnel command for remote machines. |
| `edge ui password [--remove]` | Sets (prompting twice, no echo) or removes the UI password. Reads one line from stdin when not on a terminal. |

## Operations

| Command | What it does |
|---|---|
| `edge status` | Running or not, version, PID, uptime, listeners, config generation, request count. |
| `edge health` | Per route, each upstream as UP or DOWN, with the last error. |
| `edge logs [-n N] [-f] [--level L] [--category C] [--route R] [--grep TEXT]` | The last N matching events (default 50). `-f` follows (long-poll). Categories: `access`, `config`, `cert`, `health`, `system`. Under systemd the same lines are also in `journalctl -u edge`. |
| `edge reload` | Re-read the config file. On any error the running configuration stays in place and the error is printed. |
| `edge validate` | Full check of the config file, including that certificate and key files exist and match and that static roots exist. |
| `edge config history` | Saved previous configurations (ID and time). |
| `edge config audit [-n N]` | The audit trail: time, actor (`cli`, `cli-offline`, `ui:<session>`), action, outcome. |
| `edge config rollback [ID]` | Restore a saved configuration (default: the most recent) and reload. The configuration it replaces is saved too, so a rollback can be undone. |
| `edge upgrade [--version V \| --file PATH [--sha256 HEX]] [--no-restart]` | See [install.md](install.md#upgrades-and-rollback). |
| `edge rollback [--no-restart]` | Swap back to the previous binary and restart (root CLI only; not available from the UI). |
| `edge doctor [--json] [--strict]` | Diagnose the installation: PASS/INFO/WARN/FAIL per check with a remedy. Exits non-zero on FAIL (`--strict`: also on WARN and on an unhealthy Resolver integration). Resolver problems are reported as the optional integration, never as Edge failures. |
| `edge preflight [--external] [--json]` | Before going live: ports, permissions, DNS and ACME prerequisites from this host. `--external` adds checks that need outbound network. It never claims the host is reachable from the internet; that can only be tested from outside. |
| `edge backup DIR` | Back up Edge-owned state into a new directory (0700, SHA-256 manifest). See [BACKUP-RESTORE.md](BACKUP-RESTORE.md). |
| `edge restore DIR [--dry-run] [--force]` | Verify and restore a backup (server must be stopped). |
| `edge version` | Version, commit, OS and architecture. |
| `edge run` | Run the server in the foreground. This is what systemd runs. |
