# CLI reference

```
edge [--config PATH] <command> [args]
```

The config file is `--config PATH`, else `$EDGE_CONFIG`, else `/etc/edge/edge.toml`. Every command that changes routes:

1. edits that file under a lock,
2. validates the result (nothing is written if it's invalid),
3. archives the previous version, then
4. asks the running server to reload.

If the server isn't running, the change is saved and the command says so.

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

### `edge route remove <name>`

### `edge cert list [--json]`

For every certificate, shows: domain, source (`acme` or `manual`), state (`valid`, `pending`, `failed`, `expired`), expiry, and the last error with its retry time.

## Operations

| Command | What it does |
|---|---|
| `edge status` | Running or not, version, PID, uptime, listeners, config generation, request count. |
| `edge health` | Per route, each upstream as UP or DOWN, with the last error. |
| `edge logs [-n N] [-f]` | The last N lines (default 50) of the server's log ring buffer. `-f` follows. Under systemd the same lines are also in `journalctl -u edge`. |
| `edge reload` | Re-read the config file. On any error the running configuration stays in place and the error is printed. |
| `edge validate` | Full check of the config file, including that certificate and key files exist and match and that static roots exist. |
| `edge config history` | Saved previous configurations (ID and time). |
| `edge config rollback [ID]` | Restore a saved configuration (default: the most recent) and reload. The configuration it replaces is saved too, so a rollback can be undone. |
| `edge upgrade [--version V \| --file PATH [--sha256 HEX]] [--no-restart]` | See [install.md](install.md#upgrades-and-rollback). |
| `edge rollback [--no-restart]` | Swap back to the previous binary and restart. |
| `edge version` | Version, commit, OS and architecture. |
| `edge run` | Run the server in the foreground. This is what systemd runs. |
