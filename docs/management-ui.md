# Management UI

edge includes a small web UI for the same operations as the CLI. It's part of the binary: no separate service, no database, no Node.js. The server works the same whether or not anyone ever opens the UI.

## Opening it

By default the UI listens on `127.0.0.1:9180`, which is loopback only. To open it:

```
sudo edge ui
```

This prints a single-use login link, valid for 10 minutes, along the lines of:

```
Open this link within 10 minutes (single use):

  http://127.0.0.1:9180/login?token=…

From another machine, tunnel first:  ssh -L 9180:127.0.0.1:9180 <user>@<this-server>
```

Only users who can reach the root-owned admin socket can create links, so it needs root on a standard install.

**Password login (optional):** run `sudo edge ui password` to set one (at least 12 characters, stored as a PBKDF2 hash). Remove it with `sudo edge ui password --remove`.

## Remote access (off by default)

The UI listener can't be bound to a non-loopback address; validation rejects it. For remote access without an SSH tunnel, set a dedicated host name and a password:

```toml
[server]
ui_domain = "admin.example.com"
```

Then run `sudo edge ui password`.

The UI is then served at `https://admin.example.com/`. It gets an automatic certificate like any route, and plain HTTP to that name redirects to HTTPS. Until a password is set, every remote login is refused, including one-time links.

## Screens

![Overview](images/ui-overview.png)
![Routes](images/ui-routes.png)
![Certificate failure with diagnosis](images/ui-certificates.png)

| Screen | What it shows and does |
|---|---|
| **Overview** | Overall health, version, uptime, CPU and memory (sampled from `/proc` every 2 s), connections, request count, routes and upstreams (healthy, degraded, down, disabled), certificates (valid, pending, failing, next expiry), recent warnings and errors, recent events. |
| **Routes** | Every route with its address, destination, HTTPS state, health, and last health check. **Add** is a short form: name, domains, destination, path, health check, HTTPS on or off. You can also **edit**, **disable** or **enable**, **remove**, **test** connectivity (TCP connect and an HTTP request to each upstream, with timings), and open **logs** filtered to the route. Upstreams show "not checked yet" until a health check has actually run. |
| **Certificates** | Domain, state, source (ACME or manual), issuer, expiry, last attempt and challenge type, last success, next retry, and the last error with a concrete hint. For example: "DNS for X does not resolve…", "The CA could not connect… check ports 80/443", or rate limiting. **Retry now** skips the backoff. Private keys are never shown or sent. |
| **Variables** | Only if `[resolver]` is configured; otherwise it explains that the integration is off. **Applications:** environment matrix of variables (reference, status, kind, revision), with set, change, remove, mapping history and rollback, and a test of an application key's read access. **References:** browse, history, rollback, set target, rotate secret (write-only field). **Grants:** Resolver's grants (read-only). Values and secrets are never shown. See [variables.md](variables.md). |
| **Environment** | The host's `.env` files, through the separate root helper ([environment.md](environment.md)); without the helper it says how to install it. Files are grouped by stack. Per file: variable names, **Reveal** one value at a time (audited), **Save**, **Remove**, **Add variable**, **Apply** (restart what reads the file), and earlier versions with **Restore**. Never available to remote (`ui_domain`) sessions. |
| **Logs** | Live event stream (long-polling) with filters for level, category (access, config, cert, health, system), route, and free-text search. Access logs appear when `access_log` is on. |
| **Settings** | A form covering: HTTP/HTTPS ports, bind address, max connections, ACME email, CA (production or staging), renewal window, log level, access log, timeouts, health-check interval, UI listen address, remote UI domain. Changes that need a restart are reported. **Advanced:** the full configuration file in an editor, validated before saving. Also **configuration history** with restore, and the **audit trail** (who changed what, when, and whether it was rejected). |
| **System** | Version, commit, platform, binary path, listeners, resources, **check for updates**, **upgrade**, and **roll back**. |

## How UI changes are applied

Every change from the UI goes through the same operations as the CLI (`src/manage.rs`):

1. The proposed configuration is validated completely, including file checks such as static roots and certificate and key files.
2. It's written atomically under the config lock, and the previous version is archived to history.
3. The change is recorded in the audit trail (`<state_dir>/audit.jsonl`) with the actor: `ui:<session>` (local), `ui-remote:<session>` (over `ui_domain`), `cli`, or `cli-offline`. Only `cli` and `cli-offline` may change the `[resolver]` section, `server.state_dir` or `server.dns_api_token_file`.
4. It's applied with a graceful reload, so in-flight requests aren't interrupted.

That's why a route added in the UI shows up in `edge route list` straight away, and a change made with the CLI shows up in the UI's next refresh (screens refresh every 5–10 s). It's tested in `tests/management.rs` and `scripts/ui-smoke.mjs`.

## Upgrades from the UI

The server runs as an unprivileged, sandboxed user and can't replace its own binary. `edge install` adds a root-run systemd path unit (`edge-upgrade.path` and `edge-upgrade.service`). When you click Upgrade:

1. The UI writes a request file to the state directory.
2. systemd runs `edge upgrade --from-request …` as root. The helper treats the request as untrusted: it reads only a small regular file (never through a link), accepts only an upgrade to a strictly formatted version that is newer than the installed one, never reads the config file, and downloads only from the official releases (or `EDGE_RELEASE_URL` in root's service environment). Then it applies the same checksum verification, self-check and automatic rollback as `sudo edge upgrade`.
3. The result appears on the System screen.

Rolling back to the previous binary is not offered in the UI: that binary may predate security fixes. Use `sudo edge rollback` on the server.

Without systemd, or without the helper, the buttons are disabled and the screen shows the CLI command instead.

**Verification status:** the request and execution path is tested by unit and integration tests. The systemd path-unit trigger hasn't been exercised on a real systemd host yet (BACKLOG B-807).

## Security model

See [SECURITY.md](SECURITY.md#management-interface) and [ADR-0002](adr/0002-management-api-and-ui.md).
