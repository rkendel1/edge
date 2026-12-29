# Environment files

edge can read and change the `.env` files of the applications on its host, from the CLI and the **Environment** screen.

The files stay the source of truth. Nothing is copied or cached: a change made by hand or by a deploy is what edge shows next, and a write based on an older read is refused.

## Setup

```
sudo edge env install          # find the files, write /etc/edge-env/env.toml, start edge-env.service
sudo edge env check            # prove every listed file can be read and rewritten byte for byte
```

Discovery finds files in three places:

- the `EnvironmentFile=` lines of systemd units in `/etc/systemd/system`, with `systemctl try-restart <unit>` as the apply command (none for `Type=oneshot` units, whose restart would run the job);
- the `env_file:` entries and `.env` of running compose projects, with `docker compose … up -d --no-build` as the apply command;
- `*.env` and `env` files under the search directories: `/opt` and `/srv` by default, up to six directory levels below each, skipping `node_modules`, `.git`, `releases` and backup copies.

If your applications keep env files elsewhere (for example under `/etc/<stack>`), name those directories once with `--root`; they are recorded as `roots` in `env.toml` and searched by every later `discover`. When `roots` is set, it replaces the default search directories.

```
sudo edge env install --root /etc/mystack --root /opt
```

Run `sudo edge env discover` after adding an application. Review the list; it's plain TOML:

```toml
roots = ["/etc/mystack", "/opt"]

[[file]]
name = "mystack-secrets-portal"
path = "/etc/mystack/secrets/portal.env"
stack = "mystack"
apply = ["docker", "compose", "-p", "portal", "--project-directory", "/opt/mystack/portal", "-f", "/opt/mystack/portal/compose.yml", "up", "-d", "--no-build"]
apply_dir = "/opt/mystack/portal"
read_only = false
```

## Use

```
sudo edge env list
sudo edge env show mystack-secrets-portal                  # names only
sudo edge env get mystack-secrets-portal SOME_KEY
printf '%s' "$VALUE" | sudo edge env set mystack-secrets-portal SOME_KEY
sudo edge env apply mystack-secrets-portal --dry-run       # show the command
sudo edge env apply mystack-secrets-portal
sudo edge env history mystack-secrets-portal
sudo edge env restore mystack-secrets-portal <ID>
```

Saving a variable changes the file only. Programs read environment files when they start, so **apply** to restart what reads it.

## What can't be done

- Files with multi-line quoted values are read-only.
- A value can't contain a newline, or a single quote together with `"`, `\`, `$` or a backtick.
- `LD_*` variables can't be set.
- A listed file that is a symbolic link is refused.
- Variables that a runtime passes to containers directly, not through a file, aren't visible here.
- A deploy that regenerates a file overwrites edits made in edge. Change the deploy's source as well.

## Security

Read [ADR-0004](adr/0004-environment-files.md) before installing.

- **Treat access to this feature as root on the host.** Env files can choose which container image runs, or configure a root service, and apply restarts it.
- The helper runs as root and serves a Unix socket readable by root and the `edge` group. A compromise of the edge service therefore exposes every listed secret. Don't install the helper if that trade isn't acceptable.
- Only root can change the allowlist and its apply commands.
- Remote UI sessions (`ui_domain`) are refused. Use an SSH tunnel.
- Reveals, writes, restores and applies are recorded in `/var/lib/edge-env/audit.jsonl`, with names and never values. The previous 20 versions of each file are kept in `/var/lib/edge-env/backups` (root only); they contain secrets.

Remove it with `sudo systemctl disable --now edge-env && sudo rm -r /etc/edge-env /etc/systemd/system/edge-env.service`.
