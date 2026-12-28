# Environment files

edge can read and change the `.env` files of the applications on its host, from the CLI and the **Environment** screen.

The files stay the source of truth. Nothing is copied or cached: a change made by hand or by a deploy is what edge shows next, and a write based on an older read is refused.

## Setup

```
sudo edge env install          # find the files, write /etc/edge-env/env.toml, start edge-env.service
sudo edge env check            # prove every listed file can be read and rewritten byte for byte
```

`install` searches `/etc/boundry`, `/etc/boundry-ci`, `/etc/appboundry-host`, `/etc/appboundry` and `/opt`, plus systemd `EnvironmentFile=` lines and the `env_file:` entries of compose projects. Run `sudo edge env discover` after adding an application. Review the list; it's plain TOML:

```toml
[[file]]
name = "boundry-portal"
path = "/etc/boundry/secrets/portal.env"
stack = "boundry"
apply = ["docker", "compose", "-p", "portal", "--project-directory", "/opt/boundry/portal", "-f", "/opt/boundry/portal/compose.yml", "up", "-d", "--no-build"]
apply_dir = "/opt/boundry/portal"
read_only = false
```

## Use

```
sudo edge env list
sudo edge env show boundry-portal                  # names only
sudo edge env get boundry-portal SOME_KEY
printf '%s' "$VALUE" | sudo edge env set boundry-portal SOME_KEY
sudo edge env apply boundry-portal --dry-run       # show the command
sudo edge env apply boundry-portal
sudo edge env history boundry-portal
sudo edge env restore boundry-portal <ID>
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
