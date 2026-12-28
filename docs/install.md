# Installation, first deployment, upgrades

## Requirements

- Linux on x86_64 or arm64. Release binaries are static (musl); there's no libc or other dependency.
- systemd for the managed service. Without systemd, run `edge run` under any supervisor.
- For automatic HTTPS: a domain whose DNS points to the server, with ports 80 and 443 reachable from the internet.

macOS builds compile and pass unit tests in CI, but there are no systemd features there. Use `edge run`.

## Install

```
curl -fsSL https://github.com/rkendel1/edge/releases/latest/download/install.sh | sudo sh
```

The script:

1. picks `edge-x86_64-linux` or `edge-aarch64-linux`,
2. downloads it and `SHA256SUMS`,
3. aborts if the checksum doesn't match,
4. runs `edge install`.

Environment variables: `EDGE_VERSION=0.1.0` pins a version, and `EDGE_EMAIL=you@example.com` sets the ACME contact.

To install by hand:

```
curl -fLO https://github.com/rkendel1/edge/releases/latest/download/edge-x86_64-linux
curl -fLO https://github.com/rkendel1/edge/releases/latest/download/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
chmod +x edge-x86_64-linux
sudo ./edge-x86_64-linux install --email you@example.com
```

`edge install` makes these changes:

| Path | What |
|---|---|
| `/usr/local/bin/edge` | The binary |
| `/etc/edge/edge.toml` | Configuration. Created only if missing; an existing file is validated and kept. |
| `/var/lib/edge/` | Certificates, ACME account, admin socket, audit trail (mode 0700) |
| `/etc/systemd/system/edge.service` | Hardened service running as the `edge` system user |
| `/etc/systemd/system/edge-upgrade.{path,service}` | Root helper that runs upgrades requested from the UI |
| User `edge` | Created if missing. Owns `/etc/edge` and `/var/lib/edge` |

Use `--staging` for Let's Encrypt staging (untrusted test certificates, generous rate limits) and `--no-start` to enable without starting. `--root DIR` installs into a directory tree without touching systemd, for image building and tests.

The total installed footprint is the binary plus a few small files: about 7.5 MB, plus certificates.

## First deployment

```
sudo edge expose myapp 3000 --domain example.com
```

Then:

1. `sudo edge cert list` should show `valid` within a few seconds of DNS resolving. If it shows `failed`, the line under it explains why and how to fix it. See also [operations.md](operations.md#certificates).
2. `edge status`, `sudo edge health` and `sudo edge logs` show what's happening.

**Without a domain:** `edge expose myapp 3000` serves plain HTTP for any host name on port 80. Add `--domain` later with `edge route update myapp --domain example.com --tls auto`.

**Static site:** `sudo edge expose site /srv/site --domain example.com --spa`.

## Upgrades and rollback

```
sudo edge upgrade                    # latest release
sudo edge upgrade --version 0.2.0    # a specific release
sudo edge upgrade --file ./edge --sha256 <hex>   # a local build
sudo edge rollback                   # back to the previous binary
```

The upgrade process:

1. Downloads `<release_url>/…/edge-<arch>-linux` and `SHA256SUMS`, and verifies the checksum. Nothing changes on a mismatch.
2. Runs the new binary's `version` self-check. Nothing changes on failure.
3. Copies the current binary to `edge.prev`, then atomically replaces `/usr/local/bin/edge`.
4. Restarts the service and waits up to 20 s for the new version to answer on the admin socket.
5. If it doesn't come up healthy, restores the previous binary automatically, restarts, and reports the failure.

`edge rollback` swaps the current and previous binaries, so running it again undoes the rollback. Configuration and certificates aren't touched by either command; they live in `/etc/edge` and `/var/lib/edge`.

From the UI, the System screen offers the same operations through the root helper unit.

**Limitations:**

- A binary upgrade restarts the process. In-flight requests drain within `shutdown_timeout_secs`, but new connections are refused for a moment, typically under 100 ms. A config reload never does this.
- Release integrity is checked by SHA-256 from the same release. That detects corruption but not a compromised release host. Signed releases are planned (BACKLOG B-508).

## Uninstall

```
sudo systemctl disable --now edge edge-upgrade.path
sudo rm /etc/systemd/system/edge.service /etc/systemd/system/edge-upgrade.path /etc/systemd/system/edge-upgrade.service
sudo rm /usr/local/bin/edge /usr/local/bin/edge.prev
# Keep or remove your data:
sudo rm -r /etc/edge /var/lib/edge && sudo userdel edge
```
