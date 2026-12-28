# Production deployment

This is the procedure for putting edge in front of real traffic on a Linux server, with the exact commands and what each one should show. The general installation reference is [install.md](install.md); day-two work is in [OPERATIONS.md](OPERATIONS.md).

## What was verified, and what you must verify yourself

The 0.2 release candidate was verified in a CI-like Linux container. That covered:

- Release artifacts for x86_64 and aarch64. aarch64 ran under qemu-user and served real traffic.
- `install.sh` into a directory tree, and refusal of a tampered binary.
- An upgrade from v0.1.0 and a rollback.
- ACME against the Pebble test CA.
- Backup and restore with full state destruction.
- Failure injection, the security tests (as root), and browser tests.

`scripts/rc-verify.sh` repeats the artifact checks. The things a container can't prove need a real server, so do them once on yours before going live:

| Needs a real server | How you verify it (below) |
|---|---|
| systemd unit, `edge` user, sandboxing, start on boot | Steps 3, 4, 9 |
| Public DNS, firewall, NAT and cloud security groups | Steps 1 and 5 (`--external`), then step 6 from **another** machine |
| A real CA (Let's Encrypt staging, then production) | Steps 5 and 6 |
| A remote Resolver over the internet, if you use it | [RESOLVER-INTEGRATION.md](RESOLVER-INTEGRATION.md) |
| Reboot survival | Step 9 |

## Requirements

- **Hardware:** Linux on x86_64 or arm64 with systemd. 1 vCPU and 256 MB RAM are plenty for most sites; idle edge uses about 6 MB.
- **DNS:** an A and/or AAAA record for every domain, pointing at this server.
- **Ports:** inbound TCP 80 and 443 open from the internet (host firewall *and* cloud security group). Port 80 is needed even for HTTPS-only sites, for ACME HTTP-01 and redirects.
- **Outbound:** HTTPS to the ACME CA (Let's Encrypt by default), and to your Resolver if you use one.
- **Ports for edge only:** nothing else listening on 80 or 443, such as an old nginx or Apache.

## Checklist

Each step lists the command and the expected result. Stop at the first step that doesn't match. The remedy printed next to each WARN or FAIL line is the fix.

### 1. Check the host before installing

```bash
dig +short A example.com
```

```bash
dig +short AAAA example.com
```

**Expected:** this server's public address. If you publish an AAAA record, it must reach this server too. Let's Encrypt prefers IPv6.

```bash
sudo ss -ltnp '( sport = :80 or sport = :443 )'
```

**Expected:** nothing listening.

### 2. Download and verify the release

```bash
curl -fsSLO https://github.com/rkendel1/edge/releases/download/v0.2.0/install.sh
```

```bash
less install.sh
```

```bash
sudo EDGE_VERSION=0.2.0 EDGE_EMAIL=ops@example.com EDGE_STAGING=1 sh install.sh
```

**Expected output:**

```
Downloading …/download/v0.2.0/edge-x86_64-linux
Checksum OK (<sha256>)
edge 0.2.0 (<commit>, linux/x86_64)
```

This is followed by the install summary. `EDGE_STAGING=1` starts on Let's Encrypt staging (step 5). A `checksum mismatch` aborts the install with nothing changed. Compare the printed SHA-256 against the `SHA256SUMS` on the release page from a second network path if you can: releases are checksummed but not yet signed (see [SECURITY.md](SECURITY.md#known-gaps-and-accepted-risks)).

### 3. Confirm what was installed

```bash
edge version
```

```bash
id edge
```

```bash
sudo ls -ld /etc/edge /var/lib/edge
```

```bash
systemctl is-enabled edge edge-upgrade.path
```

**Expected:**

- The version from step 2.
- An `edge` system user.
- Both directories owned by `edge`, with `/var/lib/edge` at mode `drwx------`.
- Both units `enabled`.

### 4. Run preflight

```bash
sudo edge preflight
```

```bash
sudo edge preflight --external
```

**Expected:**

- `[local]`: `PASS HTTP port …:80 is free` and `PASS HTTPS port …:443 is free`, unless edge is already running.
- `[filesystem]`: everything `PASS`.
- `--external` resolves each HTTPS domain and shows the addresses (`INFO DNS example.com resolves to …`). Confirm those are this server's public addresses; behind NAT or a cloud load balancer they won't be on a local interface. Outbound access to the CA shows up in step 5.

It prints `UNTESTED` (never `PASS`) for inbound reachability from the internet: that can only be tested from outside, in step 6.

### 5. Expose the first application (staging first)

The config from step 2 uses Let's Encrypt staging. Its certificates are untrusted, but its rate limits are generous, so a DNS or firewall mistake won't lock you out of production issuance.

```bash
sudo edge expose myapp 3000 --domain example.com
```

```bash
sudo edge cert list
```

**Expected:** within about 30 s, `example.com  valid`. `edge doctor` additionally shows `WARN acme … staging`.

If it shows `failed`, the hint under it names the cause: DNS, firewall or CAA. [OPERATIONS.md](OPERATIONS.md#certificates) lists them all. Fix it, then:

```bash
sudo edge cert retry example.com
```

Switch to production. Either use **Settings → CA** in the UI, or remove the staging line as the `edge` user (never edit the file as root: root would take ownership of it):

```bash
sudo -u edge sed -i '/^acme_directory = /d' /etc/edge/edge.toml
```

```bash
sudo edge reload
```

```bash
sudo edge cert list
```

**Expected:** within about 30 s, `valid` with the production CA. Certificates issued by a different CA directory than the configured one are replaced immediately on reload, not at their normal renewal (tested: `tests/acme.rs` `switching_acme_directory_replaces_certificates_now`). Serving continues during the switch.

### 6. Test from another machine

```bash
curl -sI http://example.com/
```

```bash
curl -sI https://example.com/
```

```bash
curl -s https://example.com/ -o /dev/null -w '%{http_code} %{ssl_verify_result}\n'
```

**Expected:**

- The HTTP request returns `308` to `https://`.
- The HTTPS request returns your application's response, with `strict-transport-security` if you enabled HSTS.
- The last command prints `200 0`. `0` means the certificate verified.

This is the only real proof of public reachability.

### 7. Run doctor

```bash
sudo edge doctor
```

**Expected:**

- `[server]`: `PASS running`, `PASS listeners`, `PASS startup failures none recorded`.
- `[https]`: each certificate `PASS valid … renews in N days`.
- `[management]`: `PASS admin socket … mode 600` and `PASS web UI 127.0.0.1:9180 (loopback only), served by edge`.
- `[filesystem]`: `PASS`.
- The exit status is 0.

Use `sudo edge doctor --strict` in monitoring. It also fails on WARN, and on an unhealthy Resolver integration if one is configured.

### 8. Management access and the first backup

```bash
sudo edge ui
```

This prints a one-time login link for the loopback UI. Use it through an SSH tunnel:

```bash
ssh -L 9180:127.0.0.1:9180 you@server
```

Remote UI access is off by default. Enabling it needs a dedicated `ui_domain` and `sudo edge ui password`; see [management-ui.md](management-ui.md).

Take the first backup into a root-owned directory:

```bash
sudo install -d -m 700 /var/backups/edge
```

```bash
sudo edge backup /var/backups/edge/$(date +%Y%m%d-%H%M)
```

**Expected:** `Backup written to … (N files, mode 0700/0600, SHA-256 manifest)`, followed by a `not included:` list of what to back up elsewhere. See [BACKUP-RESTORE.md](BACKUP-RESTORE.md).

### 9. Reboot test

```bash
sudo reboot
```

Wait for the server, then run:

```bash
systemctl is-active edge
```

```bash
sudo edge doctor
```

**Expected:** `active`, and the same results as step 7. No certificate is reissued after the reboot: `edge cert list` shows the same expiry as before.

### 10. Monitoring

Run these from your monitoring system, for example a cron job that alerts on a non-zero exit:

```bash
sudo edge doctor --strict --json
```

```bash
sudo edge health
```

Also check `https://example.com/` from outside, and certificate expiry from outside (any external TLS check).

## Upgrades

```bash
sudo edge backup /var/backups/edge/pre-upgrade-$(date +%Y%m%d)
```

```bash
sudo edge upgrade --version 0.2.1
```

**Expected:** `edge 0.2.1 is running`. If the new version doesn't become healthy within 20 s, the previous binary is restored automatically and the command reports the failure.

To go back to the previous binary:

```bash
sudo edge rollback
```

The web UI can request upgrades to newer releases, but never a rollback.

## Uninstall

See [install.md](install.md#uninstall).
