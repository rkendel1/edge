# Backup and restore

`edge backup` and `edge restore` cover the state that **Edge owns**. Resolver data and credentials are deliberately excluded: Resolver owns them, and Edge never stores secret values.

## What is in a backup

| Included | Path on an installed host |
|---|---|
| Configuration | `/etc/edge/edge.toml` |
| Configuration history (rollback points) | `/etc/edge/history/edge.toml.*` |
| Certificates: key + chain bundles, previous bundles, issuance status | `/var/lib/edge/certs/*.pem`, `*.pem.prev`, `*.json` |
| ACME account key | `/var/lib/edge/acme/account.json` |
| Audit trail | `/var/lib/edge/audit.jsonl` |
| UI password hash (if set) | `/var/lib/edge/ui-password.json` |
| Certificate and key files of manual-TLS routes | wherever the config points |

| Not included | Back it up with |
|---|---|
| Resolver data: references, variable mappings and their history, secrets, grants | `resolver backup <dir>` on the Resolver host ([RESOLVER-INTEGRATION.md](RESOLVER-INTEGRATION.md)) |
| Edge's Resolver API key (`[resolver] api_key_file`) | Your secret manager. After a restore, re-provision it (or create a new key in Resolver) before starting Edge. |
| The binary | The release (`edge version` tells you which). |
| Runtime state: admin socket, UI sessions, metrics, recent-log buffer | Nothing: it is recreated at start. Users log in to the UI again. |

Every backup prints the "not included" list, so the operator is reminded each time.

**A backup contains TLS private keys, the ACME account key and the UI password hash.** Treat it like the keys themselves:

- Keep it in a root-only location.
- Encrypt it before it leaves the host. For example: `sudo tar -C /var/backups/edge -c 20261228-0300 | age -r <recipient> > edge-20261228.tar.age`.
- Never put it inside a directory a static route serves. Edge refuses static roots over its own state, but it can't know where you copy backups.

## Taking a backup

```bash
sudo install -d -m 700 /var/backups/edge
```

```bash
sudo edge backup /var/backups/edge/$(date +%Y%m%d-%H%M)
```

You can back up while the server runs.

**Properties (tested in `tests/backup.rs` and `tests/root_hardening.rs`):**

- **Never partial.** The backup is written to `<dir>.partial` and renamed only when complete. An interrupted backup is never mistaken for a good one; the next run removes the stale `.partial`.
- **Never overwritten.** The target directory must not exist.
- **Permissions.** The directory is 0700 and the files 0600, owned by root when run with `sudo`.
- **Manifest.** `MANIFEST.json` lists every file with its SHA-256, its original path and mode, and what was excluded.
- **Privilege separation.** On an installed host, root never reads the service user's directory itself. An unprivileged helper, running as the `edge` user, reads Edge's files and hands them to root. Root writes only the backup.
  - Consequence: a symlink planted in Edge's state directory can't pull a root-only file into the backup. A backup also refuses anything that isn't a regular file.
- **Recorded.** The last successful backup goes to `/var/lib/edge/last-backup.json`. `edge preflight` shows it, and flags a host with no backup.

Schedule it with cron or a systemd timer, for example in `/etc/cron.d/edge-backup`:

```
17 3 * * * root /usr/local/bin/edge backup /var/backups/edge/$(date +\%Y\%m\%d) >/dev/null && find /var/backups/edge -maxdepth 1 -mtime +30 -exec rm -r {} +
```

## Verifying a backup

```bash
sudo edge restore /var/backups/edge/20261228-0300 --dry-run
```

**Expected:** `…: complete and intact (N files verified); nothing changed.`

A damaged or modified file is reported by name, and an incomplete (`.partial`) backup is refused. Verify after copying a backup off-host and back, and before relying on it.

## Restoring

### On the same host

Use this after a bad change, a corrupted state directory, or similar.

```bash
sudo systemctl stop edge
```

```bash
sudo edge restore /var/backups/edge/20261228-0300 --force
```

```bash
sudo systemctl start edge
```

```bash
sudo edge doctor
```

- The server must be stopped: restoring under a running server is refused.
- `--force` is required when a config already exists, because the restore replaces it.

### On a new host (disaster recovery)

1. Install the same or a newer edge version, without starting it:

   ```bash
   sudo EDGE_VERSION=0.2.0 sh install.sh
   ```

   ```bash
   sudo systemctl stop edge
   ```

   Installing first creates the `edge` user and gives it `/etc/edge` and `/var/lib/edge`, so the restored files get the right owner.
2. Copy the backup to the host, for example into `/var/backups/edge/`, and verify it with `--dry-run`.
3. Restore over the fresh install. Without an installation, a backup whose state directory isn't `/var/lib/edge` also needs `--state-dir <that path>` to confirm it:

   ```bash
   sudo edge restore /var/backups/edge/20261228-0300 --force
   ```

4. If you use the Resolver integration, put Edge's Resolver key back at the path named by `[resolver] api_key_file`, readable by the `edge` user.
5. Point DNS at the new host, then start and check it:

   ```bash
   sudo systemctl start edge
   ```

   ```bash
   sudo edge doctor
   ```

   ```bash
   sudo edge cert list
   ```

**Expected:** the restored certificates are served immediately. Nothing is reissued until normal renewal, so you don't spend ACME rate limit on a recovery.

The DR test (`tests/backup.rs`) covers this. It sets up a real Pebble ACME certificate, config history, a UI password and real Resolver mappings, then:

- destroys the installation **and the CA**,
- restores from the backup,
- verifies the same certificate is served, the history, audit and password survive, and Resolver mappings are reachable again once the key is re-provisioned.

### What restore will and won't write

- **Verify first.** The backup is verified completely (every SHA-256) before anything is written. A failure leaves the host unchanged.
- **Destinations.** Restore writes only to the target config path, its `history/` directory, and the state directory. The manifest can't redirect a write anywhere else.
- **State directory.** On an existing installation, the backup's state directory must match the installation's. With nothing installed, it must be the standard `/var/lib/edge`, or a path you confirm explicitly with `--state-dir DIR`. This way, a modified backup can't choose where root writes. System locations (`/etc`, `/usr`, `/root`, …) are refused even when confirmed.
- **Manual-TLS files.** Restore never writes these, wherever they are (their paths come from the backed-up config). It prints `copy manually: <backup file> -> <path>` for each, so you can check and copy them yourself.
- **Root owns nothing restored.** Root reads and verifies the backup. On an installed host, the `edge` user writes the files.
- **Modes.**
  - Secret-bearing files are restored as 0600.
  - The config and its history keep their mode, capped at 0644.
- **System locations.** A backup whose state directory is a system location (`/etc`, `/usr`, `/root`, …) is refused.

## Resolver

Resolver data is not Edge's to back up. Back up Resolver on its own schedule (`resolver backup`), and keep Edge's Resolver key in your secret manager. Restoring Edge without Resolver is safe: Edge runs fully without the integration, and the Variables screen and `edge vars` report it as unavailable until Resolver and the key are back.
