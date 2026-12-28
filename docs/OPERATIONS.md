# Operations and troubleshooting

## Everyday commands

| Question | Command |
|---|---|
| Is it running? | `edge status` (version, uptime, listeners, memory and CPU, connections) |
| Are my apps up? | `sudo edge health`, or `sudo edge route test <name>` for an immediate check |
| Is HTTPS working? | `sudo edge cert list` |
| What happened? | `sudo edge logs -n 100`, `sudo edge logs -f --level warn`, `sudo edge logs --route myapp` |
| Who changed what? | `sudo edge config audit` |
| Undo a change | `sudo edge config history`, then `sudo edge config rollback [ID]` |

Under systemd, all log lines also go to the journal: `journalctl -u edge`.

## Files

| Path | Contents | Back up? |
|---|---|---|
| `/etc/edge/edge.toml` | All routing intent | Yes |
| `/etc/edge/history/` | Previous config versions (last 50) | Optional |
| `/var/lib/edge/certs/<domain>.pem` | Private key and chain, mode 0600, written atomically; `.pem.prev` is the previous one | Yes (or let edge reissue) |
| `/var/lib/edge/certs/<domain>.json` | Issuance status: failures, next attempt, last error | No |
| `/var/lib/edge/acme/account.json` | ACME account key (0600) | Yes |
| `/var/lib/edge/audit.jsonl` | Audit trail | Optional |
| `/var/lib/edge/ui-password.json` | UI password hash (0600), if set | Optional |
| `/var/lib/edge/admin.sock` | Admin socket (0600) | No |

## Reloads and restarts

- `edge reload` (or `systemctl reload edge`, which sends SIGHUP) re-reads the config. Invalid config is rejected and the old one keeps running. In-flight requests, including long downloads and WebSockets, continue. This is tested.
- Changing `http_port`, `https_port`, `bind`, `state_dir`, `max_connections` or `ui_listen` needs `systemctl restart edge`. The reload output says so.
- On SIGTERM edge stops accepting connections and waits up to `shutdown_timeout_secs` (default 30) for in-flight requests.
- After a crash or `kill -9`, systemd restarts it (`Restart=on-failure`). Certificates and config are reused; nothing is reissued. This is tested.

## Certificates

`edge cert list` and the Certificates screen show the state and, for failures, a hint. The common causes:

| Symptom (error contains) | Fix |
|---|---|
| `connection`, `timeout`, `refused` | The CA couldn't reach you. Check DNS points at this server and that ports 80/443 are open (firewall, cloud security group, NAT port forwarding). |
| `NXDOMAIN`, `DNS problem` | Create an A/AAAA record for the domain. |
| `unauthorized`, `403` | DNS points somewhere else, or a CDN or another proxy answers instead of edge. |
| `rateLimited` | Too many recent certificates for this domain. edge waits at least an hour between attempts. Use `--staging` while experimenting. |
| `caa` | A CAA DNS record forbids this CA. |
| `cannot create ACME account` | No outbound HTTPS to the CA from this machine. |

**Retry behavior:**

- Retries back off: 1 m, 5 m, 30 m, 1 h, 3 h, 6 h, then 12 h. The backoff is stored on disk, so restarts don't cause a burst of retries.
- In `acme_challenge = "auto"` mode, attempts alternate between HTTP-01 and TLS-ALPN-01.
- `edge cert retry <domain>` retries immediately.
- A failing renewal never removes the current certificate. It keeps serving until it expires; the state shows `renewal-failing`.

## Common problems

| Problem | Likely cause |
|---|---|
| `edge status` says "not running" | `systemctl status edge`, `journalctl -u edge -n 50`. Port 80 or 443 may already be in use by another server. |
| `permission denied on …/admin.sock` | Management commands need root (or the `edge` user): use `sudo`. |
| 404 "no route for this host and path" | No route matches that host and path; see `edge route list`. Exact hosts win over wildcards, which win over any-host, then the longest path wins. |
| 502 "no upstream available" | The app isn't listening where the route points. Check with `edge route test <name>`. |
| 504 | The app took longer than `upstream_timeout_secs` to send response headers. |
| UI shows "not logged in" after a restart | Sessions are held in memory by design. Run `sudo edge ui` again. |
| Static file 404 for a dot-file | Dot-files are hidden on purpose, except `/.well-known/`. |
| Manual certificate not loading | `sudo edge validate` names the problem (missing file, key mismatch). Key files must be readable by the `edge` user. |
