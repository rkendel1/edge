# Security

This page describes edge's security model: who may do what, how each boundary is enforced, and what was found and decided in the 0.2 security review. Report a vulnerability privately to the repository owner, not in a public issue.

## Authorities

| Authority | Who | Reaches edge through |
|---|---|---|
| Host operator | root on the server | The CLI with `sudo` |
| Edge administrator | Whoever has a UI session or the admin socket | Web UI (loopback by default), CLI as the `edge` user |
| Edge process | The `edge` system user | Its own files: `/etc/edge`, `/var/lib/edge` |
| Resolver administrator | Holder of Resolver's admin key | Resolver itself; never needed on Edge's host |
| Application | Its own Unix user and its own Resolver key | `edge vars exec` |

The rules these must keep:

1. **The edge user and the UI administrator can't become root.** That includes making root read, write, chown or run anything.
2. **The UI administrator can't obtain Edge's secrets.** These are TLS private keys, the ACME account key, the UI password hash and Edge's Resolver key. The administrator also can't obtain application secret values.
3. **Edge can't reveal Resolver secrets.**
4. **Whoever controls Edge's files can't redirect an application's Resolver key**, or choose which mapping it reads.

Every rule below serves one of these, and each is covered by tests.

## Root never acts on the service user's files

The `edge` user owns `/etc/edge` and `/var/lib/edge`, so anything in them may be a planted symlink, a hard link, or a file crafted to steer root. Edge's rule is that root code never reads or writes there itself:

- **Management commands** (`sudo edge expose/route/cert/config/ui/logs/doctor/…`) switch to the service user before touching any file.
  - The user is identified from the owner of the config directory, the configured state directory, and `/var/lib/edge`; the group comes from the passwd entry, and gid 0 is refused.
  - Group membership is cleared and the switch is verified to be irreversible.
- **`sudo edge backup`** is privilege-separated. An unprivileged helper, running as the service user, reads Edge's files. Root writes the backup into a new root-owned 0700 directory, which the service can't read or serve.
- **`sudo edge restore`** is the reverse. Root reads and verifies its backup (every SHA-256), and the service user applies it. With no installation present:
  - The state directory must be `/var/lib/edge`, or a path the operator confirms with `--state-dir`.
  - System locations are refused.
  - Manual-TLS files are never written; they're listed for the operator to copy.
- **`sudo edge run` is refused** when the config or state belongs to the service user.
- **When root must read the config** (`install` re-run, `vars exec`), it's read once from a small regular file, never through a link, with ownership taken from the same descriptor. Errors never quote it: a config swapped for a link to `/etc/shadow` can't surface a line.
- **File primitives:**
  - Writes use random temporary names created with `O_CREAT|O_EXCL|O_NOFOLLOW`, then `fchown` on the descriptor and `rename` (which replaces a link rather than following it).
  - Appends and the config lock refuse symlinks.
- **`edge install`** only gives the fixed paths `/etc/edge` and `/var/lib/edge` to the service user.
  - It walks them through `O_NOFOLLOW` directory descriptors with `fchownat(AT_SYMLINK_NOFOLLOW)`.
  - It refuses multiply-hard-linked files.
  - It never takes a path from the config.
- **The upgrade helper** (root, triggered by the UI) treats its request file as hostile:
  - It reads a small regular file without following links.
  - It accepts only "upgrade", and only to a strictly formatted version newer than the installed one. "Latest" is resolved first and held to the same rule.
  - It never reads the config.
  - It downloads only from the official releases, or `EDGE_RELEASE_URL` in root's service environment.
  - It refuses HTTPS→HTTP redirects.
  - **Rollback, which may reinstall a binary that predates security fixes, is root-CLI only.**

Tests: `tests/root_hardening.rs` (run as real root in CI) and unit tests in `src/ops.rs` and `src/util.rs`.

## TLS

- **Library and crypto.** rustls with the aws-lc-rs crypto provider. There is no custom cryptography and no OpenSSL.
- **Protocols and key exchange.** TLS 1.2 and 1.3 with rustls's safe defaults. Hybrid post-quantum key exchange (X25519MLKEM768) is preferred when the client supports it.
- **Unknown host names.** A handshake for a host name with no certificate is refused (`unrecognized_name`), so there's no default certificate that would reveal which other names the server hosts.
- **ACME challenges.** TLS-ALPN-01 challenge certificates exist only for edge's own orders in flight, and those connections close after the handshake. HTTP-01 answers only exact tokens, over plain HTTP.
- **Upstream verification.** HTTPS upstreams, the ACME server and Resolver are verified (chain and hostname) against Mozilla's root store compiled into the binary, or against a configured private CA only. There is no option to disable verification.
- **CA switches.** A certificate issued by a different ACME directory than the configured one is replaced on reload, so a staging certificate never lingers after switching to production.

## Keys and certificates

- Private keys are stored as mode 0600 files in `/var/lib/edge` (mode 0700), owned by the `edge` user.
- A key and its chain are written atomically as one file. A new certificate is stored only after it parses, matches its key, and is currently valid. The previous bundle is kept as `.prev`.
- **No route can serve Edge's own state.** A static route over the state directory, Edge's Resolver key or CA file, a manual-TLS key, `/`, or system trees is invalid.
  - Every such path the process has seen is remembered, so removing a route first doesn't help.
  - Each request re-checks the final canonical path, so a served directory swapped for a link to the state directory returns 404.
- The management API and UI never return key material, the password hash or Edge's Resolver key. This is tested with sentinels.

## Process isolation (systemd unit written by `edge install`)

- Runs as the unprivileged `edge` user with only `CAP_NET_BIND_SERVICE`.
- Hardening: `NoNewPrivileges`, `ProtectSystem=strict` (writable: `/etc/edge` and `/var/lib/edge` only), `ProtectHome`, `PrivateTmp`, `PrivateDevices`, kernel tunable/module/cgroup protection, and only inet and unix socket families.
- The server can't modify its own binary. Upgrades go through the root helper described above.

## Management interface

| Interface | Reachable from | Authentication |
|---|---|---|
| Admin socket `/var/lib/edge/admin.sock` (CLI) | The local machine only (Unix socket, mode 0600) | OS permissions: root or the `edge` user |
| UI listener `127.0.0.1:9180` | Loopback only. Validation rejects non-loopback addresses | Session (one-time link from `edge ui`, or password) |
| `ui_domain` over HTTPS | The network, only if you configure it | Password required; sessions are HTTPS-only |

**Login links and passwords**

- **Login links:** 256-bit random tokens, valid for 10 minutes, single use, and minted only through the admin socket.
- **Password storage:** PBKDF2-HMAC-SHA256 hashes (600,000 iterations, random 16-byte salt), verified in constant time.
- **Verification limits:**
  - At most two verifications run at once, host-wide, so guesses queue instead of starving the proxy of CPU.
  - After 5 failures from one IPv4 address or IPv6 /64, logins from it are locked for 60 seconds.

**Sessions and request protections**

- **Sessions:** 256-bit random IDs held in memory, never on disk. They expire after 8 h idle or 24 h in total, and a remote session isn't valid on the local listener (or vice versa).
- **Cookies:** `HttpOnly`, `SameSite=Strict`, plus `Secure` over HTTPS.
- **CSRF:** every state-changing request needs a per-session token in `X-Edge-CSRF`, compared in constant time. If the browser sends an `Origin` header, it must match the host.
- **DNS rebinding:** the `Host` header must be the UI's own address (or `ui_domain`); anything else gets 421.
- **Response headers:** `Content-Security-Policy: default-src 'self'` (no inline script or style), `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, and `no-store` for API responses.
- **What the UI can't change:**
  - The `[resolver]` section, `server.state_dir` and `server.dns_api_token_file`, through the config editor or a config rollback, from any UI session, local or remote. Only the CLI (`cli` over the admin socket, or `cli-offline`) may change them; every other actor is refused by default. Otherwise a session could point Edge's Resolver key at another server, make Edge send any file it can read to Cloudflare as its DNS token, or redirect the audit trail.
  - Binary rollback.
  - Old configuration versions are restored under today's rules.

**Audit trail.** Every configuration change, including rejected attempts, is appended to `/var/lib/edge/audit.jsonl` (0600). Each entry records the time, actor, action, target and outcome. Values and secrets are never recorded, and input that isn't a reference is redacted.

## Reverse proxy

- `X-Forwarded-For` is replaced with the real client address rather than appended. `X-Forwarded-Proto` and `X-Forwarded-Host` are also set.
- Hop-by-hop headers are removed in both directions, including headers listed in `Connection`.
- **Upgrades:** only WebSocket upgrades are tunneled. `h2c` and other upgrades are not, and `HTTP2-Settings` is stripped, so no raw channel can bypass per-request routing and header rules.
- **Static files:**
  - **Rejected paths:** traversal (`..`, encoded forms, backslashes, NUL) and symlinks that escape the root.
  - **Hidden files:** dot-files are hidden, except `/.well-known/`.
  - **Edge's state:** the secret-path check above applies to every request.

## Resolver integration

See [RESOLVER-INTEGRATION.md](RESOLVER-INTEGRATION.md). In short:

- **Edge's key:** `read,write`, never `reveal`.
- **Applications:** resolve with their own key, through a Resolver they pin.
- **Code-loading variables:** names that make programs load code or change trust (`LD_*`, `NODE_OPTIONS`, `PYTHON*`, `SHELLOPTS`, `*_PROXY`, `ERL_*`, …) can't be mapped.
- **Plain HTTP:** allowed only to loopback, and URLs are parsed rather than prefix-matched.

## Dependencies and supply chain

- `cargo audit` runs in CI and fails the build on any RustSec advisory. In 0.2, `time` was updated for RUSTSEC-2026-0009; the minimum Rust version is 1.88.
- Releases are reproducible. Two independent builds of the same commit, from different directories with fresh build caches, produced identical SHA-256 for all four artifacts (`scripts/release.sh`). `scripts/rc-verify.sh` tests the artifacts as users receive them.
- **Releases are checksummed, not signed** (see below).

## 0.2 security review

There were three rounds:

1. An independent review of the whole system.
2. An adversarial re-verification of the fixes.
3. A third pass on the privilege-separation rework.

Each found real problems in the previous round's fixes; all were fixed and covered by tests before the next round. The IDs below are from the first review.

| ID | Severity | Finding | Disposition |
|---|---|---|---|
| C1 | Critical | Root upgrade helper downloaded from a URL in the edge-writable config and ran the binary: UI admin or edge user → root. Later bypasses: rollback to a pre-fix binary, "latest" downgrade, a symlinked config quoted in the result file. | **Fixed** (all variants; tests in `src/ops.rs`) |
| C2 | Critical | Root CLI followed symlinks and chowned files in edge-owned directories. Later bypasses: planted directory links, backups readable by the service, root reading the config. | **Fixed** by privilege separation (`tests/root_hardening.rs`) |
| H1 | High | `edge install` recursively chowned a path from the config. | **Fixed**: fixed paths only, no-follow walk, hard links refused |
| H2 | High | UI admin could serve Edge's state (keys, password hash) via a static route, or repoint `[resolver]` to collect Edge's key. Later bypasses: root swap, a two-step route change, config rollback, and (found 2026-12-29) a remote `ui_domain` session, which the `ui:`-prefix check did not match. | **Fixed**: the guard now allows only the CLI actors and also covers `dns_api_token_file`; the secret locations of pruned config versions are kept in `history/secret-paths`, so a key's directory stays unservable after its version ages out and Edge restarts (`tests/review_fixes.rs`; remote case in `tests/acme.rs`; `manage::tests`, `config::tests`) |
| H3 | High | A mapping could set `LD_PRELOAD`, `NODE_OPTIONS`, … to run code in applications. | **Mitigated**: deny-list enforced on write and in exec. Residual risk accepted, see below |
| H4 | High | `vars exec` needed Edge's own key. Later bypasses: an edge-writable Resolver URL and an ownership race. | **Fixed**: app key only, pinning, single-open read (reviewer's exploit re-tested) |
| M1 | Medium | Restore wrote wherever the manifest said. Later bypass: the allowlist was derived from the backup itself. | **Fixed** |
| M2 | Medium | Unauthenticated PBKDF2 CPU exhaustion; lockout bypass. | **Fixed**: global limit, /64 lockout, bounded memory. Residual accepted, see below |
| M3 | Medium | Plain-HTTP Resolver allowed; later, a look-alike-host bypass. | **Fixed**: https or parsed loopback only |
| M4 | Medium | Any `Upgrade` was tunneled (h2c bypass of routing). | **Fixed**: WebSocket only |
| M5 | Medium | Audit trail could be redirected; some actions unaudited; not tamper-evident. | **Partly fixed**: the UI can't move it. Rest tracked as B-1010 |
| L1–L13 | Low | Path normalization, static-file TOCTOU with write access to the served tree, gzip cache keyed by mtime, directory redirect with `strip_path`, `Forwarded`/`X-Real-IP` passthrough, Resolver health body limit, per-IP lockout behind NAT, cookie scope, login-link scope, unsigned releases, world-readable config, CSRF compare, version disclosure. | CSRF compare **fixed**. Unsigned releases: see gaps. The rest are recorded in BACKLOG M10 with decisions. |

## Known gaps and accepted risks

- **Releases aren't signed yet (B-508).** Integrity comes from SHA-256 sums published with the release. That detects corruption, but not a compromised release host. Verify sums from a second network path. Signing (minisign or Sigstore) is the top item for the next milestone.
- **The `vars exec` deny-list is a deny-list.** It covers the known code-loading, trust and proxy variables of common runtimes (dynamic loader, shells, Node, Python, Ruby, Perl, Java, .NET, Go, Erlang/Elixir, git, OpenSSL, package managers, editors), not every program's private options. Anyone who can write an application's mapping is configuring that application: grant `write` on `ref://<env>/vars/<app>` only to people you'd let change its deployment. A per-application allowlist of variable names is tracked as B-1013.
- **Environment variables are visible** to root and to the same Unix user (`/proc/<pid>/environ`). Run each application as its own user.
- **Remote password login can be degraded.** A distributed attacker (many IPv4 addresses or IPv6 /64s) can keep it slow or unavailable, because verification is deliberately capped. Local login links from `edge ui` are unaffected. Keep remote UI access off unless you need it, or put it behind a VPN.
- **Hard links.** On systems with `fs.protected_hardlinks=0`, which isn't the default on any systemd distribution, a narrow check-then-chown race remains in `edge install`.
- **Application traffic.** There's no built-in rate limiting or WAF for application traffic; `max_connections` caps concurrent connections. Access logs, when enabled, include client IPs and paths: treat them as personal data where that applies.
- **Path prefixes aren't a security boundary.** Routing matches raw path prefixes without normalizing `..` (L1). Don't rely on path-based routes to keep clients away from an upstream's other paths; enforce that in the upstream.
