# Configuration

There's one TOML file: `/etc/edge/edge.toml` by default. The CLI writes it for you. You can also edit it by hand, then run `edge validate && edge reload`.

Unknown keys are rejected, so typos fail loudly instead of being ignored. The file holds routing intent only. Runtime state (certificates, ACME account, admin socket) lives in `state_dir`.

## A complete example

```toml
[server]
acme_email = "ops@example.com"     # optional

[[route]]
name = "web"
domains = ["example.com", "www.example.com"]
upstreams = ["http://127.0.0.1:3000"]

[[route]]
name = "api"
domains = ["example.com"]
path = "/api"
strip_path = true
upstreams = ["http://10.0.0.11:4000", "http://10.0.0.12:4000"]
health_path = "/healthz"
[route.request_headers]
x-env = "prod"
[route.response_headers]
strict-transport-security = "max-age=31536000"

[[route]]
name = "docs"
domains = ["docs.example.com"]
root = "/srv/docs"
spa = true
cache_control = "public, max-age=300"

[[route]]
name = "internal"
domains = ["*.corp.example.com"]
tls = "manual"
cert_file = "/etc/edge/certs/wildcard.pem"
key_file = "/etc/edge/certs/wildcard.key"
upstreams = ["http://127.0.0.1:9000"]
```

## `[server]`

| Key | Default | Meaning |
|---|---|---|
| `http_port` | 80 | Plain HTTP: ACME HTTP-01 challenges, redirects to HTTPS, `tls = "off"` routes. |
| `https_port` | 443 | HTTPS (HTTP/1.1 and HTTP/2 via ALPN). |
| `bind` | all interfaces | IP address to listen on. By default it tries IPv6 dual-stack `[::]` and falls back to `0.0.0.0`. |
| `state_dir` | `/var/lib/edge` | Certificates, ACME account, and `admin.sock`. |
| `acme_email` | none | ACME account contact. |
| `acme_directory` | Let's Encrypt production | ACME directory URL. Staging is `https://acme-staging-v02.api.letsencrypt.org/directory`. |
| `acme_ca_root` | none | Extra PEM root trusted for the ACME server (only for private or test CAs). |
| `acme_challenge` | `auto` | `auto` tries HTTP-01 first and alternates with TLS-ALPN-01 on failures. `http-01`, `tls-alpn-01` or `dns-01` forces one. Wildcard names always use DNS-01. |
| `dns_provider` | none | `cloudflare`. Enables DNS-01, and with it `tls = "auto"` for wildcard domains. |
| `dns_api_token_file` | none | File holding a Cloudflare API token with Zone:Read and DNS:Edit (mode 0600, owned by `edge`). |
| `dns_propagation_secs` | 30 | Wait between creating the challenge record and asking the CA to check it. |
| `renew_before_days` | 30 | Renew this many days before expiry. |
| `cert_check_interval_secs` | 3600 | How often renewal is checked. Retries after failures follow their own backoff. |
| `access_log` | false | Log one line per request. |
| `connect_timeout_secs` | 10 | Upstream TCP connect timeout. |
| `upstream_timeout_secs` | 60 | Maximum wait for upstream response headers (then 504). Bodies stream with no limit. |
| `shutdown_timeout_secs` | 30 | On SIGTERM, how long in-flight requests get to finish. |
| `health_interval_secs` | 10 | Active health-check interval. |
| `release_url` | — | **Ignored since 0.2** (kept so 0.1 configs load; `edge doctor` warns). Upgrades run as root and must not trust this file, which the service user and the UI can edit. For a release mirror, set `EDGE_RELEASE_URL` in the root-owned service environment: `sudo systemctl edit edge-upgrade.service`, then `[Service]` / `Environment=EDGE_RELEASE_URL=https://mirror.example.com/edge/releases`. |
| `log_level` | `info` | `debug`, `info`, `warn` or `error`. |
| `max_connections` | 10000 | Maximum simultaneous client connections (0 = unlimited). Extra connections are closed immediately and a warning is logged. |
| `ui_listen` | `127.0.0.1:9180` | Management UI listener. Must be a loopback address. Empty disables the UI. |
| `ui_domain` | none | Serve the management UI on this dedicated host name over HTTPS (automatic certificate). Remote login needs a UI password. See [management-ui.md](management-ui.md). |

Changes to `http_port`, `https_port`, `bind`, `state_dir`, `max_connections` or `ui_listen` need a restart. `edge reload` says so. Everything else applies on reload.

## `[resolver]` (optional)

Connects the Variables feature to an @appport/resolver instance. Omit it and nothing about Resolver runs. See [variables.md](variables.md).

| Key | Default | Meaning |
|---|---|---|
| `url` | required | Resolver origin, such as `https://resolver.internal:4300` |
| `api_key_file` | required | File containing Edge's Resolver API key (mode 0600, owned by the `edge` user). The key itself never goes in this file. A missing or unreadable file is reported as integration health, not as a startup error. |
| `environments` | `["dev", "staging", "prod"]` | Environments shown side by side, each a reference namespace (`ref://<env>/…`) |
| `vars_prefix` | `vars` | Mappings live at `ref://<env>/<vars_prefix>/<application>` |
| `timeout_secs` | 10 | Per-call timeout (1–120) |
| `ca_file` | none | PEM file of CA certificates to trust *instead of* the public roots, for a Resolver with a private-CA certificate. Only for an `https://` url; verification is never disabled. |

## `[[route]]`

| Key | Meaning |
|---|---|
| `name` | Unique; `a-z0-9-_`, 1–63 characters. |
| `domains` | Host names. An empty list means any host, which is only allowed with `tls = "off"`. `*.example.com` matches exactly one label (`a.example.com`, not `a.b.example.com` or `example.com`). |
| `path` | Path prefix, default `/`. `/api` matches `/api` and `/api/...` but not `/apix`. |
| `strip_path` | Remove `path` before proxying or looking up files. |
| `upstreams` | List of `http://host:port` or `https://host[:port]`. A route has exactly one of `upstreams`, `root`, `redirect` or `respond`. |
| `redirect` | Answer with a redirect. `{uri}` becomes the request path and query: `redirect = "https://example.com{uri}"`. |
| `redirect_status` | 301, 302, 303, 307 or 308 (default). |
| `respond` | Answer with this status and nothing else, e.g. `respond = 404` to block a path. These routes match their path regardless of letter case. |
| `max_body_bytes` | Proxy routes: larger request bodies get 413. 0 (default) is unlimited. |
| `compress` | Proxy routes: gzip compressible responses for clients that accept it. Off by default. |
| `health_path` | Active HTTP health check (`GET`, status below 400 is healthy). Without it, a TCP connect check runs. |
| `root` | Directory to serve static files from. |
| `spa` | Unknown paths serve `root/index.html`. |
| `browse` | List directories without an `index.html` (dot-files are never listed). |
| `cache_control` | `Cache-Control` value for static responses. |
| `tls` | `auto` (default; ACME), `manual` (your files), or `off` (plain HTTP). |
| `cert_file`, `key_file` | PEM files for `tls = "manual"`. The chain goes in `cert_file`. |
| `request_headers` | Table of headers set on requests sent upstream. |
| `response_headers` | Table of headers set on responses. |
| `disabled` | `true` keeps the route in the file but stops serving it, and stops certificate management for its domains. |

**Route selection.** An exact host beats a wildcard, which beats any-host. Among those, the longest matching path prefix wins.

**Path normalization.** Before choosing a route, edge resolves `.` and `..` segments (also percent-encoded) and merges repeated slashes; that cleaned path is what the upstream receives. Matching additionally percent-decodes, so `/%61dmin` cannot slip past a route on `/admin`.

**Blocking a path.** Add a second route for the same host:

```toml
[[route]]
name = "block-admin"
domains = ["example.com"]
path = "/admin"
respond = 404
```

**Validation.** It rejects:

- duplicate names and duplicate host+path pairs
- `tls = "auto"` on names a public CA can't validate (IPs, `localhost`, `.local`, `.internal`, `.test`, and wildcards without `dns_provider`)
- a host served with TLS in one route and as plain HTTP in another

## Reverse proxy behavior

- **Streaming.** Request and response bodies stream in both directions without buffering. Measured: 256 MiB uploads and downloads with about 17 MB peak RSS.
- **Headers.** `Host` is passed through unchanged. `X-Forwarded-For` is set to the client IP; incoming values are replaced, not trusted. `X-Forwarded-Proto` and `X-Forwarded-Host` are also set. Hop-by-hop headers (and headers named in `Connection`) are removed in both directions.
- **WebSockets.** HTTP/1.1 upgrades (`Connection: upgrade`) are tunneled.
- **Load balancing.** Round-robin over healthy upstreams. If none is healthy, all are tried.
- **Failures.** A connection failure marks the upstream down. The active health check brings it back. Requests without a body are retried on the next upstream after a connection failure. Requests with a body aren't retried, because they can't be replayed safely.
- **Status codes.** 502 when no upstream can be reached; 504 when response headers take longer than `upstream_timeout_secs`.
- **Upstream protocol.** HTTP/1.1, with a connection pool. HTTPS upstreams are verified against Mozilla's root store (embedded in the binary).

## Static files

- **Path resolution.** Paths are percent-decoded and checked segment by segment. `..`, NUL and backslashes are rejected. Dot-files are hidden, except `/.well-known/`. The resolved file must canonicalize inside `root`, so symlinks can't escape it.
- **Directories.** `/dir` redirects to `/dir/`, then `index.html` is served.
- **Conditional requests.** `ETag` (mtime and size) and `Last-Modified` are sent. `If-None-Match` and `If-Modified-Since` produce 304s.
- **Ranges.** Single byte ranges (`Range: bytes=…`) give 206; unsatisfiable ranges give 416; `If-Range` is honored. Requests for multiple ranges get the full file.
- **Compression.** Sidecar files `file.br` and `file.gz` are served when the client accepts them. Otherwise text-like types of 1 KiB or more are gzip-compressed on the fly as a stream. Compressed responses get their own ETag and `Vary: Accept-Encoding`.
- **Methods.** Only `GET` and `HEAD` are allowed; anything else gets 405.
