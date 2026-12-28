# Benchmarks

The numbers below come from one reproducible run of `bench/run.sh` on one machine. They're evidence for this hardware and these workloads, not general claims. Run the script on your own hardware before relying on them.

Raw report: [bench/results/20261228-0250.md](../bench/results/20261228-0250.md).

## Method

- **Host:** 4 vCPU Intel Xeon @ 2.10 GHz (cloud VM), 15 GiB RAM, Linux 6.18. Everything ran over loopback.
- **CPU pinning:** the server under test on CPUs 0–1, two Go `net/http` upstreams (`bench/upstream.go`) on CPU 2, and the load generator (oha 1.17) on CPU 3. Both servers got the same pinning.
- **Servers:**
  - **Caddy** v2.10.2, the official release binary, with a Caddyfile equivalent to the edge config: `encode gzip` on static files to match edge's default compression, access logs off, admin off.
  - **edge** 0.1.0 in two builds: `edge-1` is the glibc release build; `edge-2` is the static musl release build, which is what releases ship.
- **Runs:** 10 s per workload, 64 connections unless stated. Latency is reported in ms.
- **Memory:** peak RSS sampled every 200 ms from `/proc`. The streaming test runs in a fresh process, so earlier workloads don't inflate its peak.
- **HTTPS:** both servers used the same self-signed P-256 certificate.

## Results

| | Caddy 2.10.2 | edge (glibc) | edge (musl, shipped) |
|---|---|---|---|
| Binary size | 44.4 MB | 7.5 MB | 7.5 MB |
| Startup to first response | 162 ms | 16 ms | 15 ms |
| Idle RSS | 41.4 MB | 7.8 MB | 5.8 MB |
| Idle CPU over 10 s | 1 tick | 0 | 0 |

| Workload | Caddy req/s (p99) | edge glibc req/s (p99) | edge musl req/s (p99) | Peak RSS (Caddy / edge musl) |
|---|---|---|---|---|
| Reverse proxy, HTTP/1.1 | 21,058 (9.9 ms) | 49,757 (2.4 ms) | 61,647 (2.1 ms) | 56.8 / 17.0 MB |
| Proxy, 2 upstreams round-robin | 21,239 (10.1 ms) | 48,410 (2.7 ms) | 63,039 (2.6 ms) | 54.7 / 16.7 MB |
| Proxy, 1,000 connections | 10,822 (160.5 ms) | 43,518 (84.0 ms) | 59,610 (61.6 ms) | 158.6 / 63.5 MB |
| HTTPS proxy, HTTP/2 | 15,330 (13.2 ms) | 38,014 (3.7 ms) | 48,393 (3.9 ms) | 151.3 / 70.6 MB |
| New TLS handshake per request | 4,300 (9.3 ms) | 4,974 (7.1 ms) | 4,672 (8.1 ms) | 69.5 / 71.8 MB |
| Static small file | 33,744 (7.5 ms) | 46,591 (2.6 ms) | 56,340 (2.5 ms) | 51.3 / 11.7 MB |
| Static 128 KB text, gzip | 1,419 (90.8 ms) | 40,138 (3.0 ms) | 51,084 (2.5 ms) | 61.5 / 13.2 MB |

| Streaming 1 GiB through the proxy | Time | Peak RSS |
|---|---|---|
| Caddy | 1,146 ms | 44.8 MB |
| edge glibc | 838 ms | 8.7 MB |
| edge musl | 833 ms | 6.3 MB |

Every run had a 100% success rate.

## Interpretation and caveats

- **Proxying:**
  - edge sustained 2.3–5.5× Caddy's request rate at lower tail latency.
  - edge's peak memory under load was 40–50% of Caddy's.
  - With 2 server cores and loopback networking, the per-request overhead of the proxy dominates. On real networks with slower upstreams, the differences will be smaller.
- **TLS handshakes are roughly even.** Both are bound by the same public-key cryptography.
- **Compressed static files:** the 28× gap comes from edge caching compressed output per file version (16 MiB bound). Caddy's `encode` compresses on every request. With compression off, or for incompressible data, the static numbers would be close to the small-file row. edge's on-the-fly compressor is also *slower* than Caddy's on incompressible data, such as base64 of random bytes, because Caddy's Go compressor has a fast path for that case. The benchmark payload is real text, edge's own source, so that pathological case isn't represented in these numbers.
- **musl vs glibc:** the static musl build was faster than glibc in most rows on this host. I haven't investigated why. Allocator behavior is the likely factor, and this may differ on other hardware.
- **Not measured yet** (BACKLOG B-604):
  - WebSocket message throughput (WebSocket correctness and 1 MiB messages are tested, not benchmarked)
  - multi-hour soak and memory over time
  - ARM64 performance (the aarch64 binary is built, but not benchmarked on ARM hardware)
  - HTTP/3: Caddy supports it and edge doesn't
- **Caddy configuration:** default settings plus `encode gzip`. Caddy experts may be able to tune it. Equivalent-config PRs to `bench/run.sh` are welcome.

## Reproduce

```
go build -o /tmp/upstream bench/upstream.go   # optional; the script builds it
CADDY_BIN=/path/to/caddy UPSTREAM_BIN=/tmp/upstream bench/run.sh target/release/edge [more edge binaries...]
```

The script needs `oha`, `jq`, `curl`, `taskset` and `openssl`. Tunables: `DURATION`, `CONNS`, `HIGH_CONNS`, `STREAM_MB`, `SERVER_CPUS`, `UPSTREAM_CPUS`, `LOADGEN_CPUS`.
