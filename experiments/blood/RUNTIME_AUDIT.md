# Blood HTTP runtime capability audit

**Date:** 2026-12-31. **Subject:** Blood 0.0.28, source at tag `v0.0.28` (commit `c3b7430`), the version the [first experiment](README.md) used. Its cached `http` package matches that tag's `pkg/http` exactly, except `h3/` and `tls/`, which aren't shipped in it.

**Question:** what stands between Blood and a production HTTP server and reverse proxy? This audit doesn't repeat the first benchmark; it builds on it. Every capability claim below is checked against source code, not READMEs.

## Answers

1. **What prevents Blood from being production-capable?** Four things, in order of how hard they are:
   - **Safety:** TLS and crypto are unaudited by Blood's own statement. The audited AWS-LC backend exists but isn't wired into the server.
   - **Missing pieces:** no ACME client, and no JWS/CSR building blocks for one.
   - **Unintegrated protocol support:** HTTP/2 and WebSocket proxying exist as components but don't reach the server a proxy uses.
   - **Proxy fidelity:** no client address, upstream bodies always re-chunked, request bodies always buffered.

   The language itself was not a blocker anywhere.
2. **Architectural vs unfinished:**
   - **Architectural (needs redesign):**
     - each server runs one reactor on one thread, with no shared upstream pool across reactors
     - the `Exchange` model buffers the whole request before `handle`
     - the router has no raw-path mode
     - TLS is safe only through the FFI backend
   - **Unfinished (pieces exist, need wiring or fixing):** HTTP/2 serving, AWS-LC in `run_tls`, the peer address (proven here in 153 lines), `Content-Length` pass-through, the WebSocket relay, and the pool defaults.
3. **What caused the high-concurrency regression?** Upstream connection churn. The proxy's outbound pool keeps at most 8 idle connections per upstream (`pkg/http/h1/outbound_reactor.blood:18`), so at 1,000 concurrent clients most requests dial a new upstream connection. The kernel then spends most of its time hunting for free local ports among tens of thousands of TIME_WAIT sockets: 92% of CPU was in the kernel, led by `__inet_hash_connect`. Raising the pool limit is a configuration change. It took Blood from 19k to 63–78k req/s, ahead of Rust edge's 40–58k, with p99 falling from 121–157 ms to 23–27 ms. It's not the language, the reactor or the allocator.
4. **Smallest meaningful upstream contribution:**
   - **Smallest by size:** pipe-appropriate pool defaults, a two-line change with the largest measured effect.
   - **Smallest new capability:** `std.sys.Net.peer_addr` plus `RequestMeta.peer`, built and tested here as [proof/peer-addr](proof/peer-addr/).
   - **Caveat:** Blood doesn't accept outside pull requests, so both are proposals.
5. **Is Blood worth continuing to invest in?** Worth watching, not worth building on yet. Its HTTP engine is closer to production than the first experiment suggested: once the pool default is fixed, it out-served Rust edge at a quarter of the memory. But the safety-critical layers (TLS, ACME) are the ones furthest from ready. Changes can't land upstream, and there's no compatibility promise before 1.0. Keep the harnesses and re-run them per Blood release; don't move production traffic or build features on it.

## 1. Capability matrix

Categories: **(1)** missing from the language, **(2)** missing from the standard library, **(3)** exists in another Blood package or module but isn't integrated into the `BoundServer`/`Exchange` server path, **(4)** implementation defect or unsuitable default, **(5)** architectural limitation.

Two read-only source audits produced the first pass. I then checked the load-bearing citations myself against `v0.0.28`; those are marked ✓. The others come from the audits and are cited so they can be checked.

| Area | What the source shows | Tests | Cat. | To close it |
|---|---|---|---|---|
| HTTP/1.1 lifecycle | Keep-alive, pipelining (`h1/conn.blood:92` `PIPE_CAP` 256 KiB), close and linger. Accept in `server/reactor.blood:1057` `accept_all` | `pipe_tests.blood:2084` "Outcome.Pipe keeps HTTP/1.1 connection alive across body, 204, HEAD, and pipelines" | works | — |
| HTTP/2 protocol engine | Sans-I/O `H2Conn`: SETTINGS, flow control, GOAWAY, HPACK (`h2/h2.blood`, `h2/hpack.blood`), with limits on streams, resets and continuations | `h2_tests` (55), `hpack_tests` (17), `h2_stream_tests` (40) | works | — |
| HTTP/2 serving | `PRI` isn't a known method, so the parser answers 501 (`http.blood:579` ✓). `H2Socket.accept` and `http.accept_tls` exist but use one blocking poller per connection (`h1/socket.blood:170` ✓). The only multiplexed H2 server is gRPC-only (`pkg/grpc/reactor_server.blood`) | `h2_socket_tls_edge_tests.blood:366` | 3 | An H2 slot kind in `Reactor`, and an H2 DATA sink for `Outcome.Pipe`, whose output is HTTP/1.1 chunked today (`server/exchange.blood:1707` ✓) |
| TLS in the server | `run_tls` allows only absent or `http/1.1` ALPN (`server/tls_transport.blood:217` ✓). It always runs on epoll | `server_tests.blood:627` "BoundServer.run_tls serves TLS 1.3 HTTP/1.1 and fails closed on Upgrade" | 3 | As above, plus H2 over ALPN |
| TLS, pure Blood (`tls.Unaudited`) | TLS 1.3 only. Three suites. X25519, P-256 and P-384. SNI and ALPN on the server. PEM keys. No resumption | `handshake_server_tests:214-230` | 5 (safety) | An independent audit; until then, unsafe by its authors' statement |
| TLS, AWS-LC (`tls.awslc`) | Real server side (`awslc/live.blood:1417`). Pinned static archives, checked by sha256 and downloaded from `anoma.ly` (`pkg/tls/awslc/package.blood:48-59` ✓). Needs `allow_ffi`. `run_tls` is generic over `tls.Tls`, so it should plug in, but no test combines them | `awslc_tests:2565` | 3 | Wire it into `run_tls` and test it. The smallest route to safe HTTPS |
| ACME | None. The only "acme" matches are sample company names and `acme-challenge` paths (✓ grep). No JWS ES256 or JWK (`pkg/jwt` is HS*/EdDSA only), no CSR writer. An X.509 writer exists for self-signed P-256 only | — | 2 | An RFC 8555 client, JWS/JWK, a CSR writer, and certificate hot-swap. Large |
| HTTP/3 / QUIC | Framing and QPACK exist. `pkg/quic` links system `ngtcp2` and OpenSSL. Not in the shipped `http` package; its 79 tests can't compile here | `h3/*_tests` (refused here: no `ngtcp2/ngtcp2.h`) | 3 | Large, plus a system-library dependency |
| Client address | Not in `RequestMeta` or `Request`. `std.sys.Net` has no peer op (✓ all 26 ops listed). `std.os.peer_addr` exists but needs the `.Ffi` capability, which package code is refused (✓ by compiling) | — | 2 + 3 | **Done in this audit's proof:** 153 lines across 11 files, including 67 of tests |
| Response framing in Pipe | Pipe strips `content-length` (`server/pipe.blood:394` ✓) and always opens chunked framing (`server/exchange.blood:1707` ✓), because `Exchange.pipe_chunk` may change the body length. The upstream's declared length is dropped in `OpenedResponse.into_parts` | `pipe_tests.blood:194`, `:1312` | 4 | Carry `BodyFraming.Sized` through `PipeAction.OpenedHead`, and pass length through when `pipe_chunk` is the identity. Small to medium |
| Request bodies | Buffered before `handle`. `BodyPlan.Pipe` and `Spool` only change size caps (`app_service.blood:261-279`). `ClientBody` holds bytes only (`client/request.blood:45` ✓). An unused streaming primitive exists: `Conn.begin_body_stream` (`h1/conn.blood:1165`) | `edge_primitives_tests.blood:298` (primitive only) | 5 | A streaming `ClientBody` and an upstream-write state. Large |
| Header handling | Hop-by-hop and `Connection`-listed headers removed. Upstream `Date` replaced. Only the first `Content-Type` kept. Trailers dropped. Request header values must be UTF-8. `Host` always comes from the URL | `pipe_tests.blood:194` | 4 | Small fixes, except `Host`, which needs a dial-address/authority split (5) |
| Upstream pool | LIFO pool, **8 idle per host, 64 total** by default (`h1/outbound_reactor.blood:18-20` ✓), one per reactor. One stale-connection retry for GET/HEAD | `outbound_pool_evict_tests:270` | 4 | Proxy-appropriate defaults for `PipeConfig` (see §2). A pool shared across reactors would be 5 |
| Backpressure | Upstream reads issued only while the downstream queue is under 64 KiB (`server/exchange.blood:518-519`, `:1534`). Idle upstreams deregistered | `pipe_tests.blood:2269` "3 MiB final pipe_chunk burst to a slow reader" | works | — |
| Scheduling | One reactor per `BoundServer`, on the caller's thread. **`PipeLane` disables io_uring** (`server/server.blood:759` ✓). The sharding helper (`listen_shards`) serves only the `Handler` path, not `Exchange`. This port shards by hand with `reuseport` | `server_tests.blood:1898` | 5 | A sharded `BoundServer` helper (medium); Pipe on io_uring |
| Graceful shutdown | `drain_ms`, `ServerHandle.shutdown`, signal drain, Pipe slots drain to their deadline | `server_tests.blood:419` "drains on SIGTERM" | works | — |
| WebSockets through a proxy | Server-side `Outcome.Upgrade` → `on_upgrade(DetachedConn)` exists. But an upstream `101` closes the downstream (`server/exchange.blood:1661-1666` ✓), and no relay exists | `reactor_stream_tests.blood:464` | 3 | Hand off the upstream after `101`, plus a reactor-owned bidirectional relay. Medium to large |
| Timeouts | Whole-request deadline (slowloris protection), write and linger timeouts, TLS handshake timeout. Client default **total 60 s also cuts streamed proxy bodies** (`outbound_reactor.blood:1480`) | `conn_tests.blood:259`, `pipe_tests.blood:1681` | 4 (default) | Use `ClientTimeout.streaming()` for Pipe |
| Router | `%2F` → 400 before the handler (`app/router.blood:2423` ✓). `..` doesn't match catch-alls (404 to the handler). No raw-path mode | `router_tests.blood:227` | 5 | An opaque-target mode or a pre-route hook |
| The language | Linear types, effects and capabilities caught real mistakes during the port. Nothing needed was inexpressible | — | none found | — |

**In short:**
- **(1) Missing from the language:** nothing.
- **(2) Missing from std:** ACME, and the peer address (now closed by the proof).
- **(3) Built but not integrated:** HTTP/2 serving, AWS-LC in `run_tls`, HTTP/3, and the WebSocket relay.
- **(4) Defects or poor defaults:** the pool, framing, headers and timeout.
- **(5) Architectural:** request buffering, one reactor per server with no shared pool, the router, and `Host` handling.

The pure-Blood TLS's "unsafe until audited" status is a policy line, not a code finding.

## 2. Performance investigation

**Method:** [perf/probe.sh](perf/probe.sh) changes one variable at a time. Pinning matches the first benchmark: server on CPUs 0–1, Go upstream on CPU 2, oha on CPU 3, 8 s per row. Each row records:
- server CPU and context switches
- upstream sockets in TIME_WAIT afterwards, which counts redialled connections
- peak established upstream connections

Before each row the script waits until fewer than 10 TIME_WAIT sockets from earlier rows remain. The proxy rows at 1,000 connections were run three times ([matrix](results/probe-matrix-20261231.tsv), [repeats](results/probe-repeats-20261231.tsv)). The two pool knobs (`EDGE_IDLE_PER_HOST`, `EDGE_IDLE_TOTAL`) were added to the port for this; when unset, the library defaults apply unchanged.

**The regression, isolated:**

| 1,000 connections, proxy | Req/s (3 runs) | p99 | Upstream TIME_WAIT after 8 s |
|---|---|---|---|
| Rust edge | 40,489 / 49,745 / 57,640 | 66–103 ms | 9–13 |
| Blood, library defaults | 19,141 / 20,093 / 19,046 | 121–157 ms | 14,716–16,832 |
| Blood, idle pool 1024 per host / 4096 total | 62,789 / 78,474 / 75,986 | 23–27 ms | 0 |
| ↳ same, 1 reactor on 1 core (1 run) | 50,997 | 26 ms | 0 |
| ↳ same, 4 reactors on 2 cores | 78,694 / 77,202 / 58,289 | 20–28 ms | 0 |

**Other rows (single runs):**

| Row | Result | Notes |
|---|---|---|
| 64 connections, defaults | 67,429 req/s | The pool still churns: 14,086 TIME_WAIT |
| 64 connections, raised pool | 104,945 req/s | At the load generator's ceiling |
| Rust edge, 64 connections | 62,974 req/s | |
| Blood static, 1,000 connections | 98,953 req/s | Near the load generator's ceiling |
| Blood fixed reply, 1,000 connections | 78,868 req/s at 53% server CPU | The server wasn't saturated. Most likely load-generator bound, given Rust's identical row hit ~106k with oha's single core saturated. Not proven |

**Where the CPU time goes** (perf, 6 s samples on the symbol build, [defaults](results/profile-proxy-defaults.txt), [raised pool](results/profile-proxy-idlefix.txt)):

| | Kernel | Blood code | libc | Top entries |
|---|---|---|---|---|
| Defaults (20k req/s) | 92% | 5.5% | 2.3% | `__inet_hash_connect` 21.8%, `__inet_check_established` 7.2%, `tcp_twsk_unique` 3.0%, spinlocks ~26%: the kernel's search for a free local port during `connect()` with many TIME_WAIT sockets |
| Raised pool (73k req/s) | 55% | 39% | 6% | `resolve_sse_slot` 6.3%, `pipe_put_phase` 2.8%, memmove 2.7%, `epoll_ctl` 2.4%, `pipe_op_refill` 1.2%, the per-turn pipe scan 0.9%, request wiping 0.75%, mutex 0.7% |

**What each suspected variable turned out to be:**

| Variable | Finding |
|---|---|
| Upstream connection reuse | **The cause.** The 8-idle default churns connections at 64 concurrent connections and collapses throughput at 1,000 |
| Reactor scheduling and thread configuration | Not the cause. One reactor on one core with the raised pool beat Rust edge on two. Four reactors weren't reliably better than two (58–79k) |
| Lock contention | Not measurable. Mutexes are per reactor and uncontended: `mutex_lock_impl` 0.7% |
| Connection handling | Moderate, and fixable. `resolve_sse_slot` copies a 17-field `SseSlot` out of a map on every call (`server/reactor_stream.blood:295-316`). Pipe streams share that slot type, and it's called from at least 10 sites (inference: several per event) |
| Allocation and copying | Small. memmove 2.7%. The audit counted about four user-space copies of each 16 KiB chunk plus a wipe (`server/exchange.blood:1744-1745`). Measurable, not dominant |
| Body streaming | Correct and bounded. The 1 GiB stream in the first experiment took 1.0–1.1 s against Rust's 0.6–0.7 s. Not profiled separately |

**Caveats:**
- Loopback, tiny responses, one host. The Blood port does less per request than Rust edge (no metrics, health checks or retries), and its replies are framed differently (chunked).
- The raised-pool numbers show the runtime's capacity. They don't show that Blood beats Rust edge as a product.
- Around 100k req/s, oha on a single pinned core is the limit, not the servers.

## 3. Minimal runtime proof: the client address

**Why this one:**
- Every production proxy needs the client address for `X-Forwarded-For`, access logs and per-client limits. Application code can't work around its absence: handlers never see the socket, and the std function that could read it is closed to package code by the FFI capability gate.
- It's the smallest gap that is a real capability rather than configuration.
- It extends existing primitives instead of adding one.

The pool defaults matter more, but they're a setting, not a capability.

**What was built** ([proof/peer-addr](proof/peer-addr/)):
- a patch against Blood `v0.0.28`
- `std.sys.Net.peer_addr`, plus `Request.peer` and `RequestMeta.peer`, filled at accept by both the epoll and io_uring reactors
- a 74-line proof proxy that sets `X-Forwarded-For` from `RequestMeta.peer`
- network-level tests and a reproduce script

No Rust, no FFI beyond the `getpeername` call std already makes, no new framework.

| Evidence | Result |
|---|---|
| New tests: std test on real loopback sockets; HTTP test on a real `BoundServer` with a TCP client | pass (the HTTP test failed until the io_uring path was patched too) |
| Existing `pkg/http` suite (1,384 tests) and `std/sys/net_tests.blood` (55) | 1,305 pass, 0 fail, 79 HTTP/3 refused for the missing system library; 55/55 |
| The first design | Broke 7 layout-budget tests (`Conn` must stay at 128 bytes), so it was redesigned. Blood's tests caught a real cost |
| End to end against a real upstream, Rust edge as reference ([results](results/peer-addr-e2e.txt)) | 7 of 7 checks, four runs. Replace-not-append semantics match Rust edge |
| Cost, A/B alternated 3 times ([results](results/peer-addr-overhead.tsv)) | No difference beyond noise. Median 22,925 vs 23,233 req/s, one new connection per request |

**Not covered:**
- IPv6 over the network: this container has no IPv6 stack
- Windows and WASM: `ENOTSUP`
- `run_tls`: wired through, but untested

## 4. Production viability, reassessed

| Capability | Blood today | Addable locally (proven or small) | Needs upstream Blood changes | Unsafe or impractical for us |
|---|---|---|---|---|
| Reverse proxying | Works for HTTP/1.1. Fast and lean once the pool default is raised | Pool settings, `ClientTimeout.streaming()`, the peer address (proven, but needs patched std) | `Content-Length` pass-through, streaming request bodies, WebSocket relay, raw-path routing | Maintaining a fork of std and `http`, since upstream accepts no outside PRs |
| HTTP/2 | Engine complete and tested; not served by the proxy server | — | An H2 slot kind in the reactor and an H2 sink for Pipe | Building our own H2 server loop |
| HTTPS | Pure-Blood TLS 1.3 works but is unaudited. AWS-LC has a real server backend | Trying AWS-LC under `run_tls`: an integration test, small to medium | Supported AWS-LC wiring, and H2 over ALPN | Running the unaudited TLS for real traffic |
| ACME | Absent | — | RFC 8555 client, JWS ES256/JWK, CSR writer, certificate hot-swap | Writing our own ACME and JWS crypto on an unaudited stack |
| WebSockets | Server-side upgrade only | — | Upstream `101` handoff plus a relay | — |
| High-concurrency streaming | Correct backpressure. At 1,000 connections it beats Rust edge here once the pool is raised. Streaming throughput about 1.6× slower | Pool settings | Pipe on io_uring, a sharded `BoundServer`, fewer copies, cheaper slot lookup | — |

**Verdict.** Since the first experiment, the evidence has moved in Blood's favour on performance and against it on readiness timing.

- **Performance:** the concurrency regression was a default, not a design flaw. The engine underneath (reactor, HTTP/2 framing, flow control, drain, timers, two TLS backends) is more complete than the first port suggested.
- **Readiness:** what stands between Blood and production is exactly the part a production edge server can't compromise on: audited TLS in the serving path, and ACME. Neither exists today, and both are large. Blood's no-outside-PR policy means fixes like the proof here can't be upstreamed, only proposed.
- **Recommendation:** keep edge in Rust. Keep `bench.sh`, `parity/parity.sh`, `perf/` and this audit as a per-release check. Re-evaluate when Blood ships audited TLS or ACME in its server path.

## Correction to the first experiment

The first README called the `strip_path` directory-redirect bug "a bug in Rust edge found by the parity run". It was already recorded in edge's `BACKLOG.md` as **B-1011**: "Directory redirect with `strip_path` drops the route prefix… L4 from the review; reported, not yet reproduced". The parity run reproduced it for the first time, which was what it lacked. [rkendel1/edge#11](https://github.com/rkendel1/edge/pull/11) fixes it. The original README is left as written.

## Changes made for this audit

- `main.blood`: two opt-in pool knobs (`EDGE_IDLE_PER_HOST`, `EDGE_IDLE_TOTAL`). When unset, behaviour is unchanged. Tests: 8/8.
- New: [perf/](perf/) (probe, matrix, repeats, profile, peer-overhead), [proof/peer-addr/](proof/peer-addr/), and the `results/probe-*`, `results/profile-*` and `results/peer-addr-*` files.
- Not changed: Rust edge, the first experiment's results, Blood upstream. The patch exists only as a file here.

## Reproduce

```bash
# performance matrix and profiles (need oha, jq, go, perf)
perf/matrix.sh ../../target/release/edge ./edge-blood
perf/profile.sh ./edge-blood-built-with--symbols results/profile.txt EDGE_IDLE_PER_HOST=1024 EDGE_IDLE_TOTAL=4096
# the proof, from a clean Blood checkout
proof/peer-addr/run.sh ../../target/release/edge
```
