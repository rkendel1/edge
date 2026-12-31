# Experiment: edge's data plane rewritten in Blood

**Status:** experiment, 2026-12-31. Not a replacement for edge, and not for production. Blood is pre-alpha (0.0.28), and its TLS and crypto are unaudited by its own authors' statement.

The question: what happens if edge is rewritten in [Blood](https://github.com/anomalyco/blood), Anomaly's new systems language? This directory answers it with code, a parity harness and a benchmark, not an opinion.

## What was rewritten, and what wasn't

A complete rewrite of edge's 14,636 lines of Rust wasn't attempted. Blood has no ACME client, its HTTPS server speaks only HTTP/1.1, and its TLS is unaudited. A Blood edge with automatic HTTPS would be a rewrite on top of crypto its own authors say not to use. So the experiment ported the part that can be compared fairly: the plain-HTTP data plane that `bench/run.sh` measures.

| Ported (498 lines of Blood) | Rust counterpart |
|---|---|
| `edge.toml` `[server]` and `[[route]]` parsing: proxy, static, redirect, respond, `disabled` | `src/config.rs` |
| Route selection: host score (exact, `*.` wildcard, any), then longest path prefix; case-insensitive `respond` | `src/server.rs` `Runtime::find` |
| Path normalization: `//`, `.`, `..`, `%2e`, then a decoded match key; segment-wise `strip_path` | `src/urlpath.rs` |
| Streaming reverse proxy, round-robin upstreams, hop-by-hop and `Connection`-listed header removal, `X-Forwarded-Proto/Host` | `src/proxy.rs` |
| Static files: index, ETag, 304, Range, symlink containment, gzip level 5 above 1 KiB with a 16 MiB per-reactor cache | `src/files.rs` |
| One reactor per allowed CPU on `SO_REUSEPORT` listeners | tokio multi-thread runtime |

These are built on Blood's own `http` package: `BoundServer`, `Exchange`, `Outcome.Pipe` and `serve_file`, plus `toml` and `std.compress.gzip`. No FFI, no C libraries.

Not ported: TLS, ACME, HTTP/2, WebSockets, health checks, retries, timeouts, header rules, body limits, `spa`/`browse`/precompressed files, reload, the admin socket, the UI, the CLI, variables and env files.

## Results

Same host, same pinning and same load generator as `bench/run.sh`: server on CPUs 0–1, Go upstreams on CPU 2, oha 1.17 on CPU 3, 10 s per row, 64 connections unless stated. Rust edge is `0.2.0-rc.5`, a glibc release build. Two full runs are in [results/](results/); the table shows both as run 1 / run 2.

| | Rust edge | Blood edge |
|---|---|---|
| Binary (glibc, dynamic) | 8.6 MB | 2.2 MB |
| Startup to first response | 7 ms | 7 ms |
| Idle RSS | 7.8 MB | 4.1 MB |
| Clean release build | 1 m 46 s (cold, all crates) | 12.6 s |

| Workload | Rust req/s (p99) | Blood req/s (p99) | Peak RSS Rust / Blood |
|---|---|---|---|
| Static small file | 58,029 / 57,587 (2.1 ms) | **163,497 / 163,670** (0.8–1.2 ms) | 13 / 4.2 MB |
| Static 128 KB text, gzip | 52,124 / 48,784 (2.4 ms) | **76,275 / 77,451** (1.7–2.4 ms) | 16 / 4.7 MB |
| Reverse proxy | 67,016 / 67,584 (1.7–1.8 ms) | **85,323 / 80,847** (1.9–2.0 ms) | 19 / 5.2 MB |
| Proxy, 2 upstreams | **66,943 / 65,762** (1.9 ms) | 58,636 / 57,172 (4.6–4.8 ms) | 19 / 5.2 MB |
| Proxy, 1,000 connections | **63,062 / 56,839** (63–71 ms) | 18,251 / 23,008 (208–310 ms) | 65 / 18 MB |
| Stream 1 GiB through the proxy | **619 / 726 ms** | 1,138 / 1,035 ms | 9.6 / 4.2 MB |

Every row had a 100% success rate, and both streams delivered all 1,073,741,824 bytes.

What the numbers say:

- **Memory:** Blood used a quarter to a third of Rust edge's memory in every row.
- **Light load:** Blood won the static rows clearly and the single-upstream proxy row narrowly.
- **Heavy proxy load:** Blood lost. At 1,000 connections it served about a third of the requests at 3–4× the tail latency. With two upstreams, its p99 was about 2.5× worse. Streaming was about 1.6× slower.
- **Not like for like:** the Blood port does less per request. It has no metrics, health state, passive health, retries or timeouts. Its proxy replies also aren't byte-identical (see Parity). The static rows are the cleanest comparison. Rust edge's static path is `spawn_blocking` plus tokio file I/O; Blood reads the file directly on the reactor thread.

## Preface

"Preface" is the HTTP/2 connection preface, `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`: the bytes a client sends to begin HTTP/2 without TLS (h2c with prior knowledge). It turned out to be the clearest single protocol difference:

| Sent to the plain-HTTP port | Rust edge | Blood edge |
|---|---|---|
| The raw preface | Replies with an HTTP/2 SETTINGS frame (`00 00 18 04 …`): hyper-util's auto server detects the preface | `HTTP/1.1 501 Not Implemented`, `Connection: close` |
| `curl --http2-prior-knowledge /` | 200 over HTTP/2 | connection fails |

Blood's `http` package does implement HTTP/2 (`H2Socket.accept` for cleartext, `http.accept_tls` for ALPN `h2`). But its `Exchange` server, which provides `Outcome.Pipe` (the streaming proxy primitive), speaks HTTP/1.1 only. That includes `BoundServer.run_tls`, which accepts only `http/1.1` ALPN. An HTTP/2 Blood edge would need a separate H2 serving loop with its own proxying. That's why the benchmark has no HTTPS/h2 rows: there was nothing equivalent to measure.

## Parity

Parity means the same requests, the same config and the same upstreams, compared on what a client observes. That's status, key headers, framing and the body hash, with gzip bodies compared after decoding ([parity/parity.sh](parity/parity.sh)). Blood's own benchmarks use the same rule: a trial whose output doesn't match fails as `parity_failed`, however fast it was.

**Result: 14 of 32 cases match** ([results/parity-20261231-final.md](results/parity-20261231-final.md)). Every mismatch has a cause:

| Mismatch | Cases | Cause | Fixable in the port? |
|---|---|---|---|
| Proxy replies are `Transfer-Encoding: chunked` where Rust keeps the upstream's `Content-Length` | 13 proxy cases | `Outcome.Pipe` always re-frames upstream bodies (documented in `pkg/http/server/pipe.blood`) | No, it's in Blood's library |
| No `X-Forwarded-For` upstream | same 13 | The `Exchange` API doesn't expose the client's address | No, it's in Blood's library |
| Upstream receives `Connection: keep-alive` | same 13 | Blood's HTTP client adds it | No, harmless |
| `/a%2Fb` returns 400 instead of being proxied | 1 | Blood's router rejects encoded slashes before any handler runs | No, it's in the router |
| `/static/../../../etc/passwd` returns 404; Rust cleans it to `/etc/passwd` and proxies it | 2 | Blood's router refuses dot segments before the handler can normalize them | No. Both are safe, but they behave differently |
| WebSocket upgrade returns 400; Rust returns 101 | 1 | Not ported. Blood has `Outcome.Upgrade` and raw-tunnel primitives that could do it | Yes, with work |
| h2c preface | 1 | See Preface | Needs a second server loop |
| Directory without a trailing slash under `strip_path` | 1 | **A bug in Rust edge**, see below | Fix in Rust |

Before fixes, 8 of 32 matched. The port-level fixes were path cleaning, `text/plain; charset=utf-8` bodies with a trailing newline, case-insensitive `respond`, gzip and `Connection`-listed header removal.

### A Rust edge bug found by the parity run

On a route with `strip_path = true`, `GET /static/sub` (a directory) redirects to `Location: /sub/`, dropping the `/static` mount. The client then lands on a different route; in the test config, the proxy's catch-all. `src/files.rs` builds the redirect from the already-stripped path. Blood's `serve_file` redirects to `/static/sub/`, which is correct. This exists in edge today, independent of this experiment.

> **Follow-up (2026-12-31):** fixed in Rust edge by [rkendel1/edge#11](https://github.com/rkendel1/edge/pull/11), "Fix directory redirects on strip_path static routes". It's a standalone change against `main` with its own regression test, and it doesn't depend on this experiment. The finding above and the parity results in [results/](results/) are left as they were measured, against edge before that fix. Once it's merged, re-running `parity/parity.sh` should show the Rust side of the "static dir without slash" case redirect to `/static/sub/`. The case may still differ on the 308's body and `Content-Type`, which the two servers set differently.

> **Correction (2026-12-31):** the bug wasn't new. Edge's `BACKLOG.md` already listed it as B-1011 ("reported, not yet reproduced"); the parity run was its first reproduction. The follow-up runtime audit is in [RUNTIME_AUDIT.md](RUNTIME_AUDIT.md).

## Developer experience, briefly

- **The compiler is strict and helpful.** Every refusal named the rule and the fix: linear values must be consumed, views can't escape, layers state their effects. The port compiled to a working server in about a dozen check iterations.
- **Batteries matter.** The proxy, static serving, conditional requests, Range, gzip, TOML and the reactor were all library calls. The port is 498 lines against roughly 3,600 lines for the corresponding Rust modules. That's not like for like: the Rust modules do more.
- **The libraries' behavior becomes edge's behavior.** Chunked re-framing, the missing peer address, router refusals and HTTP/1.1-only TLS are decisions in Blood's `http` package, and a Blood edge inherits all of them. Today that's the main cost of a rewrite.

## Verdict

- **Memory and light load:** a rewrite looks attractive. Memory is consistently 3–4× lower and static serving is faster.
- **Not production-ready:** Blood is pre-alpha with no compatibility promise, its TLS and crypto are unaudited, and it has no ACME client.
- **Behavior and heavy load:** its HTTP library can't yet express edge's behavior (Content-Length passthrough, `X-Forwarded-For`, h2c, HTTP/2 over TLS), and its proxy falls behind Rust edge under high concurrency.
- **Recommendation:** keep edge in Rust. Re-run this experiment as Blood matures; `bench.sh` and `parity/parity.sh` make that a two-command check. Separately, fix the `strip_path` redirect bug in Rust edge.

## Reproduce

```bash
curl -fsSLO https://github.com/anomalyco/blood/raw/HEAD/tools/install/install.sh && sh install.sh --version 0.0.28
export PATH="$HOME/.blood/bin:$PATH"
cd experiments/blood && blood test && blood build -o edge-blood
cargo build --release   # from the repository root
./parity/parity.sh ../../target/release/edge ./edge-blood
./bench.sh ../../target/release/edge ./edge-blood   # needs oha, jq, curl, taskset, go
```
