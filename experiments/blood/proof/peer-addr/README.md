# Proof: client address for Blood HTTP handlers

The runtime audit's chosen proof ([../../RUNTIME_AUDIT.md](../../RUNTIME_AUDIT.md)). Blood v0.0.28 gives an HTTP handler no way to learn who connected, so a Blood reverse proxy cannot set `X-Forwarded-For`, log clients or limit them. Application code can't work around it: handlers never see the socket, and the only std function that reads a peer address (`std.os.peer_addr`) needs the FFI capability, which `pkg/http` doesn't have.

## What the patch does

[blood-peer-addr.patch](blood-peer-addr.patch) applies to Blood `v0.0.28` (commit `c3b7430`). It changes 11 files (+153/−15 lines, 67 of them tests). No new abstraction; it extends three existing primitives:

| Change | Where |
|---|---|
| `std.sys.Net.peer_addr(fd) -> std.sys.SocketAddr`: a new op on the existing `Net` service, IPv4 or IPv6 with port. Its default body fails `ENOTSUP`, so every other `Net` layer keeps compiling. `Net.Live` implements it on Linux and macOS through a new `std.os.peer_socket_addr`, the same `getpeername` loop as `std.os.peer_addr` without the IPv4-only restriction. | `std/sys/net.blood`, `std/os/net.blood` |
| Both server reactors (epoll and io_uring) read the address once per accepted connection. They keep it in a per-slot array beside the slots, the way the reactor already keeps `gens`, `slot_kind` and `watched`. | `pkg/http/server/reactor.blood`, `uring_reactor.blood`, `server.blood`, `tls_transport.blood` |
| `Request.peer` and `RequestMeta.peer: Option<std.sys.SocketAddr>`. The value is `None` for Unix-domain sockets, test loopbacks and layers that can't say. | `pkg/http/app/app.blood`, `server/exchange.blood`, `server/app_service.blood` |

My first version stored the address inside `Conn`. That failed 7 existing layout-budget tests, which hold `Conn` at exactly 128 bytes and 10,000 idle connections under 1.5 MiB. Moving it to a per-slot array fixed them. It still costs memory per connection (an `Option<SocketAddr>` beside each slot), outside the budgeted structs.

## Evidence

| Check | Result |
|---|---|
| New std test on real loopback sockets: server sees the client's address and ephemeral port; client sees the listener's port; a listener has no peer | pass |
| New HTTP test on a real `BoundServer` and TCP client: `RequestMeta.peer` and `Request.peer` hold `127.0.0.1` and the client's port | pass. It failed with `none` until the io_uring accept path was also patched, which shows it detects a missing peer |
| Existing `pkg/http` suite, all 1,384 tests | 1,305 pass, 0 fail. The 79 refused are HTTP/3 tests that need system `ngtcp2` headers; they aren't in the shipped `http` package |
| Existing `std/sys/net_tests.blood` | 55 of 55 pass |
| End to end ([e2e.sh](e2e.sh)): the proof proxy against a real upstream, with Rust edge as the reference | 7 of 7 checks, four runs in a row ([results](../../results/peer-addr-e2e.txt)) |
| Cost: the same program built from clean and patched trees, alternated 3 times ([results](../../results/peer-addr-overhead.tsv)) | No difference beyond run-to-run noise. Medians with a new connection per request: 22,925 (clean) vs 23,233 (patched) req/s |

[xff-proxy/](xff-proxy/) is the proof program: about 80 lines, one catch-all route, `X-Forwarded-For` taken from `RequestMeta.peer`. It replaces an incoming value rather than trusting it, as Rust edge does (`docs/SECURITY.md`).

## Not covered

- **IPv6 over the network.** This container has no IPv6 stack (`/proc/net/tcp6` is absent). The IPv6 branch decodes through the same `std.os.sockaddr_decode` that already handles IPv6 for `accept`, but no IPv6 connection was tested.
- **Windows and WASM:** `Net.Live.peer_addr` fails `ENOTSUP` there.
- **HTTP over TLS (`run_tls`)** passes the address through `tls_transport.blood`, but no test covers it.
- **Upstream review.** Blood isn't taking outside pull requests (its README), so this is a proposal, not a submitted change.

## Reproduce

```bash
./run.sh /path/to/rust/edge
```
