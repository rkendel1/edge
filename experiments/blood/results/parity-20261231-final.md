| Case | Result | Observed (status, headers, framing, body length:sha256) |
|---|---|---|
| static file | match | `200 | content-type=text/html; charset=utf-8 | accept-ranges=bytes | framing=length | etag | body=12:a948904f2f0f` |
| static directory index | match | `200 | content-type=text/html; charset=utf-8 | accept-ranges=bytes | framing=length | etag | body=10:4e93302ce05e` |
| static dir without slash | **differs** | rust: `308 | location=/sub/ | framing=length | no-etag | body=0:e3b0c44298fc`<br>blood: `308 | content-type=text/plain | location=/static/sub/ | framing=length | no-etag | body=19:625bf29ef374` |
| static 128 KB, gzip accepted | match | `200 | content-type=text/html; charset=utf-8 | content-encoding=gzip | accept-ranges=none | framing=length | etag | body=131072:04b495ee08e1` |
| static 128 KB, no gzip | match | `200 | content-type=text/html; charset=utf-8 | accept-ranges=bytes | framing=length | etag | body=131072:04b495ee08e1` |
| static HEAD | match | `200 | content-type=text/html; charset=utf-8 | accept-ranges=bytes | framing=length | etag | body=0:e3b0c44298fc` |
| static Range | match | `206 | content-type=text/html; charset=utf-8 | content-range=bytes 0-4/12 | accept-ranges=bytes | framing=length | etag | body=5:2cf24dba5fb0` |
| static missing file | match | `404 | content-type=text/plain; charset=utf-8 | framing=length | no-etag | body=10:709009e02c8e` |
| static traversal ../ | **differs** | rust: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=length | no-etag | body=144:f00938e1ea3d`<br>blood: `404 | content-type=text/plain | framing=length | no-etag | body=10:7515bf959b73` |
| static encoded traversal | **differs** | rust: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=length | no-etag | body=144:f00938e1ea3d`<br>blood: `404 | content-type=text/plain | framing=length | no-etag | body=10:7515bf959b73` |
| static symlink out of root | match | `404 | content-type=text/plain; charset=utf-8 | framing=length | no-etag | body=10:709009e02c8e` |
| static percent-encoded name | match | `200 | content-type=text/html; charset=utf-8 | accept-ranges=bytes | framing=length | etag | body=12:a948904f2f0f` |
| static css type | match | `200 | content-type=text/css; charset=utf-8 | accept-ranges=bytes | framing=length | etag | body=16:74d94aede163` |
| proxy GET / | **differs** | rust: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=length | no-etag | body=134:c31c7ae286b5`<br>blood: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=chunked | no-etag | body=130:186f64c09017` |
| proxy query string | **differs** | rust: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=length | no-etag | body=144:6030914d64b3`<br>blood: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=chunked | no-etag | body=140:5e393c64a757` |
| proxy POST body | **differs** | rust: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=length | no-etag | body=205:664919fbd802`<br>blood: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=chunked | no-etag | body=201:9993657a6d0f` |
| proxy PUT | **differs** | rust: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=length | no-etag | body=203:1d9441402d1a`<br>blood: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=chunked | no-etag | body=199:33e786e476af` |
| proxy DELETE | **differs** | rust: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=length | no-etag | body=143:cfd4409a31ee`<br>blood: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=chunked | no-etag | body=139:fc0fe989d786` |
| proxy custom header | **differs** | rust: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=length | no-etag | body=149:c309defeac3e`<br>blood: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=chunked | no-etag | body=145:c78907d6cfec` |
| proxy hop-by-hop stripped | **differs** | rust: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=length | no-etag | body=137:49933c962f19`<br>blood: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=chunked | no-etag | body=133:bf3e94d32adf` |
| proxy encoded slash | **differs** | rust: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=length | no-etag | body=139:8f6b4339c05c`<br>blood: `400 | content-type=text/plain | connection=close | framing=length | no-etag | body=12:0cd6aed5d21a` |
| proxy 1 MiB streamed | match | `200 | content-type=application/octet-stream | framing=chunked | no-etag | body=1048576:30e14955ebf1` |
| round-robin request 1 | **differs** | rust: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=length | no-etag | body=139:866bc5207b69`<br>blood: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19212 | framing=chunked | no-etag | body=135:43ea06956fe4` |
| round-robin request 2 | **differs** | rust: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19212 | framing=length | no-etag | body=139:866bc5207b69`<br>blood: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19212 | framing=chunked | no-etag | body=135:43ea06956fe4` |
| host route api.test | **differs** | rust: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19212 | framing=length | no-etag | body=128:8e2762838f3a`<br>blood: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19212 | framing=chunked | no-etag | body=124:eb2e70a22dad` |
| host route with port | **differs** | rust: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19212 | framing=length | no-etag | body=131:eacf55c11d6e`<br>blood: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19212 | framing=chunked | no-etag | body=127:a412eaf7ef57` |
| redirect with {uri} | match | `301 | location=https://new.example/old/page?x=1 | framing=length | no-etag | body=0:e3b0c44298fc` |
| respond 403 | match | `403 | content-type=text/plain; charset=utf-8 | framing=length | no-etag | body=10:c029d1c560ec` |
| respond 403, other case | match | `403 | content-type=text/plain; charset=utf-8 | framing=length | no-etag | body=10:c029d1c560ec` |
| OPTIONS | **differs** | rust: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=length | no-etag | body=138:29abe27e9997`<br>blood: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=chunked | no-etag | body=134:ab9f33627b98` |
| WebSocket upgrade | **differs** | rust: `101 | upgrade=websocket | connection=upgrade | framing=close | no-etag | body=0:e3b0c44298fc`<br>blood: `400 | framing=chunked | no-etag | body=0:e3b0c44298fc` |
| h2c prior knowledge (preface) | **differs** | rust: `200 | content-type=text/plain; charset=utf-8 | x-upstream=19211 | framing=length | no-etag | body=134:c31c7ae286b5`<br>blood: `none | framing=close | no-etag | body=0:e3b0c44298fc` |

14 of 32 cases match.
