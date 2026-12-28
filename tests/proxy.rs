mod common;
use common::*;

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::time::Duration;

fn proxy_route(name: &str, ups: &[u16], extra: &str) -> String {
    let list: Vec<String> = ups
        .iter()
        .map(|p| format!("\"http://127.0.0.1:{p}\""))
        .collect();
    format!(
        "[[route]]\nname = \"{name}\"\ntls = \"off\"\nupstreams = [{}]\n{extra}\n",
        list.join(", ")
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxies_with_forwarded_headers_and_strips_hop_by_hop() {
    let up = upstream("a").await;
    let edge = Edge::start(
        "fwd",
        "",
        &proxy_route(
            "app",
            &[up],
            "[route.request_headers]\nx-test = \"set-by-edge\"\n[route.response_headers]\nx-frame-options = \"DENY\"\n",
        ),
    );
    let r = get_with(
        edge.http_port,
        "app.example.com",
        "/echo/x?q=1",
        &[
            ("te", "trailers"),
            ("x-forwarded-for", "6.6.6.6"),
            ("connection", "keep-alive, x-test"),
        ],
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.text());
    let t = r.text();
    assert!(
        t.contains("method=GET uri=/echo/x?q=1 host=app.example.com"),
        "{t}"
    );
    assert!(
        t.contains("xff=127.0.0.1"),
        "client-supplied X-Forwarded-For must be replaced: {t}"
    );
    assert!(t.contains("xfp=http xfh=app.example.com"), "{t}");
    assert!(
        t.contains("x-test=set-by-edge"),
        "configured request header applied after Connection-listed removal: {t}"
    );
    assert!(t.contains("te=-"), "TE is hop-by-hop: {t}");
    assert_eq!(r.header("x-frame-options"), "DENY");
    assert_eq!(
        r.header("keep-alive"),
        "",
        "hop-by-hop response header removed"
    );
    assert_eq!(r.header("x-upstream"), "a");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn path_routing_and_strip_path() {
    let a = upstream("a").await;
    let b = upstream("b").await;
    let routes = format!(
        "{}\n{}",
        proxy_route("site", &[a], ""),
        proxy_route("api", &[b], "path = \"/api\"\nstrip_path = true\n")
    );
    let edge = Edge::start("paths", "", &routes);
    let r = get(edge.http_port, "x", "/api/echo/users?id=7").await;
    assert!(
        r.text().starts_with("id=b method=GET uri=/echo/users?id=7"),
        "{}",
        r.text()
    );
    let r = get(edge.http_port, "x", "/api").await;
    assert!(
        r.text().starts_with("id=b method=GET uri=/ "),
        "{}",
        r.text()
    );
    let r = get(edge.http_port, "x", "/apix").await;
    assert!(
        r.text().starts_with("id=a"),
        "/apix is not under /api: {}",
        r.text()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn round_robin_and_failover() {
    let a = upstream("a").await;
    let b = upstream("b").await;
    let dead = free_port();
    let edge = Edge::start("rr", "", &proxy_route("app", &[a, b, dead], ""));
    let mut counts = std::collections::HashMap::new();
    for _ in 0..30 {
        let r = get(edge.http_port, "x", "/id").await;
        assert_eq!(
            r.status,
            200,
            "bodiless requests are retried past a dead upstream: {}",
            r.text()
        );
        *counts.entry(r.text()).or_insert(0) += 1;
    }
    assert_eq!(counts.len(), 2, "{counts:?}");
    assert!(
        counts["a"] >= 10 && counts["b"] >= 10,
        "roughly even split expected: {counts:?}"
    );
    let health = edge.cli_ok(&["health"]);
    assert!(
        health.contains(&format!("DOWN http://127.0.0.1:{dead}")),
        "{health}"
    );
    assert!(
        health.contains(&format!("UP   http://127.0.0.1:{a}")),
        "{health}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_upstreams_down_is_502_and_slow_upstream_is_504() {
    let up = upstream("a").await;
    let routes = format!(
        "{}\n{}",
        proxy_route("dead", &[free_port()], "path = \"/dead\""),
        proxy_route("slow", &[up], "")
    );
    let edge = Edge::start("errors", "upstream_timeout_secs = 1", &routes);
    let r = get(edge.http_port, "x", "/dead").await;
    assert_eq!(r.status, 502);
    let t = std::time::Instant::now();
    let r = get(edge.http_port, "x", "/slow?ms=3000").await;
    assert_eq!(r.status, 504);
    assert!(t.elapsed() < Duration::from_millis(2500));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_round_trip() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let up = upstream("a").await;
    let edge = Edge::start("ws", "", &proxy_route("app", &[up], ""));
    let (mut ws, resp) =
        tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{}/ws", edge.http_port))
            .await
            .expect("ws handshake through edge");
    assert_eq!(resp.status(), 101);
    for i in 0..20 {
        ws.send(Message::text(format!("hello {i}"))).await.unwrap();
        let m = ws.next().await.unwrap().unwrap();
        assert_eq!(m.into_text().unwrap().as_str(), format!("hello {i}"));
    }
    let big = vec![7u8; 1 << 20];
    ws.send(Message::binary(big.clone())).await.unwrap();
    let m = ws.next().await.unwrap().unwrap();
    assert_eq!(m.into_data().as_ref(), &big[..]);
}

/// 256 MiB download through the proxy; edge must stream, not buffer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_download_is_streamed_with_bounded_memory() {
    let up = upstream("a").await;
    let edge = Edge::start("dl", "", &proxy_route("app", &[up], ""));
    let baseline = edge.rss_kb();
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", edge.http_port))
        .await
        .unwrap();
    let (mut s, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(conn);
    let req = Request::get("/stream?mb=256")
        .header("host", "x")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();
    let mut body = s.send_request(req).await.unwrap().into_body();
    let (mut total, mut peak) = (0u64, 0u64);
    while let Some(f) = body.frame().await {
        if let Ok(d) = f.unwrap().into_data() {
            total += d.len() as u64;
            if total % (16 << 20) < d.len() as u64 {
                peak = peak.max(edge.rss_kb());
                tokio::time::sleep(Duration::from_millis(5)).await; // slow reader: forces backpressure
            }
        }
    }
    assert_eq!(total, 256 << 20);
    eprintln!("download: baseline RSS {baseline} kB, peak {peak} kB");
    assert!(
        peak < 64 * 1024,
        "edge RSS peaked at {peak} kB while proxying 256 MiB"
    );
}

/// 256 MiB streamed upload through the proxy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_upload_is_streamed_with_bounded_memory() {
    let up = upstream("a").await;
    let edge = Edge::start("ul", "", &proxy_route("app", &[up], ""));
    let pid = edge.pid();
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", edge.http_port))
        .await
        .unwrap();
    let (mut s, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(conn);
    let peak = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let peak2 = peak.clone();
    let chunks = futures_util::stream::unfold(0u32, move |i| {
        let peak = peak2.clone();
        async move {
            if i == 4096 {
                return None;
            }
            if i % 256 == 0 {
                peak.fetch_max(rss_kb(pid), std::sync::atomic::Ordering::Relaxed);
            }
            Some((
                Ok::<_, Infallible>(Frame::data(Bytes::from(vec![b'u'; 64 * 1024]))),
                i + 1,
            ))
        }
    });
    let req = Request::post("/upload")
        .header("host", "x")
        .body(StreamBody::new(chunks))
        .unwrap();
    let resp = s.send_request(req).await.unwrap();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(String::from_utf8_lossy(&body), (256u64 << 20).to_string());
    let peak = peak.load(std::sync::atomic::Ordering::Relaxed);
    eprintln!("upload: peak RSS {peak} kB");
    assert!(
        peak < 64 * 1024,
        "edge RSS peaked at {peak} kB while proxying a 256 MiB upload"
    );
}

/// A reload while a long response is in flight must not cut it, and new requests use the new config.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_does_not_drop_inflight_requests() {
    let a = upstream("a").await;
    let b = upstream("b").await;
    let edge = Edge::start("reload", "", &proxy_route("app", &[a], ""));
    let port = edge.http_port;
    let inflight = tokio::spawn(async move { get(port, "x", "/stream?mb=8&delay_ms=300").await });
    tokio::time::sleep(Duration::from_millis(400)).await;
    edge.write_config("", &proxy_route("app", &[b], ""));
    let out = edge.cli_ok(&["reload"]);
    assert!(out.contains("generation 2"), "{out}");
    assert_eq!(get(port, "x", "/id").await.text(), "b");
    let r = inflight.await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(
        r.body.len(),
        8 << 20,
        "in-flight download completed after reload"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_reload_keeps_running_config() {
    let a = upstream("a").await;
    let edge = Edge::start("badreload", "", &proxy_route("app", &[a], ""));
    std::fs::write(&edge.config, "[[route]]\nname = \"broken\"\n").unwrap();
    let o = edge.cli(&["reload"]);
    assert!(!o.status.success());
    assert_eq!(
        get(edge.http_port, "x", "/id").await.text(),
        "a",
        "old config keeps serving"
    );
    // SIGHUP with a broken file also keeps the old config.
    unsafe { libc::kill(edge.pid() as i32, libc::SIGHUP) };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(get(edge.http_port, "x", "/id").await.text(), "a");
    assert!(
        edge.logs()
            .contains("reload failed, keeping previous configuration")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_host_gets_404_and_health_check_path_is_used() {
    let a = upstream("a").await;
    let routes = format!(
        "[[route]]\nname = \"app\"\ndomains = [\"app.example.com\"]\ntls = \"off\"\nupstreams = [\"http://127.0.0.1:{a}\"]\nhealth_path = \"/health\"\n"
    );
    let edge = Edge::start("host404", "", &routes);
    assert_eq!(
        get(edge.http_port, "other.example.com", "/").await.status,
        404
    );
    assert_eq!(
        get(edge.http_port, "app.example.com", "/id").await.text(),
        "a"
    );
    let h = edge.cli_ok(&["health"]);
    assert!(h.contains("UP   http://127.0.0.1:"), "{h}");
}

fn fixed_and_limited_routes(up: u16) -> String {
    let route = |name: &str, host: &str, path: &str, rest: &str| {
        format!(
            "[[route]]\nname = \"{name}\"\ndomains = [\"{host}\"]\npath = \"{path}\"\ntls = \"off\"\n{rest}\n"
        )
    };
    let to = format!("upstreams = [\"http://127.0.0.1:{up}\"]");
    [
        route("app", "app.test", "/", &to),
        route("block", "app.test", "/_admin", "respond = 404"),
        route(
            "www",
            "www.app.test",
            "/",
            "redirect = \"https://app.test{uri}\"\nredirect_status = 301",
        ),
        route(
            "small",
            "small.test",
            "/",
            &format!("{to}\nmax_body_bytes = 16"),
        ),
        route("zip", "zip.test", "/", &format!("{to}\ncompress = true")),
    ]
    .concat()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_paths_cannot_be_disguised() {
    // This upstream answers 200 to everything, so a 404 can only come from edge.
    let up = upstream_text().await;
    let edge = Edge::start("block", "", &fixed_and_limited_routes(up));
    for p in [
        "/_admin",
        "/_admin/x",
        "/%5fadmin",
        "/_%61dmin",
        "//_admin",
        "/./_admin",
        "/x/../_admin",
        "/x/%2e%2e/_admin",
        "/x%2f..%2f_admin",
        "/_ADMIN",
    ] {
        let r = raw(
            edge.http_port,
            &format!("GET {p} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 404"), "{p}: {r}");
    }
    assert_eq!(
        get(edge.http_port, "app.test", "/_administrator")
            .await
            .status,
        200
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redirect_body_limit_and_compression() {
    let up = upstream("a").await;
    let edge = Edge::start("fixed", "", &fixed_and_limited_routes(up));

    let r = get(edge.http_port, "www.app.test", "/x/y?q=1").await;
    assert_eq!(r.status, 301);
    assert_eq!(r.header("location"), "https://app.test/x/y?q=1");

    let post = |body: String, chunked: bool| {
        let (head, body) = if chunked {
            (
                "Transfer-Encoding: chunked".to_string(),
                format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len()),
            )
        } else {
            (format!("Content-Length: {}", body.len()), body)
        };
        format!(
            "POST /echo HTTP/1.1\r\nHost: small.test\r\nConnection: close\r\n{head}\r\n\r\n{body}"
        )
    };
    for chunked in [false, true] {
        let ok = raw(edge.http_port, &post("a".repeat(16), chunked)).await;
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        let big = raw(edge.http_port, &post("a".repeat(17), chunked)).await;
        assert!(big.starts_with("HTTP/1.1 413"), "chunked={chunked}: {big}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxied_responses_are_compressed_when_asked() {
    use std::io::Read;
    let up = upstream_text().await;
    let edge = Edge::start("zip", "", &fixed_and_limited_routes(up));
    let gz = [("accept-encoding", "gzip")];

    let r = get_with(edge.http_port, "zip.test", "/", &gz).await;
    assert_eq!(r.header("content-encoding"), "gzip");
    assert_eq!(r.header("etag"), "W/\"v1\"");
    assert!(r.header("vary").contains("Accept-Encoding"));
    let mut text = String::new();
    flate2::read::GzDecoder::new(&r.body[..])
        .read_to_string(&mut text)
        .unwrap();
    assert_eq!(text, "hello edge ".repeat(1000));

    // Not without the client asking, and not on a route without `compress`.
    let plain = get(edge.http_port, "zip.test", "/").await;
    assert_eq!(plain.header("content-encoding"), "");
    let off = get_with(edge.http_port, "app.test", "/", &gz).await;
    assert_eq!(off.header("content-encoding"), "");
}

/// An upstream answering every request with compressible text and a strong ETag.
async fn upstream_text() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while s.read(&mut buf).await.is_ok_and(|n| n > 0) {
                    let body = "hello edge ".repeat(1000);
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\netag: \"v1\"\r\ncontent-length: {}\r\n\r\n",
                        body.len()
                    );
                    if s.write_all((head + &body).as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}
