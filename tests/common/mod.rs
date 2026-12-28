//! Shared integration-test harness: runs the real `edge` binary against temp configs
//! and real local upstream servers.
#![allow(dead_code)]

pub mod pebble;
pub mod resolver;
pub mod tls;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub const BIN: &str = env!("CARGO_BIN_EXE_edge");

static SEQ: AtomicU64 = AtomicU64::new(0);

pub fn temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!(
        "edge-it-{tag}-{}-{n}-{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A currently free port that this test process has never handed out before.
/// (The OS can return a just-released port again; without this check two
/// components of one test, e.g. edge and Pebble, could be given the same port.)
pub fn free_port() -> u16 {
    static GIVEN: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    let mut given = GIVEN.lock().unwrap();
    loop {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        if !given.contains(&port) {
            given.push(port);
            return port;
        }
    }
}

pub struct Edge {
    pub dir: PathBuf,
    pub config: PathBuf,
    pub http_port: u16,
    pub https_port: u16,
    pub ui_port: u16,
    pub child: Option<Child>,
    pub log: PathBuf,
    /// Extra environment for the server process.
    pub env: Vec<(String, String)>,
}

impl Edge {
    /// Write a config with test ports/state dir plus `extra_server` lines and `routes`, start edge.
    pub fn start(tag: &str, extra_server: &str, routes: &str) -> Edge {
        let dir = temp_dir(tag);
        let e = Edge::configure(dir, extra_server, routes);
        e.spawn()
    }

    pub fn configure(dir: PathBuf, extra_server: &str, routes: &str) -> Edge {
        let e = Edge {
            log: dir.join("edge.log"),
            config: dir.join("edge.toml"),
            dir,
            http_port: free_port(),
            https_port: free_port(),
            ui_port: free_port(),
            child: None,
            env: Vec::new(),
        };
        e.write_config(extra_server, routes);
        e
    }

    /// Rewrite the config file (test ports and state dir are always kept).
    pub fn write_config(&self, extra_server: &str, routes: &str) {
        let text = format!(
            "[server]\nhttp_port = {}\nhttps_port = {}\nui_listen = \"127.0.0.1:{}\"\nbind = \"127.0.0.1\"\nstate_dir = \"{}\"\nhealth_interval_secs = 1\n{extra_server}\n\n{routes}\n",
            self.http_port,
            self.https_port,
            self.ui_port,
            self.dir.join("state").display()
        );
        std::fs::write(&self.config, text).unwrap();
    }

    pub fn spawn(mut self) -> Edge {
        // A port that was free when the test picked it can be taken by another socket before
        // edge binds it (ephemeral ports are shared by the whole machine). That is a harness
        // race, not an edge failure: move edge's listeners to fresh ports and try again.
        for attempt in 0..3 {
            let log = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.log)
                .unwrap();
            let child = Command::new(BIN)
                .args(["--config", self.config.to_str().unwrap(), "run"])
                .stdout(Stdio::null())
                .stderr(log)
                .envs(self.env.iter().map(|(k, v)| (k, v)))
                .spawn()
                .expect("spawn edge");
            self.child = Some(child);
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if self.cli(&["status"]).status.success() {
                    return self;
                }
                let exited = self
                    .child
                    .as_mut()
                    .unwrap()
                    .try_wait()
                    .ok()
                    .flatten()
                    .is_some();
                let taken = |p: u16| {
                    self.logs().contains(&format!(
                        "cannot listen on port {p}: Address already in use"
                    ))
                };
                if exited && attempt < 2 && (taken(self.http_port) || taken(self.https_port)) {
                    let text = std::fs::read_to_string(&self.config).unwrap();
                    let (h, s) = (free_port(), free_port());
                    let text = text
                        .replace(
                            &format!("http_port = {}\n", self.http_port),
                            &format!("http_port = {h}\n"),
                        )
                        .replace(
                            &format!("https_port = {}\n", self.https_port),
                            &format!("https_port = {s}\n"),
                        );
                    std::fs::write(&self.config, text).unwrap();
                    (self.http_port, self.https_port) = (h, s);
                    break;
                }
                if exited || Instant::now() > deadline {
                    panic!("edge did not start:\n{}", self.logs());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        unreachable!()
    }

    pub fn pid(&self) -> u32 {
        self.child.as_ref().unwrap().id()
    }

    pub fn wait_ready(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if self.cli(&["status"]).status.success() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("edge did not start:\n{}", self.logs());
    }

    pub fn cli(&self, args: &[&str]) -> Output {
        Command::new(BIN)
            .arg("--config")
            .arg(&self.config)
            .args(args)
            .output()
            .expect("run edge cli")
    }

    pub fn cli_ok(&self, args: &[&str]) -> String {
        let o = self.cli(args);
        let out = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(
            o.status.success(),
            "edge {args:?} failed:\n{out}\n--- server log ---\n{}",
            self.logs()
        );
        out
    }

    pub fn logs(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    pub fn rss_kb(&self) -> u64 {
        rss_kb(self.pid())
    }

    /// SIGTERM and wait (graceful).
    pub fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            unsafe { libc::kill(c.id() as i32, libc::SIGTERM) };
            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline {
                if c.try_wait().unwrap().is_some() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    /// SIGKILL (crash simulation).
    pub fn kill9(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for Edge {
    fn drop(&mut self) {
        self.kill9();
    }
}

pub fn rss_kb(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap_or_default()
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        .unwrap_or(0)
}

// ---------- HTTP client helpers ----------

pub struct Resp {
    pub status: StatusCode,
    pub headers: http::HeaderMap,
    pub body: Bytes,
}

impl Resp {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
    pub fn header(&self, k: &str) -> String {
        self.headers
            .get(k)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    }
}

pub async fn request(port: u16, req: Request<Full<Bytes>>) -> Resp {
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut s, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(conn);
    let r = s.send_request(req).await.unwrap();
    let (p, b) = r.into_parts();
    Resp {
        status: p.status,
        headers: p.headers,
        body: b.collect().await.unwrap().to_bytes(),
    }
}

pub async fn get(port: u16, host: &str, path: &str) -> Resp {
    get_with(port, host, path, &[]).await
}

pub async fn get_with(port: u16, host: &str, path: &str, headers: &[(&str, &str)]) -> Resp {
    let mut b = Request::get(path).header("host", host);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    request(port, b.body(Full::new(Bytes::new())).unwrap()).await
}

/// Send raw bytes, return the raw response head + body text (for requests a normal client would refuse).
pub async fn raw(port: u16, data: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(data.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).to_string()
}

// ---------- test upstream ----------

/// A local upstream server. Behaviors by path:
///   /echo...        -> JSON-ish text with method, path, and selected headers
///   /id             -> the server id
///   /slow?ms=N      -> sleep N ms then reply
///   /stream?mb=N[&delay_ms=D] -> N MiB streamed in 64 KiB chunks (optional delay per MiB)
///   /upload         -> counts request body bytes, replies with the count
///   /health         -> 200 if healthy flag file absent, else 503
pub async fn upstream(id: &'static str) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| handle_upstream(id, req));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    port
}

fn qparam(req: &Request<Incoming>, k: &str) -> Option<u64> {
    req.uri().query()?.split('&').find_map(|kv| {
        kv.split_once('=')
            .filter(|(a, _)| *a == k)
            .and_then(|(_, v)| v.parse().ok())
    })
}

type UBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

async fn handle_upstream(
    id: &'static str,
    mut req: Request<Incoming>,
) -> Result<Response<UBody>, Infallible> {
    let path = req.uri().path().to_string();
    let h = |k: &str| {
        req.headers()
            .get(k)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("-")
            .to_string()
    };
    let full = |s: String| Full::new(Bytes::from(s)).boxed();
    let resp = if path.starts_with("/echo") || path.starts_with("/api") || path == "/" {
        let body = format!(
            "id={id} method={} uri={} host={} xff={} xfp={} xfh={} x-test={} conn={} te={} keepalive={}",
            req.method(),
            req.uri(),
            h("host"),
            h("x-forwarded-for"),
            h("x-forwarded-proto"),
            h("x-forwarded-host"),
            h("x-test"),
            h("connection"),
            h("te"),
            h("keep-alive"),
        );
        Response::builder()
            .header("keep-alive", "timeout=5")
            .header("x-upstream", id)
            .body(full(body))
            .unwrap()
    } else if path == "/id" {
        Response::new(full(id.to_string()))
    } else if path == "/slow" {
        tokio::time::sleep(Duration::from_millis(qparam(&req, "ms").unwrap_or(1000))).await;
        Response::new(full("slow done".into()))
    } else if path == "/stream" {
        let mb = qparam(&req, "mb").unwrap_or(1);
        let delay = qparam(&req, "delay_ms").unwrap_or(0);
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
        tokio::spawn(async move {
            let chunk = Bytes::from(vec![b'x'; 64 * 1024]);
            for i in 0..mb * 16 {
                if delay > 0 && i % 16 == 0 {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                if tx.send(Ok(Frame::data(chunk.clone()))).await.is_err() {
                    return;
                }
            }
        });
        let stream =
            futures_util::stream::unfold(
                rx,
                |mut rx| async move { rx.recv().await.map(|x| (x, rx)) },
            );
        Response::new(StreamBody::new(stream).boxed())
    } else if path == "/upload" {
        let mut n: u64 = 0;
        let body = req.body_mut();
        while let Some(f) = body.frame().await {
            if let Ok(d) = f.unwrap().into_data() {
                n += d.len() as u64;
            }
        }
        Response::new(full(n.to_string()))
    } else if path == "/health" {
        Response::new(full("ok".into()))
    } else if path == "/ws" {
        // Hand-rolled WebSocket handshake + echo using tokio-tungstenite.
        let key = h("sec-websocket-key");
        let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
        let on = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            if let Ok(up) = on.await {
                use futures_util::{SinkExt, StreamExt};
                let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                    TokioIo::new(up),
                    tokio_tungstenite::tungstenite::protocol::Role::Server,
                    None,
                )
                .await;
                let (mut tx, mut rx) = ws.split();
                while let Some(Ok(m)) = rx.next().await {
                    if m.is_text() || m.is_binary() {
                        let _ = tx.send(m).await;
                    }
                }
            }
        });
        Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-accept", accept)
            .body(full(String::new()))
            .unwrap()
    } else {
        Response::builder()
            .status(404)
            .body(full("upstream 404".into()))
            .unwrap()
    };
    Ok(resp)
}

pub fn wait_until(timeout: Duration, mut f: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

pub fn write_file(p: &Path, content: &[u8]) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}
