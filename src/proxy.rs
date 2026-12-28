//! Reverse proxy: upstream pools, load balancing, health, streaming forwarding,
//! and HTTP/1.1 upgrade (WebSocket) tunneling.

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::body::{Body as _, Incoming};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::config::Upstream;
use crate::http_util::{Body, empty, text_response};
use crate::warn;

pub type HttpClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Body>;

pub fn build_client(connect_timeout: Duration) -> HttpClient {
    build_client_with_roots(connect_timeout, crate::http_util::webpki_root_store())
}

/// Like `build_client`, trusting exactly `roots` (certificate and hostname verification stay on).
pub fn build_client_with_roots(
    connect_timeout: Duration,
    roots: rustls::RootCertStore,
) -> HttpClient {
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_connect_timeout(Some(connect_timeout));
    http.set_nodelay(true);
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .wrap_connector(http);
    Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .build(https)
}

/// Health and traffic state of one upstream; survives config reloads (keyed by URL + health path).
pub struct UpstreamState {
    pub upstream: Upstream,
    pub health_path: String,
    pub healthy: AtomicBool,
    pub consecutive_failures: AtomicU32,
    pub last_check: AtomicU64,
    pub last_error: Mutex<String>,
    pub in_flight: AtomicUsize,
}

impl UpstreamState {
    fn mark_down(&self, err: &str) {
        self.consecutive_failures.fetch_add(1, Ordering::Relaxed);
        *self.last_error.lock().unwrap() = err.to_string();
        if self.healthy.swap(false, Ordering::Relaxed) {
            crate::ev!(
                Warn,
                "health",
                None,
                "upstream {} marked down: {err}",
                self.upstream.url()
            );
        }
    }
    fn mark_up(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        if !self.healthy.swap(true, Ordering::Relaxed) {
            crate::ev!(
                Info,
                "health",
                None,
                "upstream {} is healthy again",
                self.upstream.url()
            );
        }
    }
}

/// Registry so that reloads reuse existing upstream state instead of resetting health.
#[derive(Default)]
pub struct UpstreamRegistry {
    map: Mutex<HashMap<String, Arc<UpstreamState>>>,
}

impl UpstreamRegistry {
    pub fn get(&self, up: &Upstream, health_path: &str) -> Arc<UpstreamState> {
        let key = format!("{}|{}", up.url(), health_path);
        self.map
            .lock()
            .unwrap()
            .entry(key)
            .or_insert_with(|| {
                Arc::new(UpstreamState {
                    upstream: up.clone(),
                    health_path: health_path.to_string(),
                    healthy: AtomicBool::new(true),
                    consecutive_failures: AtomicU32::new(0),
                    last_check: AtomicU64::new(0),
                    last_error: Mutex::new(String::new()),
                    in_flight: AtomicUsize::new(0),
                })
            })
            .clone()
    }

    /// Drop state for upstreams no longer referenced by any pool.
    pub fn retain(&self, live: &[Arc<UpstreamState>]) {
        self.map
            .lock()
            .unwrap()
            .retain(|_, v| live.iter().any(|l| Arc::ptr_eq(l, v)));
    }
}

pub struct Pool {
    pub upstreams: Vec<Arc<UpstreamState>>,
    next: AtomicUsize,
}

impl Pool {
    pub fn new(upstreams: Vec<Arc<UpstreamState>>) -> Pool {
        Pool {
            upstreams,
            next: AtomicUsize::new(0),
        }
    }

    /// Round-robin over healthy upstreams; if none are healthy, over all of them
    /// (a health check may be stale; trying beats failing closed).
    fn order(&self) -> Vec<Arc<UpstreamState>> {
        let n = self.upstreams.len();
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        let rotated: Vec<_> = (0..n)
            .map(|i| self.upstreams[(start + i) % n].clone())
            .collect();
        let (healthy, down): (Vec<_>, Vec<_>) = rotated
            .into_iter()
            .partition(|u| u.healthy.load(Ordering::Relaxed));
        healthy.into_iter().chain(down).collect()
    }
}

const HOP_BY_HOP: [HeaderName; 8] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

fn strip_hop_by_hop(h: &mut HeaderMap) {
    let listed: Vec<HeaderName> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
        .collect();
    for n in listed.iter().chain(HOP_BY_HOP.iter()) {
        h.remove(n);
    }
    h.remove("proxy-connection");
    h.remove("http2-settings");
}

fn upgrade_protocol(h: &HeaderMap) -> Option<HeaderValue> {
    let conn_upgrade = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
        });
    // Only WebSocket is tunneled: other upgrades (notably h2c) would open a raw channel to the
    // upstream that bypasses per-request routing and header rules.
    match h.get(header::UPGRADE) {
        Some(v)
            if conn_upgrade
                && v.to_str()
                    .is_ok_and(|s| s.trim().eq_ignore_ascii_case("websocket")) =>
        {
            Some(v.clone())
        }
        _ => None,
    }
}

pub struct ProxyCtx<'a> {
    pub client: &'a HttpClient,
    pub pool: &'a Pool,
    pub client_addr: SocketAddr,
    pub is_tls: bool,
    pub strip_prefix: Option<&'a str>,
    pub request_headers: &'a [(HeaderName, HeaderValue)],
    pub upstream_timeout: Duration,
    /// 0 = unlimited.
    pub max_body_bytes: u64,
}

fn too_large() -> Response<Body> {
    text_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large")
}

/// Whether an upstream request failed because the client body passed the limit.
fn over_limit(e: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(e), |e| e.source()).any(|e| e.is::<LengthLimitError>())
}

fn upstream_uri(up: &Upstream, path_and_query: &str) -> Result<Uri, http::Error> {
    Uri::builder()
        .scheme(if up.tls { "https" } else { "http" })
        .authority(up.authority())
        .path_and_query(path_and_query)
        .build()
}

pub async fn forward(ctx: ProxyCtx<'_>, mut req: Request<Incoming>) -> Response<Body> {
    let upgrade = upgrade_protocol(req.headers());
    let client_upgrade = upgrade.as_ref().map(|_| hyper::upgrade::on(&mut req));

    let (mut parts, body) = req.into_parts();
    let original_host = parts
        .headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(str::to_string)
        .or_else(|| parts.uri.authority().map(|a| a.to_string()))
        .unwrap_or_default();

    if ctx.max_body_bytes > 0
        && body
            .size_hint()
            .exact()
            .is_some_and(|n| n > ctx.max_body_bytes)
    {
        return too_large();
    }
    let path = match ctx.strip_prefix {
        Some(prefix) => crate::urlpath::strip_prefix(parts.uri.path(), prefix),
        None => parts.uri.path().to_string(),
    };
    let path_and_query = match parts.uri.query() {
        Some(q) => format!("{path}?{q}"),
        None => path,
    };

    let h = &mut parts.headers;
    strip_hop_by_hop(h);
    if let Some(proto) = &upgrade {
        h.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        h.insert(header::UPGRADE, proto.clone());
    }
    if let Ok(v) = HeaderValue::from_str(&original_host) {
        h.insert(header::HOST, v.clone());
        h.insert("x-forwarded-host", v);
    }
    if let Ok(v) = HeaderValue::from_str(&ctx.client_addr.ip().to_string()) {
        h.insert("x-forwarded-for", v);
    }
    h.insert(
        "x-forwarded-proto",
        HeaderValue::from_static(if ctx.is_tls { "https" } else { "http" }),
    );
    for (k, v) in ctx.request_headers {
        h.insert(k.clone(), v.clone());
    }
    parts.version = http::Version::HTTP_11;

    // Bodiless requests can be retried on another upstream after a connection failure.
    let retryable = body.is_end_stream() && upgrade.is_none();
    let mut body = Some(if ctx.max_body_bytes > 0 {
        Limited::new(body, ctx.max_body_bytes as usize).boxed()
    } else {
        body.map_err(|e| Box::new(e) as crate::http_util::BoxError)
            .boxed()
    });
    let candidates = ctx.pool.order();
    let mut last_err = String::from("no upstreams");
    for up in candidates.iter() {
        let uri = match upstream_uri(&up.upstream, &path_and_query) {
            Ok(u) => u,
            Err(e) => {
                return text_response(StatusCode::BAD_REQUEST, &format!("bad request path: {e}"));
            }
        };
        let b = match body.take() {
            Some(b) => b,
            None if retryable => empty(),
            None => break,
        };
        let mut out = Request::from_parts(parts.clone(), b);
        *out.uri_mut() = uri;
        up.in_flight.fetch_add(1, Ordering::Relaxed);
        let result = tokio::time::timeout(ctx.upstream_timeout, ctx.client.request(out)).await;
        up.in_flight.fetch_sub(1, Ordering::Relaxed);
        match result {
            Err(_) => {
                warn!(
                    "upstream {} timed out after {:?} ({} {})",
                    up.upstream.url(),
                    ctx.upstream_timeout,
                    parts.method,
                    path_and_query
                );
                return text_response(StatusCode::GATEWAY_TIMEOUT, "upstream timed out");
            }
            Ok(Err(e)) if over_limit(&e) => return too_large(),
            Ok(Err(e)) => {
                let msg = error_chain(&e);
                if e.is_connect() {
                    up.mark_down(&msg);
                    last_err = msg;
                    if retryable {
                        continue;
                    }
                    break;
                }
                warn!("upstream {} error: {msg}", up.upstream.url());
                return text_response(StatusCode::BAD_GATEWAY, "upstream error");
            }
            Ok(Ok(mut resp)) => {
                if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                    let Some(client_upgrade) = client_upgrade else {
                        return text_response(
                            StatusCode::BAD_GATEWAY,
                            "unexpected upgrade from upstream",
                        );
                    };
                    let upstream_upgrade = hyper::upgrade::on(&mut resp);
                    tokio::spawn(async move {
                        match (client_upgrade.await, upstream_upgrade.await) {
                            (Ok(c), Ok(u)) => {
                                let mut c = TokioIo::new(c);
                                let mut u = TokioIo::new(u);
                                let _ = tokio::io::copy_bidirectional(&mut c, &mut u).await;
                            }
                            (Err(e), _) | (_, Err(e)) => warn!("upgrade failed: {e}"),
                        }
                    });
                    let (mut rp, _) = resp.into_parts();
                    let proto = rp.headers.get(header::UPGRADE).cloned();
                    strip_hop_by_hop(&mut rp.headers);
                    rp.headers
                        .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
                    if let Some(p) = proto {
                        rp.headers.insert(header::UPGRADE, p);
                    }
                    return Response::from_parts(rp, empty());
                }
                let (mut rp, rb) = resp.into_parts();
                strip_hop_by_hop(&mut rp.headers);
                rp.version = http::Version::HTTP_11;
                return Response::from_parts(
                    rp,
                    rb.map_err(|e| Box::new(e) as crate::http_util::BoxError)
                        .boxed(),
                );
            }
        }
    }
    warn!(
        "no upstream reachable for {} {}: {last_err}",
        parts.method, path_and_query
    );
    text_response(StatusCode::BAD_GATEWAY, "no upstream available")
}

pub fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(c) = src {
        s.push_str(": ");
        s.push_str(&c.to_string());
        src = c.source();
    }
    s
}

/// Run one round of active health checks.
pub async fn check_upstream(client: &HttpClient, u: &UpstreamState, timeout: Duration) {
    u.last_check
        .store(crate::util::unix_now(), Ordering::Relaxed);
    let result: Result<(), String> = if u.health_path.is_empty() {
        match tokio::time::timeout(
            timeout,
            tokio::net::TcpStream::connect(u.upstream.authority()),
        )
        .await
        {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(format!("tcp connect: {e}")),
            Err(_) => Err("tcp connect timed out".into()),
        }
    } else {
        match upstream_uri(&u.upstream, &u.health_path) {
            Err(e) => Err(e.to_string()),
            Ok(uri) => {
                let req = Request::get(uri)
                    .header(header::HOST, u.upstream.authority())
                    .header(header::USER_AGENT, "edge-health-check")
                    .body(empty())
                    .expect("valid request");
                match tokio::time::timeout(timeout, client.request(req)).await {
                    Ok(Ok(r)) if r.status().as_u16() < 400 => Ok(()),
                    Ok(Ok(r)) => Err(format!("health check returned {}", r.status())),
                    Ok(Err(e)) => Err(error_chain(&e)),
                    Err(_) => Err("health check timed out".into()),
                }
            }
        }
    };
    match result {
        Ok(()) => u.mark_up(),
        Err(e) => u.mark_down(&e),
    }
}
