//! The daemon: listeners, TLS, routing, dispatch, reload, health checks, shutdown.

use arc_swap::ArcSwap;
use http::{HeaderName, HeaderValue, Request, Response, StatusCode, header};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;

use crate::certs::{self, CertStore, LoadedCert};
use crate::config::{Config, ConfigStore, Route, TlsMode, Upstream};
use crate::files::{self, StaticSite};
use crate::http_util::{Body, empty, full, text_response};
use crate::proxy::{self, HttpClient, Pool, ProxyCtx, UpstreamRegistry, UpstreamState};
use crate::{error, info, warn};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

enum HostMatch {
    Any,
    Exact(String),
    /// "*.example.com" stored as ".example.com"; matches exactly one extra label.
    Wildcard(String),
}

impl HostMatch {
    fn score(&self, host: &str) -> Option<u8> {
        match self {
            HostMatch::Exact(h) => (h == host).then_some(3),
            HostMatch::Wildcard(suffix) => host
                .strip_suffix(suffix.as_str())
                .filter(|label| !label.is_empty() && !label.contains('.'))
                .map(|_| 2),
            HostMatch::Any => Some(1),
        }
    }
}

pub enum Handler {
    Proxy(Pool),
    Static(StaticSite),
}

pub struct CompiledRoute {
    pub route: Route,
    hosts: Vec<HostMatch>,
    pub handler: Handler,
    request_headers: Vec<(HeaderName, HeaderValue)>,
    response_headers: Vec<(HeaderName, HeaderValue)>,
}

fn path_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" || prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|r| r.starts_with('/'))
}

fn header_pairs(m: &std::collections::BTreeMap<String, String>) -> Vec<(HeaderName, HeaderValue)> {
    m.iter()
        .filter_map(|(k, v)| {
            Some((
                HeaderName::from_bytes(k.as_bytes()).ok()?,
                HeaderValue::from_str(v).ok()?,
            ))
        })
        .collect()
}

/// An immutable snapshot of everything derived from one config version.
pub struct Runtime {
    pub config: Config,
    pub routes: Vec<CompiledRoute>,
    pub generation: u64,
    pub loaded_at: u64,
}

impl Runtime {
    fn build(config: Config, registry: &UpstreamRegistry, generation: u64) -> Runtime {
        let routes = config
            .routes
            .iter()
            .map(|r| {
                let hosts = if r.domains.is_empty() {
                    vec![HostMatch::Any]
                } else {
                    r.domains
                        .iter()
                        .map(|d| match d.strip_prefix('*') {
                            Some(suffix) => HostMatch::Wildcard(suffix.to_string()),
                            None => HostMatch::Exact(d.clone()),
                        })
                        .collect()
                };
                let handler = if r.is_static() {
                    Handler::Static(StaticSite::new(&r.root, r.spa, r.browse, &r.cache_control))
                } else {
                    let ups = r
                        .upstreams
                        .iter()
                        .filter_map(|u| Upstream::parse(u).ok())
                        .map(|u| registry.get(&u, &r.health_path))
                        .collect();
                    Handler::Proxy(Pool::new(ups))
                };
                CompiledRoute {
                    route: r.clone(),
                    hosts,
                    handler,
                    request_headers: header_pairs(&r.request_headers),
                    response_headers: header_pairs(&r.response_headers),
                }
            })
            .collect();
        Runtime {
            config,
            routes,
            generation,
            loaded_at: crate::util::unix_now(),
        }
    }

    pub fn find(&self, host: &str, path: &str) -> Option<&CompiledRoute> {
        self.routes
            .iter()
            .filter(|r| path_matches(&r.route.path, path))
            .filter_map(|r| {
                r.hosts
                    .iter()
                    .filter_map(|h| h.score(host))
                    .max()
                    .map(|s| (s, r.route.path.len(), r))
            })
            .max_by_key(|(s, l, _)| (*s, *l))
            .map(|(_, _, r)| r)
    }

    pub fn upstream_states(&self) -> Vec<Arc<UpstreamState>> {
        let mut v: Vec<Arc<UpstreamState>> = Vec::new();
        for r in &self.routes {
            if let Handler::Proxy(p) = &r.handler {
                for u in &p.upstreams {
                    if !v.iter().any(|x| Arc::ptr_eq(x, u)) {
                        v.push(u.clone());
                    }
                }
            }
        }
        v
    }
}

pub struct App {
    pub store: ConfigStore,
    pub runtime: ArcSwap<Runtime>,
    pub certs: Arc<CertStore>,
    pub http01: Mutex<HashMap<String, String>>,
    pub registry: UpstreamRegistry,
    pub client: HttpClient,
    pub started_at: u64,
    pub reload_lock: tokio::sync::Mutex<()>,
    pub cert_wake: tokio::sync::Notify,
    pub cert_status: Mutex<HashMap<String, crate::acme::DomainStatus>>,
    pub requests: AtomicU64,
    pub listen: (SocketAddr, SocketAddr),
}

/// Load manual certificates for a config. Any failure fails the whole load.
fn manual_certs(cfg: &Config) -> Result<Vec<(String, LoadedCert)>, String> {
    let mut out = Vec::new();
    for r in cfg.routes.iter().filter(|r| r.tls == TlsMode::Manual) {
        let c = certs::load_pem_pair(
            std::path::Path::new(&r.cert_file),
            std::path::Path::new(&r.key_file),
        )
        .map_err(|e| format!("route {:?}: {e}", r.name))?;
        for d in &r.domains {
            out.push((d.clone(), c.clone()));
        }
    }
    Ok(out)
}

/// Load stored ACME certificates from disk for every auto-TLS domain.
fn stored_acme_certs(cfg: &Config) -> Vec<(String, LoadedCert)> {
    let mut out = Vec::new();
    for d in cfg.acme_domains() {
        match certs::load_stored(&cfg.state_dir(), &d) {
            Ok(Some(c)) => out.push((d, c)),
            Ok(None) => {}
            Err(e) => warn!("stored certificate for {d} is unusable and will be replaced: {e}"),
        }
    }
    out
}

impl App {
    pub fn runtime(&self) -> arc_swap::Guard<Arc<Runtime>> {
        self.runtime.load()
    }

    /// Re-read the config file and atomically swap it in. On any error the
    /// running configuration stays in place.
    pub async fn reload(&self) -> Result<String, String> {
        let _g = self.reload_lock.lock().await;
        let cfg = self.store.load()?;
        cfg.validate_deep()
            .map_err(|errs| format!("invalid configuration:\n  - {}", errs.join("\n  - ")))?;
        let manual = manual_certs(&cfg)?;
        let current = self.runtime();
        let mut notes = Vec::new();
        let (old, new) = (&current.config.server, &cfg.server);
        if old.http_port != new.http_port
            || old.https_port != new.https_port
            || old.bind != new.bind
            || old.state_dir != new.state_dir
        {
            notes.push("listener or state_dir changes take effect after a restart".to_string());
        }
        // Make sure ACME certs already on disk for newly added domains are served immediately.
        for (d, c) in stored_acme_certs(&cfg) {
            if self
                .certs
                .get(&d)
                .is_none_or(|existing| existing.source != certs::CertSource::Acme)
            {
                self.certs.insert(&d, c);
            }
        }
        self.certs
            .retain_and_set_manual(&cfg.acme_domains(), manual);
        let generation = current.generation + 1;
        let rt = Runtime::build(cfg, &self.registry, generation);
        self.registry.retain(&rt.upstream_states());
        let n = rt.routes.len();
        self.runtime.store(Arc::new(rt));
        self.cert_wake.notify_one();
        let mut msg = format!("configuration reloaded (generation {generation}, {n} routes)");
        for n in notes {
            msg.push_str("; note: ");
            msg.push_str(&n);
        }
        info!("{msg}");
        Ok(msg)
    }

    pub fn https_port(&self) -> u16 {
        self.listen.1.port()
    }
}

fn request_host(req: &Request<Incoming>) -> String {
    let raw = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()))
        .unwrap_or("");
    // Strip port (handles [v6]:port).
    let host = if raw.starts_with('[') {
        raw.split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or_default()
    } else {
        raw.rsplit_once(':')
            .map(|(h, _)| h.to_string())
            .unwrap_or_else(|| raw.to_string())
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

async fn handle(
    app: Arc<App>,
    req: Request<Incoming>,
    peer: SocketAddr,
    is_tls: bool,
) -> Response<Body> {
    app.requests.fetch_add(1, Ordering::Relaxed);
    let rt = app.runtime.load_full();
    let host = request_host(&req);
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let access_log = rt.config.server.access_log;

    if !is_tls {
        if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
            if let Some(ka) = app.http01.lock().unwrap().get(token).cloned() {
                info!("answered ACME HTTP-01 challenge for {host}");
                return Response::builder()
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(full(ka))
                    .expect("valid response");
            }
        }
    }

    let Some(route) = rt.find(&host, &path) else {
        return text_response(StatusCode::NOT_FOUND, "no route for this host and path");
    };
    let r = &route.route;
    let resp = if !is_tls && r.tls != TlsMode::Off {
        let port = app.https_port();
        let authority = if port == 443 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let pq = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        Response::builder()
            .status(StatusCode::PERMANENT_REDIRECT)
            .header(header::LOCATION, format!("https://{authority}{pq}"))
            .body(empty())
            .expect("valid response")
    } else if is_tls && r.tls == TlsMode::Off {
        text_response(StatusCode::NOT_FOUND, "no route for this host and path")
    } else {
        let mut resp = match &route.handler {
            Handler::Proxy(pool) => {
                let s = &rt.config.server;
                let ctx = ProxyCtx {
                    client: &app.client,
                    pool,
                    client_addr: peer,
                    is_tls,
                    strip_prefix: r.strip_path.then_some(r.path.as_str()),
                    request_headers: &route.request_headers,
                    upstream_timeout: Duration::from_secs(s.upstream_timeout_secs),
                };
                proxy::forward(ctx, req).await
            }
            Handler::Static(site) => {
                let rel = if r.strip_path && r.path != "/" {
                    let p = path
                        .strip_prefix(r.path.trim_end_matches('/'))
                        .unwrap_or(&path);
                    if p.is_empty() {
                        "/".to_string()
                    } else {
                        p.to_string()
                    }
                } else {
                    path.clone()
                };
                files::serve(site, req.method(), req.headers(), &rel, req.uri().query()).await
            }
        };
        for (k, v) in &route.response_headers {
            resp.headers_mut().insert(k.clone(), v.clone());
        }
        resp
    };
    if access_log {
        info!(
            "access {} {} {host} {path} -> {} route={}",
            peer.ip(),
            method,
            resp.status().as_u16(),
            r.name
        );
    }
    resp
}

async fn bind(addr: &str, port: u16) -> std::io::Result<(TcpListener, SocketAddr)> {
    let candidates: Vec<String> = if addr.is_empty() {
        vec![format!("[::]:{port}"), format!("0.0.0.0:{port}")]
    } else if addr.contains(':') {
        vec![format!("[{addr}]:{port}")]
    } else {
        vec![format!("{addr}:{port}")]
    };
    let mut last = None;
    for c in candidates {
        match TcpListener::bind(&c).await {
            Ok(l) => {
                let a = l.local_addr()?;
                return Ok((l, a));
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("no address")))
}

fn tls_config(certs: Arc<CertStore>) -> Arc<rustls::ServerConfig> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(certs::Resolver(certs)));
    cfg.alpn_protocols = vec![
        b"h2".to_vec(),
        b"http/1.1".to_vec(),
        certs::ACME_TLS_ALPN.to_vec(),
    ];
    Arc::new(cfg)
}

pub async fn run(config_path: PathBuf) -> Result<(), String> {
    let store = ConfigStore::new(&config_path);
    if !store.exists() {
        warn!(
            "{} does not exist; starting with no routes (use `edge expose` to add one)",
            config_path.display()
        );
    }
    let cfg = store.load()?;
    cfg.validate_deep()
        .map_err(|errs| format!("invalid configuration:\n  - {}", errs.join("\n  - ")))?;
    let state_dir = cfg.state_dir();
    crate::util::ensure_dir(&state_dir, 0o700)
        .map_err(|e| format!("cannot create state dir {}: {e}", state_dir.display()))?;

    let (http_l, http_addr) = bind(&cfg.server.bind, cfg.server.http_port)
        .await
        .map_err(|e| format!("cannot listen on port {}: {e}", cfg.server.http_port))?;
    let (https_l, https_addr) = bind(&cfg.server.bind, cfg.server.https_port)
        .await
        .map_err(|e| format!("cannot listen on port {}: {e}", cfg.server.https_port))?;

    let certs = Arc::new(CertStore::default());
    for (d, c) in manual_certs(&cfg)? {
        certs.insert(&d, c);
    }
    for (d, c) in stored_acme_certs(&cfg) {
        certs.insert(&d, c);
    }
    let registry = UpstreamRegistry::default();
    let client = proxy::build_client(Duration::from_secs(cfg.server.connect_timeout_secs));
    let shutdown_timeout = Duration::from_secs(cfg.server.shutdown_timeout_secs);
    let rt = Runtime::build(cfg, &registry, 1);
    let app = Arc::new(App {
        store,
        runtime: ArcSwap::from_pointee(rt),
        certs: certs.clone(),
        http01: Mutex::new(HashMap::new()),
        registry,
        client,
        started_at: crate::util::unix_now(),
        reload_lock: tokio::sync::Mutex::new(()),
        cert_wake: tokio::sync::Notify::new(),
        cert_status: Mutex::new(HashMap::new()),
        requests: AtomicU64::new(0),
        listen: (http_addr, https_addr),
    });
    info!(
        "edge {VERSION} listening on http {http_addr}, https {https_addr}; config {}; {} routes",
        config_path.display(),
        app.runtime().routes.len()
    );

    let admin = crate::admin::start(app.clone()).await?;
    tokio::spawn(health_loop(app.clone()));
    tokio::spawn(crate::acme::manager(app.clone()));

    let acceptor = tokio_rustls::TlsAcceptor::from(tls_config(certs));
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .keep_alive(true);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(Duration::from_secs(30)));
    let builder = Arc::new(builder);
    let graceful = hyper_util::server::graceful::GracefulShutdown::new();

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| e.to_string())?;
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|e| e.to_string())?;

    loop {
        tokio::select! {
            r = http_l.accept() => {
                let Ok((stream, peer)) = r else { continue };
                let _ = stream.set_nodelay(true);
                let app = app.clone();
                let svc = service_fn(move |req| { let app = app.clone(); async move { Ok::<_, std::convert::Infallible>(handle(app, req, peer, false).await) } });
                let conn = builder.serve_connection_with_upgrades(TokioIo::new(stream), svc).into_owned();
                let fut = graceful.watch(conn);
                tokio::spawn(async move { let _ = fut.await; });
            }
            r = https_l.accept() => {
                let Ok((stream, peer)) = r else { continue };
                let _ = stream.set_nodelay(true);
                let app = app.clone();
                let acceptor = acceptor.clone();
                let builder = builder.clone();
                let watcher = graceful.watcher();
                tokio::spawn(async move {
                    let tls = match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
                        Ok(Ok(s)) => s,
                        _ => return,
                    };
                    if tls.get_ref().1.alpn_protocol() == Some(certs::ACME_TLS_ALPN) {
                        return; // TLS-ALPN-01 validation connection: handshake was the whole point
                    }
                    let svc = service_fn(move |req| { let app = app.clone(); async move { Ok::<_, std::convert::Infallible>(handle(app, req, peer, true).await) } });
                    let conn = builder.serve_connection_with_upgrades(TokioIo::new(tls), svc).into_owned();
                    let _ = watcher.watch(conn).await;
                });
            }
            _ = sighup.recv() => {
                if let Err(e) = app.reload().await { error!("reload failed, keeping previous configuration: {e}"); }
            }
            _ = sigterm.recv() => { info!("SIGTERM received, shutting down"); break; }
            _ = tokio::signal::ctrl_c() => { info!("interrupt received, shutting down"); break; }
        }
    }
    drop(http_l);
    drop(https_l);
    drop(admin);
    tokio::select! {
        _ = graceful.shutdown() => info!("all connections closed"),
        _ = tokio::time::sleep(shutdown_timeout) => warn!("shutdown timeout reached; closing remaining connections"),
    }
    let _ = std::fs::remove_file(app.runtime().config.admin_socket());
    Ok(())
}

async fn health_loop(app: Arc<App>) {
    loop {
        let rt = app.runtime.load_full();
        let interval = Duration::from_secs(rt.config.server.health_interval_secs);
        let timeout = Duration::from_secs(
            rt.config
                .server
                .connect_timeout_secs
                .min(interval.as_secs().max(1)),
        );
        let checks: Vec<_> = rt
            .upstream_states()
            .into_iter()
            .map(|u| {
                let app = app.clone();
                tokio::spawn(async move { proxy::check_upstream(&app.client, &u, timeout).await })
            })
            .collect();
        for c in checks {
            let _ = c.await;
        }
        drop(rt);
        tokio::time::sleep(interval).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(routes: Vec<Route>) -> Runtime {
        let cfg = Config {
            routes,
            ..Default::default()
        };
        Runtime::build(cfg, &UpstreamRegistry::default(), 1)
    }

    fn r(name: &str, domains: &[&str], path: &str) -> Route {
        Route {
            name: name.into(),
            domains: domains.iter().map(|s| s.to_string()).collect(),
            path: path.into(),
            upstreams: vec!["3000".into()],
            tls: TlsMode::Off,
            ..Default::default()
        }
    }

    #[test]
    fn routing_precedence() {
        let rt = rt(vec![
            r("any", &[], "/"),
            r("wild", &["*.example.com"], "/"),
            r("exact", &["api.example.com"], "/"),
            r("exact-v2", &["api.example.com"], "/v2"),
        ]);
        let name = |h: &str, p: &str| rt.find(h, p).map(|r| r.route.name.clone());
        assert_eq!(name("api.example.com", "/x").as_deref(), Some("exact"));
        assert_eq!(name("api.example.com", "/v2").as_deref(), Some("exact-v2"));
        assert_eq!(
            name("api.example.com", "/v2/users").as_deref(),
            Some("exact-v2")
        );
        assert_eq!(name("api.example.com", "/v20").as_deref(), Some("exact"));
        assert_eq!(name("www.example.com", "/").as_deref(), Some("wild"));
        assert_eq!(name("a.b.example.com", "/").as_deref(), Some("any"));
        assert_eq!(name("other.org", "/").as_deref(), Some("any"));
    }

    #[test]
    fn no_route_without_catch_all() {
        let rt = rt(vec![r("exact", &["api.example.com"], "/api")]);
        assert!(rt.find("api.example.com", "/").is_none());
        assert!(rt.find("x.example.com", "/api").is_none());
    }
}
