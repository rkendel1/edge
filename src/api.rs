//! The management API (`/api/...`), shared by the CLI (Unix socket) and the web UI
//! (authenticated HTTP). Mutations go through `manage.rs`, then the running
//! configuration is reloaded gracefully.

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::certs::CertSource;
use crate::config::{Config, Route, TlsMode, Upstream};
use crate::http_util::{Body, full};
use crate::log::{Filter, Level, RING};
use crate::manage::{self, ApiError, RouteSpec, SettingsPatch};
use crate::server::{App, Handler, VERSION};
use crate::util;

const MAX_BODY: usize = 1 << 20;

pub fn json_response(status: StatusCode, v: &Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(full(serde_json::to_vec(v).unwrap_or_default()))
        .expect("valid response")
}

pub fn error_response(e: &ApiError) -> Response<Body> {
    let status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST);
    json_response(status, &serde_json::to_value(e).unwrap_or_default())
}

fn ok(v: Value) -> Result<Value, ApiError> {
    Ok(v)
}

async fn body_json<T: DeserializeOwned>(req: Request<Incoming>) -> Result<T, ApiError> {
    let limited = http_body_util::Limited::new(req.into_body(), MAX_BODY);
    let bytes: Bytes = limited
        .collect()
        .await
        .map_err(|e| ApiError::bad(format!("cannot read request body: {e}"), ""))?
        .to_bytes();
    let bytes = if bytes.is_empty() {
        Bytes::from_static(b"{}")
    } else {
        bytes
    };
    serde_json::from_slice(&bytes).map_err(|e| {
        ApiError::bad(
            format!("invalid JSON: {e}"),
            "Check the field names and types.",
        )
    })
}

fn query(req: &Request<Incoming>) -> Vec<(String, String)> {
    req.uri()
        .query()
        .unwrap_or("")
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), percent_decode(v)))
        .collect()
}

fn percent_decode(s: &str) -> String {
    let s = s.replace('+', " ");
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn q<'a>(qs: &'a [(String, String)], k: &str) -> Option<&'a str> {
    qs.iter()
        .find(|(a, _)| a == k)
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

/// Run a blocking management operation, then reload the running configuration.
async fn mutate<T: Send + 'static>(
    app: &Arc<App>,
    op: impl FnOnce(&crate::config::ConfigStore) -> Result<T, ApiError> + Send + 'static,
) -> Result<(T, String), ApiError> {
    let store = crate::config::ConfigStore::new(app.store.path.clone());
    let out = tokio::task::spawn_blocking(move || op(&store))
        .await
        .map_err(|e| ApiError::new(500, format!("internal error: {e}"), ""))??;
    let applied = app.reload().await.map_err(|e| {
        ApiError::new(
            500,
            format!("saved, but the running server could not apply it: {e}"),
            "Run `edge validate` and check `edge logs`.",
        )
    })?;
    Ok((out, applied))
}

// ---------- views ----------

pub fn route_urls(r: &Route, cfg: &Config) -> Vec<String> {
    let s = &cfg.server;
    let (scheme, port, default) = if r.tls == TlsMode::Off {
        ("http", s.http_port, 80)
    } else {
        ("https", s.https_port, 443)
    };
    let port = if port == default {
        String::new()
    } else {
        format!(":{port}")
    };
    if r.domains.is_empty() {
        vec![format!("{scheme}://<any host>{port}{}", r.path)]
    } else {
        r.domains
            .iter()
            .map(|d| format!("{scheme}://{d}{port}{}", r.path))
            .collect()
    }
}

fn cert_hint(err: &str, domain: &str, cfg: &Config) -> String {
    let e = err.to_ascii_lowercase();
    let s = &cfg.server;
    if e.contains("ratelimited") || e.contains("rate limit") {
        return "The CA rate-limited this domain. edge waits at least an hour between attempts; see the CA's rate-limit documentation. Test with the staging CA first.".into();
    }
    if e.contains("caa") {
        return format!(
            "A DNS CAA record for {domain} forbids this CA. Allow it in the CAA record or remove the record."
        );
    }
    if e.contains("nxdomain")
        || e.contains("no valid a records")
        || e.contains("dns problem")
        || e.contains("no such host")
    {
        return format!(
            "DNS for {domain} does not resolve. Create an A (and/or AAAA) record pointing to this server's public IP."
        );
    }
    if e.contains("unauthorized") || e.contains("403") || e.contains("incorrect") {
        return format!(
            "The CA reached a server that did not answer the challenge. DNS for {domain} may point to another machine, or another proxy/CDN sits in front of this one."
        );
    }
    if e.contains("connection")
        || e.contains("timeout")
        || e.contains("timed out")
        || e.contains("refused")
    {
        return format!(
            "The CA could not connect to {domain}. Check that DNS points here and that ports {} (HTTP-01) and {} (TLS-ALPN-01) are reachable from the internet (firewall, security group, NAT).",
            s.http_port, s.https_port
        );
    }
    if e.contains("acme account") || e.contains("cannot fetch") {
        return format!(
            "edge could not reach the ACME server {}. Check outbound HTTPS from this machine.",
            s.acme_directory
        );
    }
    if err.is_empty() {
        String::new()
    } else {
        "edge retries automatically with backoff. `edge logs` has the full history.".into()
    }
}

pub fn certs_view(app: &App) -> Value {
    let rt = app.runtime();
    let cfg = &rt.config;
    let status = app.cert_status.lock().unwrap().clone();
    let now = util::unix_now();
    let mut domains: Vec<String> = cfg.acme_domains();
    for (d, c) in app.certs.all() {
        if c.source == CertSource::Manual && !domains.contains(&d) {
            domains.push(d);
        }
    }
    let list: Vec<Value> = domains
        .into_iter()
        .map(|d| {
            let c = app.certs.get(&d).filter(|c| c.source == CertSource::Manual || cfg.acme_domains().contains(&d));
            let st = status.get(&d).cloned().unwrap_or_else(|| crate::acme::load_status(&cfg.state_dir(), &d));
            let source = c.as_ref().map(|c| c.source.to_string()).unwrap_or_else(|| "acme".into());
            let state = match &c {
                Some(c) if c.not_after <= now => "expired".to_string(),
                Some(_) if st.failures > 0 => "renewal-failing".to_string(),
                Some(_) => "valid".to_string(),
                None if st.failures > 0 => "failed".to_string(),
                None => "pending".to_string(),
            };
            let mut hint = cert_hint(&st.last_error, &d, cfg);
            if let Some(c) = &c
                && c.source == CertSource::Manual && c.not_after < now + 14 * 86_400 {
                    hint = "Manual certificate expires within 14 days. Replace cert_file/key_file, then reload; edge does not renew manual certificates.".into();
                }
            let routes: Vec<String> = cfg.routes.iter().filter(|r| r.domains.contains(&d)).map(|r| r.name.clone()).collect();
            json!({
                "domain": d, "source": source, "state": state,
                "issuer": c.as_ref().map(|c| c.issuer.clone()).unwrap_or_default(),
                "not_before": c.as_ref().map(|c| c.not_before).unwrap_or(0),
                "not_after": c.as_ref().map(|c| c.not_after).unwrap_or(0),
                "last_attempt": st.last_attempt, "last_success": st.last_success, "last_challenge": st.last_challenge,
                "failures": st.failures, "next_attempt": st.next_attempt, "last_error": st.last_error,
                "hint": hint, "routes": routes, "ui": d == cfg.server.ui_domain,
            })
        })
        .collect();
    Value::Array(list)
}

fn route_view(app: &App, r: &Route, cfg: &Config, certs: &[Value]) -> Value {
    let rt = app.runtime();
    let compiled = rt.routes.iter().find(|c| c.route.name == r.name);
    let upstreams: Vec<Value> = match compiled.map(|c| &c.handler) {
        Some(Handler::Proxy(p)) => p
            .upstreams
            .iter()
            .map(|u| {
                json!({
                    "url": u.upstream.url(),
                    // null until the first health check has actually run
                    "healthy": if u.last_check.load(Ordering::Relaxed) == 0 { Value::Null } else { Value::Bool(u.healthy.load(Ordering::Relaxed)) },
                    "consecutive_failures": u.consecutive_failures.load(Ordering::Relaxed),
                    "last_check": u.last_check.load(Ordering::Relaxed),
                    "last_error": u.last_error.lock().unwrap().clone(),
                    "in_flight": u.in_flight.load(Ordering::Relaxed),
                    "check": if u.health_path.is_empty() { "tcp".to_string() } else { format!("GET {}", u.health_path) },
                })
            })
            .collect(),
        _ => r.upstreams.iter().map(|u| json!({"url": u, "healthy": Value::Null})).collect(),
    };
    // Redirects and fixed responses have no backend to be unhealthy.
    let fixed = !r.redirect.is_empty() || r.respond != 0;
    let health = if r.disabled {
        "disabled"
    } else if fixed {
        "healthy"
    } else if r.is_static() {
        if std::path::Path::new(&r.root).is_dir() {
            "healthy"
        } else {
            "down"
        }
    } else {
        let up = upstreams.iter().filter(|u| u["healthy"] == true).count();
        let unchecked = upstreams.iter().filter(|u| u["healthy"].is_null()).count();
        if unchecked > 0 && up + unchecked == upstreams.len() {
            "pending" // not checked yet: do not claim health we have not observed
        } else if up == upstreams.len() {
            "healthy"
        } else if up == 0 {
            "down"
        } else {
            "degraded"
        }
    };
    let route_certs: Vec<Value> = certs
        .iter()
        .filter(|c| r.domains.iter().any(|d| c["domain"] == d.as_str()))
        .cloned()
        .collect();
    let https = match r.tls {
        TlsMode::Off => "off",
        _ if route_certs.is_empty() => "pending",
        _ if route_certs
            .iter()
            .all(|c| c["state"] == "valid" || c["state"] == "renewal-failing") =>
        {
            "ok"
        }
        _ if route_certs
            .iter()
            .any(|c| c["state"] == "failed" || c["state"] == "expired") =>
        {
            "failed"
        }
        _ => "pending",
    };
    let last_check = upstreams
        .iter()
        .filter_map(|u| u["last_check"].as_u64())
        .max()
        .unwrap_or(0);
    json!({
        "name": r.name, "enabled": !r.disabled, "domains": r.domains, "path": r.path, "strip_path": r.strip_path,
        "kind": if !r.redirect.is_empty() { "redirect" } else if r.respond != 0 { "respond" } else if r.is_static() { "static" } else { "proxy" },
        "targets": if fixed { vec![r.target_display()] } else if r.is_static() { vec![r.root.clone()] } else { r.upstreams.clone() },
        "spa": r.spa, "browse": r.browse, "health_path": r.health_path, "tls": r.tls.to_string(),
        "urls": route_urls(r, cfg), "upstreams": upstreams, "health": health, "https": https,
        "certs": route_certs, "last_check": last_check,
    })
}

pub fn routes_view(app: &App) -> Value {
    let cfg = app
        .store
        .load()
        .unwrap_or_else(|_| app.runtime().config.clone());
    let certs = certs_view(app);
    let certs = certs.as_array().cloned().unwrap_or_default();
    Value::Array(
        cfg.routes
            .iter()
            .map(|r| route_view(app, r, &cfg, &certs))
            .collect(),
    )
}

fn status_view(app: &App) -> Value {
    let rt = app.runtime();
    let m = app.metrics.lock().unwrap().clone();
    json!({
        "version": VERSION, "commit": option_env!("EDGE_GIT_COMMIT").unwrap_or("dev"),
        "pid": std::process::id(), "started_at": app.started_at, "now": util::unix_now(),
        "config": app.store.path.display().to_string(), "generation": rt.generation, "loaded_at": rt.loaded_at,
        "routes": rt.routes.len(), "listen_http": app.listen.0.to_string(), "listen_https": app.listen.1.to_string(),
        "listen_ui": app.ui_addr.map(|a| a.to_string()).unwrap_or_default(),
        "requests": app.requests.load(Ordering::Relaxed), "connections": app.connections.load(Ordering::Relaxed),
        "max_connections": rt.config.server.max_connections,
        "last_reload_ok": app.last_reload.lock().unwrap().0,
        "last_reload_error": app.last_reload.lock().unwrap().1.as_ref().map(|(t, e)| json!({"at": t, "error": e})),
        "cpu_percent": m.cpu_percent, "rss_bytes": m.rss_bytes, "threads": m.threads, "open_fds": m.open_fds,
    })
}

fn overview_view(app: &App) -> Value {
    let routes = routes_view(app);
    let routes = routes.as_array().cloned().unwrap_or_default();
    let count = |k: &str, v: &str| routes.iter().filter(|r| r[k] == v).count();
    let ups: Vec<&Value> = routes
        .iter()
        .filter(|r| r["enabled"] == true)
        .flat_map(|r| r["upstreams"].as_array().into_iter().flatten())
        .collect();
    let certs = certs_view(app);
    let certs = certs.as_array().cloned().unwrap_or_default();
    let cert_count = |s: &str| certs.iter().filter(|c| c["state"] == s).count();
    let errors = RING.query(&Filter {
        min_level: Some(Level::Warn),
        limit: 10,
        ..Default::default()
    });
    let events = RING.query(&Filter {
        limit: 200,
        ..Default::default()
    });
    let events: Vec<_> = events
        .into_iter()
        .filter(|e| e.category != "access")
        .rev()
        .take(10)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let health = if routes
        .iter()
        .any(|r| r["health"] == "down" && r["enabled"] == true)
        || cert_count("failed") + cert_count("expired") > 0
    {
        "attention"
    } else if routes.iter().any(|r| r["health"] == "degraded") || cert_count("renewal-failing") > 0
    {
        "degraded"
    } else {
        "ok"
    };
    json!({
        "status": status_view(app), "health": health,
        "routes": {"total": routes.len(), "enabled": count("enabled", "true").max(routes.iter().filter(|r| r["enabled"] == true).count()),
                   "healthy": count("health", "healthy"), "degraded": count("health", "degraded"), "down": count("health", "down"), "disabled": count("health", "disabled")},
        "upstreams": {"total": ups.len(), "healthy": ups.iter().filter(|u| u["healthy"] == true).count()},
        "certs": {"total": certs.len(), "valid": cert_count("valid"), "pending": cert_count("pending"),
                  "failing": cert_count("failed") + cert_count("renewal-failing") + cert_count("expired"),
                  "next_expiry": certs.iter().filter_map(|c| c["not_after"].as_u64()).filter(|n| *n > 0).min().unwrap_or(0)},
        "recent_errors": errors, "recent_events": events,
    })
}

fn settings_view(cfg: &Config) -> Value {
    let s = &cfg.server;
    json!({
        "http_port": s.http_port, "https_port": s.https_port, "bind": s.bind, "state_dir": s.state_dir,
        "acme_email": s.acme_email, "acme_directory": s.acme_directory, "renew_before_days": s.renew_before_days,
        "access_log": s.access_log, "log_level": s.log_level,
        "connect_timeout_secs": s.connect_timeout_secs, "upstream_timeout_secs": s.upstream_timeout_secs,
        "health_interval_secs": s.health_interval_secs, "max_connections": s.max_connections,
        "ui_listen": s.ui_listen, "ui_domain": s.ui_domain,
        "ui_password_set": crate::ui::password_path(&cfg.state_dir()).exists(),
    })
}

async fn test_route(app: &Arc<App>, name: &str) -> Result<Value, ApiError> {
    let cfg = app.store.load()?;
    let r = cfg
        .route(name)
        .cloned()
        .ok_or_else(|| ApiError::not_found(name))?;
    if !r.redirect.is_empty() || r.respond != 0 {
        return ok_v(json!({"route": name, "results": [{
            "target": r.target_display(), "ok": true,
            "detail": "answered by edge itself; there is no backend to test",
        }]}));
    }
    if r.is_static() {
        let root = PathBuf::from(&r.root);
        let index = root.join("index.html");
        let ok = std::fs::read_dir(&root).is_ok();
        return ok_v(json!({"route": name, "results": [{
            "target": r.root, "ok": ok,
            "detail": if !ok { "directory is missing or not readable by the edge service user".to_string() }
                      else if index.is_file() { "directory readable; index.html present".to_string() }
                      else { "directory readable; no index.html at the root".to_string() },
        }]}));
    }
    let mut results = Vec::new();
    for u in &r.upstreams {
        let Ok(up) = Upstream::parse(u) else { continue };
        let t0 = std::time::Instant::now();
        let tcp = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::TcpStream::connect(up.authority()),
        )
        .await;
        let connect_ms = t0.elapsed().as_millis() as u64;
        let (ok, detail) = match tcp {
            Err(_) => (
                false,
                format!("TCP connect to {} timed out after 5s", up.authority()),
            ),
            Ok(Err(e)) => (
                false,
                format!(
                    "TCP connect to {} failed: {e}. Is the application running and listening on that address?",
                    up.authority()
                ),
            ),
            Ok(Ok(_)) => {
                let path = if r.health_path.is_empty() {
                    "/"
                } else {
                    r.health_path.as_str()
                };
                let uri = format!("{}{}", up.url(), path);
                let req = Request::get(&uri)
                    .header(
                        header::HOST,
                        r.domains.first().cloned().unwrap_or_else(|| up.authority()),
                    )
                    .header(header::USER_AGENT, "edge-route-test")
                    .body(crate::http_util::empty())
                    .expect("valid request");
                let t1 = std::time::Instant::now();
                match tokio::time::timeout(Duration::from_secs(10), app.client.request(req)).await {
                    Ok(Ok(resp)) => {
                        let st = resp.status().as_u16();
                        (
                            st < 500,
                            format!(
                                "TCP connect {connect_ms} ms; GET {path} returned {st} in {} ms",
                                t1.elapsed().as_millis()
                            ),
                        )
                    }
                    Ok(Err(e)) => (false, format!("TCP connect ok; HTTP request failed: {e}")),
                    Err(_) => (
                        false,
                        format!("TCP connect ok; GET {path} timed out after 10s"),
                    ),
                }
            }
        };
        crate::ev!(
            Info,
            "health",
            Some(name),
            "connectivity test {} -> {}",
            up.url(),
            if ok { "ok" } else { "failed" }
        );
        results.push(json!({"target": up.url(), "ok": ok, "detail": detail}));
    }
    ok_v(json!({"route": name, "results": results}))
}

fn ok_v(v: Value) -> Result<Value, ApiError> {
    Ok(v)
}

fn system_view(app: &App) -> Value {
    let cfg = app.runtime().config.clone();
    let exe = std::env::current_exe().ok();
    let prev = exe.as_ref().map(|e| util::path_with_suffix(e, ".prev"));
    let result = std::fs::read(cfg.state_dir().join("upgrade-result.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    let pending = cfg.state_dir().join("upgrade-request.json").exists();
    json!({
        "version": VERSION, "commit": option_env!("EDGE_GIT_COMMIT").unwrap_or("dev"),
        "os": std::env::consts::OS, "arch": std::env::consts::ARCH, "asset": crate::ops::asset_name(),
        "exe": exe.map(|e| e.display().to_string()).unwrap_or_default(),
        "previous_binary": prev.as_ref().is_some_and(|p| p.is_file()),
        "upgrade_helper": crate::ops::upgrade_helper_installed(),
        "release_url": crate::ops::release_base(),
        "upgrade_pending": pending, "last_upgrade": result,
        "status": status_view(app),
    })
}

/// Route the request. `actor` identifies who is acting, for the audit trail.
/// Forward to the root helper (ADR-0004). Values pass through memory only.
async fn env_request(
    req: Request<Incoming>,
    segs: &[&str],
    actor: &str,
) -> Result<Value, ApiError> {
    // A password over the internet must not be enough to read every secret on the host.
    if actor.starts_with("ui-remote:") {
        return Err(ApiError::new(
            403,
            "environment files are not available to remote sessions",
            "Open the UI through an SSH tunnel (ssh -L 9180:127.0.0.1:9180).",
        ));
    }
    let plain = |s: &&str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if !segs.iter().all(plain) {
        return Err(ApiError::not_found("environment file"));
    }
    let method = req.method().clone();
    let mut body = if method == Method::GET {
        json!({})
    } else {
        body_json::<Value>(req).await?
    };
    if !body.is_object() {
        body = json!({});
    }
    body["actor"] = json!(actor);
    let path = format!("/{}", segs.join("/"));
    let socket = crate::envagent::socket_path();
    match crate::admin::call(&socket, method, &path, Some(&body)).await {
        Ok((status, v)) if status.is_success() => Ok(v),
        Ok((status, v)) => Err(ApiError::new(
            status.as_u16(),
            v["error"].as_str().unwrap_or("request failed").to_string(),
            "",
        )),
        Err(_) => Err(ApiError::new(
            503,
            "the environment helper is not running",
            "On the server run: sudo edge env install",
        )),
    }
}

pub async fn handle(
    app: &Arc<App>,
    req: Request<Incoming>,
    actor: &str,
    is_cli: bool,
) -> Response<Body> {
    let method = req.method().clone();
    let path = req.uri().path().trim_end_matches('/').to_string();
    let segs: Vec<String> = path
        .trim_start_matches('/')
        .split('/')
        .map(percent_decode)
        .collect();
    let segs: Vec<&str> = segs.iter().map(|s| s.as_str()).collect();
    let qs = query(&req);
    let actor = actor.to_string();
    let result: Result<Value, ApiError> = match (&method, segs.as_slice()) {
        (_, ["api", "env", ..]) => env_request(req, &segs[1..], &actor).await,
        (&Method::GET, ["api", "status"]) => ok(status_view(app)),
        (&Method::GET, ["api", "overview"]) => ok(overview_view(app)),
        (&Method::GET, ["api", "routes"]) => ok(routes_view(app)),
        (&Method::GET, ["api", "routes", name]) => {
            let v = routes_view(app);
            v.as_array()
                .and_then(|a| a.iter().find(|r| r["name"] == *name).cloned())
                .ok_or_else(|| ApiError::not_found(name))
        }
        (&Method::POST, ["api", "routes"]) => match body_json::<RouteSpec>(req).await {
            Ok(spec) => mutate(app, move |s| manage::create_route(s, &spec, &actor))
                .await
                .map(|(r, applied)| json!({"route": r.name, "applied": applied})),
            Err(e) => Err(e),
        },
        (&Method::PUT, ["api", "routes", name]) => {
            let name = name.to_string();
            match body_json::<RouteSpec>(req).await {
                Ok(spec) => mutate(app, move |s| manage::update_route(s, &name, &spec, &actor))
                    .await
                    .map(|(r, applied)| json!({"route": r.name, "applied": applied})),
                Err(e) => Err(e),
            }
        }
        (&Method::DELETE, ["api", "routes", name]) => {
            let name = name.to_string();
            mutate(app, move |s| manage::remove_route(s, &name, &actor))
                .await
                .map(|(_, applied)| json!({"applied": applied}))
        }
        (&Method::POST, ["api", "routes", name, action @ ("enable" | "disable")]) => {
            let (name, on) = (name.to_string(), *action == "enable");
            mutate(app, move |s| manage::set_enabled(s, &name, on, &actor)).await.map(|(r, applied)| json!({"route": r.name, "enabled": !r.disabled, "applied": applied}))
        }
        (&Method::POST, ["api", "routes", name, "test"]) => test_route(app, name).await,
        (&Method::GET, ["api", "certs"]) => ok(certs_view(app)),
        (&Method::POST, ["api", "certs", domain, "retry"]) => {
            let cfg = app.runtime().config.clone();
            if !cfg.acme_domains().iter().any(|d| d == domain) {
                Err(ApiError::new(
                    404,
                    format!("{domain} has no automatic certificate"),
                    "Only domains of tls = \"auto\" routes are managed by ACME.",
                ))
            } else {
                let mut st = crate::acme::load_status(&cfg.state_dir(), domain);
                st.next_attempt = 0;
                crate::acme::save_status_pub(&cfg.state_dir(), domain, &st);
                app.cert_status
                    .lock()
                    .unwrap()
                    .insert(domain.to_string(), st);
                app.cert_wake.notify_one();
                manage::audit(&app.store, &actor, "retry certificate", domain, &Ok(()));
                ok(json!({"domain": domain, "message": "certificate attempt scheduled now"}))
            }
        }
        (&Method::GET, ["api", "logs"]) => {
            let cfg = app.runtime().config.clone();
            let route = q(&qs, "route").map(str::to_string);
            let route_terms = route
                .as_ref()
                .and_then(|n| cfg.route(n))
                .map(|r| {
                    r.upstreams
                        .iter()
                        .cloned()
                        .chain(r.domains.iter().cloned())
                        .chain(std::iter::once(r.root.clone()).filter(|x| !x.is_empty()))
                        .collect()
                })
                .unwrap_or_default();
            let f = Filter {
                after: q(&qs, "after").and_then(|v| v.parse().ok()).unwrap_or(0),
                limit: q(&qs, "limit")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(200)
                    .min(2000),
                min_level: q(&qs, "level").and_then(Level::parse),
                category: q(&qs, "category").map(str::to_string),
                route,
                route_terms,
                text: q(&qs, "q").map(str::to_string),
            };
            if let Some(c) = &f.category
                && !crate::log::CATEGORIES.contains(&c.as_str())
            {
                return error_response(&ApiError::bad(
                    format!("unknown log category {c:?}"),
                    format!("Use one of: {}.", crate::log::CATEGORIES.join(", ")),
                ));
            }
            let wait = q(&qs, "wait")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
                .min(30);
            let entries = if wait > 0 {
                RING.wait_query(&f, Duration::from_secs(wait)).await
            } else {
                RING.query(&f)
            };
            let lines: Vec<String> = entries.iter().map(|e| e.line()).collect();
            ok(
                json!({"entries": entries, "lines": lines, "last_seq": RING.last_seq(), "access_log": cfg.server.access_log}),
            )
        }
        (&Method::GET, ["api", "audit"]) => {
            let limit = q(&qs, "limit").and_then(|v| v.parse().ok()).unwrap_or(100);
            ok(Value::Array(manage::read_audit(
                &app.runtime().config.state_dir(),
                limit,
            )))
        }
        (&Method::GET, ["api", "settings"]) => ok(settings_view(
            &app.store
                .load()
                .unwrap_or_else(|_| app.runtime().config.clone()),
        )),
        (&Method::PUT, ["api", "settings"]) => match body_json::<SettingsPatch>(req).await {
            Ok(p) => mutate(app, move |s| manage::update_settings(s, &p, &actor))
                .await
                .map(|(restart, applied)| json!({"restart_required": restart, "applied": applied})),
            Err(e) => Err(e),
        },
        (&Method::GET, ["api", "config"]) => {
            let text = std::fs::read_to_string(&app.store.path).unwrap_or_default();
            let history: Vec<Value> = app
                .store
                .history()
                .into_iter()
                .map(|h| json!({"id": h.id, "saved_at": h.saved_at}))
                .collect();
            ok(
                json!({"path": app.store.path.display().to_string(), "text": text, "history": history}),
            )
        }
        (&Method::PUT, ["api", "config"]) => match body_json::<Value>(req).await {
            Ok(v) => {
                let text = v["text"].as_str().unwrap_or("").to_string();
                mutate(app, move |s| manage::replace_config_text(s, &text, &actor))
                    .await
                    .map(|(_, applied)| json!({"applied": applied}))
            }
            Err(e) => Err(e),
        },
        (&Method::POST, ["api", "config", "rollback"]) => match body_json::<Value>(req).await {
            Ok(v) => {
                let id = v["id"].as_str().map(str::to_string);
                mutate(app, move |s| manage::rollback(s, id.as_deref(), &actor))
                    .await
                    .map(|(id, applied)| json!({"restored": id, "applied": applied}))
            }
            Err(e) => Err(e),
        },
        (&Method::POST, ["api", "reload"]) => match app.reload().await {
            Ok(m) => ok(json!({"applied": m})),
            Err(e) => Err(ApiError::bad(
                e,
                "The previous configuration is still running. Fix the file and reload again.",
            )),
        },
        (&Method::GET, ["api", "system"]) => ok(system_view(app)),
        (&Method::POST, ["api", "system", "check-update"]) => {
            let cfg = app.runtime().config.clone();
            crate::ops::check_latest(&cfg).await.map(|latest| {
                let newer = crate::ops::version_newer(&latest, VERSION);
                json!({"current": VERSION, "latest": latest, "update_available": newer})
            })
        }
        (&Method::POST, ["api", "system", action @ ("upgrade" | "rollback")]) => {
            let v = if *action == "upgrade" {
                body_json::<Value>(req).await.unwrap_or_default()
            } else {
                Value::Null
            };
            let cfg = app.runtime().config.clone();
            crate::ops::request_upgrade(&cfg, action, v["version"].as_str(), &actor).map(|msg| {
                manage::audit(
                    &app.store,
                    &actor,
                    &format!("request {action}"),
                    v["version"].as_str().unwrap_or("latest"),
                    &Ok(()),
                );
                json!({"message": msg})
            })
        }
        (&Method::POST, ["api", "ui", "login-link"]) if is_cli => crate::ui::mint_login_link(app),
        (&Method::POST, ["api", "vars", "connect"]) => connect_resolver(app, req, &actor).await,
        (_, ["api", "vars", rest @ ..]) => {
            let rest: Vec<String> = rest.iter().map(|s| s.to_string()).collect();
            vars_api(app, req, &rest, &qs, &actor).await
        }
        _ => Err(ApiError::new(
            404,
            format!("no API endpoint {method} {path}"),
            "",
        )),
    };
    match result {
        Ok(v) => json_response(StatusCode::OK, &v),
        Err(e) => error_response(&e),
    }
}

// ---------- Variables (Resolver integration, ADR-0003) ----------

impl From<crate::vars::VarsError> for ApiError {
    fn from(e: crate::vars::VarsError) -> ApiError {
        ApiError::new(e.status, e.error, e.hint)
    }
}

fn not_configured() -> ApiError {
    ApiError::new(
        409,
        "Resolver integration is not configured",
        "Edge works fully without it. To manage variables centrally, run `edge vars connect`; see docs/variables.md.",
    )
}

/// Records a Variables mutation: (action, target, outcome). Never given values.
pub type VarsAudit<'a> = dyn Fn(&str, &str, &Result<(), &ApiError>) + Sync + 'a;

/// Route one Variables operation. Shared by the management API (daemon) and the CLI when the
/// daemon is not running, so both run exactly the same operations. `audit` is called for every
/// mutation with the action and target (never values).
pub async fn vars_dispatch(
    c: Option<&crate::resolver::ResolverClient>,
    method: &Method,
    rest: &[&str],
    qs: &[(String, String)],
    body: Value,
    actor: &str,
    audit: &VarsAudit<'_>,
) -> Result<Value, ApiError> {
    use crate::vars;
    if (method, rest) == (&Method::GET, ["status"].as_slice()) {
        return Ok(vars::status(c).await);
    }
    let Some(c) = c else {
        return Err(not_configured());
    };
    let audited = |action: &str, target: &str, r: Result<Value, ApiError>| {
        audit(action, target, &r.as_ref().map(|_| ()));
        r
    };
    match (method, rest) {
        (&Method::GET, []) => Ok(vars::overview(c).await?),
        (&Method::GET, ["apps", app_name, name]) => Ok(vars::inspect(c, app_name, name).await?),
        (&Method::PUT, ["apps", app_name, env, name]) => {
            let target = body["ref"].as_str().unwrap_or("").to_string();
            let r = vars::set_var(c, env, app_name, name, Some(&target), actor)
                .await
                .map_err(ApiError::from);
            // Input that is not a reference may be a value pasted by mistake: never echo it.
            let shown = if crate::config::valid_ref(&target) {
                target.as_str()
            } else {
                "(rejected input: not a reference)"
            };
            audited(
                "set variable",
                &format!("{app_name}/{env}/{name} -> {shown}"),
                r,
            )
        }
        (&Method::DELETE, ["apps", app_name, env, name]) => {
            let r = vars::set_var(c, env, app_name, name, None, actor)
                .await
                .map_err(ApiError::from);
            audited("unset variable", &format!("{app_name}/{env}/{name}"), r)
        }
        (&Method::GET, ["apps", app_name, env, "history"]) => {
            Ok(vars::mapping_history(c, env, app_name).await?)
        }
        (&Method::GET, ["apps", app_name, env, "export"]) => {
            let m = vars::export(c, env, app_name).await?;
            Ok(json!({"application": app_name, "environment": env, "variables": m}))
        }
        (&Method::POST, ["apps", app_name, env, "test"]) => {
            // The key is used for this one check and dropped: never stored, logged or audited.
            let key = body["api_key"].as_str().unwrap_or("").trim().to_string();
            if key.is_empty() {
                return Err(ApiError::bad(
                    "api_key is required",
                    "Give the application's Resolver API key; it is used once and not kept.",
                ));
            }
            Ok(vars::test_access(c, env, app_name, &key).await?)
        }
        (&Method::GET, ["refs"]) => Ok(vars::list_refs(c, q(qs, "prefix")).await?),
        (&Method::GET, ["ref"]) => Ok(vars::ref_meta(c, q(qs, "ref").unwrap_or("")).await?),
        (&Method::GET, ["ref", "history"]) => {
            Ok(vars::ref_history(c, q(qs, "ref").unwrap_or("")).await?)
        }
        (&Method::POST, ["ref", "rollback"]) => {
            let (r, to) = (
                body["ref"].as_str().unwrap_or("").to_string(),
                body["revision"].as_u64().unwrap_or(0),
            );
            let res = vars::rollback(c, &r, to, actor)
                .await
                .map_err(ApiError::from);
            let shown = if crate::config::valid_ref(&r) {
                r.as_str()
            } else {
                "(rejected input)"
            };
            audited(
                "rollback reference",
                &format!("{shown} to revision {to}"),
                res,
            )
        }
        (&Method::POST, ["ref", "target"]) => {
            let r = body["ref"].as_str().unwrap_or("").to_string();
            let kind = body["kind"].as_str().unwrap_or("value").to_string();
            let res = vars::set_target(c, &r, &kind, body["value"].clone(), actor)
                .await
                .map_err(ApiError::from);
            let shown = if crate::config::valid_ref(&r) {
                r.as_str()
            } else {
                "(rejected input: not a reference)"
            };
            audited("set reference target", shown, res)
        }
        (&Method::POST, ["ref", "secret"]) => {
            let r = body["ref"].as_str().unwrap_or("").to_string();
            let res = vars::rotate_secret(c, &r, body["secret"].as_str().unwrap_or(""), actor)
                .await
                .map_err(ApiError::from);
            let shown = if crate::config::valid_ref(&r) {
                r.as_str()
            } else {
                "(rejected input: not a reference)"
            };
            audited("rotate secret", shown, res)
        }
        (&Method::GET, ["grants"]) => Ok(vars::grants(c).await?),
        _ => Err(ApiError::new(404, "no such Variables endpoint", "")),
    }
}

/// Connect to Resolver. Only for someone on the host (CLI, or the UI over loopback).
async fn connect_resolver(
    app: &Arc<App>,
    req: Request<Incoming>,
    actor: &str,
) -> Result<Value, ApiError> {
    if actor.starts_with("ui-remote:") {
        return Err(ApiError::new(
            403,
            "Resolver can only be connected from the host",
            "Use `edge ui` over SSH, or `edge vars connect` on the server.",
        ));
    }
    let body: Value = body_json(req).await?;
    let text = |k: &str| body[k].as_str().unwrap_or("").to_string();
    let input = crate::vars_connect::Request {
        url: text("url"),
        admin_key: text("admin_key"),
        environments: body["environments"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
    };
    let r = crate::vars_connect::connect(&app.store, input).await;
    manage::audit(
        &app.store,
        actor,
        "connect resolver",
        "resolver",
        &r.as_ref().map(|_| ()),
    );
    let mut out = r?;
    out["applied"] = json!(app.reload().await.map_err(|e| {
        ApiError::new(
            500,
            format!("saved, but the running server could not apply it: {e}"),
            "Run `edge validate` and check `edge logs`.",
        )
    })?);
    Ok(out)
}

async fn vars_api(
    app: &Arc<App>,
    req: Request<Incoming>,
    rest: &[String],
    qs: &[(String, String)],
    actor: &str,
) -> Result<Value, ApiError> {
    let method = req.method().clone();
    let rest: Vec<&str> = rest.iter().map(|s| s.as_str()).collect();
    let body: Value = if method == Method::GET || method == Method::DELETE {
        Value::Null
    } else {
        body_json(req).await?
    };
    let rt = app.runtime.load_full();
    let store = &app.store;
    let audit = |action: &str, target: &str, r: &Result<(), &ApiError>| {
        manage::audit(store, actor, action, target, r)
    };
    vars_dispatch(
        rt.resolver.as_deref(),
        &method,
        &rest,
        qs,
        body,
        actor,
        &audit,
    )
    .await
}
