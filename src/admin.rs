//! Local administration over a Unix domain socket (`<state_dir>/admin.sock`, mode 0600).
//! It is never bound to a TCP port, so it cannot be reached from the network.

use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::net::{UnixListener, UnixStream};

use crate::http_util::{Body, full};
use crate::server::{App, Handler, VERSION};
use crate::util;

/// Dropping this stops the admin listener task.
pub struct AdminGuard(tokio::task::JoinHandle<()>);
impl Drop for AdminGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub async fn start(app: Arc<App>) -> Result<AdminGuard, String> {
    let path = app.runtime().config.admin_socket();
    if path.exists() {
        if UnixStream::connect(&path).await.is_ok() {
            return Err(format!(
                "another edge instance is running (admin socket {} is live)",
                path.display()
            ));
        }
        let _ = std::fs::remove_file(&path);
    }
    let listener = UnixListener::bind(&path)
        .map_err(|e| format!("cannot bind admin socket {}: {e}", path.display()))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let app = app.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let app = app.clone();
                    async move { Ok::<_, std::convert::Infallible>(route(app, req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok(AdminGuard(handle))
}

fn json_response(status: StatusCode, v: Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(full(serde_json::to_vec(&v).unwrap_or_default()))
        .expect("valid response")
}

fn query_param(req: &Request<Incoming>, name: &str) -> Option<u64> {
    req.uri().query()?.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == name).then(|| v.parse().ok()).flatten()
    })
}

pub fn health_json(app: &App) -> Value {
    let rt = app.runtime();
    let routes: Vec<Value> = rt
        .routes
        .iter()
        .map(|r| {
            let ups: Vec<Value> = match &r.handler {
                Handler::Proxy(p) => p
                    .upstreams
                    .iter()
                    .map(|u| {
                        json!({
                            "url": u.upstream.url(),
                            "healthy": u.healthy.load(Ordering::Relaxed),
                            "consecutive_failures": u.consecutive_failures.load(Ordering::Relaxed),
                            "last_check": u.last_check.load(Ordering::Relaxed),
                            "last_error": u.last_error.lock().unwrap().clone(),
                            "in_flight": u.in_flight.load(Ordering::Relaxed),
                            "check": if u.health_path.is_empty() { "tcp".to_string() } else { format!("http {}", u.health_path) },
                        })
                    })
                    .collect(),
                Handler::Static(s) => vec![json!({"url": format!("files:{}", s.root.display()), "healthy": s.root.is_dir()})],
            };
            json!({"route": r.route.name, "upstreams": ups})
        })
        .collect();
    json!({ "routes": routes })
}

pub fn certs_json(app: &App) -> Value {
    let rt = app.runtime();
    let status = app.cert_status.lock().unwrap().clone();
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (domain, c) in app.certs.all() {
        seen.insert(domain.clone());
        let st = status.get(&domain).cloned().unwrap_or_default();
        out.push(json!({
            "domain": domain, "source": c.source.to_string(), "not_before": c.not_before, "not_after": c.not_after,
            "state": if c.not_after <= util::unix_now() { "expired".to_string() } else { "valid".to_string() },
            "last_error": st.last_error, "failures": st.failures, "next_attempt": st.next_attempt,
        }));
    }
    for d in rt.config.acme_domains() {
        if seen.contains(&d) {
            continue;
        }
        let st = status
            .get(&d)
            .cloned()
            .unwrap_or_else(|| crate::acme::load_status(&rt.config.state_dir(), &d));
        out.push(json!({
            "domain": d, "source": "acme", "not_before": 0, "not_after": 0,
            "state": if st.state.is_empty() { "pending".to_string() } else { st.state.clone() },
            "last_error": st.last_error, "failures": st.failures, "next_attempt": st.next_attempt,
        }));
    }
    Value::Array(out)
}

async fn route(app: Arc<App>, req: Request<Incoming>) -> Response<Body> {
    match (req.method().clone(), req.uri().path()) {
        (Method::GET, "/status") => {
            let rt = app.runtime();
            json_response(
                StatusCode::OK,
                json!({
                    "version": VERSION,
                    "pid": std::process::id(),
                    "started_at": app.started_at,
                    "config": app.store.path.display().to_string(),
                    "generation": rt.generation,
                    "loaded_at": rt.loaded_at,
                    "routes": rt.routes.len(),
                    "listen_http": app.listen.0.to_string(),
                    "listen_https": app.listen.1.to_string(),
                    "requests": app.requests.load(Ordering::Relaxed),
                }),
            )
        }
        (Method::GET, "/health") => json_response(StatusCode::OK, health_json(&app)),
        (Method::GET, "/certs") => json_response(StatusCode::OK, certs_json(&app)),
        (Method::GET, "/logs") => {
            let after = query_param(&req, "after").unwrap_or(0);
            let limit = query_param(&req, "limit").unwrap_or(200) as usize;
            let lines: Vec<Value> = crate::log::RING
                .since(after, limit)
                .into_iter()
                .map(|(s, l)| json!([s, l]))
                .collect();
            json_response(StatusCode::OK, json!({ "lines": lines }))
        }
        (Method::POST, "/reload") => match app.reload().await {
            Ok(msg) => json_response(StatusCode::OK, json!({"ok": true, "message": msg})),
            Err(e) => {
                crate::error!("reload rejected, keeping previous configuration: {e}");
                json_response(StatusCode::BAD_REQUEST, json!({"ok": false, "message": e}))
            }
        },
        _ => json_response(StatusCode::NOT_FOUND, json!({"error": "not found"})),
    }
}

// ---- client side (used by the CLI) ----

pub enum AdminError {
    /// The daemon is not running (no socket / connection refused).
    NotRunning(String),
    Other(String),
}

pub async fn call(
    socket: &Path,
    method: Method,
    path: &str,
) -> Result<(StatusCode, Value), AdminError> {
    let stream = UnixStream::connect(socket)
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
                AdminError::NotRunning(socket.display().to_string())
            }
            std::io::ErrorKind::PermissionDenied => AdminError::Other(format!(
                "permission denied on {} (run as root or the service user)",
                socket.display()
            )),
            _ => AdminError::Other(format!("{}: {e}", socket.display())),
        })?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| AdminError::Other(e.to_string()))?;
    tokio::spawn(conn);
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "edge-admin")
        .body(Full::new(bytes::Bytes::new()))
        .expect("valid request");
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| AdminError::Other(e.to_string()))?;
    let status = resp.status();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| AdminError::Other(e.to_string()))?
        .to_bytes();
    let v = serde_json::from_slice(&body)
        .map_err(|e| AdminError::Other(format!("bad admin response: {e}")))?;
    Ok((status, v))
}

#[allow(dead_code)]
pub fn socket_for(config_state_dir: &str) -> PathBuf {
    PathBuf::from(config_state_dir).join("admin.sock")
}
