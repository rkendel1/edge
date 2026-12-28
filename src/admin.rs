//! Local administration over a Unix domain socket (`<state_dir>/admin.sock`, mode 0600).
//! It is never bound to a TCP port, so it cannot be reached from the network.

use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use tokio::net::{UnixListener, UnixStream};

use crate::server::App;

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
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            crate::api::handle(&app, req, "cli", true).await,
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok(AdminGuard(handle))
}

// ---- client side (used by the CLI) ----

pub enum AdminError {
    /// The daemon is not running (no socket / connection refused).
    NotRunning,
    Other(String),
}

pub async fn call(
    socket: &Path,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Result<(StatusCode, Value), AdminError> {
    let stream = UnixStream::connect(socket)
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
                AdminError::NotRunning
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
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(bytes::Bytes::from(
            body.map(|b| b.to_string()).unwrap_or_default(),
        )))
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
