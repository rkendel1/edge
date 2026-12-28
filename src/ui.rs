//! Embedded management UI: assets, authentication, sessions, CSRF protection.
//! See docs/adr/0002-management-api-and-ui.md for the security model.

use aws_lc_rs::{pbkdf2, rand::SecureRandom};
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::api::{error_response, json_response};
use crate::http_util::{Body, empty, full};
use crate::manage::ApiError;
use crate::server::App;
use crate::util;

const INDEX_HTML: &str = include_str!("../ui/index.html");
const APP_JS: &str = include_str!("../ui/app.js");
const APP_CSS: &str = include_str!("../ui/app.css");
const FAVICON: &str = include_str!("../ui/favicon.svg");

const COOKIE: &str = "edge_session";
const SESSION_IDLE: u64 = 8 * 3600;
const SESSION_MAX: u64 = 24 * 3600;
const TOKEN_TTL: u64 = 600;
const PBKDF2_ITERATIONS: u32 = 600_000;
const MAX_FAILURES: u32 = 5;
const LOCKOUT_SECS: u64 = 60;

struct Session {
    csrf: String,
    created: u64,
    last_seen: u64,
    label: String,
    remote: bool,
}

#[derive(Default)]
pub struct UiState {
    sessions: Mutex<HashMap<String, Session>>,
    tokens: Mutex<HashMap<String, u64>>,
    failures: Mutex<HashMap<IpAddr, (u32, u64)>>,
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut b)
        .expect("system randomness");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
        .collect()
}

// ---------- password ----------

pub fn password_path(state_dir: &Path) -> PathBuf {
    state_dir.join("ui-password.json")
}

pub fn set_password(state_dir: &Path, password: &str) -> Result<(), String> {
    if password.chars().count() < 12 {
        return Err("password must be at least 12 characters".into());
    }
    let salt = random_hex(16);
    let mut out = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PBKDF2_ITERATIONS).unwrap(),
        &hex_decode(&salt).unwrap(),
        password.as_bytes(),
        &mut out,
    );
    let rec = json!({"alg": "pbkdf2-hmac-sha256", "iterations": PBKDF2_ITERATIONS, "salt": salt, "hash": out.iter().map(|x| format!("{x:02x}")).collect::<String>()});
    util::ensure_dir(state_dir, 0o700).map_err(|e| e.to_string())?;
    util::atomic_write(&password_path(state_dir), rec.to_string().as_bytes(), 0o600)
        .map_err(|e| e.to_string())
}

fn verify_password(state_dir: &Path, password: &str) -> bool {
    let Ok(b) = std::fs::read(password_path(state_dir)) else {
        return false;
    };
    let Ok(v) = serde_json::from_slice::<Value>(&b) else {
        return false;
    };
    let (Some(salt), Some(hash), Some(iter)) = (
        v["salt"].as_str().and_then(hex_decode),
        v["hash"].as_str().and_then(hex_decode),
        v["iterations"].as_u64(),
    ) else {
        return false;
    };
    let Some(iter) = NonZeroU32::new(iter as u32) else {
        return false;
    };
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iter,
        &salt,
        password.as_bytes(),
        &hash,
    )
    .is_ok()
}

// ---------- sessions and login links ----------

impl UiState {
    fn create_session(&self, remote: bool) -> (String, String) {
        let sid = random_hex(32);
        let csrf = random_hex(32);
        let now = util::unix_now();
        let label = sid[..8].to_string();
        let mut m = self.sessions.lock().unwrap();
        m.retain(|_, s| now - s.last_seen < SESSION_IDLE && now - s.created < SESSION_MAX);
        m.insert(
            sid.clone(),
            Session {
                csrf: csrf.clone(),
                created: now,
                last_seen: now,
                label,
                remote,
            },
        );
        (sid, csrf)
    }

    /// Returns (csrf, label) for a valid session.
    fn check_session(&self, sid: &str, remote: bool) -> Option<(String, String)> {
        let now = util::unix_now();
        let mut m = self.sessions.lock().unwrap();
        let s = m.get_mut(sid)?;
        if now - s.last_seen >= SESSION_IDLE || now - s.created >= SESSION_MAX || s.remote != remote
        {
            m.remove(sid);
            return None;
        }
        s.last_seen = now;
        Some((s.csrf.clone(), s.label.clone()))
    }

    fn consume_token(&self, token: &str) -> bool {
        let now = util::unix_now();
        let mut t = self.tokens.lock().unwrap();
        t.retain(|_, exp| *exp > now);
        t.remove(token).is_some()
    }

    fn locked_out(&self, ip: IpAddr) -> bool {
        self.failures
            .lock()
            .unwrap()
            .get(&lockout_key(ip))
            .is_some_and(|(_, until)| *until > util::unix_now())
    }

    fn record_failure(&self, ip: IpAddr) {
        let mut f = self.failures.lock().unwrap();
        if f.len() > 10_000 {
            // Bounded memory under a distributed attack: keep only active lockouts.
            let now = util::unix_now();
            f.retain(|_, (_, until)| *until > now);
        }
        let e = f.entry(lockout_key(ip)).or_insert((0, 0));
        e.0 += 1;
        if e.0 >= MAX_FAILURES {
            *e = (0, util::unix_now() + LOCKOUT_SECS);
        }
    }
}

pub fn mint_login_link(app: &App) -> Result<Value, ApiError> {
    let cfg = app.runtime().config.clone();
    let Some(addr) = app.ui_addr else {
        return Err(ApiError::new(
            409,
            "the management UI is disabled",
            "Set ui_listen (e.g. 127.0.0.1:9180) with `edge` settings or in the config file, then restart.",
        ));
    };
    let token = random_hex(32);
    app.ui
        .tokens
        .lock()
        .unwrap()
        .insert(token.clone(), util::unix_now() + TOKEN_TTL);
    crate::ev!(
        Info,
        "config",
        None,
        "management UI login link created (valid {TOKEN_TTL}s, single use)"
    );
    let remote = (!cfg.server.ui_domain.is_empty() && password_path(&cfg.state_dir()).exists())
        .then(|| {
            let port = if cfg.server.https_port == 443 {
                String::new()
            } else {
                format!(":{}", cfg.server.https_port)
            };
            format!("https://{}{port}/", cfg.server.ui_domain)
        });
    Ok(json!({
        "url": format!("http://{addr}/login?token={token}"),
        "expires_in": TOKEN_TTL,
        "port": addr.port(),
        "remote_url": remote,
        "password_set": password_path(&cfg.state_dir()).exists(),
    }))
}

// ---------- HTTP handling ----------

fn cookie_value(req: &Request<Incoming>, name: &str) -> Option<String> {
    req.headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| {
            let (k, v) = kv.trim().split_once('=')?;
            (k == name).then(|| v.to_string())
        })
}

fn secure_headers(mut r: Response<Body>) -> Response<Body> {
    let h = r.headers_mut();
    h.insert("content-security-policy", HeaderValue::from_static("default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    r
}

fn asset(ct: &'static str, body: &'static str) -> Response<Body> {
    Response::builder()
        .header(header::CONTENT_TYPE, ct)
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::ETAG, format!("\"{}\"", crate::server::VERSION))
        .body(full(Bytes::from_static(body.as_bytes())))
        .expect("valid response")
}

fn session_cookie(sid: &str, remote: bool) -> String {
    format!(
        "{COOKIE}={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_MAX}{}",
        if remote { "; Secure" } else { "" }
    )
}

fn host_allowed(app: &App, req: &Request<Incoming>, remote: bool) -> bool {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(|h| h.to_ascii_lowercase());
    let Some(host) = host else { return false };
    if remote {
        let cfg = app.runtime().config.clone();
        let bare = host
            .rsplit_once(':')
            .map(|(h, _)| h.to_string())
            .unwrap_or(host.clone());
        return !cfg.server.ui_domain.is_empty() && bare == cfg.server.ui_domain;
    }
    let Some(addr) = app.ui_addr else {
        return false;
    };
    let p = addr.port();
    [
        addr.to_string(),
        format!("localhost:{p}"),
        format!("127.0.0.1:{p}"),
        format!("[::1]:{p}"),
    ]
    .contains(&host)
}

/// Reject cross-origin writes: Origin (when sent) must be this same host.
fn origin_ok(req: &Request<Incoming>) -> bool {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    match req
        .headers()
        .get(header::ORIGIN)
        .and_then(|o| o.to_str().ok())
    {
        None => true,
        Some(o) => o.split_once("://").map(|(_, h)| h) == Some(host),
    }
}

pub async fn handle(
    app: Arc<App>,
    req: Request<Incoming>,
    peer: SocketAddr,
    remote: bool,
) -> Response<Body> {
    secure_headers(handle_inner(app, req, peer, remote).await)
}

async fn handle_inner(
    app: Arc<App>,
    req: Request<Incoming>,
    peer: SocketAddr,
    remote: bool,
) -> Response<Body> {
    if !host_allowed(&app, &req, remote) {
        return error_response(&ApiError::new(
            421,
            "this host name is not allowed for the management UI",
            "Open the UI at the address printed by `edge ui`.",
        ));
    }
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let state_dir = app.runtime().config.state_dir();
    let password_set = password_path(&state_dir).exists();
    match (&method, path.as_str()) {
        (&Method::GET, "/") | (&Method::GET, "/index.html") => {
            return asset("text/html; charset=utf-8", INDEX_HTML);
        }
        (&Method::GET, "/app.js") => return asset("text/javascript; charset=utf-8", APP_JS),
        (&Method::GET, "/app.css") => return asset("text/css; charset=utf-8", APP_CSS),
        (&Method::GET, "/favicon.svg") => return asset("image/svg+xml", FAVICON),
        (&Method::GET, "/login") => {
            let token = req
                .uri()
                .query()
                .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("token=")))
                .unwrap_or("");
            if remote && !password_set {
                return redirect("/#/login?error=remote-needs-password");
            }
            if !token.is_empty() && app.ui.consume_token(token) {
                let (sid, _) = app.ui.create_session(remote);
                crate::ev!(
                    Info,
                    "config",
                    None,
                    "management UI login via one-time link from {}",
                    peer.ip()
                );
                let mut r = redirect("/#/overview");
                r.headers_mut().insert(
                    header::SET_COOKIE,
                    HeaderValue::from_str(&session_cookie(&sid, remote)).unwrap(),
                );
                return r;
            }
            return redirect("/#/login?error=link-invalid");
        }
        (&Method::POST, "/api/login") => {
            if !origin_ok(&req) {
                return error_response(&ApiError::new(403, "cross-origin request refused", ""));
            }
            if remote && !password_set {
                return error_response(&ApiError::new(
                    403,
                    "remote access needs a UI password",
                    "On the server run: sudo edge ui password",
                ));
            }
            if !password_set {
                return error_response(&ApiError::new(
                    400,
                    "no UI password is set",
                    "Run `edge ui` on the server for a one-time login link, or set a password with `sudo edge ui password`.",
                ));
            }
            if app.ui.locked_out(peer.ip()) {
                return error_response(&ApiError::new(
                    429,
                    "too many failed logins",
                    format!("Wait {LOCKOUT_SECS} seconds and try again."),
                ));
            }
            let body = http_body_util::Limited::new(req.into_body(), 4096)
                .collect()
                .await
                .map(|b| b.to_bytes())
                .unwrap_or_default();
            let pw = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| v["password"].as_str().map(str::to_string))
                .unwrap_or_default();
            // At most two password verifications at a time, host-wide (each is a 600k-iteration
            // PBKDF2): concurrent guesses queue instead of starving the proxy of CPU, and the
            // per-address lockout can't be raced by sending many attempts at once.
            static VERIFY: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
            let Ok(_permit) = tokio::time::timeout(Duration::from_secs(10), VERIFY.acquire()).await
            else {
                return error_response(&ApiError::new(
                    429,
                    "too many login attempts in progress",
                    "Try again in a few seconds.",
                ));
            };
            if app.ui.locked_out(peer.ip()) {
                return error_response(&ApiError::new(
                    429,
                    "too many failed logins",
                    format!("Wait {LOCKOUT_SECS} seconds and try again."),
                ));
            }
            let sd = state_dir.clone();
            let ok = tokio::task::spawn_blocking(move || verify_password(&sd, &pw))
                .await
                .unwrap_or(false);
            if !ok {
                app.ui.record_failure(peer.ip());
                crate::ev!(
                    Warn,
                    "config",
                    None,
                    "management UI: failed password login from {}",
                    peer.ip()
                );
                drop(_permit); // don't hold a verification slot during the delay
                tokio::time::sleep(Duration::from_millis(300)).await;
                return error_response(&ApiError::new(401, "wrong password", ""));
            }
            let (sid, csrf) = app.ui.create_session(remote);
            crate::ev!(
                Info,
                "config",
                None,
                "management UI login (password) from {}",
                peer.ip()
            );
            let mut r = json_response(StatusCode::OK, &json!({"ok": true, "csrf": csrf}));
            r.headers_mut().insert(
                header::SET_COOKIE,
                HeaderValue::from_str(&session_cookie(&sid, remote)).unwrap(),
            );
            return r;
        }
        _ => {}
    }
    if !path.starts_with("/api/") {
        return error_response(&ApiError::new(404, "not found", ""));
    }
    let sid = cookie_value(&req, COOKIE).unwrap_or_default();
    let session = if sid.is_empty() {
        None
    } else {
        app.ui.check_session(&sid, remote)
    };
    if path == "/api/session" {
        return json_response(
            StatusCode::OK,
            &json!({
                "authenticated": session.is_some(), "csrf": session.as_ref().map(|s| s.0.clone()),
                "password_set": password_set, "remote": remote, "version": crate::server::VERSION,
            }),
        );
    }
    let Some((csrf, label)) = session else {
        return error_response(&ApiError::new(
            401,
            "not logged in",
            "Run `edge ui` on the server for a login link, or log in with the UI password.",
        ));
    };
    if method != Method::GET && method != Method::HEAD {
        let sent = req
            .headers()
            .get("x-edge-csrf")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !ct_eq(sent.as_bytes(), csrf.as_bytes()) || !origin_ok(&req) {
            return error_response(&ApiError::new(
                403,
                "missing or invalid CSRF token",
                "Reload the page and try again.",
            ));
        }
    }
    if path == "/api/logout" && method == Method::POST {
        app.ui.sessions.lock().unwrap().remove(&sid);
        let mut r = json_response(StatusCode::OK, &json!({"ok": true}));
        r.headers_mut().insert(
            header::SET_COOKIE,
            HeaderValue::from_str(&format!(
                "{COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            ))
            .unwrap(),
        );
        return r;
    }
    let origin = if remote { "ui-remote" } else { "ui" };
    crate::api::handle(&app, req, &format!("{origin}:{label}"), false).await
}

fn redirect(to: &str) -> Response<Body> {
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, to)
        .body(empty())
        .expect("valid response")
}

/// Accept loop for the loopback UI listener.
pub async fn serve(app: Arc<App>, listener: tokio::net::TcpListener) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            continue;
        };
        let app = app.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req| {
                let app = app.clone();
                async move { Ok::<_, std::convert::Infallible>(handle(app, req, peer, false).await) }
            });
            let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        });
    }
}

/// Failed logins are counted per IPv4 address and per IPv6 /64 (one host usually holds a
/// whole /64, so per-address counting would let it rotate addresses forever).
fn lockout_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
        v4 => v4,
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip_and_minimum_length() {
        let dir = std::env::temp_dir().join(format!(
            "edge-ui-{}-{}",
            std::process::id(),
            util::unix_now_millis()
        ));
        assert!(set_password(&dir, "short").is_err());
        set_password(&dir, "correct horse battery").unwrap();
        assert!(verify_password(&dir, "correct horse battery"));
        assert!(!verify_password(&dir, "correct horse battery!"));
        let text = std::fs::read_to_string(password_path(&dir)).unwrap();
        assert!(!text.contains("correct horse"), "only a hash is stored");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sessions_tokens_and_lockout() {
        let ui = UiState::default();
        let (sid, csrf) = ui.create_session(false);
        assert_eq!(ui.check_session(&sid, false).unwrap().0, csrf);
        assert!(
            ui.check_session(&sid, true).is_none(),
            "local session is not valid remotely"
        );
        assert!(ui.check_session("nope", false).is_none());
        ui.tokens
            .lock()
            .unwrap()
            .insert("t".into(), util::unix_now() + 60);
        assert!(ui.consume_token("t"));
        assert!(!ui.consume_token("t"), "tokens are single use");
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(!ui.locked_out(ip));
            ui.record_failure(ip);
        }
        assert!(ui.locked_out(ip));
    }
}
