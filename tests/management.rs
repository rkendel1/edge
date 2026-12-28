//! Management API + web UI: authentication, CSRF, host checks, CLI/UI parity,
//! persistence across restarts, audit trail, diagnostics.

mod common;
use common::*;

use bytes::Bytes;
use http::Request;
use http_body_util::Full;
use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Stdio};

struct Ui {
    port: u16,
    cookie: String,
    csrf: String,
}

async fn ui_req(
    port: u16,
    method: &str,
    path: &str,
    cookie: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Resp {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("host", format!("127.0.0.1:{port}"));
    if !cookie.is_empty() {
        b = b.header("cookie", cookie);
    }
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let body = body.map(|v| Bytes::from(v.to_string())).unwrap_or_default();
    if !body.is_empty() {
        b = b.header("content-type", "application/json");
    }
    request(port, b.body(Full::new(body)).unwrap()).await
}

fn json_of(r: &Resp) -> Value {
    serde_json::from_slice(&r.body).unwrap_or(Value::Null)
}

/// Log in through a one-time link printed by `edge ui` (the documented flow).
async fn login(edge: &Edge) -> Ui {
    let out = edge.cli_ok(&["ui"]);
    let url = out
        .split_whitespace()
        .find(|w| w.starts_with("http://"))
        .expect("login url")
        .to_string();
    let path = &url[url.find("/login").unwrap()..];
    let r = ui_req(edge.ui_port, "GET", path, "", &[], None).await;
    assert_eq!(r.status, 303, "{}", r.text());
    assert_eq!(r.header("location"), "/#/overview");
    let set = r.header("set-cookie");
    assert!(
        set.contains("HttpOnly") && set.contains("SameSite=Strict"),
        "{set}"
    );
    let cookie = set.split(';').next().unwrap().to_string();
    let s = json_of(&ui_req(edge.ui_port, "GET", "/api/session", &cookie, &[], None).await);
    assert_eq!(s["authenticated"], true);
    Ui {
        port: edge.ui_port,
        cookie,
        csrf: s["csrf"].as_str().unwrap().to_string(),
    }
}

impl Ui {
    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> Resp {
        ui_req(
            self.port,
            method,
            path,
            &self.cookie,
            &[("x-edge-csrf", &self.csrf)],
            body,
        )
        .await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ui_is_served_and_requires_authentication() {
    let edge = Edge::start("ui-auth", "", "");
    let r = ui_req(edge.ui_port, "GET", "/", "", &[], None).await;
    assert_eq!(r.status, 200);
    assert!(r.text().contains("<script src=\"/app.js\""));
    assert!(
        r.header("content-security-policy")
            .contains("default-src 'self'")
    );
    assert_eq!(r.header("x-frame-options"), "DENY");
    for asset in ["/app.js", "/app.css", "/favicon.svg"] {
        assert_eq!(
            ui_req(edge.ui_port, "GET", asset, "", &[], None)
                .await
                .status,
            200,
            "{asset}"
        );
    }
    // No session: data and actions are refused with an explanation.
    let r = ui_req(edge.ui_port, "GET", "/api/routes", "", &[], None).await;
    assert_eq!(r.status, 401);
    assert!(json_of(&r)["hint"].as_str().unwrap().contains("edge ui"));
    let r = ui_req(
        edge.ui_port,
        "POST",
        "/api/routes",
        "edge_session=forged",
        &[("x-edge-csrf", "x")],
        Some(json!({"name": "x", "targets": ["1"]})),
    )
    .await;
    assert_eq!(r.status, 401);
    // DNS-rebinding defence: foreign Host header refused even for static assets.
    let r = request(
        edge.ui_port,
        Request::get("/")
            .header("host", "attacker.example:80")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, 421);
    // Login links are single use.
    let out = edge.cli_ok(&["ui"]);
    let url = out
        .split_whitespace()
        .find(|w| w.starts_with("http://"))
        .unwrap();
    let path = &url[url.find("/login").unwrap()..];
    assert!(
        ui_req(edge.ui_port, "GET", path, "", &[], None)
            .await
            .header("set-cookie")
            .contains("edge_session=")
    );
    let again = ui_req(edge.ui_port, "GET", path, "", &[], None).await;
    assert_eq!(again.header("location"), "/#/login?error=link-invalid");
    assert!(again.header("set-cookie").is_empty());
    // The login-link endpoint is CLI-only, even for a logged-in UI session.
    let ui = login(&edge).await;
    assert_eq!(
        ui.call("POST", "/api/ui/login-link", None).await.status,
        404
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn csrf_and_origin_are_enforced() {
    let up = upstream("a").await;
    let edge = Edge::start("ui-csrf", "", "");
    let ui = login(&edge).await;
    let body = json!({"name": "app", "targets": [up.to_string()]});
    let r = ui_req(
        ui.port,
        "POST",
        "/api/routes",
        &ui.cookie,
        &[],
        Some(body.clone()),
    )
    .await;
    assert_eq!(r.status, 403, "missing CSRF token");
    let r = ui_req(
        ui.port,
        "POST",
        "/api/routes",
        &ui.cookie,
        &[("x-edge-csrf", "wrong")],
        Some(body.clone()),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = ui_req(
        ui.port,
        "POST",
        "/api/routes",
        &ui.cookie,
        &[
            ("x-edge-csrf", &ui.csrf),
            ("origin", "https://evil.example"),
        ],
        Some(body.clone()),
    )
    .await;
    assert_eq!(r.status, 403, "cross-origin write");
    assert!(edge.cli_ok(&["route", "list"]).contains("No routes"));
    let r = ui.call("POST", "/api/routes", Some(body)).await;
    assert_eq!(r.status, 200, "{}", r.text());
    // Logout invalidates the session.
    assert_eq!(ui.call("POST", "/api/logout", None).await.status, 200);
    assert_eq!(ui.call("GET", "/api/routes", None).await.status, 401);
}

/// Acceptance 2, 3, 6, 8, 9: add/modify routes in the UI, see them in the CLI and
/// vice versa, inspect health, survive a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ui_and_cli_share_state_and_changes_persist() {
    let a = upstream("a").await;
    let b = upstream("b").await;
    let mut edge = Edge::start("ui-parity", "access_log = true", "");
    let ui = login(&edge).await;

    // Add via UI -> visible in CLI and serving traffic.
    let r = ui.call("POST", "/api/routes", Some(json!({"name": "web", "targets": [a.to_string()], "domains": ["web.example.com"], "tls": "off"}))).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(
        json_of(&r)["applied"]
            .as_str()
            .unwrap()
            .contains("reloaded")
    );
    let list = edge.cli_ok(&["route", "list"]);
    assert!(
        list.contains("web")
            && list.contains("http://web.example.com")
            && list.contains(&format!("127.0.0.1:{a}")),
        "{list}"
    );
    assert_eq!(
        get(edge.http_port, "web.example.com", "/id").await.text(),
        "a"
    );

    // Modify via CLI -> visible in UI.
    edge.cli_ok(&["route", "update", "web", "--port", &b.to_string()]);
    let routes = json_of(&ui.call("GET", "/api/routes", None).await);
    assert_eq!(routes[0]["targets"][0], format!("http://127.0.0.1:{b}"));
    assert_eq!(
        get(edge.http_port, "web.example.com", "/id").await.text(),
        "b"
    );

    // Modify via UI (add a second upstream) -> CLI shows both, health reported.
    let r = ui
        .call(
            "PUT",
            "/api/routes/web",
            Some(json!({"targets": [a.to_string(), b.to_string()], "health_path": "/health"})),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(
        wait_until(std::time::Duration::from_secs(5), || edge
            .cli_ok(&["health"])
            .contains("healthy (2/2 up)")),
        "{}",
        edge.cli_ok(&["health"])
    );
    let v = json_of(&ui.call("GET", "/api/routes/web", None).await);
    assert_eq!(v["health"], "healthy");
    assert!(v["upstreams"][0]["last_check"].as_u64().unwrap() > 0);
    assert_eq!(v["https"], "off");

    // Disable / enable via UI.
    assert_eq!(
        ui.call("POST", "/api/routes/web/disable", None)
            .await
            .status,
        200
    );
    assert_eq!(
        get(edge.http_port, "web.example.com", "/id").await.status,
        404
    );
    assert!(edge.cli_ok(&["route", "list"]).contains("disabled"));
    edge.cli_ok(&["route", "enable", "web"]);
    assert_eq!(
        get(edge.http_port, "web.example.com", "/id").await.status,
        200
    );

    // Connectivity test and route-specific logs.
    let t = json_of(&ui.call("POST", "/api/routes/web/test", None).await);
    assert_eq!(t["results"].as_array().unwrap().len(), 2);
    assert!(
        t["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x["ok"] == true),
        "{t}"
    );
    let logs = json_of(
        &ui.call("GET", "/api/logs?route=web&category=access", None)
            .await,
    );
    let entries = logs["entries"].as_array().unwrap();
    assert!(
        !entries.is_empty()
            && entries
                .iter()
                .all(|e| e["route"] == "web" && e["category"] == "access"),
        "{logs}"
    );
    assert_eq!(
        ui.call("GET", "/api/logs?category=bogus", None)
            .await
            .status,
        400
    );

    // Validation errors explain what to fix; nothing is written.
    let before = std::fs::read(&edge.config).unwrap();
    let r = ui.call("POST", "/api/routes", Some(json!({"name": "dup", "targets": ["1"], "domains": ["web.example.com"], "tls": "off"}))).await;
    assert_eq!(r.status, 400);
    assert!(
        json_of(&r)["error"]
            .as_str()
            .unwrap()
            .contains("already serves web.example.com"),
        "{}",
        r.text()
    );
    let r = ui
        .call(
            "PUT",
            "/api/config",
            Some(json!({"text": "[[route]]\nname = 1\n"})),
        )
        .await;
    assert_eq!(r.status, 400);
    assert_eq!(std::fs::read(&edge.config).unwrap(), before);

    // Audit trail records both interfaces.
    let audit = edge.cli_ok(&["config", "audit"]);
    assert!(
        audit.contains("ui:") && audit.contains("cli ") && audit.contains("REJECTED"),
        "{audit}"
    );

    // Restart: everything persists; UI sessions do not (in-memory by design).
    edge.stop();
    edge = edge.spawn();
    assert_eq!(
        get(edge.http_port, "web.example.com", "/id").await.status,
        200
    );
    assert_eq!(ui.call("GET", "/api/routes", None).await.status, 401);
    let ui = login(&edge).await;
    let v = json_of(&ui.call("GET", "/api/routes/web", None).await);
    assert_eq!(v["targets"].as_array().unwrap().len(), 2);
    assert_eq!(v["health_path"], "/health");

    // Remove via UI -> gone from CLI.
    assert_eq!(ui.call("DELETE", "/api/routes/web", None).await.status, 200);
    assert!(edge.cli_ok(&["route", "list"]).contains("No routes"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn password_login_lockout_settings_and_system() {
    let edge = Edge::start("ui-password", "", "");
    let r = ui_req(
        edge.ui_port,
        "POST",
        "/api/login",
        "",
        &[],
        Some(json!({"password": "whatever-123"})),
    )
    .await;
    assert_eq!(r.status, 400, "no password set yet");
    // Set the password through the CLI (stdin, non-interactive).
    let mut child = Command::new(BIN)
        .args(["--config", edge.config.to_str().unwrap(), "ui", "password"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"correct horse battery staple\n")
        .unwrap();
    assert!(child.wait().unwrap().success());
    let pwfile = std::fs::read_to_string(edge.dir.join("state/ui-password.json")).unwrap();
    assert!(pwfile.contains("pbkdf2") && !pwfile.contains("staple"));

    let r = ui_req(
        edge.ui_port,
        "POST",
        "/api/login",
        "",
        &[],
        Some(json!({"password": "wrong password!!"})),
    )
    .await;
    assert_eq!(r.status, 401);
    let r = ui_req(
        edge.ui_port,
        "POST",
        "/api/login",
        "",
        &[],
        Some(json!({"password": "correct horse battery staple"})),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.text());
    let cookie = r
        .header("set-cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let ui = Ui {
        port: edge.ui_port,
        cookie,
        csrf: json_of(&r)["csrf"].as_str().unwrap().into(),
    };

    // Settings: change applied live; listener change flagged as needing restart.
    let r = ui
        .call(
            "PUT",
            "/api/settings",
            Some(json!({"access_log": true, "log_level": "warn", "http_port": edge.http_port + 1})),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(json_of(&r)["restart_required"], json!(["http_port"]));
    let r = ui
        .call(
            "PUT",
            "/api/settings",
            Some(json!({"ui_listen": "0.0.0.0:9999"})),
        )
        .await;
    assert_eq!(r.status, 400);
    assert!(json_of(&r)["error"].as_str().unwrap().contains("loopback"));
    let s = json_of(&ui.call("GET", "/api/settings", None).await);
    assert_eq!(
        (s["access_log"].clone(), s["ui_password_set"].clone()),
        (json!(true), json!(true))
    );

    // System screen data is real; in-UI upgrade explains what is missing here.
    // Resource metrics are sampled every 2 s; wait for the first real sample.
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    let sys = json_of(&ui.call("GET", "/api/system", None).await);
    assert_eq!(sys["version"], env!("CARGO_PKG_VERSION"));
    assert!(
        sys["status"]["rss_bytes"].as_u64().unwrap_or(0) > 1_000_000,
        "{sys}"
    );
    assert_eq!(sys["upgrade_helper"], false);
    let r = ui
        .call("POST", "/api/system/upgrade", Some(json!({})))
        .await;
    assert_eq!(r.status, 409);
    assert!(
        json_of(&r)["hint"]
            .as_str()
            .unwrap()
            .contains("sudo edge upgrade")
    );

    // Lockout after repeated failures.
    for _ in 0..5 {
        ui_req(
            edge.ui_port,
            "POST",
            "/api/login",
            "",
            &[],
            Some(json!({"password": "nope nope nope"})),
        )
        .await;
    }
    let r = ui_req(
        edge.ui_port,
        "POST",
        "/api/login",
        "",
        &[],
        Some(json!({"password": "correct horse battery staple"})),
    )
    .await;
    assert_eq!(r.status, 429);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overview_reports_real_state() {
    let edge = Edge::start(
        "ui-overview",
        "",
        &format!(
            "[[route]]\nname = \"dead\"\ntls = \"off\"\nupstreams = [\"http://127.0.0.1:{}\"]\n",
            free_port()
        ),
    );
    let ui = login(&edge).await;
    assert!(wait_until(std::time::Duration::from_secs(5), || edge
        .cli_ok(&["health"])
        .contains("DOWN")));
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await; // one metrics sample
    let o = json_of(&ui.call("GET", "/api/overview", None).await);
    assert_eq!(o["health"], "attention");
    assert_eq!(o["routes"]["down"], 1);
    assert_eq!(o["upstreams"]["healthy"], 0);
    assert!(o["status"]["rss_bytes"].as_u64().unwrap() > 1_000_000);
    assert!(o["status"]["cpu_percent"].is_number());
    assert!(
        o["recent_errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["msg"].as_str().unwrap().contains("marked down")),
        "{o}"
    );
}
