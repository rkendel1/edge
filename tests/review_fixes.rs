//! Regressions for the independent security review (H2, M3, M4, UI config limits).

mod common;
use common::*;

use bytes::Bytes;
use http::Request;
use http_body_util::Full;
use serde_json::{Value, json};

async fn ui_call(
    port: u16,
    method: &str,
    path: &str,
    cookie: &str,
    csrf: &str,
    body: Option<Value>,
) -> Resp {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("host", format!("127.0.0.1:{port}"));
    if !cookie.is_empty() {
        b = b.header("cookie", cookie).header("x-edge-csrf", csrf);
    }
    let body = body.map(|v| Bytes::from(v.to_string())).unwrap_or_default();
    if !body.is_empty() {
        b = b.header("content-type", "application/json");
    }
    request(port, b.body(Full::new(body)).unwrap()).await
}

async fn login(edge: &Edge) -> (String, String) {
    let out = edge.cli_ok(&["ui"]);
    let url = out
        .split_whitespace()
        .find(|w| w.starts_with("http://"))
        .unwrap();
    let r = ui_call(
        edge.ui_port,
        "GET",
        &url[url.find("/login").unwrap()..],
        "",
        "",
        None,
    )
    .await;
    let cookie = r
        .header("set-cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let s: Value = serde_json::from_slice(
        &ui_call(edge.ui_port, "GET", "/api/session", &cookie, "", None)
            .await
            .body,
    )
    .unwrap();
    (cookie, s["csrf"].as_str().unwrap().to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ui_admin_cannot_serve_or_redirect_edge_secrets() {
    let dir = temp_dir("review-h2");
    let site = dir.join("site");
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(site.join("index.html"), "public").unwrap();
    let key = dir.join("resolver.key");
    std::fs::write(&key, "edge-resolver-key-SENTINEL").unwrap();
    let resolver = format!(
        "\n[resolver]\nurl = \"https://resolver.example.com\"\napi_key_file = \"{}\"\n",
        key.display()
    );
    let edge = Edge::configure(dir.clone(), "", &resolver).spawn();
    let (c, t) = login(&edge).await;
    let p = edge.ui_port;
    // Static routes over Edge's state, its key, system trees or / are refused, via UI and CLI.
    for target in [
        dir.join("state").display().to_string(),
        dir.display().to_string(),
        "/".into(),
        "/etc".into(),
        "/var/lib".into(),
    ] {
        let r = ui_call(
            p,
            "POST",
            "/api/routes",
            &c,
            &t,
            Some(json!({"name": "leak", "targets": [target], "browse": true})),
        )
        .await;
        assert_eq!(r.status, 400, "{target}: {}", r.text());
        assert!(r.text().contains("refusing to serve"), "{}", r.text());
    }
    let o = edge.cli(&["expose", "leak2", dir.join("state").to_str().unwrap()]);
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("refusing to serve")
    );
    // An ordinary site directory is still fine.
    let r = ui_call(
        p,
        "POST",
        "/api/routes",
        &c,
        &t,
        Some(json!({"name": "site", "targets": [site.display().to_string()]})),
    )
    .await;
    assert!(r.status.is_success(), "{}", r.text());
    // The UI config editor cannot repoint the Resolver (which would send Edge's key elsewhere)
    // or move the state directory (which would redirect the audit trail).
    let cfg: Value =
        serde_json::from_slice(&ui_call(p, "GET", "/api/config", &c, &t, None).await.body).unwrap();
    let text = cfg["text"].as_str().unwrap().to_string();
    for changed in [
        text.replace(
            "https://resolver.example.com",
            "https://attacker.example.net",
        ),
        text.replace(
            &format!("state_dir = \"{}\"", dir.join("state").display()),
            &format!("state_dir = \"{}\"", dir.join("elsewhere").display()),
        ),
    ] {
        assert_ne!(changed, text, "test must change something");
        let r = ui_call(
            p,
            "PUT",
            "/api/config",
            &c,
            &t,
            Some(json!({"text": changed})),
        )
        .await;
        assert_eq!(r.status, 400, "{}", r.text());
        assert!(r.text().contains("host operator"), "{}", r.text());
    }
    // Other edits through the editor still work.
    let r = ui_call(
        p,
        "PUT",
        "/api/config",
        &c,
        &t,
        Some(json!({"text": text.replace("log_level = \"info\"", "log_level = \"warn\"")})),
    )
    .await;
    assert!(r.status.is_success(), "{}", r.text());
    // Nothing the UI returned contained the key.
    assert!(!edge.logs().contains("SENTINEL"));
}

#[test]
fn resolver_must_use_https_unless_loopback() {
    let dir = temp_dir("review-m3");
    let key = dir.join("k");
    std::fs::write(&key, "k").unwrap();
    for (url, ok) in [
        ("http://resolver.example.com", false),
        ("http://10.0.0.5:8080", false),
        ("http://127.0.0.1:7777", true),
        ("http://localhost:7777", true),
        ("https://resolver.example.com", true),
    ] {
        let d = dir.join(url.replace([':', '/', '.'], "_"));
        std::fs::create_dir_all(&d).unwrap();
        let edge = Edge::configure(
            d,
            "",
            &format!(
                "\n[resolver]\nurl = \"{url}\"\napi_key_file = \"{}\"\n",
                key.display()
            ),
        );
        let o = edge.cli(&["validate"]);
        assert_eq!(
            o.status.success(),
            ok,
            "{url}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        if !ok {
            assert!(String::from_utf8_lossy(&o.stderr).contains("must use https"));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_websocket_upgrades_are_tunneled() {
    let up = upstream("u").await;
    let routes = format!(
        "[[route]]\nname = \"app\"\ndomains = [\"app.test\"]\nupstreams = [\"http://127.0.0.1:{up}\"]\ntls = \"off\"\n"
    );
    let edge = Edge::start("review-m4", "", &routes);
    let h2c = raw(edge.http_port, "GET /echo HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\n").await;
    assert!(h2c.starts_with("HTTP/1.1 200"), "{h2c}");
    assert!(
        h2c.contains("conn=-"),
        "h2c must not be forwarded as an upgrade: {h2c}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn swapped_static_root_and_ui_rollback_cannot_expose_state() {
    let dir = temp_dir("review-h2b");
    let site = dir.join("site");
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(site.join("hello.txt"), "public").unwrap();
    let routes = format!(
        "[[route]]\nname = \"site\"\ndomains = [\"site.test\"]\nroot = \"{}\"\ntls = \"off\"\nbrowse = true\n",
        site.display()
    );
    let edge = Edge::configure(dir.clone(), "", &routes).spawn();
    let state = dir.join("state");
    std::fs::create_dir_all(state.join("certs")).unwrap();
    std::fs::write(
        state.join("certs/x.example.com.pem"),
        "PRIVATE-KEY-SENTINEL",
    )
    .unwrap();
    assert_eq!(
        get(edge.http_port, "site.test", "/hello.txt").await.text(),
        "public"
    );
    // Someone with write access to the served path swaps it for a link to Edge's state.
    std::fs::rename(&site, dir.join("site.orig")).unwrap();
    std::os::unix::fs::symlink(&state, &site).unwrap();
    let r = get(edge.http_port, "site.test", "/certs/x.example.com.pem").await;
    assert_eq!(r.status, 404, "{}", r.text());
    assert!(!r.text().contains("SENTINEL"));
    let r = get(edge.http_port, "site.test", "/certs/").await;
    assert!(
        !r.text().contains("x.example.com.pem"),
        "no listing of Edge's state: {}",
        r.text()
    );
    std::fs::remove_file(&site).unwrap();
    std::fs::rename(dir.join("site.orig"), &site).unwrap();
    // An archived version that served the state directory cannot be restored from the UI.
    let hist = dir.join("history");
    std::fs::create_dir_all(&hist).unwrap();
    let bad = std::fs::read_to_string(&edge.config).unwrap().replace(
        &format!("root = \"{}\"", site.display()),
        &format!("root = \"{}\"", state.display()),
    );
    std::fs::write(hist.join("edge.toml.1000"), bad).unwrap();
    let (c, t) = login(&edge).await;
    let r = ui_call(
        edge.ui_port,
        "POST",
        "/api/config/rollback",
        &c,
        &t,
        Some(json!({"id": "1000"})),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.text());
    assert!(r.text().contains("refusing to serve"), "{}", r.text());
}

#[test]
fn resolver_url_is_parsed_not_prefix_matched() {
    let dir = temp_dir("review-m3b");
    let key = dir.join("k");
    std::fs::write(&key, "k").unwrap();
    for (i, url) in [
        "http://127.0.0.1@evil.example",
        "http://127.evil.example",
        "http://localhost.evil.example:80",
        "ftp://127.0.0.1",
    ]
    .iter()
    .enumerate()
    {
        let d = dir.join(i.to_string());
        std::fs::create_dir_all(&d).unwrap();
        let edge = Edge::configure(
            d,
            "",
            &format!(
                "\n[resolver]\nurl = \"{url}\"\napi_key_file = \"{}\"\n",
                key.display()
            ),
        );
        assert!(
            !edge.cli(&["validate"]).status.success(),
            "{url} must be refused"
        );
    }
}
