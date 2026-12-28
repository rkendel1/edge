//! Authority boundaries, secret custody and `edge vars exec`, against a real Resolver.
//!
//! Authorities kept apart: Edge administrator (UI/CLI), Edge process (its Resolver key:
//! read/write, no reveal), Resolver administrator, application identity (its own key),
//! application process (receives values only via exec, with its own key).

mod common;
use common::resolver::*;
use common::*;

use bytes::Bytes;
use http::Request;
use http_body_util::Full;
use serde_json::{Value, json};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

async fn login(edge: &Edge) -> (String, String) {
    let out = edge.cli_ok(&["ui"]);
    let url = out
        .split_whitespace()
        .find(|w| w.starts_with("http://"))
        .unwrap();
    let path = &url[url.find("/login").unwrap()..];
    let host = format!("127.0.0.1:{}", edge.ui_port);
    let r = request(
        edge.ui_port,
        Request::get(path)
            .header("host", &host)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    let cookie = r
        .header("set-cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let s = request(
        edge.ui_port,
        Request::get("/api/session")
            .header("host", &host)
            .header("cookie", &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    (
        cookie,
        serde_json::from_slice::<Value>(&s.body).unwrap()["csrf"]
            .as_str()
            .unwrap()
            .to_string(),
    )
}

/// Every byte Edge sends back, for leak checks.
struct Ui<'a> {
    edge: &'a Edge,
    cookie: String,
    csrf: String,
    seen: std::cell::RefCell<String>,
}

impl Ui<'_> {
    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header("host", format!("127.0.0.1:{}", self.edge.ui_port))
            .header("cookie", &self.cookie)
            .header("x-edge-csrf", &self.csrf);
        let body = body.map(|v| Bytes::from(v.to_string())).unwrap_or_default();
        if !body.is_empty() {
            b = b.header("content-type", "application/json");
        }
        let r = request(self.edge.ui_port, b.body(Full::new(body)).unwrap()).await;
        self.seen.borrow_mut().push_str(&r.text());
        self.seen.borrow_mut().push('\n');
        (
            r.status.as_u16(),
            serde_json::from_slice(&r.body).unwrap_or(Value::Null),
        )
    }
}

fn exec(edge: &Edge, app: &str, env: &str, key_file: &Path, cmd: &[&str]) -> std::process::Output {
    Command::new(BIN)
        .args([
            "--config",
            edge.config.to_str().unwrap(),
            "vars",
            "exec",
            "--app",
            app,
            "--env",
            env,
            "--key-file",
            key_file.to_str().unwrap(),
            "--",
        ])
        .args(cmd)
        .output()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authority_boundaries_secret_custody_and_exec() {
    let Some(mut r) = start_resolver("boundaries") else {
        skip("authority_boundaries_secret_custody_and_exec");
        return;
    };
    let pid = std::process::id();
    // Sentinels of every sensitive shape.
    let s_password_url = format!("postgres://svc:Pw-{pid}-zq@prod-db:5432/app");
    let s_api_key = format!("sk-live-{pid}-APIKEYSENTINEL");
    let s_token = format!("eyJhbGciOiJIUzI1NiJ9.TOKEN{pid}.SIGSENTINEL");
    let pk = rcgen::KeyPair::generate().unwrap().serialize_pem();
    let s_pk_line = pk.lines().nth(1).unwrap().to_string(); // a line of real key material
    r.admin("resolver.put", json!({"ref":"ref://prod/database/url","kind":"value","binding":{"value": s_password_url},"expectedRevision":0}));
    r.admin("resolver.put", json!({"ref":"ref://prod/ai/api-key","kind":"secret","secret": s_api_key,"expectedRevision":0}));
    r.admin("resolver.put", json!({"ref":"ref://prod/auth/token","kind":"secret","secret": s_token,"expectedRevision":0}));
    r.admin(
        "resolver.put",
        json!({"ref":"ref://prod/tls/key","kind":"secret","secret": pk,"expectedRevision":0}),
    );
    r.admin("resolver.put", json!({"ref":"ref://dev/database/url","kind":"value","binding":{"value":"postgres://dev-db/app"},"expectedRevision":0}));
    let edge_key = r.key(
        "edge",
        &[
            (&["read", "write"], "ref://dev/*"),
            (&["read", "write"], "ref://prod/*"),
        ],
    );
    let app_prod = r.key("shop-prod", &[(&["read", "reveal"], "ref://prod/*")]);
    let app_dev = r.key("shop-dev", &[(&["read", "reveal"], "ref://dev/*")]);
    let no_grants = r.key("nothing", &[]);

    // ---- Resolver enforces the boundaries (Edge adds none of its own) ----
    let fb = |v: &Value| {
        (
            v["error"]["code"].as_str().unwrap_or("").to_string(),
            v["error"]["details"]["decisionId"]
                .as_str()
                .unwrap_or("")
                .to_string(),
        )
    };
    let (code, dec) = fb(&r.call(
        &app_dev,
        "resolver.resolve",
        json!({"ref":"ref://prod/database/url"}),
    ));
    assert_eq!(code, "FORBIDDEN", "dev credentials must not read prod");
    assert!(dec.starts_with("dec_"), "decision id kept");
    assert_eq!(
        fb(&r.call(&app_prod, "resolver.grants", json!({}))).0,
        "FORBIDDEN",
        "application cannot administer Resolver"
    );
    assert_eq!(
        fb(&r.call(&app_prod, "resolver.keys.create", json!({"name":"x"}))).0,
        "FORBIDDEN"
    );
    assert_eq!(
        fb(&r.call(
            &edge_key,
            "resolver.resolve",
            json!({"ref":"ref://prod/ai/api-key","reveal":true})
        ))
        .0,
        "FORBIDDEN",
        "Edge's management key cannot reveal"
    );
    assert_eq!(
        fb(&r.call(
            &no_grants,
            "resolver.resolve",
            json!({"ref":"ref://prod/database/url"})
        ))
        .0,
        "FORBIDDEN",
        "missing grants fail closed"
    );
    assert_eq!(
        fb(&r.call("app_live_bogus_bogus", "resolver.list", json!({}))).0,
        "UNAUTHORIZED",
        "invalid credentials fail closed"
    );

    // ---- Edge set up with its own (no-reveal) key; a manual TLS route with a real private key ----
    let dir = temp_dir("boundaries-edge");
    let kf = dir.join("edge.key");
    write_secret_file(&kf, &edge_key);
    let ck = rcgen::generate_simple_self_signed(vec!["shop.example.com".to_string()]).unwrap();
    let edge_tls_key = ck.signing_key.serialize_pem();
    let s_edge_pk_line = edge_tls_key.lines().nth(1).unwrap().to_string();
    std::fs::write(dir.join("shop.crt"), ck.cert.pem()).unwrap();
    write_secret_file(&dir.join("shop.key"), &edge_tls_key);
    let up = upstream("a").await;
    let text = format!(
        "[[route]]\nname = \"shop\"\ndomains = [\"shop.example.com\"]\ntls = \"manual\"\ncert_file = \"{}\"\nkey_file = \"{}\"\nupstreams = [\"http://127.0.0.1:{up}\"]\n\n[resolver]\nurl = \"{}\"\napi_key_file = \"{}\"\nenvironments = [\"dev\", \"prod\"]\n",
        dir.join("shop.crt").display(),
        dir.join("shop.key").display(),
        r.url,
        kf.display()
    );
    let edge = Edge::configure(dir.clone(), "access_log = true", &text).spawn();
    let (cookie, csrf) = login(&edge).await;
    let ui = Ui {
        edge: &edge,
        cookie,
        csrf,
        seen: Default::default(),
    };
    let mut cli_out = String::new();

    for (name, rf) in [
        ("DATABASE_URL", "ref://prod/database/url"),
        ("API_KEY", "ref://prod/ai/api-key"),
        ("TOKEN", "ref://prod/auth/token"),
        ("TLS_KEY", "ref://prod/tls/key"),
    ] {
        let (st, v) = ui
            .call(
                "PUT",
                &format!("/api/vars/apps/shop/prod/{name}"),
                Some(json!({ "ref": rf })),
            )
            .await;
        assert_eq!(st, 200, "{v}");
    }
    ui.call(
        "PUT",
        "/api/vars/apps/shop/dev/DATABASE_URL",
        Some(json!({"ref": "ref://dev/database/url"})),
    )
    .await;

    // Every read surface, success paths.
    for p in [
        "/api/vars",
        "/api/vars/status",
        "/api/vars/refs",
        "/api/vars/apps/shop/API_KEY",
        "/api/vars/apps/shop/prod/history",
        "/api/vars/apps/shop/prod/export",
        "/api/certs",
        "/api/routes",
        "/api/overview",
        "/api/config",
        "/api/settings",
        "/api/audit",
        "/api/logs?limit=2000",
        "/api/system",
        "/api/status",
    ] {
        let (st, _) = ui.call("GET", p, None).await;
        assert_eq!(st, 200, "{p}");
    }
    for rf in [
        "ref://prod/database/url",
        "ref://prod/ai/api-key",
        "ref://prod/tls/key",
    ] {
        ui.call("GET", &format!("/api/vars/ref?ref={rf}"), None)
            .await;
        ui.call("GET", &format!("/api/vars/ref/history?ref={rf}"), None)
            .await;
    }
    // The UI cannot become a way to read application secrets: the access test with an app key
    // that HAS reveal returns statuses only.
    let (st, v) = ui
        .call(
            "POST",
            "/api/vars/apps/shop/prod/test",
            Some(json!({"api_key": app_prod})),
        )
        .await;
    assert_eq!(st, 200);
    assert!(
        v["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x["read"] == "ok")
    );
    // Error paths with sensitive input: rejected mappings, bad kinds, rotation while Resolver is down.
    for (method, path, body) in [
        (
            "PUT",
            "/api/vars/apps/shop/prod/LEAK1",
            json!({"ref": s_password_url}),
        ),
        (
            "PUT",
            "/api/vars/apps/shop/prod/LEAK2",
            json!({"ref": s_token}),
        ),
        (
            "POST",
            "/api/vars/ref/target",
            json!({"ref": "ref://prod/ai/api-key", "kind": "value", "value": s_api_key}),
        ),
        (
            "POST",
            "/api/vars/ref/target",
            json!({"ref": s_password_url, "kind": "value", "value": s_password_url}),
        ),
        (
            "POST",
            "/api/vars/ref/secret",
            json!({"ref": s_token, "secret": s_token}),
        ),
        (
            "POST",
            "/api/vars/ref/secret",
            json!({"ref": "ref://prod/database/url", "secret": s_api_key}),
        ),
        (
            "POST",
            "/api/vars/apps/shop/prod/test",
            json!({"api_key": s_token}),
        ),
    ] {
        let (st, _) = ui.call(method, path, Some(body)).await;
        assert!(st >= 400, "{method} {path} should be refused");
    }
    // CLI surfaces.
    for args in [
        vec!["vars", "list"],
        vec!["vars", "inspect", "API_KEY", "--app", "shop"],
        vec!["vars", "export", "--app", "shop", "--env", "prod"],
        vec![
            "vars", "history", "API_KEY", "--app", "shop", "--env", "prod",
        ],
        vec!["vars", "refs"],
        vec!["vars", "validate"],
        vec!["cert", "list"],
        vec!["doctor"],
        vec!["doctor", "--json"],
        vec!["config", "audit"],
        vec!["logs", "-n", "2000"],
        vec!["status"],
    ] {
        let o = edge.cli(&args);
        cli_out.push_str(&String::from_utf8_lossy(&o.stdout));
        cli_out.push_str(&String::from_utf8_lossy(&o.stderr));
    }

    // ---- vars exec ----
    let kf_prod = dir.join("app-prod.key");
    write_secret_file(&kf_prod, &app_prod);
    let kf_dev = dir.join("app-dev.key");
    write_secret_file(&kf_dev, &app_dev);
    // Values reach the child, are not in its argv, and nothing is written to disk.
    let marker = dir.join("exec-ok");
    let before: Vec<_> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    // The script holds only hashes, so the child's argv cannot contain a secret unless Edge put it there.
    let h = |v: &str| -> String {
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, v.as_bytes())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let script = format!(
        "[ \"$(printf %s \"$API_KEY\" | sha256sum | cut -d' ' -f1)\" = {} ] && [ \"$(printf %s \"$DATABASE_URL\" | sha256sum | cut -d' ' -f1)\" = {} ] && [ -n \"$TLS_KEY\" ] && tr '\\0' ' ' < /proc/$$/cmdline > {}.argv && echo ok > {}",
        h(&s_api_key),
        h(&s_password_url),
        marker.display(),
        marker.display()
    );
    let o = exec(&edge, "shop", "prod", &kf_prod, &["sh", "-c", &script]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(std::fs::read_to_string(&marker).unwrap().trim(), "ok");
    let argv = std::fs::read_to_string(format!("{}.argv", marker.display())).unwrap();
    assert!(
        argv.starts_with("sh -c") && !argv.contains(&s_api_key) && !argv.contains(&s_password_url),
        "values must not be in argv: {argv}"
    );
    cli_out.push_str(&String::from_utf8_lossy(&o.stdout));
    cli_out.push_str(&String::from_utf8_lossy(&o.stderr));
    let after: Vec<_> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| !before.contains(p))
        .collect();
    for p in after.iter().filter(|p| p.is_file()) {
        let c = std::fs::read(p).unwrap_or_default();
        assert!(
            !String::from_utf8_lossy(&c).contains(&s_api_key),
            "exec wrote a secret to {}",
            p.display()
        );
    }
    // Exit status propagates (exec replaces the process).
    assert_eq!(
        exec(&edge, "shop", "prod", &kf_prod, &["sh", "-c", "exit 42"])
            .status
            .code(),
        Some(42)
    );
    // Signals reach the program directly: same PID, terminated by SIGTERM.
    let mut child = Command::new(BIN)
        .args([
            "--config",
            edge.config.to_str().unwrap(),
            "vars",
            "exec",
            "--app",
            "shop",
            "--env",
            "prod",
            "--key-file",
            kf_prod.to_str().unwrap(),
            "--",
            "sleep",
            "30",
        ])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert!(
        wait_until(Duration::from_secs(10), || std::fs::read_to_string(
            format!("/proc/{}/comm", child.id())
        )
        .map(|c| c.trim() == "sleep")
        .unwrap_or(false)),
        "exec did not become the program"
    );
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let st = child.wait().unwrap();
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&st),
        Some(libc::SIGTERM)
    );
    // The Edge management key cannot be used to obtain secrets through exec.
    let o = exec(
        &edge,
        "shop",
        "prod",
        &kf,
        &["sh", "-c", "echo SHOULD-NOT-RUN"],
    );
    assert!(!o.status.success() && !String::from_utf8_lossy(&o.stdout).contains("SHOULD-NOT-RUN"));
    // Wrong environment's key: refused before the program starts.
    let m2 = dir.join("must-not-exist");
    let o = exec(
        &edge,
        "shop",
        "prod",
        &kf_dev,
        &["sh", "-c", &format!("touch {}", m2.display())],
    );
    assert!(!o.status.success() && !m2.exists());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("decision dec_"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // Values are fixed at start: changing the reference does not change a running process.
    let late = dir.join("late");
    let mut c = Command::new(BIN)
        .args([
            "--config",
            edge.config.to_str().unwrap(),
            "vars",
            "exec",
            "--app",
            "shop",
            "--env",
            "dev",
            "--key-file",
            kf_dev.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            &format!("sleep 2; echo \"$DATABASE_URL\" > {}", late.display()),
        ])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(800));
    r.admin("resolver.put", json!({"ref":"ref://dev/database/url","binding":{"value":"postgres://dev-db-NEW/app"},"expectedRevision":1}));
    c.wait().unwrap();
    assert_eq!(
        std::fs::read_to_string(&late).unwrap().trim(),
        "postgres://dev-db/app",
        "a running process keeps the values it started with"
    );
    // Resolver outage: fail closed, program never starts; rotation during outage leaks nothing.
    r.stop();
    let m3 = dir.join("outage-ran");
    let o = exec(
        &edge,
        "shop",
        "prod",
        &kf_prod,
        &["sh", "-c", &format!("touch {}", m3.display())],
    );
    assert!(!o.status.success() && !m3.exists());
    cli_out.push_str(&String::from_utf8_lossy(&o.stderr));
    let (st, _) = ui
        .call(
            "POST",
            "/api/vars/ref/secret",
            Some(json!({"ref": "ref://prod/ai/api-key", "secret": s_token})),
        )
        .await;
    assert_eq!(st, 503);
    assert_eq!(
        get(edge.http_port, "x", "/").await.status,
        404,
        "ordinary routing still answers during the outage"
    );

    // ---- No sentinel anywhere ----
    let state_files: String = walk(&dir.join("state"))
        .iter()
        .map(|p| String::from_utf8_lossy(&std::fs::read(p).unwrap_or_default()).to_string())
        .collect::<Vec<_>>()
        .join("\n");
    for asset in ["/", "/app.js", "/app.css"] {
        ui.call("GET", asset, None).await; // appended to `seen` (browser responses)
    }
    let ui_assets_fetched = ui.seen.borrow().contains("function h(tag");
    assert!(
        ui_assets_fetched,
        "UI assets were actually fetched and checked"
    );
    let sinks = [
        ("API and browser responses", ui.seen.borrow().clone()),
        ("CLI output", cli_out),
        ("server log", edge.logs()),
        ("config", std::fs::read_to_string(&edge.config).unwrap()),
        (
            "state files (audit, history, sessions, certs, status)",
            state_files,
        ),
    ];
    let sentinels = [
        ("password URL", s_password_url.as_str()),
        ("API key", s_api_key.as_str()),
        ("token", s_token.as_str()),
        ("Resolver-held private key", s_pk_line.as_str()),
        ("Edge TLS private key", s_edge_pk_line.as_str()),
        ("Edge's Resolver key", edge_key.as_str()),
        ("app key", app_prod.as_str()),
        ("admin key", r.admin_key.as_str()),
    ];
    for (sink, text) in &sinks {
        for (name, s) in &sentinels {
            assert!(!text.contains(s), "{name} leaked into {sink}");
        }
    }
}

fn walk(p: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let path = e.path();
            if path.is_dir() {
                out.extend(walk(&path));
            } else if path.is_file() {
                out.push(path);
            }
        }
    }
    out
}
