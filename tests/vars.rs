//! Variables / Resolver integration (ADR-0003) against a REAL @appport/resolver.
//!
//! The `resolver` CLI is found via $RESOLVER_BIN, then PATH. Without it these tests print
//! SKIP and pass, unless EDGE_REQUIRE_RESOLVER=1 (CI installs @appport/resolver@0.4.3).

mod common;
use common::*;

use bytes::Bytes;
use http::Request;
use http_body_util::Full;
use serde_json::{Value, json};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Resolver {
    child: Child,
    url: String,
    dir: PathBuf,
    admin_key: String,
}

impl Drop for Resolver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn resolver_bin() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("RESOLVER_BIN") {
        return Some(PathBuf::from(p));
    }
    std::env::var_os("PATH")?
        .to_str()?
        .split(':')
        .map(|d| Path::new(d).join("resolver"))
        .find(|p| p.is_file())
}

fn skip(test: &str) {
    if std::env::var("EDGE_REQUIRE_RESOLVER").as_deref() == Ok("1") {
        panic!("{test}: resolver CLI not found and EDGE_REQUIRE_RESOLVER=1");
    }
    eprintln!(
        "SKIP {test}: `resolver` not found (npm i -g @appport/resolver@0.4.3, or set RESOLVER_BIN)"
    );
}

fn write_secret_file(path: &Path, content: &str) {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    std::io::Write::write_all(&mut f, content.as_bytes()).unwrap();
}

fn start_resolver(tag: &str) -> Option<Resolver> {
    let bin = resolver_bin()?;
    let dir = temp_dir(&format!("resolver-{tag}"));
    let out = Command::new(&bin)
        .args([
            "init",
            "--dir",
            dir.join("data").to_str().unwrap(),
            "--tenant",
            "edge-test",
        ])
        .env("RESOLVER_LOG_LEVEL", "off")
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let admin_key = stdout
        .split_whitespace()
        .find(|w| w.starts_with("app_"))?
        .to_string();
    let port = free_port();
    let child = Command::new(&bin)
        .args([
            "serve",
            "--dir",
            dir.join("data").to_str().unwrap(),
            "--port",
            &port.to_string(),
            "--host",
            "127.0.0.1",
        ])
        .env("RESOLVER_ENV", "development")
        .env("RESOLVER_LOG_LEVEL", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let url = format!("http://127.0.0.1:{port}");
    let ok = wait_until(Duration::from_secs(30), || {
        Command::new("curl")
            .args(["-sf", &format!("{url}/_resolver/health")])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    });
    assert!(ok, "resolver did not start");
    Some(Resolver {
        child,
        url,
        dir,
        admin_key,
    })
}

impl Resolver {
    /// Call a capability with a key (passed to curl through a 0600 header file, not argv).
    fn call(&self, key: &str, capability: &str, input: Value) -> Value {
        let hdr = self.dir.join(format!("hdr-{}", std::process::id()));
        write_secret_file(&hdr, &format!("authorization: Bearer {key}\n"));
        let body = json!({"protocol":"appport/1","type":"request","requestId":"t","capability":{"name":capability,"version":1},"input":input});
        let out = Command::new("curl")
            .args([
                "-s",
                "-X",
                "POST",
                &format!("{}/appport", self.url),
                "-H",
                &format!("@{}", hdr.display()),
                "-H",
                "content-type: application/json",
                "--data-binary",
                "@-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                std::io::Write::write_all(c.stdin.as_mut().unwrap(), body.to_string().as_bytes())?;
                drop(c.stdin.take());
                c.wait_with_output()
            })
            .unwrap();
        let _ = std::fs::remove_file(&hdr);
        serde_json::from_slice(&out.stdout).unwrap_or(Value::Null)
    }
    fn admin(&self, capability: &str, input: Value) -> Value {
        let v = self.call(&self.admin_key.clone(), capability, input);
        assert_eq!(v["ok"], true, "{capability}: {v}");
        v["output"].clone()
    }
    /// Create an API key with grants; returns the key material (kept in memory only).
    fn key(&self, name: &str, grants: &[(&[&str], &str)]) -> String {
        let k = self.admin("resolver.keys.create", json!({ "name": name }));
        for (actions, pattern) in grants {
            self.admin(
                "resolver.grant",
                json!({"subject": k["principal"], "actions": actions, "pattern": pattern}),
            );
        }
        k["secret"].as_str().unwrap().to_string()
    }
}

fn resolver_section(r: &Resolver, key_file: &Path) -> String {
    format!(
        "\n[resolver]\nurl = \"{}\"\napi_key_file = \"{}\"\nenvironments = [\"dev\", \"prod\"]\n",
        r.url,
        key_file.display()
    )
}

async fn api(
    edge: &Edge,
    cookie: &str,
    csrf: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (u16, Value, String) {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("host", format!("127.0.0.1:{}", edge.ui_port))
        .header("cookie", cookie)
        .header("x-edge-csrf", csrf);
    let body = body.map(|v| Bytes::from(v.to_string())).unwrap_or_default();
    if !body.is_empty() {
        b = b.header("content-type", "application/json");
    }
    let r = request(edge.ui_port, b.body(Full::new(body)).unwrap()).await;
    (
        r.status.as_u16(),
        serde_json::from_slice(&r.body).unwrap_or(Value::Null),
        r.text(),
    )
}

async fn login(edge: &Edge) -> (String, String) {
    let out = edge.cli_ok(&["ui"]);
    let url = out
        .split_whitespace()
        .find(|w| w.starts_with("http://"))
        .unwrap();
    let path = &url[url.find("/login").unwrap()..];
    let r = request(
        edge.ui_port,
        Request::get(path)
            .header("host", format!("127.0.0.1:{}", edge.ui_port))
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
            .header("host", format!("127.0.0.1:{}", edge.ui_port))
            .header("cookie", &cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    let csrf = serde_json::from_slice::<Value>(&s.body).unwrap()["csrf"]
        .as_str()
        .unwrap()
        .to_string();
    (cookie, csrf)
}

fn static_route(dir: &Path) -> String {
    let www = dir.join("www");
    write_file(&www.join("index.html"), b"still serving");
    format!(
        "[[route]]\nname = \"site\"\ntls = \"off\"\nroot = \"{}\"\n",
        www.display()
    )
}

/// Acceptance 10: without [resolver], Edge is fully functional and explains the feature.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn works_without_resolver() {
    let dir = temp_dir("vars-none");
    let edge = Edge::configure(dir.clone(), "", &static_route(&dir)).spawn();
    assert_eq!(get(edge.http_port, "x", "/").await.text(), "still serving");
    let out = edge.cli_ok(&["vars", "status"]);
    assert!(
        out.contains("not configured") && out.contains("works fully without it"),
        "{out}"
    );
    let (cookie, csrf) = login(&edge).await;
    let (st, v, _) = api(&edge, &cookie, &csrf, "GET", "/api/vars", None).await;
    assert_eq!(st, 409);
    assert!(v["hint"].as_str().unwrap().contains("[resolver]"));
    assert!(
        !edge.logs().to_lowercase().contains("resolver:"),
        "no resolver activity: {}",
        edge.logs()
    );
}

/// Configured but unreachable: no startup failure, health explains, routing unaffected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreachable_resolver_degrades_gracefully() {
    let dir = temp_dir("vars-down");
    let kf = dir.join("edge.key");
    write_secret_file(&kf, "app_live_not_a_real_key");
    let extra = format!(
        "\n[resolver]\nurl = \"http://127.0.0.1:{}\"\napi_key_file = \"{}\"\ntimeout_secs = 2\n",
        free_port(),
        kf.display()
    );
    let text = format!("{}{extra}", static_route(&dir));
    let edge = Edge::configure(dir.clone(), "", &text).spawn();
    assert_eq!(get(edge.http_port, "x", "/").await.text(), "still serving");
    let o = edge.cli(&["vars", "status"]);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        !o.status.success() && out.contains("reachable:     false"),
        "{out}"
    );
    let (cookie, csrf) = login(&edge).await;
    let (st, v, _) = api(&edge, &cookie, &csrf, "GET", "/api/vars", None).await;
    assert_eq!(st, 503, "{v}");
    assert!(
        v["hint"].as_str().unwrap().contains("nothing was changed"),
        "{v}"
    );
    let (_, s, _) = api(&edge, &cookie, &csrf, "GET", "/api/vars/status", None).await;
    assert_eq!(
        (s["configured"].clone(), s["reachable"].clone()),
        (json!(true), json!(false))
    );
    assert!(
        s["unavailable_operations"]
            .as_str()
            .unwrap()
            .contains("unaffected")
    );
    assert_eq!(get(edge.http_port, "x", "/").await.text(), "still serving");
}

/// Acceptance 1-9 against a real Resolver.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_resolver_end_to_end() {
    let Some(r) = start_resolver("e2e") else {
        skip("real_resolver_end_to_end");
        return;
    };
    let sentinel = format!("sk-SENTINEL-{}", std::process::id());
    let sentinel2 = format!("sk-ROTATED-{}", std::process::id());
    let db_secretish = format!("postgres://user:pw-{}@prod-db/app", std::process::id());
    // Resolver-owned data, created with Resolver's own API (as an operator would).
    r.admin("resolver.put", json!({"ref":"ref://dev/database/url","kind":"value","binding":{"value":"postgres://dev-db/app"},"expectedRevision":0}));
    r.admin("resolver.put", json!({"ref":"ref://prod/database/url","kind":"value","binding":{"value": db_secretish},"expectedRevision":0}));
    r.admin("resolver.put", json!({"ref":"ref://prod/ai/api-key","kind":"secret","secret": sentinel,"expectedRevision":0}));
    let edge_key = r.key(
        "edge",
        &[
            (&["read", "write"], "ref://dev/*"),
            (&["read", "write"], "ref://prod/*"),
        ],
    );
    let app_key = r.key("storefront-prod", &[(&["read", "reveal"], "ref://prod/*")]);
    let dev_key = r.key("storefront-dev", &[(&["read"], "ref://dev/*")]);

    let dir = temp_dir("vars-e2e");
    let kf = dir.join("edge-resolver.key");
    write_secret_file(&kf, &edge_key);
    let mut edge = Edge::configure(
        dir.clone(),
        "access_log = true",
        &format!("{}{}", static_route(&dir), resolver_section(&r, &kf)),
    )
    .spawn();
    let mut outputs = String::new(); // everything Edge printed or returned, checked for leaks at the end

    let s = edge.cli_ok(&["vars", "status"]);
    assert!(s.contains("authenticated: true"), "{s}");
    let (cookie, csrf) = login(&edge).await;

    // 3: manage mappings through the UI API; 4: CLI and UI agree.
    let (st, v, t) = api(
        &edge,
        &cookie,
        &csrf,
        "PUT",
        "/api/vars/apps/storefront/prod/DATABASE_URL",
        Some(json!({"ref": "ref://prod/database/url"})),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    outputs.push_str(&t);
    outputs.push_str(&edge.cli_ok(&[
        "vars",
        "set",
        "OPENAI_API_KEY",
        "ref://prod/ai/api-key",
        "--app",
        "storefront",
        "--env",
        "prod",
    ]));
    outputs.push_str(&edge.cli_ok(&[
        "vars",
        "set",
        "DATABASE_URL",
        "ref://dev/database/url",
        "--app",
        "storefront",
        "--env",
        "dev",
    ]));
    let list = edge.cli_ok(&["vars", "list"]);
    outputs.push_str(&list);
    assert!(
        list.contains("ref://prod/database/url")
            && list.contains("ref://dev/database/url")
            && list.contains("secret r1"),
        "{list}"
    );
    let (_, ov, t) = api(&edge, &cookie, &csrf, "GET", "/api/vars", None).await;
    outputs.push_str(&t);
    let vars = &ov["applications"][0]["variables"];
    let db = vars
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == "DATABASE_URL")
        .unwrap();
    // 5: environment-specific mappings.
    assert_eq!(db["environments"]["dev"]["ref"], "ref://dev/database/url");
    assert_eq!(db["environments"]["prod"]["ref"], "ref://prod/database/url");
    assert_eq!(db["environments"]["prod"]["status"], "ok");
    let key_cell = &vars
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == "OPENAI_API_KEY")
        .unwrap()["environments"];
    assert_eq!(
        (
            key_cell["prod"]["kind"].clone(),
            key_cell["dev"]["status"].clone()
        ),
        (json!("secret"), json!("unset"))
    );

    // Mappings can only hold references: refused by Edge, and by Resolver's schema directly.
    let (st, v, _) = api(
        &edge,
        &cookie,
        &csrf,
        "PUT",
        "/api/vars/apps/storefront/prod/LEAK",
        Some(json!({"ref": db_secretish})),
    )
    .await;
    assert_eq!(st, 400, "{v}");
    let direct = r.call(&edge_key, "resolver.put", json!({"ref":"ref://prod/vars/storefront","binding":{"value":{"X": "plain value"}},"expectedRevision": 2}));
    assert_eq!(
        direct["error"]["details"]["reason"], "resolver.schema-mismatch",
        "{direct}"
    );

    // 7: Resolver authorization is respected (dev key cannot read prod; Edge key is not admin).
    let kf_dev = dir.join("dev.key");
    write_secret_file(&kf_dev, &dev_key);
    let o = edge.cli(&[
        "vars",
        "validate",
        "--app",
        "storefront",
        "--env",
        "prod",
        "--key-file",
        kf_dev.to_str().unwrap(),
    ]);
    let vt = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(
        !o.status.success() && vt.contains("read: forbidden"),
        "{vt}"
    );
    let (st, v, _) = api(&edge, &cookie, &csrf, "GET", "/api/vars/grants", None).await;
    assert_eq!(st, 403, "{v}");
    assert!(v["error"].as_str().unwrap().contains("decision"), "{v}");

    // 8: history and rollback through Resolver's own capabilities.
    let (_, h, t) = api(
        &edge,
        &cookie,
        &csrf,
        "GET",
        "/api/vars/apps/storefront/prod/history",
        None,
    )
    .await;
    outputs.push_str(&t);
    let entries = h["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(
        entries[1]["reason"]
            .as_str()
            .unwrap()
            .starts_with("edge cli"),
        "{h}"
    );
    assert!(
        entries[0]["reason"]
            .as_str()
            .unwrap()
            .starts_with("edge ui:"),
        "{h}"
    );
    let (st, rb, _) = api(
        &edge,
        &cookie,
        &csrf,
        "POST",
        "/api/vars/ref/rollback",
        Some(json!({"ref": "ref://prod/vars/storefront", "revision": 1})),
    )
    .await;
    assert_eq!((st, rb["revision"].clone()), (200, json!(3)), "{rb}");
    let insp = edge.cli_ok(&["vars", "inspect", "OPENAI_API_KEY", "--app", "storefront"]);
    assert!(
        insp.contains("prod       -"),
        "rolled back to revision 1 (no OPENAI_API_KEY): {insp}"
    );
    outputs.push_str(&edge.cli_ok(&[
        "vars",
        "set",
        "OPENAI_API_KEY",
        "ref://prod/ai/api-key",
        "--app",
        "storefront",
        "--env",
        "prod",
    ]));
    let rh = edge.cli_ok(&[
        "vars",
        "history",
        "OPENAI_API_KEY",
        "--app",
        "storefront",
        "--env",
        "prod",
    ]);
    outputs.push_str(&rh);
    assert!(
        rh.contains("r1") && rh.contains("values are not shown"),
        "{rh}"
    );

    // Secret rotation through the UI API: material goes to Resolver only.
    let (st, v, t) = api(
        &edge,
        &cookie,
        &csrf,
        "POST",
        "/api/vars/ref/secret",
        Some(json!({"ref": "ref://prod/ai/api-key", "secret": sentinel2})),
    )
    .await;
    assert_eq!((st, v["revision"].clone()), (200, json!(2)), "{v}");
    outputs.push_str(&t);

    // 9: consuming applications keep working: the launcher resolves with the APP's key at start.
    let kf_app = dir.join("app.key");
    write_secret_file(&kf_app, &app_key);
    let marker = dir.join("child.out");
    let script = format!(
        "[ \"$OPENAI_API_KEY\" = \"{sentinel2}\" ] && [ -n \"$DATABASE_URL\" ] && echo delivered > {}",
        marker.display()
    );
    let o = Command::new(BIN)
        .args([
            "--config",
            edge.config.to_str().unwrap(),
            "vars",
            "exec",
            "--app",
            "storefront",
            "--env",
            "prod",
            "--key-file",
            kf_app.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            &script,
        ])
        .output()
        .unwrap();
    outputs.push_str(&String::from_utf8_lossy(&o.stdout));
    outputs.push_str(&String::from_utf8_lossy(&o.stderr));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap().trim(),
        "delivered"
    );
    // ... and the same app's existing direct Resolver access is unchanged.
    assert_eq!(
        r.call(
            &app_key,
            "resolver.resolve",
            json!({"ref": "ref://prod/ai/api-key", "reveal": true})
        )["output"]["secret"],
        json!(sentinel2)
    );
    let o = Command::new(BIN)
        .args([
            "--config",
            edge.config.to_str().unwrap(),
            "vars",
            "exec",
            "--app",
            "storefront",
            "--env",
            "dev",
            "--key-file",
            kf_app.to_str().unwrap(),
            "--",
            "true",
        ])
        .output()
        .unwrap();
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("not allowed"),
        "prod key must not resolve dev"
    );

    outputs.push_str(&edge.cli_ok(&["vars", "export", "--app", "storefront", "--env", "prod"]));
    outputs.push_str(&edge.cli_ok(&["vars", "refs"]));

    // Persistence: mappings live in Resolver; an Edge restart changes nothing.
    edge.stop();
    edge = edge.spawn();
    let list2 = edge.cli_ok(&["vars", "list", "--app", "storefront", "--env", "prod"]);
    assert!(
        list2.contains("OPENAI_API_KEY") && list2.contains("DATABASE_URL"),
        "{list2}"
    );

    // 6: no value or secret anywhere Edge writes or answers.
    let audit = std::fs::read_to_string(dir.join("state/audit.jsonl")).unwrap();
    assert!(
        audit.contains("set variable") && audit.contains("rotate secret"),
        "{audit}"
    );
    let sources = [
        ("outputs", outputs.clone()),
        ("server log", edge.logs()),
        ("audit", audit.clone()),
        ("config", std::fs::read_to_string(&edge.config).unwrap()),
    ];
    let names = [
        "sentinel",
        "rotated secret",
        "db url with password",
        "edge key",
        "app key",
        "admin key",
    ];
    for (i, leaked) in [
        &sentinel,
        &sentinel2,
        &db_secretish,
        &edge_key,
        &app_key,
        &r.admin_key,
    ]
    .iter()
    .enumerate()
    {
        for (src, text) in &sources {
            assert!(
                !text.contains(leaked.as_str()),
                "{} leaked into {src}",
                names[i]
            );
        }
    }
    for state_file in std::fs::read_dir(dir.join("state")).unwrap().flatten() {
        if state_file.path().is_file() {
            let content =
                String::from_utf8_lossy(&std::fs::read(state_file.path()).unwrap()).to_string();
            assert!(
                !content.contains(&sentinel2) && !content.contains(&db_secretish),
                "{} contains a value",
                state_file.path().display()
            );
        }
    }

    // Resolver goes away: clear failure, routing unaffected, nothing stale.
    drop(r);
    let (st, v, _) = api(&edge, &cookie, &csrf, "GET", "/api/vars", None).await;
    assert!(st == 503 || st == 401, "{st} {v}"); // 401: the UI session was reset by the restart above
    let o = edge.cli(&["vars", "list"]);
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("cannot reach Resolver")
    );
    assert_eq!(get(edge.http_port, "x", "/").await.text(), "still serving");
}
