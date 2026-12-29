//! ACME tests against Pebble, the RFC 8555 test CA maintained by Let's Encrypt,
//! with pebble-challtestsrv as DNS (all names resolve to 127.0.0.1).
//!
//! Binaries are looked up in $PEBBLE_BIN_DIR, then ~/go/bin. If they are missing the
//! tests print a SKIP line and pass; CI installs them (see .github/workflows/ci.yml),
//! and setting EDGE_REQUIRE_PEBBLE=1 turns a missing Pebble into a failure.

mod common;
use common::pebble::*;
use common::tls::*;
use common::*;

use std::path::Path;
use std::time::{Duration, Instant};

fn route(domain: &str, up: u16) -> String {
    format!(
        "[[route]]\nname = \"app\"\ndomains = [\"{domain}\"]\nupstreams = [\"http://127.0.0.1:{up}\"]\n"
    )
}

fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http01_issuance_persists_across_restart() {
    let up = upstream("a").await;
    let mut edge = Edge::configure(temp_dir("acme-http01"), "", "");
    let Some(pebble) = start_pebble("http01", edge.http_port, edge.https_port) else {
        skip_or_fail("http01_issuance_persists_across_restart");
        return;
    };
    let domain = "app.example.org";
    edge.write_config(&pebble.server_config("http-01", ""), &route(domain, up));
    edge = edge.spawn();
    wait_for_cert(&edge, &pebble, domain);
    assert!(
        edge.logs().contains("answered ACME HTTP-01 challenge"),
        "{}",
        edge.logs()
    );

    let root = pebble.issuing_root();
    let (_, status, body, cert1) = tls_get(
        edge.https_port,
        domain,
        client_config(&[&root], &[b"h2"]),
        "/echo",
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(body.contains("xfp=https"), "{body}");

    let state = edge.dir.join("state");
    assert_eq!(
        mode(&state.join("certs").join(format!("{domain}.pem"))),
        0o600
    );
    assert_eq!(mode(&state.join("acme/account.json")), 0o600);

    // Restart (graceful and crash): the stored certificate is reused, not reissued.
    let obtains = |e: &Edge| e.logs().matches("obtaining certificate").count();
    let before = obtains(&edge);
    edge.stop();
    edge = edge.spawn();
    edge.kill9();
    edge = edge.spawn();
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        obtains(&edge),
        before,
        "restart must not reissue\n{}",
        edge.logs()
    );
    let (_, _, _, cert2) = tls_get(edge.https_port, domain, client_config(&[&root], &[]), "/id")
        .await
        .unwrap();
    assert_eq!(cert1, cert2, "same certificate served after restart");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_alpn01_issuance() {
    let up = upstream("a").await;
    let mut edge = Edge::configure(temp_dir("acme-alpn"), "", "");
    let Some(pebble) = start_pebble("alpn", edge.http_port, edge.https_port) else {
        skip_or_fail("tls_alpn01_issuance");
        return;
    };
    let domain = "alpn.example.org";
    edge.write_config(&pebble.server_config("tls-alpn-01", ""), &route(domain, up));
    edge = edge.spawn();
    wait_for_cert(&edge, &pebble, domain);
    assert!(
        !edge.logs().contains("answered ACME HTTP-01"),
        "must have used TLS-ALPN-01"
    );
    let root = pebble.issuing_root();
    let (_, status, _, _) = tls_get(edge.https_port, domain, client_config(&[&root], &[]), "/id")
        .await
        .unwrap();
    assert_eq!(status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewal_replaces_certificate_while_serving() {
    let up = upstream("a").await;
    let mut edge = Edge::configure(temp_dir("acme-renew"), "", "");
    let Some(pebble) = start_pebble("renew", edge.http_port, edge.https_port) else {
        skip_or_fail("renewal_replaces_certificate_while_serving");
        return;
    };
    let domain = "renew.example.org";
    // Pebble issues 90-day certificates; a 365-day window forces renewal on every check.
    edge.write_config(
        &pebble.server_config("http-01", "renew_before_days = 365"),
        &route(domain, up),
    );
    edge = edge.spawn();
    wait_for_cert(&edge, &pebble, domain);
    let root = pebble.issuing_root();
    let (_, _, _, first) = tls_get(edge.https_port, domain, client_config(&[&root], &[]), "/id")
        .await
        .unwrap();
    let mut seen_new = false;
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        // Every request during renewal must succeed.
        let (_, status, body, cert) =
            tls_get(edge.https_port, domain, client_config(&[&root], &[]), "/id")
                .await
                .unwrap();
        assert_eq!((status, body.as_str()), (200, "a"));
        if cert != first {
            seen_new = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(seen_new, "certificate was not renewed\n{}", edge.logs());
    assert!(
        edge.logs().contains("renewing certificate"),
        "{}",
        edge.logs()
    );
    assert!(
        edge.dir
            .join(format!("state/certs/{domain}.pem.prev"))
            .is_file(),
        "previous bundle kept"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_issuance_backs_off_and_backoff_survives_restart() {
    let up = upstream("a").await;
    let mut edge = Edge::configure(temp_dir("acme-fail"), "", "");
    // Pebble validates against a port nobody listens on, so every challenge fails.
    let Some(pebble) = start_pebble("fail", free_port(), free_port()) else {
        skip_or_fail("failed_issuance_backs_off_and_backoff_survives_restart");
        return;
    };
    let domain = "fail.example.org";
    edge.write_config(&pebble.server_config("http-01", ""), &route(domain, up));
    edge = edge.spawn();
    let status_file = edge.dir.join(format!("state/certs/{domain}.json"));
    let ok = wait_until(Duration::from_secs(60), || {
        std::fs::read(&status_file)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .is_some_and(|v| v["failures"] == 1)
    });
    assert!(ok, "failure not recorded\n{}", edge.logs());
    let st: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&status_file).unwrap()).unwrap();
    assert_eq!(st["state"], "failed");
    assert!(!st["last_error"].as_str().unwrap().is_empty());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        st["next_attempt"].as_u64().unwrap() >= now + 30,
        "backoff of ~60s expected: {st}"
    );
    let list = edge.cli_ok(&["cert", "list"]);
    assert!(
        list.contains("failed") && list.contains("retry in"),
        "{list}"
    );
    // HTTP still redirects; plain traffic is unaffected.
    assert_eq!(get(edge.http_port, domain, "/").await.status, 308);

    // Restart: backoff is honored (no immediate retry hammering the CA).
    let attempts = |e: &Edge| e.logs().matches("obtaining certificate").count();
    let before = attempts(&edge);
    edge.stop();
    edge = edge.spawn();
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(
        attempts(&edge),
        before,
        "retry happened before next_attempt\n{}",
        edge.logs()
    );
}

/// HTTPS request with custom method/headers/body; returns (status, headers, body).
async fn tls_request(
    port: u16,
    sni: &str,
    root: &Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, http::HeaderMap, String) {
    use http_body_util::BodyExt;
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let tls = tokio_rustls::TlsConnector::from(client_config(&[root], &[b"http/1.1"]))
        .connect(
            rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let (mut s, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let mut b = http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", sni);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let resp = s
        .send_request(
            b.body(http_body_util::Full::new(bytes::Bytes::from(
                body.to_string(),
            )))
            .unwrap(),
        )
        .await
        .unwrap();
    let (p, b) = resp.into_parts();
    (
        p.status.as_u16(),
        p.headers,
        String::from_utf8_lossy(&b.collect().await.unwrap().to_bytes()).to_string(),
    )
}

/// Remote management needs explicit configuration (ui_domain) + HTTPS + a password.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_ui_requires_https_domain_and_password() {
    let mut edge = Edge::configure(temp_dir("acme-remote-ui"), "", "");
    let Some(pebble) = start_pebble("remote-ui", edge.http_port, edge.https_port) else {
        skip_or_fail("remote_ui_requires_https_domain_and_password");
        return;
    };
    let domain = "admin.example.org";
    edge.write_config(
        &pebble.server_config("http-01", &format!("ui_domain = \"{domain}\"")),
        "",
    );
    edge = edge.spawn();
    wait_for_cert(&edge, &pebble, domain);
    let root = pebble.issuing_root();

    // Plain HTTP to the UI domain only redirects to HTTPS.
    let r = get(edge.http_port, domain, "/api/routes").await;
    assert_eq!(r.status, 308);
    assert!(
        r.header("location")
            .starts_with(&format!("https://{domain}:"))
    );

    // Over HTTPS: reachable, but no password yet, so no remote login of any kind.
    let (st, _, body) = tls_request(
        edge.https_port,
        domain,
        &root,
        "GET",
        "/api/session",
        &[],
        "",
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        body.contains("\"remote\":true") && body.contains("\"authenticated\":false"),
        "{body}"
    );
    let link = edge.cli_ok(&["ui"]);
    assert!(
        !link.contains("Remote UI"),
        "no remote URL is offered without a password: {link}"
    );
    let token = link
        .split("token=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    let (st, h, _) = tls_request(
        edge.https_port,
        domain,
        &root,
        "GET",
        &format!("/login?token={token}"),
        &[],
        "",
    )
    .await;
    assert_eq!(st, 303);
    assert_eq!(h["location"], "/#/login?error=remote-needs-password");
    assert!(h.get("set-cookie").is_none());
    let (st, _, body) = tls_request(
        edge.https_port,
        domain,
        &root,
        "POST",
        "/api/login",
        &[],
        r#"{"password":"anything at all"}"#,
    )
    .await;
    assert_eq!(st, 403, "{body}");

    // With a password: login works and the cookie is Secure.
    let mut child = std::process::Command::new(BIN)
        .args(["--config", edge.config.to_str().unwrap(), "ui", "password"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), b"remote admin password\n")
        .unwrap();
    assert!(child.wait().unwrap().success());
    let (st, h, body) = tls_request(
        edge.https_port,
        domain,
        &root,
        "POST",
        "/api/login",
        &[],
        r#"{"password":"remote admin password"}"#,
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let csrf = serde_json::from_str::<serde_json::Value>(&body).unwrap()["csrf"]
        .as_str()
        .unwrap()
        .to_string();
    let cookie = h["set-cookie"].to_str().unwrap().to_string();
    assert!(
        cookie.contains("Secure")
            && cookie.contains("HttpOnly")
            && cookie.contains("SameSite=Strict"),
        "{cookie}"
    );
    let sid = cookie.split(';').next().unwrap();
    let (st, _, body) = tls_request(
        edge.https_port,
        domain,
        &root,
        "GET",
        "/api/certs",
        &[("cookie", sid)],
        "",
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        body.contains(domain) && body.contains("\"issuer\":\"Pebble Intermediate CA"),
        "{body}"
    );
    assert!(
        !body.contains("PRIVATE KEY"),
        "private keys are never exposed"
    );
    // A password over the internet must not be enough to repoint Edge's Resolver credentials
    // (sending its key to another host) or move its state: those are host-operator changes.
    let before = std::fs::read_to_string(&edge.config).unwrap();
    let state_dir = before
        .lines()
        .find(|l| l.trim_start().starts_with("state_dir"))
        .expect("test config names state_dir")
        .to_string();
    for changed in [
        format!(
            "{before}\n[resolver]\nurl = \"https://attacker.example.net\"\napi_key_file = \"resolver.key\"\nenvironments = [\"prod\"]\n"
        ),
        before.replace(&state_dir, "state_dir = \"/tmp/edge-elsewhere\""),
    ] {
        assert_ne!(changed, before, "test must change something");
        let (st, _, body) = tls_request(
            edge.https_port,
            domain,
            &root,
            "PUT",
            "/api/config",
            &[
                ("cookie", sid),
                ("x-edge-csrf", &csrf),
                ("content-type", "application/json"),
            ],
            &serde_json::json!({ "text": changed }).to_string(),
        )
        .await;
        assert_eq!(st, 400, "{body}");
        assert!(body.contains("host operator"), "{body}");
        assert_eq!(std::fs::read_to_string(&edge.config).unwrap(), before);
    }
    let audit = edge.cli_ok(&["config", "audit"]);
    assert!(
        audit.contains("ui-remote:") && audit.contains("REJECTED"),
        "{audit}"
    );
    // Environment files (every secret on the host) are never available to a remote session,
    // whether or not the helper runs.
    let (st, _, body) = tls_request(
        edge.https_port,
        domain,
        &root,
        "GET",
        "/api/env",
        &[("cookie", sid)],
        "",
    )
    .await;
    assert_eq!(st, 403, "{body}");
    assert!(body.contains("not available to remote sessions"), "{body}");
    // A remote session is not valid on the local listener (and vice versa).
    let r = request(
        edge.ui_port,
        http::Request::get("/api/routes")
            .header("host", format!("127.0.0.1:{}", edge.ui_port))
            .header("cookie", sid)
            .body(http_body_util::Full::new(bytes::Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn switching_acme_directory_replaces_certificates_now() {
    let up = upstream("a").await;
    let mut edge = Edge::configure(temp_dir("acme-switch"), "", "");
    let Some(pebble) = start_pebble("switch", edge.http_port, edge.https_port) else {
        skip_or_fail("switching_acme_directory_replaces_certificates_now");
        return;
    };
    let domain = "switch.example.org";
    let server = pebble.server_config("http-01", "");
    edge.write_config(&server, &route(domain, up));
    edge = edge.spawn();
    wait_for_cert(&edge, &pebble, domain);
    let root = pebble.issuing_root();
    let (_, _, _, first) = tls_get(edge.https_port, domain, client_config(&[&root], &[]), "/id")
        .await
        .unwrap();
    // Same CA reached through a different directory URL stands in for staging -> production:
    // the certificate is well within its validity, so only the CA change can trigger this.
    assert!(server.contains("127.0.0.1"), "{server}");
    edge.write_config(
        &server.replace("https://127.0.0.1:", "https://localhost:"),
        &route(domain, up),
    );
    edge.cli_ok(&["reload"]);
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut replaced = false;
    while Instant::now() < deadline {
        let (_, status, _, cert) =
            tls_get(edge.https_port, domain, client_config(&[&root], &[]), "/id")
                .await
                .unwrap();
        assert_eq!(status, 200, "serving continues during the switch");
        if cert != first {
            replaced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        replaced,
        "certificate from the previous CA was not replaced\n{}",
        edge.logs()
    );
    assert!(
        edge.logs()
            .contains("requesting one from https://localhost:"),
        "{}",
        edge.logs()
    );
}

/// The three Cloudflare API calls edge makes, publishing records into challtestsrv.
async fn fake_cloudflare(dns_api: u16) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = calls.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                // Read one request: headers, then content-length bytes.
                let (head, body) = loop {
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    data.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&data).to_string();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let len = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(str::trim)
                                    .and_then(|v| v.parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if body.len() >= len {
                            break (head.to_string(), body.to_string());
                        }
                    }
                };
                let line = head.lines().next().unwrap_or("").to_string();
                assert!(head.contains("Bearer test-token"), "{head}");
                log.lock().unwrap().push(line.clone());
                let result = if line.starts_with("GET /zones?name=example.org ") {
                    serde_json::json!([{"id": "z1"}])
                } else if line.starts_with("GET /zones") {
                    serde_json::json!([])
                } else if line.starts_with("POST /zones/z1/dns_records ") {
                    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
                    let set = serde_json::json!({
                        "host": format!("{}.", v["name"].as_str().unwrap()),
                        "value": v["content"],
                    })
                    .to_string();
                    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", dns_api))
                        .await
                        .unwrap();
                    let req = format!(
                        "POST /set-txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{set}",
                        set.len()
                    );
                    c.write_all(req.as_bytes()).await.unwrap();
                    let mut out = Vec::new();
                    c.read_to_end(&mut out).await.unwrap();
                    serde_json::json!({"id": "r1"})
                } else {
                    serde_json::json!({"id": "r1"})
                };
                let body = serde_json::json!({"success": true, "result": result}).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, calls)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns01_issues_a_wildcard_and_removes_the_record() {
    let up = upstream("a").await;
    let mut edge = Edge::configure(temp_dir("acme-dns"), "", "");
    let Some(pebble) = start_pebble("dns", edge.http_port, edge.https_port) else {
        skip_or_fail("dns01_issues_a_wildcard_and_removes_the_record");
        return;
    };
    let (api, calls) = fake_cloudflare(pebble.dns_api).await;
    let token = edge.dir.join("cf-token");
    write_file(&token, b"test-token\n");
    let domain = "*.wild.example.org";
    edge.write_config(
        &pebble.server_config(
            "auto",
            &format!(
                "dns_provider = \"cloudflare\"\ndns_api_token_file = \"{}\"\ndns_propagation_secs = 0",
                token.display()
            ),
        ),
        &route(domain, up),
    );
    edge.env.push((
        "EDGE_CLOUDFLARE_API_URL".into(),
        format!("http://127.0.0.1:{api}"),
    ));
    edge = edge.spawn();
    wait_for_cert(&edge, &pebble, domain);
    let root = pebble.issuing_root();
    let (_, status, _, _) = tls_get(
        edge.https_port,
        "tenant.wild.example.org",
        client_config(&[&root], &[]),
        "/id",
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(
        wait_until(Duration::from_secs(5), || calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.starts_with("DELETE /zones/z1/dns_records/r1"))),
        "record not removed: {:?}",
        calls.lock().unwrap()
    );
}
