//! Resolver over HTTPS (ADR-0003, readiness B-1003).
//!
//! Topology: the real @appport/resolver (plain HTTP on loopback, as it ships) behind a
//! second Edge instance terminating TLS with a certificate from a private test CA. The
//! Edge under test reaches it as https://localhost:<port> and must verify the chain and
//! the host name. Verification is never disabled. This is loopback, not a public VPS.

mod common;
use common::resolver::*;
use common::*;

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Pki {
    ca: PathBuf,
    other_ca: PathBuf,
    localhost: (PathBuf, PathBuf),
    wrong_name: (PathBuf, PathBuf),
}

fn pki(dir: &Path) -> Pki {
    let mk_ca = |cn: &str| {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        p.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = p.self_signed(&key).unwrap();
        (p, key, cert)
    };
    let (ca_params, ca_key, ca_cert) = mk_ca("edge test private CA");
    let (_, _, other_cert) = mk_ca("unrelated CA");
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf = |names: &[&str], tag: &str| {
        let p =
            rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = p.signed_by(&key, &issuer).unwrap();
        let (c, k) = (
            dir.join(format!("{tag}.crt")),
            dir.join(format!("{tag}.key")),
        );
        std::fs::write(&c, cert.pem()).unwrap();
        std::fs::write(&k, key.serialize_pem()).unwrap();
        (c, k)
    };
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, ca_cert.pem()).unwrap();
    let other_ca = dir.join("other-ca.pem");
    std::fs::write(&other_ca, other_cert.pem()).unwrap();
    Pki {
        ca,
        other_ca,
        localhost: leaf(&["localhost"], "localhost"),
        wrong_name: leaf(&["wrong.example"], "wrong"),
    }
}

/// A TLS terminator (another Edge) in front of the Resolver, serving `cert` for SNI localhost.
fn tls_front(tag: &str, resolver_port: u16, cert: &(PathBuf, PathBuf)) -> Edge {
    let routes = format!(
        "[[route]]\nname = \"resolver\"\ndomains = [\"localhost\"]\ntls = \"manual\"\ncert_file = \"{}\"\nkey_file = \"{}\"\nupstreams = [\"http://127.0.0.1:{resolver_port}\"]\n",
        cert.0.display(),
        cert.1.display()
    );
    Edge::start(tag, "", &routes)
}

fn client(tag: &str, url: &str, key_file: &Path, ca_file: Option<&Path>, timeout: u64) -> Edge {
    let dir = temp_dir(tag);
    let www = dir.join("www");
    write_file(&www.join("index.html"), b"proxy still serving");
    let ca = ca_file
        .map(|c| format!("ca_file = \"{}\"\n", c.display()))
        .unwrap_or_default();
    let text = format!(
        "[[route]]\nname = \"site\"\ntls = \"off\"\nroot = \"{}\"\n\n[resolver]\nurl = \"{url}\"\napi_key_file = \"{}\"\ntimeout_secs = {timeout}\nenvironments = [\"dev\", \"prod\"]\n{ca}",
        www.display(),
        key_file.display()
    );
    Edge::configure(dir, "", &text).spawn()
}

fn status(edge: &Edge) -> Value {
    let o = edge.cli(&["doctor", "--json"]);
    serde_json::from_slice(&o.stdout).unwrap()
}

fn check(v: &Value, name: &str) -> Value {
    v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["section"] == "resolver" && c["name"] == name)
        .cloned()
        .unwrap_or(Value::Null)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn https_resolver_verification_and_failure_modes() {
    let Some(mut r) = start_resolver("https") else {
        skip("https_resolver_verification_and_failure_modes");
        return;
    };
    r.admin("resolver.put", json!({"ref":"ref://prod/database/url","kind":"value","binding":{"value":"postgres://prod-db/app"},"expectedRevision":0}));
    let edge_key = r.key(
        "edge",
        &[
            (&["read", "write"], "ref://dev/*"),
            (&["read", "write"], "ref://prod/*"),
        ],
    );
    let dir = temp_dir("https-pki");
    let pki = pki(&dir);
    let kf = dir.join("edge.key");
    write_secret_file(&kf, &edge_key);
    let front = tls_front("https-front", r.port, &pki.localhost);
    let url = format!("https://localhost:{}", front.https_port);

    // 1. Trusted private CA + correct host name: works end to end over TLS.
    let ok = client("https-ok", &url, &kf, Some(&pki.ca), 5);
    let v = status(&ok);
    assert_eq!(check(&v, "reachable")["level"], "PASS", "{v}");
    assert_eq!(check(&v, "authentication")["level"], "PASS", "{v}");
    assert!(
        check(&v, "transport")["detail"]
            .as_str()
            .unwrap()
            .contains("verification"),
        "{v}"
    );
    let out = ok.cli_ok(&[
        "vars",
        "set",
        "DATABASE_URL",
        "ref://prod/database/url",
        "--app",
        "shop",
        "--env",
        "prod",
    ]);
    assert!(out.contains("revision 1"), "{out}");
    assert!(ok.cli_ok(&["vars", "list"]).contains("value r1"));

    // 2. No private CA configured: the public roots do not trust it -> refused.
    let untrusted = client("https-untrusted", &url, &kf, None, 5);
    let v = status(&untrusted);
    assert_eq!(check(&v, "reachable")["level"], "FAIL");
    let d = check(&v, "reachable")["detail"]
        .as_str()
        .unwrap()
        .to_lowercase();
    assert!(
        d.contains("certificate") || d.contains("unknownissuer") || d.contains("issuer"),
        "{d}"
    );
    // 3. A different CA: refused.
    let other = client("https-otherca", &url, &kf, Some(&pki.other_ca), 5);
    assert_eq!(check(&status(&other), "reachable")["level"], "FAIL");
    // 4. Trusted CA but the certificate is for another name: refused (hostname verification).
    let front_wrong = tls_front("https-front-wrong", r.port, &pki.wrong_name);
    let wrong = client(
        "https-wrongname",
        &format!("https://localhost:{}", front_wrong.https_port),
        &kf,
        Some(&pki.ca),
        5,
    );
    let v = status(&wrong);
    assert_eq!(check(&v, "reachable")["level"], "FAIL", "{v}");
    assert!(
        check(&v, "reachable")["detail"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("not valid for name")
            || check(&v, "reachable")["detail"]
                .as_str()
                .unwrap()
                .to_lowercase()
                .contains("name"),
        "{v}"
    );
    // 5. Unreadable ca_file never falls back to other trust.
    let missing_ca = client(
        "https-missingca",
        &url,
        &kf,
        Some(&dir.join("does-not-exist.pem")),
        5,
    );
    assert_eq!(check(&status(&missing_ca), "reachable")["level"], "FAIL");
    // 6. DNS failure.
    let dns = client(
        "https-dns",
        "https://resolver.invalid:4443",
        &kf,
        Some(&pki.ca),
        5,
    );
    let v = status(&dns);
    assert_eq!(check(&v, "reachable")["level"], "FAIL");
    assert_eq!(
        v["edge"], "PASS",
        "a Resolver problem is not an Edge failure: {v}"
    );
    // 7. Invalid credentials fail closed with a clear cause.
    let bad_kf = dir.join("bad.key");
    write_secret_file(&bad_kf, "app_live_000000_definitelynotavalidkey");
    let badkey = client("https-badkey", &url, &bad_kf, Some(&pki.ca), 5);
    let v = status(&badkey);
    assert_eq!(check(&v, "authentication")["level"], "FAIL", "{v}");
    let o = badkey.cli(&["vars", "list"]);
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("UNAUTHORIZED")
            || String::from_utf8_lossy(&o.stderr).contains("rejected"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );

    // 8. Resolver restart: Edge recovers without being restarted; proxying never stops.
    r.stop();
    let o = ok.cli(&["vars", "list"]);
    assert!(!o.status.success());
    assert_eq!(
        get(ok.http_port, "x", "/").await.text(),
        "proxy still serving"
    );
    r.restart();
    let t = Instant::now();
    let mut recovered = false;
    while t.elapsed() < Duration::from_secs(10) {
        if ok.cli(&["vars", "list"]).status.success() {
            recovered = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        recovered,
        "Edge did not recover after the Resolver restarted"
    );
    // The very first call after a restart must succeed (no stale pooled connection error).
    r.restart();
    let first = ok.cli(&["vars", "list"]);
    assert!(
        first.status.success(),
        "first call after Resolver restart failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
}

/// Timeouts and malformed responses, using hostile fake servers (no Resolver needed).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timeouts_and_malformed_responses_fail_closed() {
    let dir = temp_dir("resolver-hostile");
    let kf = dir.join("k");
    write_secret_file(&kf, "app_live_x_y");
    // A server that accepts and never answers.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_port = silent.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            if let Ok((s, _)) = silent.accept().await {
                held.push(s);
            }
        }
    });
    let e = client(
        "hostile-silent",
        &format!("http://127.0.0.1:{silent_port}"),
        &kf,
        None,
        2,
    );
    let t = Instant::now();
    let o = e.cli(&["vars", "list"]);
    let el = t.elapsed();
    assert!(!o.status.success());
    assert!(
        el < Duration::from_secs(5),
        "request timeout not enforced: {el:?}"
    );
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("no answer"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(
        get(e.http_port, "x", "/").await.text(),
        "proxy still serving"
    );

    // Malformed answers: health OK, but the AppPort endpoint returns garbage or wrong shapes.
    for (tag, body) in [
        ("html", "<html>login</html>"),
        ("json-no-envelope", "{\"hello\":1}"),
        ("truncated", "{\"ok\":tr"),
    ] {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let body = body.to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    continue;
                };
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let (ct, b) = if req.starts_with("GET /_resolver/health") {
                        (
                            "application/json",
                            "{\"status\":\"ok\",\"instance\":\"fake\"}".to_string(),
                        )
                    } else {
                        ("text/html", body)
                    };
                    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: {ct}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{b}", b.len()).as_bytes()).await;
                });
            }
        });
        let e = client(
            &format!("hostile-{tag}"),
            &format!("http://127.0.0.1:{port}"),
            &kf,
            None,
            2,
        );
        let o = e.cli(&["vars", "list"]);
        let err = String::from_utf8_lossy(&o.stderr).to_string();
        assert!(!o.status.success(), "{tag}: accepted a malformed answer");
        assert!(
            err.contains("AppPort envelope") || err.contains("unexpected answer"),
            "{tag}: {err}"
        );
        let v = status(&e);
        assert_eq!(v["edge"], "PASS", "{tag}");
    }
}
