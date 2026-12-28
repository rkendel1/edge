mod common;
use common::tls::*;
use common::*;
use std::path::Path;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_certificate_sni_alpn_and_redirect() {
    let up = upstream("a").await;
    let dir = temp_dir("tls");
    let (c, k) = self_signed(&dir, &["app.example.com"], "app");
    let routes = format!(
        "[[route]]\nname = \"app\"\ndomains = [\"app.example.com\"]\ntls = \"manual\"\ncert_file = \"{}\"\nkey_file = \"{}\"\nupstreams = [\"http://127.0.0.1:{up}\"]\n",
        c.display(),
        k.display()
    );
    let edge = Edge::configure(dir.clone(), "", &routes).spawn();

    // HTTP/2 over TLS, proxied with X-Forwarded-Proto https.
    let (alpn, status, body, _) = tls_get(
        edge.https_port,
        "app.example.com",
        client_config(&[&c], &[b"h2", b"http/1.1"]),
        "/echo",
    )
    .await
    .unwrap();
    assert_eq!(alpn, b"h2");
    assert_eq!(status, 200);
    assert!(
        body.contains("xfp=https") && body.contains("host=app.example.com"),
        "{body}"
    );
    // HTTP/1.1 over TLS works too.
    let (alpn, status, _, _) = tls_get(
        edge.https_port,
        "app.example.com",
        client_config(&[&c], &[b"http/1.1"]),
        "/id",
    )
    .await
    .unwrap();
    assert_eq!((alpn.as_slice(), status), (&b"http/1.1"[..], 200));
    // Unknown SNI: handshake refused (no default certificate leaks).
    let err = tls_get(
        edge.https_port,
        "other.example.com",
        client_config(&[&c], &[]),
        "/",
    )
    .await
    .unwrap_err();
    assert!(err.contains("handshake"), "{err}");
    // Plain HTTP redirects to HTTPS, preserving path, query, and the non-default port.
    let r = get(edge.http_port, "app.example.com", "/a/b?c=1").await;
    assert_eq!(r.status, 308);
    assert_eq!(
        r.header("location"),
        format!("https://app.example.com:{}/a/b?c=1", edge.https_port)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_picks_up_replaced_certificate_and_rejects_broken_one() {
    let up = upstream("a").await;
    let dir = temp_dir("tlsreload");
    let (c, k) = self_signed(&dir, &["app.example.com"], "v1");
    let route = |c: &Path, k: &Path| {
        format!(
            "[[route]]\nname = \"app\"\ndomains = [\"app.example.com\"]\ntls = \"manual\"\ncert_file = \"{}\"\nkey_file = \"{}\"\nupstreams = [\"http://127.0.0.1:{up}\"]\n",
            c.display(),
            k.display()
        )
    };
    let edge = Edge::configure(dir.clone(), "", &route(&c, &k)).spawn();
    let (_, _, _, cert1) = tls_get(
        edge.https_port,
        "app.example.com",
        client_config(&[&c], &[]),
        "/id",
    )
    .await
    .unwrap();

    // Broken pair (key from another cert): validate + reload refuse, old cert keeps serving.
    let (c2, k2) = self_signed(&dir, &["app.example.com"], "v2");
    edge.write_config("", &route(&c2, &k));
    assert!(!edge.cli(&["validate"]).status.success());
    assert!(!edge.cli(&["reload"]).status.success());
    let (_, _, _, still) = tls_get(
        edge.https_port,
        "app.example.com",
        client_config(&[&c], &[]),
        "/id",
    )
    .await
    .unwrap();
    assert_eq!(still, cert1);

    // Correct new pair is picked up without restart.
    edge.write_config("", &route(&c2, &k2));
    edge.cli_ok(&["reload"]);
    let (_, status, _, cert2) = tls_get(
        edge.https_port,
        "app.example.com",
        client_config(&[&c2], &[]),
        "/id",
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_ne!(cert2, cert1);
    let out = edge.cli_ok(&["cert", "list"]);
    assert!(
        out.contains("app.example.com") && out.contains("manual") && out.contains("valid"),
        "{out}"
    );
}
