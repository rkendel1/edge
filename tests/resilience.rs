//! Failure injection: the valid configuration is preserved, unrelated routes keep working,
//! failures are explained, recovery is deterministic.

mod common;
use common::pebble::*;
use common::tls::*;
use common::*;

use serde_json::Value;
use std::process::Command;
use std::time::Duration;

fn proxy_route(name: &str, host: &str, up: &str) -> String {
    format!(
        "[[route]]\nname = \"{name}\"\ndomains = [\"{host}\"]\ntls = \"off\"\nupstreams = [\"{up}\"]\n"
    )
}

/// Many writers at once (CLI processes): every change lands exactly once, the file stays valid.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_configuration_changes_are_serialized() {
    let up = upstream("a").await;
    let edge = Edge::start("concurrent", "", "");
    let children: Vec<_> = (0..16)
        .map(|i| {
            Command::new(BIN)
                .args([
                    "--config",
                    edge.config.to_str().unwrap(),
                    "expose",
                    &format!("app{i}"),
                    &format!("127.0.0.1:{up}"),
                    "--domain",
                    &format!("app{i}.example.com"),
                    "--no-tls",
                ])
                .output()
        })
        .collect();
    // (spawned sequentially above for portability; now run them truly in parallel)
    drop(children);
    let handles: Vec<_> = (16..48)
        .map(|i| {
            let cfg = edge.config.clone();
            std::thread::spawn(move || {
                Command::new(BIN)
                    .args([
                        "--config",
                        cfg.to_str().unwrap(),
                        "expose",
                        &format!("app{i}"),
                        &format!("127.0.0.1:{up}"),
                        "--domain",
                        &format!("app{i}.example.com"),
                        "--no-tls",
                    ])
                    .output()
                    .unwrap()
            })
        })
        .collect();
    for h in handles {
        let o = h.join().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    let routes: Value = serde_json::from_str(&edge.cli_ok(&["route", "list", "--json"])).unwrap();
    assert_eq!(routes.as_array().unwrap().len(), 48, "no lost updates");
    edge.cli_ok(&["validate"]);
    for i in [0, 17, 47] {
        assert_eq!(
            get(edge.http_port, &format!("app{i}.example.com"), "/id")
                .await
                .text(),
            "a"
        );
    }
    // The initial file plus 47 later versions: every change archived its predecessor.
    assert_eq!(
        edge.cli_ok(&["config", "history"]).lines().count(),
        48,
        "one archived version per change"
    );
}

/// max_connections: extra connections are refused; existing ones keep working; capacity recovers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_exhaustion_is_bounded() {
    let up = upstream("a").await;
    let edge = Edge::start(
        "connlimit",
        "max_connections = 4",
        &proxy_route("app", "x", &format!("http://127.0.0.1:{up}")),
    );
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(
            tokio::net::TcpStream::connect(("127.0.0.1", edge.http_port))
                .await
                .unwrap(),
        );
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    // A fifth connection is accepted by the kernel and closed by edge without a response.
    let r = raw(
        edge.http_port,
        "GET /id HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r.is_empty(),
        "over-limit connection should be closed, got: {r}"
    );
    // A held connection still works.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let s = &mut held[0];
    s.write_all(b"GET /id HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf).ends_with("a"));
    drop(held);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        get(edge.http_port, "x", "/id").await.text(),
        "a",
        "capacity recovers"
    );
    assert!(edge.logs().contains("max_connections (4) reached"));
}

/// The management UI cannot bind: the server still serves traffic and diagnostics say why.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ui_port_unavailable_does_not_stop_the_server() {
    let up = upstream("a").await;
    let dir = temp_dir("ui-busy");
    let e = Edge::configure(
        dir,
        "",
        &proxy_route("app", "x", &format!("http://127.0.0.1:{up}")),
    );
    let squatter = std::net::TcpListener::bind(("127.0.0.1", e.ui_port)).unwrap();
    let edge = e.spawn();
    assert_eq!(get(edge.http_port, "x", "/id").await.text(), "a");
    assert!(edge.logs().contains("management UI disabled"));
    let status = edge.cli_ok(&["status"]);
    assert!(status.contains("ui off"), "{status}");
    let d: Value = serde_json::from_slice(&edge.cli(&["doctor", "--json"]).stdout).unwrap();
    let ui = d["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "web UI")
        .unwrap()
        .clone();
    assert_eq!(ui["level"], "WARN", "{ui}");
    drop(squatter);
}

/// An upstream whose host name does not resolve fails fast with 502; other routes are unaffected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_dns_failure_is_isolated() {
    let up = upstream("a").await;
    let routes = format!(
        "{}\n{}",
        proxy_route(
            "good",
            "good.example.com",
            &format!("http://127.0.0.1:{up}")
        ),
        proxy_route("bad", "bad.example.com", "http://upstream.invalid:8080")
    );
    let edge = Edge::start("dnsfail", "connect_timeout_secs = 3", &routes);
    let t = std::time::Instant::now();
    assert_eq!(
        get(edge.http_port, "bad.example.com", "/").await.status,
        502
    );
    assert!(t.elapsed() < Duration::from_secs(5));
    assert_eq!(
        get(edge.http_port, "good.example.com", "/id").await.text(),
        "a"
    );
    let h = edge.cli_ok(&["health"]);
    assert!(h.contains("DOWN http://upstream.invalid:8080"), "{h}");
}

/// Crash debris and corrupt files: a writer killed mid-write leaves a temp file; a damaged
/// certificate bundle is detected, the domain is reissued, other routes keep working.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_writes_and_corrupt_certificate_recover() {
    let up = upstream("a").await;
    let mut edge = Edge::configure(temp_dir("interrupted"), "", "");
    let Some(pebble) = start_pebble("interrupted", edge.http_port, edge.https_port) else {
        skip_or_fail("interrupted_writes_and_corrupt_certificate_recover");
        return;
    };
    let domain = "crash.example.org";
    let routes = format!(
        "[[route]]\nname = \"secure\"\ndomains = [\"{domain}\"]\nupstreams = [\"http://127.0.0.1:{up}\"]\n\n{}",
        proxy_route(
            "plain",
            "plain.example.com",
            &format!("http://127.0.0.1:{up}")
        )
    );
    edge.write_config(&pebble.server_config("http-01", ""), &routes);
    edge = edge.spawn();
    wait_for_cert(&edge, &pebble, domain);
    edge.kill9();
    // Debris of writers killed between "write temp" and "rename", plus a truncated bundle.
    let certs = edge.dir.join("state/certs");
    std::fs::write(
        edge.dir.join(".edge.toml.tmp-99999"),
        "[[route]]\nname = \"half",
    )
    .unwrap();
    std::fs::write(certs.join(format!(".{domain}.pem.tmp-99999")), "-----BEGIN").unwrap();
    let bundle = certs.join(format!("{domain}.pem"));
    let full = std::fs::read(&bundle).unwrap();
    std::fs::write(&bundle, &full[..full.len() / 2]).unwrap();
    edge = edge.spawn();
    // Unrelated routes are unaffected; the damaged certificate is reported, then reissued.
    assert_eq!(
        get(edge.http_port, "plain.example.com", "/id").await.text(),
        "a"
    );
    assert!(
        edge.logs().contains("is unusable and will be replaced"),
        "{}",
        edge.logs()
    );
    wait_for_cert(&edge, &pebble, domain);
    let root = pebble.issuing_root();
    let (_, st, _, _) = tls_get(edge.https_port, domain, client_config(&[&root], &[]), "/id")
        .await
        .unwrap();
    assert_eq!(st, 200);
    edge.cli_ok(&["validate"]);
    // Later writes are unaffected by the debris.
    edge.cli_ok(&["route", "update", "plain", "--health-path", "/health"]);
}

/// Disk full: config changes and certificate writes fail cleanly; the valid config survives.
/// Needs root to mount a tiny tmpfs; prints SKIP otherwise (recorded in BACKLOG B-1007).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disk_exhaustion_preserves_valid_configuration() {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!(
            "SKIP disk_exhaustion_preserves_valid_configuration: needs root to mount a tmpfs"
        );
        return;
    }
    let up = upstream("a").await;
    let dir = temp_dir("diskfull");
    let mnt = dir.join("fs");
    std::fs::create_dir_all(&mnt).unwrap();
    let ok = Command::new("mount")
        .args([
            "-t",
            "tmpfs",
            "-o",
            "size=1m",
            "tmpfs",
            mnt.to_str().unwrap(),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!("SKIP disk_exhaustion_preserves_valid_configuration: tmpfs mount not permitted");
        return;
    }
    struct Unmount(std::path::PathBuf);
    impl Drop for Unmount {
        fn drop(&mut self) {
            let _ = Command::new("umount").arg("-l").arg(&self.0).status();
        }
    }
    let _guard = Unmount(mnt.clone());
    let mut e = Edge::configure(
        mnt.clone(),
        "",
        &proxy_route("app", "x", &format!("http://127.0.0.1:{up}")),
    );
    e.log = dir.join("edge.log"); // keep logs off the full disk
    let edge = e.spawn();
    let before = std::fs::read(&edge.config).unwrap();
    // Fill the filesystem.
    let filler = mnt.join("filler");
    let _ = Command::new("dd")
        .args([
            "if=/dev/zero",
            &format!("of={}", filler.display()),
            "bs=64k",
            "count=64",
        ])
        .output();
    let o = edge.cli(&[
        "expose",
        "big",
        "4000",
        "--domain",
        "big.example.com",
        "--no-tls",
    ]);
    assert!(!o.status.success(), "write on a full disk must fail");
    let err = String::from_utf8_lossy(&o.stderr).to_lowercase();
    assert!(err.contains("no space") || err.contains("cannot"), "{err}");
    assert_eq!(
        std::fs::read(&edge.config).unwrap(),
        before,
        "the valid configuration is untouched"
    );
    assert_eq!(
        get(edge.http_port, "x", "/id").await.text(),
        "a",
        "serving continues"
    );
    let tmp_debris: Vec<_> = std::fs::read_dir(&mnt)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(tmp_debris.is_empty(), "no temp files left behind");
    let d: Value = serde_json::from_slice(&edge.cli(&["doctor", "--json"]).stdout).unwrap();
    let fs = d["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "free space (state directory)")
        .unwrap()
        .clone();
    assert_eq!(fs["level"], "FAIL", "doctor explains the full disk: {fs}");
    // Recovery is deterministic once space is freed.
    std::fs::remove_file(&filler).unwrap();
    edge.cli_ok(&[
        "expose",
        "big",
        "4000",
        "--domain",
        "big.example.com",
        "--no-tls",
    ]);
}
