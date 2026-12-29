//! Pebble (Let's Encrypt's RFC 8555 test CA) for integration tests.
#![allow(dead_code)]
use super::*;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub struct Pebble {
    children: Vec<Child>,
    directory: String,
    management: u16,
    /// challtestsrv's management API (sets DNS records).
    pub dns_api: u16,
    minica: PathBuf,
    dir: PathBuf,
}

impl Drop for Pebble {
    fn drop(&mut self) {
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

pub fn pebble_bins() -> Option<(PathBuf, PathBuf, PathBuf)> {
    let bin = std::env::var_os("PEBBLE_BIN_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var("HOME").unwrap_or_default()).join("go/bin"));
    let (p, c) = (bin.join("pebble"), bin.join("pebble-challtestsrv"));
    // Test certificates ship in the pebble module source.
    let certs = std::env::var_os("PEBBLE_CERTS_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            let modroot = PathBuf::from(std::env::var("HOME").unwrap_or_default())
                .join("go/pkg/mod/github.com/letsencrypt/pebble");
            let mut v: Vec<_> = std::fs::read_dir(modroot)
                .ok()?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.to_string_lossy().contains("/v2@"))
                .collect();
            v.sort();
            v.pop().map(|p| p.join("test/certs"))
        })?;
    if p.is_file() && c.is_file() && certs.join("pebble.minica.pem").is_file() {
        Some((p, c, certs))
    } else {
        None
    }
}

pub fn skip_or_fail(test: &str) -> bool {
    if std::env::var("EDGE_REQUIRE_PEBBLE").as_deref() == Ok("1") {
        panic!("{test}: pebble binaries not found and EDGE_REQUIRE_PEBBLE=1");
    }
    eprintln!(
        "SKIP {test}: pebble / pebble-challtestsrv not found (go install github.com/letsencrypt/pebble/v2/cmd/...@latest)"
    );
    true
}

pub fn wait_port(port: u16) {
    // Generous: with every test binary running at once, a cold start can take over 10 s.
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("port {port} did not open");
}

/// Start challtestsrv (DNS) + pebble validating against the given HTTP/TLS ports.
pub fn start_pebble(tag: &str, http_port: u16, tls_port: u16) -> Option<Pebble> {
    let (pebble, chall, certs) = pebble_bins()?;
    let dir = temp_dir(&format!("pebble-{tag}"));
    let (dns, chall_mgmt, acme, mgmt) = (free_port(), free_port(), free_port(), free_port());
    let mut children = Vec::new();
    children.push(
        Command::new(chall)
            .args([
                "-defaultIPv4",
                "127.0.0.1",
                "-defaultIPv6",
                "",
                "-dnsserver",
                &format!("127.0.0.1:{dns}"),
                "-management",
                &format!("127.0.0.1:{chall_mgmt}"),
            ])
            .args(["-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", ""])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?,
    );
    let cfg = serde_json::json!({"pebble": {
        "listenAddress": format!("127.0.0.1:{acme}"),
        "managementListenAddress": format!("127.0.0.1:{mgmt}"),
        "certificate": certs.join("localhost/cert.pem"),
        "privateKey": certs.join("localhost/key.pem"),
        "httpPort": http_port,
        "tlsPort": tls_port,
        "ocspResponderURL": "",
        "externalAccountBindingRequired": false,
        "keyAlgorithm": "ecdsa",
    }});
    let cfg_path = dir.join("pebble.json");
    std::fs::write(&cfg_path, cfg.to_string()).unwrap();
    let log = std::fs::File::create(dir.join("pebble.log")).unwrap();
    children.push(
        Command::new(pebble)
            .args([
                "-config",
                cfg_path.to_str().unwrap(),
                "-dnsserver",
                &format!("127.0.0.1:{dns}"),
            ])
            .env("PEBBLE_VA_NOSLEEP", "1")
            .env("PEBBLE_WFE_NONCEREJECT", "0")
            .env("PEBBLE_AUTHZREUSE", "0")
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .ok()?,
    );
    // Pebble resolves challenge names through challtestsrv over TCP: until its DNS port is
    // open, validation fails with "connection refused" and edge backs off for 60 s.
    wait_port(dns);
    wait_port(acme);
    wait_port(mgmt);
    wait_port(chall_mgmt);
    Some(Pebble {
        children,
        directory: format!("https://127.0.0.1:{acme}/dir"),
        management: mgmt,
        dns_api: chall_mgmt,
        minica: certs.join("pebble.minica.pem"),
        dir,
    })
}

impl Pebble {
    pub fn server_config(&self, challenge: &str, extra: &str) -> String {
        format!(
            "acme_directory = \"{}\"\nacme_ca_root = \"{}\"\nacme_challenge = \"{challenge}\"\ncert_check_interval_secs = 1\n{extra}",
            self.directory,
            self.minica.display()
        )
    }
    /// Pebble's (per-run) issuing root, so test clients can verify served certificates.
    pub fn issuing_root(&self) -> PathBuf {
        let out = self.dir.join("root.pem");
        let o = Command::new("curl")
            .args([
                "-sf",
                "--cacert",
                self.minica.to_str().unwrap(),
                &format!("https://127.0.0.1:{}/roots/0", self.management),
                "-o",
                out.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(o.success(), "fetch pebble root");
        out
    }
    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("pebble.log")).unwrap_or_default()
    }
}

pub fn wait_for_cert(edge: &Edge, pebble: &Pebble, domain: &str) {
    let ok = wait_until(Duration::from_secs(60), || {
        let o = edge.cli(&["cert", "list"]);
        let s = String::from_utf8_lossy(&o.stdout).to_string();
        s.lines().any(|l| {
            l.starts_with(domain)
                && l.contains("acme")
                && l.contains(" valid ")
                && !l.contains("1970")
        })
    });
    assert!(
        ok,
        "no certificate for {domain}\n--- edge ---\n{}\n--- pebble ---\n{}",
        edge.logs(),
        pebble.log()
    );
}
