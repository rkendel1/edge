//! Real @appport/resolver for integration tests (found via $RESOLVER_BIN or PATH).
#![allow(dead_code)]
use super::*;
use serde_json::{Value, json};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

pub struct Resolver {
    pub child: Child,
    pub url: String,
    pub dir: PathBuf,
    pub admin_key: String,
    pub port: u16,
}

impl Drop for Resolver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn resolver_bin() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("RESOLVER_BIN") {
        return Some(PathBuf::from(p));
    }
    std::env::var_os("PATH")?
        .to_str()?
        .split(':')
        .map(|d| Path::new(d).join("resolver"))
        .find(|p| p.is_file())
}

pub fn skip(test: &str) {
    if std::env::var("EDGE_REQUIRE_RESOLVER").as_deref() == Ok("1") {
        panic!("{test}: resolver CLI not found and EDGE_REQUIRE_RESOLVER=1");
    }
    eprintln!(
        "SKIP {test}: `resolver` not found (npm i -g @appport/resolver@0.4.3, or set RESOLVER_BIN)"
    );
}

pub fn write_secret_file(path: &Path, content: &str) {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    std::io::Write::write_all(&mut f, content.as_bytes()).unwrap();
}

pub fn start_resolver(tag: &str) -> Option<Resolver> {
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
        port,
    })
}

impl Resolver {
    /// Call a capability with a key (passed to curl through a 0600 header file, not argv).
    pub fn call(&self, key: &str, capability: &str, input: Value) -> Value {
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
    pub fn admin(&self, capability: &str, input: Value) -> Value {
        let v = self.call(&self.admin_key.clone(), capability, input);
        assert_eq!(v["ok"], true, "{capability}: {v}");
        v["output"].clone()
    }
    /// Create an API key with grants; returns the key material (kept in memory only).
    pub fn key(&self, name: &str, grants: &[(&[&str], &str)]) -> String {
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

impl Resolver {
    /// Stop the server process (state on disk is kept).
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
    /// Start it again on the same port and state.
    pub fn restart(&mut self) {
        self.stop();
        let bin = resolver_bin().unwrap();
        self.child = Command::new(&bin)
            .args([
                "serve",
                "--dir",
                self.dir.join("data").to_str().unwrap(),
                "--port",
                &self.port.to_string(),
                "--host",
                "127.0.0.1",
            ])
            .env("RESOLVER_ENV", "development")
            .env("RESOLVER_LOG_LEVEL", "warn")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let url = self.url.clone();
        assert!(wait_until(Duration::from_secs(30), || Command::new("curl")
            .args(["-sf", &format!("{url}/_resolver/health")])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)));
    }
}
