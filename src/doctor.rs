//! `edge doctor` (diagnose a configured, possibly running, installation) and
//! `edge preflight` (validate a deployment before the server starts).
//!
//! Rules:
//! - Nothing external is reported reachable unless it was actually contacted.
//!   Things that can only be verified from outside are reported as UNTESTED with the
//!   exact command to run elsewhere.
//! - Resolver is optional: when absent it is INFO; when failing, it is scored as an
//!   *integration* problem, separately from Edge's own health.
//! - No check prints secret material (key files are inspected for permissions only).

use serde::Serialize;
use serde_json::{Value, json};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::config::{Config, ConfigStore, TlsMode};
use crate::util;

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "UPPERCASE")]
pub enum Level {
    Pass,
    Info,
    Warn,
    Fail,
    /// Requires a test from outside this machine; never inferred.
    Untested,
}

#[derive(Serialize, Clone, Debug)]
pub struct Check {
    pub section: &'static str,
    pub name: String,
    pub level: Level,
    pub detail: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub remedy: String,
}

#[derive(Default)]
pub struct Report {
    pub checks: Vec<Check>,
}

impl Report {
    fn add(
        &mut self,
        section: &'static str,
        name: impl Into<String>,
        level: Level,
        detail: impl Into<String>,
        remedy: impl Into<String>,
    ) {
        self.checks.push(Check {
            section,
            name: name.into(),
            level,
            detail: detail.into(),
            remedy: remedy.into(),
        });
    }
    fn worst(&self, integration: bool) -> Level {
        let mut w = Level::Pass;
        for c in self
            .checks
            .iter()
            .filter(|c| (c.section == "resolver") == integration)
        {
            w = match (w, c.level) {
                (_, Level::Fail) | (Level::Fail, _) => Level::Fail,
                (_, Level::Warn) | (Level::Warn, _) => Level::Warn,
                _ => w,
            };
        }
        w
    }
    /// Group checks by section in a fixed order (stable within a section).
    pub fn sort(&mut self) {
        const ORDER: [&str; 9] = [
            "binary",
            "configuration",
            "server",
            "https",
            "management",
            "resolver",
            "filesystem",
            "local",
            "external",
        ];
        self.checks
            .sort_by_key(|c| ORDER.iter().position(|s| *s == c.section).unwrap_or(99));
    }

    pub fn json(&self, kind: &str) -> Value {
        json!({
            "kind": kind,
            "edge": self.worst(false),
            "resolver_integration": if self.checks.iter().any(|c| c.section == "resolver" && c.name == "configured" && c.level == Level::Info) { json!("NOT CONFIGURED") } else { json!(self.worst(true)) },
            "checks": self.checks,
        })
    }
    pub fn print(&self, title: &str) {
        println!("{title}");
        let mut section = "";
        for c in &self.checks {
            if c.section != section {
                section = c.section;
                println!("\n[{section}]");
            }
            let tag = match c.level {
                Level::Pass => "PASS",
                Level::Info => "INFO",
                Level::Warn => "WARN",
                Level::Fail => "FAIL",
                Level::Untested => "UNTESTED",
            };
            println!("  {tag:<8} {:<30} {}", c.name, c.detail);
            if !c.remedy.is_empty() {
                println!("  {:<8} {:<30} -> {}", "", "", c.remedy);
            }
        }
        let j = self.json("");
        println!(
            "\nEdge: {}   Resolver integration: {}",
            j["edge"].as_str().unwrap_or("?"),
            j["resolver_integration"].as_str().unwrap_or("?")
        );
    }
    /// Exit status: Edge failures fail; integration failures only with --strict.
    pub fn failed(&self, strict: bool) -> bool {
        self.worst(false) == Level::Fail || (strict && self.worst(true) == Level::Fail)
    }
}

fn mode_of(p: &Path) -> Option<u32> {
    std::fs::metadata(p)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
}

fn owner_name(uid: u32) -> String {
    std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|t| {
            t.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                (f.get(2) == Some(&uid.to_string().as_str())).then(|| f[0].to_string())
            })
        })
        .unwrap_or_else(|| uid.to_string())
}

fn free_space(p: &Path) -> Option<(u64, u64)> {
    let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).ok()?;
    // SAFETY: statvfs with a valid NUL-terminated path and a zeroed out-struct.
    unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut s) != 0 {
            return None;
        }
        let bsize = s.f_frsize as u64;
        Some((s.f_bavail as u64 * bsize, s.f_blocks as u64 * bsize))
    }
}

fn existing_ancestor(p: &Path) -> PathBuf {
    let mut p = p.to_path_buf();
    while !p.exists() {
        if !p.pop() {
            return PathBuf::from("/");
        }
    }
    p
}

fn days(secs: i64) -> String {
    format!("{} days", secs / 86_400)
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(f)
}

async fn admin(cfg: &Config, path: &str) -> Option<Value> {
    crate::admin::call(&cfg.admin_socket(), http::Method::GET, path, None)
        .await
        .ok()
        .filter(|(s, _)| s.is_success())
        .map(|(_, v)| v)
}

// ---------------- sections ----------------

fn binary(r: &mut Report) {
    r.add(
        "binary",
        "version",
        Level::Info,
        crate::ops::version_string(),
        "",
    );
    let exe = std::env::current_exe().ok();
    match exe
        .as_ref()
        .and_then(|e| std::fs::read(e).ok().map(|d| (e.clone(), d)))
    {
        Some((path, data)) => {
            let digest: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &data)
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let sums = path
                .parent()
                .map(|d| d.join("SHA256SUMS"))
                .filter(|p| p.is_file());
            match sums.and_then(|s| std::fs::read_to_string(s).ok()) {
                Some(text)
                    if text
                        .lines()
                        .any(|l| l.split_whitespace().next() == Some(digest.as_str())) =>
                {
                    r.add(
                        "binary",
                        "integrity",
                        Level::Pass,
                        format!("sha256 {} matches SHA256SUMS", &digest[..16]),
                        "",
                    )
                }
                Some(_) => r.add(
                    "binary",
                    "integrity",
                    Level::Fail,
                    format!(
                        "sha256 {} is not listed in SHA256SUMS next to the binary",
                        &digest[..16]
                    ),
                    "Reinstall from a verified release (install.sh verifies checksums).",
                ),
                None => r.add(
                    "binary",
                    "integrity",
                    Level::Info,
                    format!(
                        "sha256 {}… (no SHA256SUMS next to {} to compare against)",
                        &digest[..16],
                        path.display()
                    ),
                    "Compare with the release's SHA256SUMS: sha256sum $(command -v edge)",
                ),
            }
        }
        None => r.add(
            "binary",
            "integrity",
            Level::Warn,
            "cannot read the running binary",
            "",
        ),
    }
    // SAFETY: uname fills a zeroed struct.
    let kernel = unsafe {
        let mut u: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut u) == 0 {
            std::ffi::CStr::from_ptr(u.release.as_ptr())
                .to_string_lossy()
                .to_string()
        } else {
            "?".into()
        }
    };
    let ok = std::env::consts::OS != "linux"
        || kernel
            .split('.')
            .next()
            .and_then(|m| m.parse::<u32>().ok())
            .is_some_and(|m| m >= 4);
    r.add(
        "binary",
        "runtime",
        if ok { Level::Pass } else { Level::Warn },
        format!(
            "{} {} kernel {kernel}",
            std::env::consts::OS,
            std::env::consts::ARCH
        ),
        if ok {
            ""
        } else {
            "Linux 4.x or newer is expected."
        },
    );
}

fn configuration(r: &mut Report, store: &ConfigStore) -> Option<Config> {
    let path = &store.path;
    let cfg = match store.load() {
        Ok(c) => c,
        Err(e) => {
            r.add("configuration", "valid", Level::Fail, e, "Fix the file (edge validate shows every problem), or restore one: edge config history && edge config rollback");
            return None;
        }
    };
    match cfg.validate_deep() {
        Ok(()) => r.add(
            "configuration",
            "valid",
            Level::Pass,
            format!("{} ({} routes)", path.display(), cfg.routes.len()),
            "",
        ),
        Err(errs) => r.add(
            "configuration",
            "valid",
            Level::Fail,
            errs.join("; "),
            "Fix the listed problems, then: edge reload",
        ),
    }
    if !cfg.server.release_url.is_empty() {
        r.add(
            "configuration",
            "release_url",
            Level::Warn,
            format!("server.release_url = {:?} is ignored since 0.2 (upgrades run as root and must not trust this file)", cfg.server.release_url),
            "Remove it; for a release mirror set EDGE_RELEASE_URL in the edge-upgrade service environment (systemctl edit edge-upgrade.service)",
        );
    }
    if let Ok(m) = std::fs::metadata(path) {
        let mode = m.permissions().mode() & 0o777;
        let (lvl, remedy) = if mode & 0o002 != 0 {
            (Level::Fail, format!("chmod 644 {}", path.display()))
        } else if mode & 0o020 != 0 {
            (Level::Warn, format!("chmod 644 {}", path.display()))
        } else {
            (Level::Pass, String::new())
        };
        r.add(
            "configuration",
            "permissions",
            lvl,
            format!("mode {mode:o}, owner {}", owner_name(m.uid())),
            remedy,
        );
    }
    let hist = store.history();
    if hist.is_empty() {
        r.add(
            "configuration",
            "history / rollback",
            Level::Info,
            "no previous versions yet (rollback becomes available after the first change)",
            "",
        );
    } else {
        r.add(
            "configuration",
            "history / rollback",
            Level::Pass,
            format!(
                "{} saved versions; latest {}",
                hist.len(),
                util::fmt_rfc3339(hist[0].saved_at)
            ),
            "",
        );
    }
    Some(cfg)
}

fn server(r: &mut Report, cfg: &Config, status: &Option<Value>) {
    let failures =
        std::fs::read_to_string(cfg.state_dir().join("startup-failures.jsonl")).unwrap_or_default();
    let recent: Vec<Value> = failures
        .lines()
        .rev()
        .take(3)
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    match status {
        None => {
            r.add(
                "server",
                "running",
                Level::Fail,
                "not running (no answer on the admin socket)",
                "systemctl start edge   (then: journalctl -u edge -n 50)",
            );
        }
        Some(s) => {
            let up = util::unix_now().saturating_sub(s["started_at"].as_u64().unwrap_or(0));
            r.add(
                "server",
                "running",
                Level::Pass,
                format!(
                    "edge {} pid {}, up {}s",
                    s["version"].as_str().unwrap_or("?"),
                    s["pid"],
                    up
                ),
                "",
            );
            let detail = match (s["rss_bytes"].as_u64(), s["cpu_percent"].as_f64()) {
                (Some(rss), cpu) => format!(
                    "memory {:.1} MB, CPU {}, {} threads, {} open files",
                    rss as f64 / 1_048_576.0,
                    cpu.map(|c| format!("{c:.1}%"))
                        .unwrap_or_else(|| "not sampled yet".into()),
                    s["threads"]
                        .as_u64()
                        .map(|t| t.to_string())
                        .unwrap_or_else(|| "?".into()),
                    s["open_fds"]
                        .as_u64()
                        .map(|t| t.to_string())
                        .unwrap_or_else(|| "?".into())
                ),
                (None, _) => {
                    "not sampled yet (sampled every 2 s from /proc; Linux only)".to_string()
                }
            };
            r.add("server", "resources", Level::Info, detail, "");
            r.add(
                "server",
                "listeners",
                Level::Pass,
                format!(
                    "http {}, https {}, ui {}",
                    s["listen_http"].as_str().unwrap_or(""),
                    s["listen_https"].as_str().unwrap_or(""),
                    s["listen_ui"]
                        .as_str()
                        .filter(|x| !x.is_empty())
                        .unwrap_or("off")
                ),
                "",
            );
            let (conns, max) = (
                s["connections"].as_u64().unwrap_or(0),
                s["max_connections"].as_u64().unwrap_or(0),
            );
            let lvl = if max > 0 && conns * 10 >= max * 9 {
                Level::Warn
            } else {
                Level::Pass
            };
            r.add(
                "server",
                "connections",
                lvl,
                format!(
                    "{conns} open of max {}",
                    if max == 0 {
                        "unlimited".to_string()
                    } else {
                        max.to_string()
                    }
                ),
                if lvl == Level::Warn {
                    "Raise max_connections (restart needed) or add capacity."
                } else {
                    ""
                },
            );
            match s["last_reload_error"].as_object() {
                Some(e) if e["at"].as_u64().unwrap_or(0) > s["last_reload_ok"].as_u64().unwrap_or(0) => r.add(
                    "configuration",
                    "last reload",
                    Level::Fail,
                    format!("the last reload failed ({}); the server runs the previous configuration", e["error"].as_str().unwrap_or("")),
                    "Fix the file, then: edge reload",
                ),
                _ => r.add("configuration", "last reload", Level::Pass, format!("configuration loaded successfully at {}", util::fmt_rfc3339(s["last_reload_ok"].as_u64().unwrap_or(0))), ""),
            }
        }
    }
    if let Some(f) = recent.first() {
        let at = f["ts"].as_u64().unwrap_or(0);
        let lvl = if status.is_none() || util::unix_now().saturating_sub(at) < 86_400 {
            Level::Warn
        } else {
            Level::Info
        };
        r.add(
            "server",
            "startup failures",
            lvl,
            format!(
                "{} recorded; latest {}: {}",
                failures.lines().count(),
                util::fmt_rfc3339(at),
                f["error"].as_str().unwrap_or("")
            ),
            "Fix the cause shown, then: systemctl restart edge",
        );
    } else {
        r.add(
            "server",
            "startup failures",
            Level::Pass,
            "none recorded",
            "",
        );
    }
}

fn https(r: &mut Report, cfg: &Config, certs: &Option<Value>) {
    let s = &cfg.server;
    let auto: Vec<_> = cfg.acme_domains();
    if auto.is_empty() && !cfg.routes.iter().any(|r| r.tls == TlsMode::Manual) {
        r.add(
            "https",
            "certificates",
            Level::Info,
            "no HTTPS routes configured",
            "",
        );
    }
    if !auto.is_empty() {
        let staging = s.acme_directory.contains("staging");
        r.add(
            "https",
            "acme",
            if staging { Level::Warn } else { Level::Pass },
            format!("{}{}", s.acme_directory, if s.acme_email.is_empty() { " (no contact email)".to_string() } else { format!(", contact {}", s.acme_email) }),
            if staging { "Staging certificates are not trusted by browsers; switch acme_directory to production when ready." } else { "" },
        );
    }
    let now = util::unix_now() as i64;
    if let Some(list) = certs.as_ref().and_then(|c| c.as_array()) {
        for c in list {
            let d = c["domain"].as_str().unwrap_or("?");
            let na = c["not_after"].as_i64().unwrap_or(0);
            let state = c["state"].as_str().unwrap_or("");
            let (lvl, detail, remedy) = match state {
                "valid" if na - now < 7 * 86_400 => (
                    Level::Warn,
                    format!("expires in {}", days(na - now)),
                    c["hint"].as_str().unwrap_or("").to_string(),
                ),
                "valid" => (
                    Level::Pass,
                    format!(
                        "{} cert, expires in {}, issuer {}",
                        c["source"].as_str().unwrap_or(""),
                        days(na - now),
                        c["issuer"].as_str().unwrap_or("?")
                    ),
                    String::new(),
                ),
                "renewal-failing" => (
                    Level::Warn,
                    format!(
                        "serving (expires in {}) but renewal is failing: {}",
                        days(na - now),
                        c["last_error"].as_str().unwrap_or("")
                    ),
                    c["hint"].as_str().unwrap_or("").to_string(),
                ),
                "pending" => (
                    Level::Warn,
                    "not issued yet".to_string(),
                    "Point DNS at this server and open ports 80/443; see edge cert list.".into(),
                ),
                _ => (
                    Level::Fail,
                    format!("{state}: {}", c["last_error"].as_str().unwrap_or("")),
                    c["hint"].as_str().unwrap_or("").to_string(),
                ),
            };
            r.add("https", d.to_string(), lvl, detail, remedy);
        }
    } else if !auto.is_empty() {
        for d in &auto {
            match crate::certs::load_stored(&cfg.state_dir(), d) {
                Ok(Some(c)) => r.add(
                    "https",
                    d.clone(),
                    if c.not_after as i64 > now {
                        Level::Pass
                    } else {
                        Level::Fail
                    },
                    format!(
                        "stored certificate expires {}",
                        util::fmt_rfc3339(c.not_after)
                    ),
                    "",
                ),
                Ok(None) => r.add(
                    "https",
                    d.clone(),
                    Level::Warn,
                    "no certificate stored yet",
                    "Start edge with DNS pointing here; it is obtained automatically.",
                ),
                Err(e) => r.add(
                    "https",
                    d.clone(),
                    Level::Fail,
                    e,
                    "The stored bundle is unusable; edge replaces it on the next issuance.",
                ),
            }
        }
    }
    let dir = crate::certs::certs_dir(&cfg.state_dir());
    if dir.is_dir() {
        let loose: Vec<String> = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".pem"))
            .filter(|e| mode_of(&e.path()).is_some_and(|m| m & 0o077 != 0))
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        let dmode = mode_of(&dir).unwrap_or(0);
        if loose.is_empty() && dmode & 0o077 == 0 {
            r.add(
                "https",
                "key storage",
                Level::Pass,
                format!("{} mode {dmode:o}; private keys 0600", dir.display()),
                "",
            );
        } else {
            r.add(
                "https",
                "key storage",
                Level::Fail,
                format!(
                    "private key material is readable by others ({}{})",
                    if dmode & 0o077 != 0 {
                        format!("dir mode {dmode:o} ")
                    } else {
                        String::new()
                    },
                    loose.join(", ")
                ),
                format!("chmod 700 {0} && chmod 600 {0}/*.pem*", dir.display()),
            );
        }
    }
}

fn management(r: &mut Report, cfg: &Config, status: &Option<Value>) {
    let s = &cfg.server;
    let sock = cfg.admin_socket();
    match std::fs::metadata(&sock) {
        Ok(m) => {
            let mode = m.permissions().mode() & 0o777;
            r.add(
                "management",
                "admin socket",
                if mode == 0o600 {
                    Level::Pass
                } else {
                    Level::Fail
                },
                format!(
                    "{} mode {mode:o}, owner {}",
                    sock.display(),
                    owner_name(m.uid())
                ),
                if mode == 0o600 {
                    ""
                } else {
                    "Restart edge (it recreates the socket with mode 0600)."
                },
            );
        }
        Err(_) => r.add(
            "management",
            "admin socket",
            if status.is_some() {
                Level::Fail
            } else {
                Level::Info
            },
            format!("{} not present", sock.display()),
            "It exists while edge runs.",
        ),
    }
    if s.ui_listen.is_empty() {
        r.add(
            "management",
            "web UI",
            Level::Info,
            "disabled (ui_listen is empty)",
            "",
        );
    } else {
        match status {
            None => r.add("management", "web UI", Level::Info, format!("{} (loopback only), server not running", s.ui_listen), ""),
            // Ask the server what it actually bound: something else answering on the port is not edge's UI.
            Some(st) => match st["listen_ui"].as_str().filter(|x| !x.is_empty()) {
                Some(addr) => {
                    let reachable = addr.parse().ok().is_some_and(|a| std::net::TcpStream::connect_timeout(&a, std::time::Duration::from_secs(2)).is_ok());
                    r.add(
                        "management",
                        "web UI",
                        if reachable { Level::Pass } else { Level::Warn },
                        format!("{addr} (loopback only){}", if reachable { ", served by edge" } else { ", bound but not accepting" }),
                        if reachable { "" } else { "See edge logs." },
                    );
                }
                None => r.add(
                    "management",
                    "web UI",
                    Level::Warn,
                    format!("edge could not bind {}: the UI is unavailable (serving is unaffected)", s.ui_listen),
                    format!("Another process holds the port: ss -ltnp 'sport = :{}'; free it or change ui_listen, then restart edge", s.ui_listen.rsplit(':').next().unwrap_or("")),
                ),
            },
        }
    }
    let pw = crate::ui::password_path(&cfg.state_dir());
    match mode_of(&pw) {
        Some(m) if m & 0o077 != 0 => r.add(
            "management",
            "UI password",
            Level::Fail,
            format!("hash file mode {m:o}"),
            format!("chmod 600 {}", pw.display()),
        ),
        Some(_) => r.add(
            "management",
            "UI password",
            Level::Pass,
            "set (PBKDF2-SHA256 hash, mode 0600)",
            "",
        ),
        None => r.add(
            "management",
            "UI password",
            Level::Info,
            "not set: login via one-time links from `edge ui` only",
            "",
        ),
    }
    r.add("management", "sessions", Level::Info, "in memory; 8 h idle / 24 h max; HttpOnly SameSite=Strict; CSRF token per session; cleared on restart", "");
    if s.ui_domain.is_empty() {
        r.add(
            "management",
            "remote access",
            Level::Pass,
            "disabled (no ui_domain)",
            "",
        );
    } else if pw.exists() {
        r.add(
            "management",
            "remote access",
            Level::Warn,
            format!("enabled at https://{} (password required)", s.ui_domain),
            "Intentional? Remove ui_domain to disable; prefer an SSH tunnel.",
        );
    } else {
        r.add(
            "management",
            "remote access",
            Level::Info,
            format!(
                "ui_domain {} is set but remote login is refused until a password exists",
                s.ui_domain
            ),
            "sudo edge ui password",
        );
    }
}

async fn resolver(r: &mut Report, cfg: &Config) {
    let Some(rc) = &cfg.resolver else {
        r.add(
            "resolver",
            "configured",
            Level::Info,
            "optional integration, not configured (Edge does not need it)",
            "",
        );
        return;
    };
    r.add(
        "resolver",
        "configured",
        Level::Pass,
        format!("{} (environments: {})", rc.url, rc.environments.join(", ")),
        "",
    );
    let plaintext_remote = rc.url.starts_with("http://")
        && !["http://127.0.0.1", "http://localhost", "http://[::1]"]
            .iter()
            .any(|p| rc.url.starts_with(p));
    r.add(
        "resolver",
        "transport",
        if plaintext_remote { Level::Fail } else { Level::Pass },
        if rc.url.starts_with("https://") {
            format!("HTTPS with certificate and hostname verification{}", if rc.ca_file.is_empty() { " (Mozilla roots)".to_string() } else { format!(" (trusted CA file {})", rc.ca_file) })
        } else {
            "plain HTTP".to_string()
        },
        if plaintext_remote { "Use https:// for a remote Resolver: the API key and secret rotations would otherwise travel unencrypted." } else { "" },
    );
    let kf = Path::new(&rc.api_key_file);
    match std::fs::metadata(kf) {
        Err(e) => r.add(
            "resolver",
            "credentials",
            Level::Fail,
            format!("{}: {e}", kf.display()),
            "Create the key file (mode 0600, owned by the edge user).",
        ),
        Ok(m) => {
            let mode = m.permissions().mode() & 0o777;
            r.add(
                "resolver",
                "credentials",
                if mode & 0o077 == 0 {
                    Level::Pass
                } else {
                    Level::Fail
                },
                format!(
                    "{} mode {mode:o}, owner {}",
                    kf.display(),
                    owner_name(m.uid())
                ),
                if mode & 0o077 == 0 {
                    String::new()
                } else {
                    format!("chmod 600 {}", kf.display())
                },
            );
        }
    }
    let c = crate::resolver::ResolverClient::new(rc);
    match c.health().await {
        Ok(h) => r.add(
            "resolver",
            "reachable",
            Level::Pass,
            format!(
                "health OK (instance {})",
                h["instance"].as_str().unwrap_or("?")
            ),
            "",
        ),
        Err(e) => {
            r.add(
                "resolver",
                "reachable",
                Level::Fail,
                e.message.clone(),
                format!("{} Edge's own serving is unaffected.", e.hint()),
            );
            return;
        }
    }
    let mut authenticated = false;
    for env in &rc.environments {
        let prefix = format!("ref://{env}/");
        match c.call("resolver.list", json!({ "prefix": prefix })).await {
            Ok(out) => {
                authenticated = true;
                let n = out["refs"].as_array().map(|a| a.len()).unwrap_or(0);
                let maps = out["refs"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter(|x| {
                                x["ref"].as_str().is_some_and(|s| {
                                    s.starts_with(&format!("{prefix}{}/", rc.vars_prefix))
                                })
                            })
                            .count()
                    })
                    .unwrap_or(0);
                r.add(
                    "resolver",
                    format!("environment {env}"),
                    Level::Pass,
                    format!("authorized: {n} references visible, {maps} application mappings"),
                    "",
                );
            }
            Err(e) if e.code == "UNAUTHORIZED" => {
                r.add(
                    "resolver",
                    "authentication",
                    Level::Fail,
                    e.message.clone(),
                    e.hint(),
                );
                return;
            }
            Err(e) => r.add(
                "resolver",
                format!("environment {env}"),
                if e.authoritative() {
                    Level::Warn
                } else {
                    Level::Fail
                },
                format!(
                    "{}{}",
                    e.message,
                    e.decision_id
                        .as_ref()
                        .map(|d| format!(" (decision {d})"))
                        .unwrap_or_default()
                ),
                e.hint(),
            ),
        }
    }
    if authenticated {
        r.add(
            "resolver",
            "authentication",
            Level::Pass,
            "Edge's key is accepted",
            "",
        );
    }
    r.add("resolver", "reveal", Level::Info, "Edge never requests reveal; give its key read/write only (Resolver cannot test a missing reveal grant without revealing)", "");
}

fn filesystem(r: &mut Report, cfg: &Config, config_path: &Path) {
    for (label, p) in [
        ("state directory", cfg.state_dir()),
        (
            "config directory",
            config_path.parent().unwrap_or(Path::new("/")).to_path_buf(),
        ),
    ] {
        match std::fs::metadata(&p) {
            Ok(m) => {
                let mode = m.permissions().mode() & 0o777;
                let lvl = if label == "state directory" && mode & 0o077 != 0 {
                    Level::Warn
                } else {
                    Level::Pass
                };
                r.add(
                    "filesystem",
                    label,
                    lvl,
                    format!(
                        "{} mode {mode:o}, owner {}",
                        p.display(),
                        owner_name(m.uid())
                    ),
                    if lvl == Level::Warn {
                        format!("chmod 700 {}", p.display())
                    } else {
                        String::new()
                    },
                );
            }
            Err(_) => r.add(
                "filesystem",
                label,
                Level::Warn,
                format!("{} does not exist yet", p.display()),
                "edge install creates it (or edge run on first start).",
            ),
        }
        if let Some((free, total)) = free_space(&existing_ancestor(&p)) {
            let lvl = if free < 100 << 20 {
                Level::Fail
            } else if free < 1 << 30 || free * 10 < total {
                Level::Warn
            } else {
                Level::Pass
            };
            r.add("filesystem", format!("free space ({label})"), lvl, format!("{} MB free of {} MB", free >> 20, total >> 20), if lvl == Level::Pass { "" } else { "Free disk space: certificate renewals and config saves need room to write atomically." });
        }
    }
    r.add(
        "filesystem",
        "logs",
        Level::Info,
        "written to stderr (journald under systemd: journalctl -u edge); rotation is journald's",
        "",
    );
}

pub fn doctor(store: &ConfigStore) -> Report {
    let mut r = Report::default();
    binary(&mut r);
    let Some(cfg) = configuration(&mut r, store) else {
        return r;
    };
    let status = block_on(admin(&cfg, "/api/status"));
    let certs = if status.is_some() {
        block_on(admin(&cfg, "/api/certs"))
    } else {
        None
    };
    server(&mut r, &cfg, &status);
    https(&mut r, &cfg, &certs);
    management(&mut r, &cfg, &status);
    block_on(resolver(&mut r, &cfg));
    filesystem(&mut r, &cfg, &store.path);
    r.sort();
    r
}

// ---------------- preflight ----------------

fn port_check(r: &mut Report, label: &str, addr: &str, running: bool) {
    match std::net::TcpListener::bind(addr) {
        Ok(_) => r.add("local", format!("{label} port"), Level::Pass, format!("{addr} is free"), ""),
        Err(e) if running => r.add("local", format!("{label} port"), Level::Info, format!("{addr} is in use ({e}); edge is running and holds it"), ""),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            r.add("local", format!("{label} port"), Level::Info, format!("{addr} needs privilege to test from this user ({e})"), "The systemd unit grants the service CAP_NET_BIND_SERVICE, so this is expected when checking as the service user. To test the bind itself: sudo systemctl start edge, then edge doctor.")
        }
        Err(e) => r.add("local", format!("{label} port"), Level::Fail, format!("{addr} is not available: {e}"), format!("Find the holder: ss -ltnp 'sport = :{}'", addr.rsplit(':').next().unwrap_or(""))),
    }
}

pub fn preflight(store: &ConfigStore, external: bool) -> Report {
    let mut r = Report::default();
    let Some(cfg) = configuration(&mut r, store) else {
        return r;
    };
    let s = cfg.server.clone();
    let running = block_on(admin(&cfg, "/api/status")).is_some();
    let host = if s.bind.is_empty() {
        "0.0.0.0".to_string()
    } else if s.bind.contains(':') {
        format!("[{}]", s.bind)
    } else {
        s.bind.clone()
    };
    port_check(&mut r, "HTTP", &format!("{host}:{}", s.http_port), running);
    port_check(
        &mut r,
        "HTTPS",
        &format!("{host}:{}", s.https_port),
        running,
    );
    if !s.ui_listen.is_empty() {
        port_check(&mut r, "management UI", &s.ui_listen, running);
    }
    match std::process::Command::new("id")
        .args(["-u", "edge"])
        .output()
    {
        Ok(o) if o.status.success() => r.add(
            "local",
            "service account",
            Level::Pass,
            format!(
                "user edge exists (uid {})",
                String::from_utf8_lossy(&o.stdout).trim()
            ),
            "",
        ),
        _ => r.add(
            "local",
            "service account",
            Level::Warn,
            "no `edge` user",
            "sudo edge install creates it (the service must not run as root).",
        ),
    }
    filesystem(&mut r, &cfg, &store.path);
    let auto = cfg.acme_domains();
    if !auto.is_empty() {
        let std_ports = s.http_port == 80 && s.https_port == 443;
        r.add(
            "local",
            "ACME prerequisites",
            if std_ports { Level::Pass } else { Level::Warn },
            format!("HTTP-01 needs public port 80, TLS-ALPN-01 needs public port 443; configured {} / {}", s.http_port, s.https_port),
            if std_ports { "" } else { "Use 80/443, or forward the public ports to these." },
        );
    }
    management(&mut r, &cfg, &None);
    block_on(resolver(&mut r, &cfg));
    let backups = cfg.state_dir().join("last-backup.json");
    match std::fs::read(&backups)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    {
        Some(b) => r.add(
            "local",
            "backup",
            Level::Pass,
            format!(
                "last backup {} to {}",
                util::fmt_rfc3339(b["at"].as_u64().unwrap_or(0)),
                b["dir"].as_str().unwrap_or("?")
            ),
            "",
        ),
        None => r.add(
            "local",
            "backup",
            Level::Warn,
            "no backup recorded",
            "edge backup /var/backups/edge-$(date +%F)   (see docs/BACKUP-RESTORE.md)",
        ),
    }
    // External: tested only when asked, and only what can honestly be tested from here.
    for d in &auto {
        if !external {
            r.add(
                "external",
                format!("DNS {d}"),
                Level::Untested,
                "run `edge preflight --external` to resolve it",
                "",
            );
        } else {
            let addrs: Vec<String> = block_on(async {
                tokio::net::lookup_host(format!("{}:443", d.replacen('*', "edge-check", 1)))
                    .await
                    .map(|i| i.map(|a| a.ip().to_string()).collect())
                    .unwrap_or_default()
            });
            if addrs.is_empty() {
                r.add(
                    "external",
                    format!("DNS {d}"),
                    Level::Fail,
                    "does not resolve",
                    format!("Create an A/AAAA record for {d} pointing to this server's public IP."),
                );
            } else {
                r.add("external", format!("DNS {d}"), Level::Info, format!("resolves to {}", addrs.join(", ")), "Confirm these are this server's public addresses (behind NAT/cloud, the public IP is not on a local interface).");
            }
        }
        r.add(
            "external",
            format!("reachability {d}"),
            Level::Untested,
            "inbound reachability of ports 80/443 cannot be verified from this machine",
            format!("From another network: curl -sv http://{d}/.well-known/acme-challenge/test  (expect an HTTP response from edge, e.g. 404/308)"),
        );
    }
    if auto.is_empty() {
        r.add(
            "external",
            "public HTTPS",
            Level::Info,
            "no automatic-HTTPS routes; nothing external to verify",
            "",
        );
    }
    r.add(
        "external",
        "firewall",
        Level::Untested,
        "firewall/security-group rules are outside this machine's view",
        "Allow inbound TCP 80 and 443; keep the UI port closed (it listens on loopback only).",
    );
    r.sort();
    r
}
