//! Command-line interface. One way to do each thing; see docs/cli.md.
//!
//! When the server is running, every command goes through the management API on the
//! local Unix socket (the same API the web UI uses). When it is not running,
//! configuration commands call the same `manage` operations on the config file directly.

use http::Method;
use serde_json::{Value, json};
use std::path::PathBuf;

use crate::admin::{self, AdminError};
use crate::config::{self, ConfigStore};
use crate::manage::{self, RouteSpec};
use crate::util;

pub const USAGE: &str = "\
edge: a small web server and reverse proxy with automatic HTTPS

USAGE: edge [--config PATH] <command> [args]

Getting started:
  install [--email ADDR] [--staging]     Install binary, config and systemd service; start it
  expose <name> <target> [options]       Publish an app. <target> is a port (3000),
                                         host:port, http(s):// URL, or a directory
      --domain D       Domain to serve (repeatable). Without one: plain HTTP on any host
      --path P         Only requests under this path prefix (default /)
      --strip-path     Remove the path prefix before forwarding
      --health-path P  HTTP health check path for upstreams (default: TCP check)
      --spa            Static sites: serve index.html for unknown paths
      --browse         Static sites: list directories without index.html
      --no-tls         Serve over plain HTTP only
  ui                                     Print a one-time login link for the web UI
  ui password [--remove]                 Set (or remove) the web UI password

Routes and certificates:
  route list                             Show routes with health and HTTPS state
  route update <name> [options]          Change a route: --port P | --upstream U (repeatable),
                                         --domain D (repeatable), --path P, --health-path P,
                                         --strip-path, --tls auto|off
  route enable <name> | disable <name>   Serve or stop serving a route (kept in config)
  route test <name>                      Check connectivity to the route's upstreams
  route remove <name>                    Remove a route
  cert list                              Certificates, expiry, renewal state, diagnostics
  cert retry <domain>                    Retry a failed certificate now (skips backoff)

Operations:
  status                                 Is the server running? Version, uptime, resources
  health                                 Upstream health per route
  logs [-f] [-n N] [--level L] [--category C] [--route R] [--grep TEXT]
                                         Server events (-f: follow)
  reload                                 Re-read the config file without dropping connections
  validate                               Check the config file (including cert/key files)
  config history                         List saved previous configurations
  config rollback [ID]                   Restore a previous configuration (default: latest)
  config audit [-n N]                    Who changed what, and when
  upgrade [--file PATH] [--version V]    Upgrade the binary (verified, with automatic rollback)
  rollback                               Return to the previous binary
  version                                Print version
  run                                    Run the server in the foreground (used by systemd)

Config file: --config PATH, else $EDGE_CONFIG, else /etc/edge/edge.toml
";

const BOOL_FLAGS: &[&str] = &[
    "strip-path",
    "spa",
    "browse",
    "no-tls",
    "staging",
    "follow",
    "no-start",
    "no-restart",
    "json",
    "help",
    "remove",
];

pub struct Args {
    pub pos: Vec<String>,
    pub flags: Vec<(String, String)>,
}

impl Args {
    pub fn parse(raw: Vec<String>) -> Result<Args, String> {
        let mut pos = Vec::new();
        let mut flags = Vec::new();
        let mut it = raw.into_iter();
        while let Some(a) = it.next() {
            let name = if let Some(n) = a.strip_prefix("--") {
                n.to_string()
            } else if a == "-f" {
                "follow".into()
            } else if a == "-n" {
                "lines".into()
            } else if a == "-h" {
                "help".into()
            } else {
                pos.push(a);
                continue;
            };
            if let Some((k, v)) = name.split_once('=') {
                flags.push((k.to_string(), v.to_string()));
            } else if BOOL_FLAGS.contains(&name.as_str()) {
                flags.push((name, "true".into()));
            } else {
                let v = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
                flags.push((name, v));
            }
        }
        Ok(Args { pos, flags })
    }
    pub fn get(&self, k: &str) -> Option<&str> {
        self.flags
            .iter()
            .rev()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }
    pub fn all(&self, k: &str) -> Vec<String> {
        self.flags
            .iter()
            .filter(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
            .collect()
    }
    pub fn has(&self, k: &str) -> bool {
        self.get(k).is_some()
    }
    fn only(&self, allowed: &[&str]) -> Result<(), String> {
        for (k, _) in &self.flags {
            if !allowed.contains(&k.as_str()) && k != "config" {
                return Err(format!("unknown option --{k} (see `edge help`)"));
            }
        }
        Ok(())
    }
}

pub fn config_path(args: &Args) -> PathBuf {
    args.get("config")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("EDGE_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(config::DEFAULT_CONFIG_PATH))
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(f)
}

/// Call the management API. Ok(None) = the server is not running.
fn api(
    store: &ConfigStore,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Result<Option<Value>, String> {
    let cfg = store.load()?;
    match block_on(admin::call(
        &cfg.admin_socket(),
        method,
        path,
        body.as_ref(),
    )) {
        Ok((status, v)) if status.is_success() => Ok(Some(v)),
        Ok((_, v)) => {
            let mut msg = v["error"].as_str().unwrap_or("request failed").to_string();
            if let Some(h) = v["hint"].as_str() {
                msg.push_str("\nhint: ");
                msg.push_str(h);
            }
            Err(msg)
        }
        Err(AdminError::NotRunning) => Ok(None),
        Err(AdminError::Other(e)) => Err(e),
    }
}

/// Like `api`, but the server must be running.
fn api_up(
    store: &ConfigStore,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, String> {
    api(store, method, path, body)?.ok_or_else(|| {
        format!(
            "edge is not running (config {}). Start it with `systemctl start edge` or `edge run`.",
            store.path.display()
        )
    })
}

fn report_applied(v: &Value, store: &ConfigStore) {
    match v["applied"].as_str() {
        Some(a) => println!("Applied: {a}"),
        None => println!(
            "Saved to {}. The server is not running; it will use this when it starts.",
            store.path.display()
        ),
    }
}

/// Run a mutation through the API, or offline through the same manage operation.
fn mutation(
    store: &ConfigStore,
    method: Method,
    path: &str,
    body: Option<Value>,
    offline: impl FnOnce(&ConfigStore) -> Result<Value, manage::ApiError>,
) -> Result<Value, String> {
    match api(store, method, path, body)? {
        Some(v) => Ok(v),
        None => offline(store).map_err(|e| e.to_string()),
    }
}

fn domains_of(args: &Args) -> Vec<String> {
    args.all("domain")
        .iter()
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect()
}

fn cmd_expose(args: &Args, store: &ConfigStore) -> Result<(), String> {
    args.only(&[
        "domain",
        "path",
        "strip-path",
        "health-path",
        "spa",
        "browse",
        "no-tls",
    ])?;
    let [_, name, target] = args.pos.as_slice() else {
        return Err("usage: edge expose <name> <port|host:port|url|directory> [--domain D]".into());
    };
    let is_dir = manage::is_dir_target(target);
    if !is_dir && (args.has("spa") || args.has("browse")) {
        return Err("--spa and --browse apply to directories, not upstreams".into());
    }
    let domains = domains_of(args);
    // Directories are resolved here so a relative path means the caller's directory.
    let target = if is_dir {
        std::fs::canonicalize(target)
            .map_err(|e| format!("{target}: {e}"))?
            .display()
            .to_string()
    } else {
        target.clone()
    };
    let spec = RouteSpec {
        name: Some(name.clone()),
        targets: Some(vec![target]),
        domains: Some(domains.clone()),
        path: args.get("path").map(str::to_string),
        strip_path: Some(args.has("strip-path")),
        health_path: args.get("health-path").map(str::to_string),
        spa: Some(args.has("spa")),
        browse: Some(args.has("browse")),
        tls: Some(if args.has("no-tls") || domains.is_empty() {
            "off".into()
        } else {
            "auto".into()
        }),
        enabled: None,
    };
    let body = serde_json::to_value(&spec).unwrap();
    let v = mutation(store, Method::POST, "/api/routes", Some(body), |s| {
        manage::create_route(s, &spec, "cli-offline").map(|_| json!({}))
    })?;
    let cfg = store.load()?;
    let r = cfg.route(name).ok_or("route not found after saving")?;
    println!(
        "Route {:?}: {} -> {}",
        r.name,
        crate::api::route_urls(r, &cfg).join(", "),
        r.target_display()
    );
    if r.tls == config::TlsMode::Auto {
        println!(
            "HTTPS certificates are obtained automatically. Point DNS for {} at this server; ports 80 and 443 must be reachable.",
            r.domains.join(", ")
        );
    } else if r.domains.is_empty() {
        println!(
            "No domain given, so this is served over plain HTTP. Add --domain for automatic HTTPS."
        );
    }
    report_applied(&v, store);
    Ok(())
}

fn health_word(r: &Value) -> String {
    let ups = r["upstreams"].as_array().cloned().unwrap_or_default();
    match r["health"].as_str().unwrap_or("-") {
        "disabled" => "disabled".into(),
        h if r["kind"] == "proxy" && !ups.is_empty() && ups[0]["healthy"] != Value::Null => {
            format!(
                "{h} ({}/{} up)",
                ups.iter().filter(|u| u["healthy"] == true).count(),
                ups.len()
            )
        }
        h => h.into(),
    }
}

fn cmd_route(args: &Args, store: &ConfigStore) -> Result<(), String> {
    let sub = args.pos.get(1).map(|s| s.as_str());
    let name = args.pos.get(2).cloned();
    match sub {
        Some("list") => {
            args.only(&["json"])?;
            let cfg = store.load()?;
            if args.has("json") {
                println!("{}", serde_json::to_string_pretty(&cfg.routes).unwrap());
                return Ok(());
            }
            if cfg.routes.is_empty() {
                println!("No routes. Add one with: edge expose <name> <port> --domain <domain>");
                return Ok(());
            }
            let live = api(store, Method::GET, "/api/routes", None).ok().flatten();
            println!("{:<16} {:<42} {:<30} {:<10} HEALTH", "NAME", "URL", "TARGET", "HTTPS");
            for r in &cfg.routes {
                let lv = live.as_ref().and_then(|l| l.as_array()?.iter().find(|x| x["name"] == r.name.as_str()).cloned());
                let https = match (&lv, r.tls) {
                    (_, config::TlsMode::Off) => "off".to_string(),
                    (Some(l), _) => l["https"].as_str().unwrap_or("-").to_string(),
                    (None, _) => "-".into(),
                };
                let health = if r.disabled { "disabled".into() } else { lv.as_ref().map(health_word).unwrap_or_else(|| "-".into()) };
                println!("{:<16} {:<42} {:<30} {:<10} {}", r.name, crate::api::route_urls(r, &cfg).join(" "), r.target_display(), https, health);
            }
            Ok(())
        }
        Some("remove") => {
            args.only(&[])?;
            let name = name.ok_or("usage: edge route remove <name>")?;
            let v = mutation(store, Method::DELETE, &format!("/api/routes/{name}"), None, |s| manage::remove_route(s, &name, "cli-offline").map(|_| json!({})))?;
            println!("Removed route {name:?}.");
            report_applied(&v, store);
            Ok(())
        }
        Some(action @ ("enable" | "disable")) => {
            args.only(&[])?;
            let name = name.ok_or(format!("usage: edge route {action} <name>"))?;
            let on = action == "enable";
            let v = mutation(store, Method::POST, &format!("/api/routes/{name}/{action}"), None, |s| manage::set_enabled(s, &name, on, "cli-offline").map(|_| json!({})))?;
            println!("Route {name:?} {}.", if on { "enabled" } else { "disabled" });
            report_applied(&v, store);
            Ok(())
        }
        Some("test") => {
            args.only(&[])?;
            let name = name.ok_or("usage: edge route test <name>")?;
            let v = api_up(store, Method::POST, &format!("/api/routes/{name}/test"), None)?;
            let mut all_ok = true;
            for r in v["results"].as_array().cloned().unwrap_or_default() {
                let ok = r["ok"] == true;
                all_ok &= ok;
                println!("{} {}  {}", if ok { "OK  " } else { "FAIL" }, r["target"].as_str().unwrap_or(""), r["detail"].as_str().unwrap_or(""));
            }
            if all_ok { Ok(()) } else { Err("one or more upstreams failed the connectivity test".into()) }
        }
        Some("update") => {
            args.only(&["port", "upstream", "domain", "path", "health-path", "tls", "strip-path"])?;
            let name = name.ok_or("usage: edge route update <name> [--port P] [--upstream U] [--domain D] ...")?;
            if args.has("port") && args.has("upstream") {
                return Err("use either --port or --upstream".into());
            }
            let targets: Vec<String> = args.get("port").map(|p| vec![p.to_string()]).unwrap_or_else(|| args.all("upstream"));
            let domains = domains_of(args);
            let spec = RouteSpec {
                targets: (!targets.is_empty()).then_some(targets),
                domains: (!domains.is_empty()).then_some(domains),
                path: args.get("path").map(str::to_string),
                health_path: args.get("health-path").map(str::to_string),
                strip_path: args.has("strip-path").then_some(true),
                tls: args.get("tls").map(str::to_string),
                ..Default::default()
            };
            let body = serde_json::to_value(&spec).unwrap();
            let v = mutation(store, Method::PUT, &format!("/api/routes/{name}"), Some(body), |s| manage::update_route(s, &name, &spec, "cli-offline").map(|_| json!({})))?;
            let cfg = store.load()?;
            if let Some(r) = cfg.route(&name) {
                println!("Route {:?}: {} -> {}", r.name, crate::api::route_urls(r, &cfg).join(", "), r.target_display());
            }
            report_applied(&v, store);
            Ok(())
        }
        _ => Err("usage: edge route list | update <name> ... | enable <name> | disable <name> | test <name> | remove <name>".into()),
    }
}

fn ago(ts: u64) -> String {
    let d = util::unix_now().saturating_sub(ts);
    match d {
        0..=119 => format!("{d}s"),
        120..=7199 => format!("{}m", d / 60),
        7200..=172_799 => format!("{}h", d / 3600),
        _ => format!("{}d", d / 86_400),
    }
}

fn cmd_cert(args: &Args, store: &ConfigStore) -> Result<(), String> {
    match args.pos.get(1).map(|s| s.as_str()) {
        Some("list") => {}
        Some("retry") => {
            let d = args.pos.get(2).ok_or("usage: edge cert retry <domain>")?;
            let v = api_up(store, Method::POST, &format!("/api/certs/{d}/retry"), None)?;
            println!("{d}: {}", v["message"].as_str().unwrap_or("scheduled"));
            return Ok(());
        }
        _ => return Err("usage: edge cert list | edge cert retry <domain>".into()),
    }
    args.only(&["json"])?;
    let v = api_up(store, Method::GET, "/api/certs", None)?;
    if args.has("json") {
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    let list = v.as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        println!("No certificates (no HTTPS routes).");
        return Ok(());
    }
    println!(
        "{:<34} {:<7} {:<15} {:<24} {:<22} LAST ATTEMPT",
        "DOMAIN", "SOURCE", "STATE", "ISSUER", "EXPIRES"
    );
    let now = util::unix_now();
    for c in &list {
        let na = c["not_after"].as_u64().unwrap_or(0);
        let expires = if na == 0 {
            "-".into()
        } else {
            format!(
                "{} ({}d)",
                &util::fmt_rfc3339(na)[..10],
                na.saturating_sub(now) / 86_400
            )
        };
        let la = c["last_attempt"].as_u64().unwrap_or(0);
        println!(
            "{:<34} {:<7} {:<15} {:<24} {:<22} {}",
            c["domain"].as_str().unwrap_or(""),
            c["source"].as_str().unwrap_or(""),
            c["state"].as_str().unwrap_or(""),
            c["issuer"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("-"),
            expires,
            if la == 0 {
                "-".to_string()
            } else {
                format!(
                    "{} ago via {}",
                    ago(la),
                    c["last_challenge"].as_str().unwrap_or("?")
                )
            }
        );
        let err = c["last_error"].as_str().unwrap_or("");
        let next = c["next_attempt"].as_u64().unwrap_or(0);
        if !err.is_empty() {
            println!("    error: {err}");
        }
        if next > now {
            println!(
                "    retry in {}s (attempt {}); `edge cert retry {}` to retry now",
                next - now,
                c["failures"],
                c["domain"].as_str().unwrap_or("")
            );
        }
        if let Some(h) = c["hint"].as_str().filter(|h| !h.is_empty()) {
            println!("    hint: {h}");
        }
    }
    Ok(())
}

fn cmd_logs(args: &Args, store: &ConfigStore) -> Result<(), String> {
    args.only(&["follow", "lines", "level", "category", "route", "grep"])?;
    let n: u64 = args
        .get("lines")
        .map(|n| n.parse().map_err(|_| "-n needs a number"))
        .transpose()?
        .unwrap_or(50);
    let mut filter = String::new();
    for (flag, key) in [
        ("level", "level"),
        ("category", "category"),
        ("route", "route"),
        ("grep", "q"),
    ] {
        if let Some(v) = args.get(flag) {
            let enc: String = v
                .bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                        (b as char).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect();
            filter.push_str(&format!("&{key}={enc}"));
        }
    }
    let mut after = 0u64;
    let mut first = true;
    loop {
        let path = if first {
            format!("/api/logs?limit={n}{filter}")
        } else {
            format!("/api/logs?after={after}&limit=1000&wait=25{filter}")
        };
        let v = api_up(store, Method::GET, &path, None)?;
        for l in v["lines"].as_array().cloned().unwrap_or_default() {
            println!("{}", l.as_str().unwrap_or(""));
        }
        after = after.max(v["last_seq"].as_u64().unwrap_or(after));
        if first && v["access_log"] == false && args.get("category") == Some("access") {
            eprintln!("note: access logging is off (set access_log = true, or Settings in the UI)");
        }
        first = false;
        if !args.has("follow") {
            return Ok(());
        }
    }
}

fn cmd_config(args: &Args, store: &ConfigStore) -> Result<(), String> {
    match args.pos.get(1).map(|s| s.as_str()) {
        Some("history") => {
            let h = store.history();
            if h.is_empty() {
                println!("No previous configurations saved yet.");
            }
            for e in h {
                println!("{}  saved {}", e.id, util::fmt_rfc3339(e.saved_at));
            }
            Ok(())
        }
        Some("rollback") => {
            let id = args.pos.get(2).cloned();
            let body = json!({"id": id});
            let v = mutation(
                store,
                Method::POST,
                "/api/config/rollback",
                Some(body),
                |s| {
                    manage::rollback(s, id.as_deref(), "cli-offline")
                        .map(|id| json!({"restored": id}))
                },
            )?;
            println!(
                "Restored configuration {}. The replaced version was saved to history.",
                v["restored"].as_str().unwrap_or("?")
            );
            report_applied(&v, store);
            Ok(())
        }
        Some("audit") => {
            args.only(&["lines"])?;
            let n: usize = args.get("lines").and_then(|n| n.parse().ok()).unwrap_or(30);
            let list = match api(store, Method::GET, &format!("/api/audit?limit={n}"), None)? {
                Some(v) => v.as_array().cloned().unwrap_or_default(),
                None => manage::read_audit(&store.load()?.state_dir(), n),
            };
            if list.is_empty() {
                println!("No configuration changes recorded yet.");
            }
            for a in list {
                println!(
                    "{}  {:<14} {} {} {}{}",
                    util::fmt_rfc3339(a["ts"].as_u64().unwrap_or(0)),
                    a["actor"].as_str().unwrap_or(""),
                    a["action"].as_str().unwrap_or(""),
                    a["target"].as_str().unwrap_or(""),
                    if a["ok"] == true { "ok" } else { "REJECTED" },
                    a["detail"]
                        .as_str()
                        .filter(|d| !d.is_empty())
                        .map(|d| format!(": {d}"))
                        .unwrap_or_default()
                );
            }
            Ok(())
        }
        _ => Err(
            "usage: edge config history | edge config rollback [ID] | edge config audit [-n N]"
                .into(),
        ),
    }
}

fn read_secret(prompt: &str) -> Result<String, String> {
    use std::io::{BufRead, IsTerminal, Write};
    let stdin = std::io::stdin();
    let tty = stdin.is_terminal();
    let mut saved = None;
    if tty {
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
        // SAFETY: termios calls on stdin's fd with a properly initialized struct.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) == 0 {
                saved = Some(t);
                t.c_lflag &= !libc::ECHO;
                libc::tcsetattr(0, libc::TCSANOW, &t);
            }
        }
    }
    let mut line = String::new();
    let r = stdin.lock().read_line(&mut line);
    if let Some(t) = saved {
        // SAFETY: restoring the attributes read above.
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &t) };
        eprintln!();
    }
    r.map_err(|e| e.to_string())?;
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}

fn cmd_ui(args: &Args, store: &ConfigStore) -> Result<(), String> {
    match args.pos.get(1).map(|s| s.as_str()) {
        None => {
            let v = api_up(store, Method::POST, "/api/ui/login-link", None)?;
            println!(
                "Open this link within {} minutes (single use):\n\n  {}\n",
                v["expires_in"].as_u64().unwrap_or(600) / 60,
                v["url"].as_str().unwrap_or("")
            );
            println!(
                "From another machine, tunnel first:  ssh -L {0}:127.0.0.1:{0} <user>@<this-server>",
                v["port"]
            );
            if let Some(r) = v["remote_url"].as_str() {
                println!("Remote UI (password login): {r}");
            }
            Ok(())
        }
        Some("password") => {
            args.only(&["remove"])?;
            let cfg = store.load()?;
            let path = crate::ui::password_path(&cfg.state_dir());
            if args.has("remove") {
                match std::fs::remove_file(&path) {
                    Ok(()) => println!(
                        "UI password removed. Remote UI access is now disabled; use `edge ui` for local login links."
                    ),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        println!("No UI password was set.")
                    }
                    Err(e) => return Err(format!("cannot remove {}: {e}", path.display())),
                }
                manage::audit(store, "cli", "remove ui password", "ui", &Ok(()));
                return Ok(());
            }
            let pw = read_secret("New UI password (min 12 characters): ")?;
            if std::io::IsTerminal::is_terminal(&std::io::stdin()) && read_secret("Repeat: ")? != pw
            {
                return Err("passwords do not match; nothing changed".into());
            }
            crate::ui::set_password(&cfg.state_dir(), &pw)?;
            manage::audit(store, "cli", "set ui password", "ui", &Ok(()));
            println!(
                "UI password set (stored as a PBKDF2 hash in {}).",
                path.display()
            );
            Ok(())
        }
        _ => Err("usage: edge ui | edge ui password [--remove]".into()),
    }
}

fn fmt_bytes(n: u64) -> String {
    if n > 1 << 20 {
        format!("{:.1} MB", n as f64 / (1u64 << 20) as f64)
    } else {
        format!("{} KB", n / 1024)
    }
}

pub fn main(raw: Vec<String>) -> Result<(), String> {
    let args = Args::parse(raw)?;
    let store = ConfigStore::new(config_path(&args));
    let cmd = args.pos.first().map(|s| s.as_str()).unwrap_or("help");
    if args.has("help") && cmd != "help" {
        print!("{USAGE}");
        return Ok(());
    }
    match cmd {
        "help" => {
            print!("{USAGE}");
            Ok(())
        }
        "version" => {
            println!("{}", crate::ops::version_string());
            Ok(())
        }
        "run" => {
            args.only(&[])?;
            let path = store.path.clone();
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(crate::server::run(path))
        }
        "expose" => cmd_expose(&args, &store),
        "route" => cmd_route(&args, &store),
        "cert" => cmd_cert(&args, &store),
        "config" => cmd_config(&args, &store),
        "logs" => cmd_logs(&args, &store),
        "ui" => cmd_ui(&args, &store),
        "validate" => {
            let cfg = store.load()?;
            cfg.validate_deep().map_err(|errs| {
                format!(
                    "{}: invalid:\n  - {}",
                    store.path.display(),
                    errs.join("\n  - ")
                )
            })?;
            println!("{}: OK ({} routes)", store.path.display(), cfg.routes.len());
            Ok(())
        }
        "reload" => {
            let v = api_up(&store, Method::POST, "/api/reload", None)?;
            report_applied(&v, &store);
            Ok(())
        }
        "status" => {
            let cfg = store.load()?;
            match api(&store, Method::GET, "/api/status", None)? {
                Some(v) => {
                    println!(
                        "edge {} is running (pid {})",
                        v["version"].as_str().unwrap_or("?"),
                        v["pid"]
                    );
                    println!(
                        "  uptime:    {}",
                        ago(v["started_at"].as_u64().unwrap_or(0))
                    );
                    println!(
                        "  listening: http {}, https {}, ui {}",
                        v["listen_http"].as_str().unwrap_or(""),
                        v["listen_https"].as_str().unwrap_or(""),
                        v["listen_ui"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .unwrap_or("off")
                    );
                    println!(
                        "  config:    {} (generation {}, loaded {} ago)",
                        v["config"].as_str().unwrap_or(""),
                        v["generation"],
                        ago(v["loaded_at"].as_u64().unwrap_or(0))
                    );
                    println!("  routes:    {}", v["routes"]);
                    println!(
                        "  traffic:   {} requests, {} open connections",
                        v["requests"], v["connections"]
                    );
                    if let Some(rss) = v["rss_bytes"].as_u64() {
                        println!(
                            "  resources: {} memory, {:.1}% CPU",
                            fmt_bytes(rss),
                            v["cpu_percent"].as_f64().unwrap_or(0.0)
                        );
                    }
                    Ok(())
                }
                None => Err(format!(
                    "edge is not running. Config: {} ({} routes). Start it with `systemctl start edge` or `edge run`.",
                    store.path.display(),
                    cfg.routes.len()
                )),
            }
        }
        "health" => {
            let v = api_up(&store, Method::GET, "/api/routes", None)?;
            for r in v.as_array().cloned().unwrap_or_default() {
                println!("{}  {}", r["name"].as_str().unwrap_or(""), health_word(&r));
                for u in r["upstreams"].as_array().cloned().unwrap_or_default() {
                    let ok = u["healthy"] == true;
                    let err = u["last_error"].as_str().unwrap_or("");
                    println!(
                        "  {} {}{}",
                        if u["healthy"] == Value::Null {
                            "-   "
                        } else if ok {
                            "UP  "
                        } else {
                            "DOWN"
                        },
                        u["url"].as_str().unwrap_or(""),
                        if !ok && !err.is_empty() {
                            format!("  ({err})")
                        } else {
                            String::new()
                        }
                    );
                }
            }
            Ok(())
        }
        "install" => crate::ops::install(&args, &store),
        "upgrade" => match args.get("from-request") {
            Some(p) => crate::ops::run_request(std::path::Path::new(p), &store),
            None => crate::ops::upgrade(&args, &store),
        },
        "rollback" => crate::ops::rollback(&args, &store),
        other => Err(format!("unknown command {other:?}. Run `edge help`.")),
    }
}
