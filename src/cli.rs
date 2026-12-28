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

Variables (optional @appport/resolver integration; values are never printed):
  vars connect --url URL [--env a,b]     Connect to Resolver (asks for an admin key once)
  vars status                            Is Resolver configured, reachable, and accepting Edge's key?
  vars list [--app A] [--env E]          Every application's variables across environments
  vars inspect <NAME> --app A            One variable in every environment
  vars set <NAME> <ref://...> --app A --env E    Map a variable to a Resolver reference
  vars unset <NAME> --app A --env E      Remove a variable from an environment's mapping
  vars history [<NAME>] --app A --env E  Revisions of the variable's reference (or of the mapping)
  vars rollback <ref://...> <REVISION>   Roll a reference (or mapping) back, via Resolver
  vars validate [--app A] [--env E] [--key-file F]
                                         Report missing/forbidden/revoked references; with
                                         --key-file, test what that application key may read
  vars export --app A --env E [--format dotenv|json]
                                         The mapping (names -> ref://), for other runtimes
  vars exec --app A --env E --key-file F -- <command> [args]
                                         Resolve with the app's own key at process start, then run it
  vars refs [PREFIX]                     Browse Resolver references (metadata only)
  vars target <ref://...> --kind value|endpoint --value JSON   Set a reference's target
  vars rotate <ref://...>                Create or rotate a secret (read from stdin, never echoed)
  vars grants                            Resolver grants (needs admin on Edge's key)

Environment files (the stack's .env files, through a separate root helper):
  env install                            Find the env files and start the helper (root)
  env discover [--root DIR] [--dry-run]  Add newly appeared files to /etc/edge-env/env.toml
  env check                              Verify every file can be read and rewritten exactly
  env list | show <file>                 Files, and the variable names in one
  env get <file> <NAME>                  Print one value (recorded in the audit log)
  env set <file> <NAME>                  Set a variable; the value is read from stdin
  env unset <file> <NAME>                Remove a variable
  env history <file> | restore <file> <ID>   Earlier versions
  env apply <file> [--dry-run]           Restart what reads the file, so it sees changes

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
  doctor [--json] [--strict]             Diagnose binary, server, config, HTTPS, management,
                                         Resolver (optional) and filesystem: PASS/WARN/FAIL + fixes
  preflight [--external] [--json]        Check a deployment before starting (ports, account,
                                         permissions, ACME, UI security, Resolver, backups)
  backup <dir>                           Back up Edge-owned state (config + history, certificates,
                                         ACME account, audit, UI password hash) with checksums
  restore <dir> [--dry-run] [--force]    Verify, then restore a backup (stop edge first)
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
    "force",
    "dry-run",
    "strict",
    "external",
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
    pub fn only(&self, allowed: &[&str]) -> Result<(), String> {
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
    // Everything after a bare `--` is a command line for `vars exec`, not edge options.
    let (raw, child): (Vec<String>, Vec<String>) = match raw.iter().position(|a| a == "--") {
        Some(i) => (raw[..i].to_vec(), raw[i + 1..].to_vec()),
        None => (raw, Vec::new()),
    };
    let args = Args::parse(raw)?;
    let store = ConfigStore::new(config_path(&args));
    let cmd = args.pos.first().map(|s| s.as_str()).unwrap_or("help");
    drop_root_if_managing(cmd, &args, &store)?;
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
            let r = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?
                .block_on(crate::server::run(path));
            if let Err(e) = &r {
                // Recorded for `edge doctor` (best effort; the state dir may itself be the problem).
                let state = store
                    .load()
                    .map(|c| c.state_dir())
                    .unwrap_or_else(|_| PathBuf::from(config::DEFAULT_STATE_DIR));
                let line = json!({"ts": util::unix_now(), "error": e}).to_string();
                let _ = util::append_line(&state.join("startup-failures.jsonl"), &line, 0o600);
            }
            r
        }
        "expose" => cmd_expose(&args, &store),
        "route" => cmd_route(&args, &store),
        "cert" => cmd_cert(&args, &store),
        "config" => cmd_config(&args, &store),
        "logs" => cmd_logs(&args, &store),
        "ui" => cmd_ui(&args, &store),
        // Internal: the unprivileged halves of backup/restore (started by the root CLI).
        "backup-collect" => {
            println!("{}", crate::backup::collect(&store)?);
            Ok(())
        }
        "backup-record" => {
            crate::backup::record(
                &store,
                args.pos.get(1).map(|s| s.as_str()).unwrap_or(""),
                args.pos.get(2).and_then(|n| n.parse().ok()).unwrap_or(0),
            );
            Ok(())
        }
        "restore-apply" => {
            args.only(&["force", "state-dir"])?;
            let mut input = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)
                .map_err(|e| e.to_string())?;
            let payload: serde_json::Value =
                serde_json::from_str(&input).map_err(|e| e.to_string())?;
            println!(
                "{}",
                crate::backup::apply(
                    &payload,
                    &store,
                    args.has("force"),
                    args.get("state-dir").map(std::path::Path::new)
                )?
            );
            Ok(())
        }
        "backup" => {
            args.only(&[])?;
            let dir = args
                .pos
                .get(1)
                .ok_or("usage: edge backup <new-directory>")?;
            let target = std::path::Path::new(dir);
            let m =
                match service_identity(&store)? {
                    // Root on an installed host: the service user reads its own files; root only
                    // writes the backup (a root-owned 0700 directory the service cannot serve).
                    Some(id) if is_root() => {
                        let collected: serde_json::Value = serde_json::from_slice(
                            &as_service_user(id, &store, &["backup-collect"], None)?,
                        )
                        .map_err(|e| format!("bad collected data: {e}"))?;
                        let m = crate::backup::write(&collected, target)?;
                        let n = m["files"]
                            .as_array()
                            .map(|a| a.len())
                            .unwrap_or(0)
                            .to_string();
                        let _ = as_service_user(id, &store, &["backup-record", dir, &n], None);
                        m
                    }
                    _ => crate::backup::backup(&store, target)?,
                };
            println!(
                "Backup written to {dir} ({} files, mode 0700/0600, SHA-256 manifest).",
                m["files"].as_array().map(|a| a.len()).unwrap_or(0)
            );
            for x in m["excluded"].as_array().cloned().unwrap_or_default() {
                println!(
                    "  not included: {} -> {}",
                    printable(x["what"].as_str().unwrap_or("")),
                    printable(x["how"].as_str().unwrap_or(""))
                );
            }
            Ok(())
        }
        "restore" => {
            args.only(&["force", "dry-run", "state-dir"])?;
            let dir = std::path::Path::new(args.pos.get(1).ok_or(
                "usage: edge restore <backup-directory> [--dry-run] [--force] [--state-dir DIR]",
            )?);
            if args.has("dry-run") {
                let m = crate::backup::verify(dir)?;
                println!(
                    "{}: complete and intact ({} files verified); nothing changed.",
                    dir.display(),
                    m["files"].as_array().map(|a| a.len()).unwrap_or(0)
                );
                return Ok(());
            }
            let r = match service_identity(&store)? {
                // Root reads and verifies its backup; the service user applies it to its files.
                Some(id) if is_root() => {
                    let payload = crate::backup::load_for_restore(dir)?;
                    let flags: &[&str] = if args.has("force") {
                        &["restore-apply", "--force"]
                    } else {
                        &["restore-apply"]
                    };
                    serde_json::from_slice(&as_service_user(
                        id,
                        &store,
                        flags,
                        Some(payload.to_string().into_bytes()),
                    )?)
                    .map_err(|e| format!("bad restore result: {e}"))?
                }
                _ => crate::backup::restore(
                    dir,
                    &store,
                    args.has("force"),
                    args.get("state-dir").map(std::path::Path::new),
                )?,
            };
            println!(
                "Restored {} files from {}.",
                r["restored_files"],
                dir.display()
            );
            for x in r["excluded"].as_array().cloned().unwrap_or_default() {
                println!(
                    "  restore separately: {} -> {}",
                    printable(x["what"].as_str().unwrap_or("")),
                    printable(x["how"].as_str().unwrap_or(""))
                );
            }
            for x in r["copy_manually"].as_array().cloned().unwrap_or_default() {
                println!(
                    "  copy manually (outside Edge's directories): {} -> {}",
                    printable(x["from"].as_str().unwrap_or("")),
                    printable(x["to"].as_str().unwrap_or(""))
                );
            }
            println!("Next: start edge (systemctl start edge), then: edge doctor");
            Ok(())
        }
        "doctor" | "preflight" => {
            args.only(&["json", "strict", "external"])?;
            let rep = if cmd == "doctor" {
                crate::doctor::doctor(&store)
            } else {
                crate::doctor::preflight(&store, args.has("external"))
            };
            if args.has("json") {
                println!("{}", serde_json::to_string_pretty(&rep.json(cmd)).unwrap());
            } else {
                rep.print(&format!("edge {cmd} ({})", store.path.display()));
            }
            if rep.failed(args.has("strict")) {
                Err(format!("{cmd} found failures"))
            } else {
                Ok(())
            }
        }
        "env" => crate::envcli::run(&args),
        "vars" => cmd_vars(&args, &store, child),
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

// ---------- vars ----------

fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// One Variables operation: through the running server's API, or (server stopped) the same
/// dispatcher run in this process against Resolver directly.
fn vars_op(
    store: &ConfigStore,
    method: Method,
    rest: &[&str],
    query: &[(&str, &str)],
    body: Value,
) -> Result<Value, String> {
    let qs: String = query
        .iter()
        .map(|(k, v)| format!("{k}={}", pct(v)))
        .collect::<Vec<_>>()
        .join("&");
    let path = format!(
        "/api/vars/{}{}",
        rest.iter().map(|s| pct(s)).collect::<Vec<_>>().join("/"),
        if qs.is_empty() {
            String::new()
        } else {
            format!("?{qs}")
        }
    );
    let path = path.replace("/api/vars/?", "/api/vars?");
    let path = if rest.is_empty() {
        path.trim_end_matches('/').to_string()
    } else {
        path
    };
    let send = if method == Method::GET || method == Method::DELETE {
        None
    } else {
        Some(body.clone())
    };
    if let Some(v) = api(store, method.clone(), &path, send)? {
        return Ok(v);
    }
    let cfg = store.load()?;
    let client = cfg
        .resolver
        .as_ref()
        .map(crate::resolver::ResolverClient::new);
    let qv: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let audit = |a: &str, t: &str, r: &Result<(), &manage::ApiError>| {
        manage::audit(store, "cli-offline", a, t, r)
    };
    block_on(crate::api::vars_dispatch(
        client.as_ref(),
        &method,
        rest,
        &qv,
        body,
        "cli-offline",
        &audit,
    ))
    .map_err(|e| e.to_string())
}

fn need<'a>(args: &'a Args, k: &str, usage: &str) -> Result<&'a str, String> {
    args.get(k)
        .ok_or_else(|| format!("--{k} is required. Usage: {usage}"))
}

fn cell_text(c: &Value) -> String {
    match c["status"].as_str().unwrap_or("?") {
        "unset" => "-".into(),
        "ok" => format!(
            "{}  {} r{}",
            c["ref"].as_str().unwrap_or(""),
            c["kind"].as_str().unwrap_or(""),
            c["revision"]
        ),
        st => format!("{}  {st}", c["ref"].as_str().unwrap_or("(no ref)")),
    }
}

fn cmd_vars(args: &Args, store: &ConfigStore, child: Vec<String>) -> Result<(), String> {
    let sub = args.pos.get(1).map(|s| s.as_str()).unwrap_or("");
    let p = |i: usize| args.pos.get(i).map(|s| s.as_str());
    match sub {
        "connect" => {
            const USAGE: &str = "edge vars connect --url http://127.0.0.1:PORT [--env dev,prod]";
            let url = need(args, "url", USAGE)?;
            let environments: Vec<&str> = args
                .get("env")
                .map(|e| e.split(',').map(str::trim).collect())
                .unwrap_or_default();
            let admin_key = read_secret("Resolver admin key (used once, not stored): ")?;
            let body = json!({"url": url, "admin_key": admin_key, "environments": environments});
            let v = api_up(store, Method::POST, "/api/vars/connect", Some(body))?;
            println!(
                "Connected to {}. Edge's key (read, write; no reveal) is in {}.",
                v["url"].as_str().unwrap_or(url),
                v["api_key_file"].as_str().unwrap_or("")
            );
            Ok(())
        }
        "status" => {
            let v = vars_op(store, Method::GET, &["status"], &[], Value::Null)?;
            if v["configured"] != true {
                println!("{}\n{}", v["message"].as_str().unwrap_or(""), v["hint"].as_str().unwrap_or(""));
                return Ok(());
            }
            println!("Resolver: {}", v["url"].as_str().unwrap_or(""));
            println!("  reachable:     {}", v["reachable"]);
            println!("  authenticated: {}", v["authenticated"]);
            println!("  environments:  {}", v["environments"].as_array().map(|a| a.iter().filter_map(|e| e.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default());
            if let Some(e) = v["error"].as_str() {
                println!("  error: {e}\n  hint:  {}", v["hint"].as_str().unwrap_or(""));
                return Err("Resolver integration is not healthy".into());
            }
            Ok(())
        }
        "list" | "validate" => {
            let v = vars_op(store, Method::GET, &[], &[], Value::Null)?;
            let app_f = args.get("app");
            let env_f = args.get("env");
            if sub == "validate"
                && let Some(kf) = args.get("key-file") {
                    let usage = "edge vars validate --app A --env E --key-file F";
                    let (app, env) = (need(args, "app", usage)?, need(args, "env", usage)?);
                    let key = std::fs::read_to_string(kf).map_err(|e| format!("{kf}: {e}"))?;
                    let t = vars_op(store, Method::POST, &["apps", app, env, "test"], &[], json!({"api_key": key.trim()}))?;
                    let mut ok = true;
                    for r in t["results"].as_array().cloned().unwrap_or_default() {
                        let good = r["read"] == "ok";
                        ok &= good;
                        println!("{} {:<24} {}  read: {}", if good { "OK  " } else { "FAIL" }, r["name"].as_str().unwrap_or(""), r["ref"].as_str().unwrap_or(""), r["read"].as_str().unwrap_or(""));
                    }
                    println!("note: {}", t["note"].as_str().unwrap_or(""));
                    return if ok { Ok(()) } else { Err("the application key cannot read every mapped reference".into()) };
                }
            for (env, st) in v["environment_state"].as_object().cloned().unwrap_or_default() {
                if st["status"] != "ok" && env_f.is_none_or(|e| e == env) {
                    eprintln!("warning: environment {env}: {} ({})", st["status"].as_str().unwrap_or(""), st["error"].as_str().unwrap_or(""));
                }
            }
            let envs: Vec<String> = v["environments"].as_array().cloned().unwrap_or_default().iter().filter_map(|e| e.as_str().map(str::to_string)).filter(|e| env_f.is_none_or(|f| f == e)).collect();
            let mut problems = 0;
            let mut rows = 0;
            for a in v["applications"].as_array().cloned().unwrap_or_default() {
                let app = a["name"].as_str().unwrap_or("");
                if app_f.is_some_and(|f| f != app) {
                    continue;
                }
                for var in a["variables"].as_array().cloned().unwrap_or_default() {
                    for env in &envs {
                        let c = &var["environments"][env];
                        let st = c["status"].as_str().unwrap_or("?");
                        if st == "unset" && sub == "list" {
                            continue;
                        }
                        let bad = !matches!(st, "ok" | "unset");
                        problems += bad as usize;
                        if sub == "list" || bad {
                            rows += 1;
                            println!("{:<18} {:<26} {:<10} {}", app, var["name"].as_str().unwrap_or(""), env, cell_text(c));
                        }
                    }
                }
            }
            if sub == "list" && rows == 0 {
                println!("No variables{}. Add one with: edge vars set NAME ref://<env>/... --app APP --env ENV", app_f.map(|a| format!(" for {a}")).unwrap_or_default());
            }
            if sub == "validate" {
                if problems > 0 {
                    return Err(format!("{problems} mapped reference(s) are missing, forbidden, revoked or invalid"));
                }
                println!("All mapped references resolve (read access with Edge's key).");
            }
            Ok(())
        }
        "inspect" => {
            let usage = "edge vars inspect NAME --app A";
            let name = p(2).ok_or(usage)?;
            let v = vars_op(store, Method::GET, &["apps", need(args, "app", usage)?, name], &[], Value::Null)?;
            println!("{} ({})", name, v["application"].as_str().unwrap_or(""));
            for env in v["order"].as_array().cloned().unwrap_or_default().iter().filter_map(|e| e.as_str()) {
                let c = &v["environments"][env];
                println!("  {:<10} {}", env, cell_text(c));
                if let Some(e) = c["error"].as_str() {
                    println!("             {e}");
                }
            }
            Ok(())
        }
        "set" | "unset" => {
            let usage = if sub == "set" { "edge vars set NAME ref://... --app A --env E" } else { "edge vars unset NAME --app A --env E" };
            let name = p(2).ok_or(usage)?;
            let (app, env) = (need(args, "app", usage)?, need(args, "env", usage)?);
            let v = if sub == "set" {
                let r = p(3).ok_or(usage)?;
                vars_op(store, Method::PUT, &["apps", app, env, name], &[], json!({ "ref": r }))?
            } else {
                vars_op(store, Method::DELETE, &["apps", app, env, name], &[], Value::Null)?
            };
            println!("{} ({} in {env}): {} is now revision {}", v["action"].as_str().unwrap_or(sub), app, v["mapping"].as_str().unwrap_or(""), v["revision"]);
            Ok(())
        }
        "history" => {
            let usage = "edge vars history [NAME] --app A --env E";
            let (app, env) = (need(args, "app", usage)?, need(args, "env", usage)?);
            match p(2) {
                None => {
                    let v = vars_op(store, Method::GET, &["apps", app, env, "history"], &[], Value::Null)?;
                    println!("Mapping {}", v["mapping"].as_str().unwrap_or(""));
                    for e in v["entries"].as_array().cloned().unwrap_or_default() {
                        println!("  r{:<4} {:<10} {}  {}  ({})", e["revision"], e["action"].as_str().unwrap_or(""), e["at"].as_str().unwrap_or(""), e["reason"].as_str().unwrap_or(""), e["actor"].as_str().unwrap_or(""));
                        for (k, r) in e["variables"].as_object().cloned().unwrap_or_default() {
                            println!("         {k} = {}", r.as_str().unwrap_or("(not a reference)"));
                        }
                    }
                }
                Some(name) => {
                    let i = vars_op(store, Method::GET, &["apps", app, name], &[], Value::Null)?;
                    let r = i["environments"][env]["ref"].as_str().ok_or(format!("{name} is not mapped for {app} in {env}"))?.to_string();
                    let v = vars_op(store, Method::GET, &["ref", "history"], &[("ref", &r)], Value::Null)?;
                    println!("{name} ({app}, {env}) -> {r}");
                    for e in v["entries"].as_array().cloned().unwrap_or_default() {
                        println!("  r{:<4} {:<10} {}  {}  ({})", e["revision"], e["action"].as_str().unwrap_or(""), e["at"].as_str().unwrap_or(""), e["reason"].as_str().unwrap_or(""), e["actor"].as_str().unwrap_or(""));
                    }
                    println!("(values are not shown; use Resolver's own tools, which record every reveal)");
                }
            }
            Ok(())
        }
        "rollback" => {
            let usage = "edge vars rollback ref://... REVISION";
            let (r, rev) = (p(2).ok_or(usage)?, p(3).ok_or(usage)?);
            let rev: u64 = rev.parse().map_err(|_| usage.to_string())?;
            let v = vars_op(store, Method::POST, &["ref", "rollback"], &[], json!({"ref": r, "revision": rev}))?;
            println!("{r}: rolled back to revision {rev} (new revision {})", v["revision"]);
            Ok(())
        }
        "export" => {
            let usage = "edge vars export --app A --env E [--format dotenv|json]";
            let (app, env) = (need(args, "app", usage)?, need(args, "env", usage)?);
            let v = vars_op(store, Method::GET, &["apps", app, env, "export"], &[], Value::Null)?;
            let m = v["variables"].as_object().cloned().unwrap_or_default();
            match args.get("format").unwrap_or("dotenv") {
                "json" => println!("{}", serde_json::to_string_pretty(&m).unwrap()),
                "dotenv" => {
                    for (k, r) in m {
                        println!("{k}={}", r.as_str().unwrap_or(""));
                    }
                }
                f => return Err(format!("unknown format {f:?} (dotenv or json)")),
            }
            Ok(())
        }
        "exec" => {
            let usage = "edge vars exec --app A --env E --key-file F [--resolver-url URL [--ca-file PEM] [--vars-prefix P]] -- command [args]";
            let (app, env, kf) = (need(args, "app", usage)?, need(args, "env", usage)?, need(args, "key-file", usage)?);
            let Some((cmd, cmd_args)) = child.split_first() else { return Err(usage.into()) };
            // The application's key is sent to this Resolver, and what it returns becomes the
            // program's environment. Edge's config belongs to the edge user, so a caller who
            // doesn't own it must pin everything: with --resolver-url nothing is read from the
            // config (URL, CA, environment list, mapping prefix: --ca-file, --vars-prefix).
            let rc = match args.get("resolver-url") {
                Some(u) => {
                    config::check_resolver_url(u)?;
                    let prefix = args.get("vars-prefix").unwrap_or("vars");
                    if !config::valid_ref_segment(prefix) || !config::valid_ref_segment(env) {
                        return Err("invalid --vars-prefix or --env".into());
                    }
                    config::ResolverConfig::pinned(u, args.get("ca-file").unwrap_or(""), env, prefix)
                }
                None => {
                    let (cfg, owner) = config::read_untrusted(&store.path)?;
                    // SAFETY: geteuid has no preconditions.
                    if owner != unsafe { libc::geteuid() } {
                        return Err(format!(
                            "{} belongs to another user, who could redirect your application key; pass --resolver-url URL (and --ca-file PEM for a private CA)",
                            store.path.display()
                        ));
                    }
                    let mut rc = cfg.resolver.ok_or("Resolver integration is not configured ([resolver] section); or pass --resolver-url")?;
                    if let Some(ca) = args.get("ca-file") {
                        rc.ca_file = ca.to_string();
                    }
                    rc
                }
            };
            let key = std::fs::read_to_string(kf).map_err(|e| format!("{kf}: {e}"))?;
            let c = crate::resolver::ResolverClient::new(&rc);
            let vals = block_on(crate::vars::resolve_for_exec(&c, env, app, key.trim())).map_err(|e| format!("{}\nhint: {}", e.error, e.hint))?;
            eprintln!("edge: starting {cmd} with {} variables from {app}/{env} (values resolved at start; restart to pick up changes)", vals.len());
            use std::os::unix::process::CommandExt;
            let err = std::process::Command::new(cmd).args(cmd_args).envs(vals).exec();
            Err(format!("cannot run {cmd}: {err}"))
        }
        "refs" => {
            let q: Vec<(&str, &str)> = p(2).map(|x| vec![("prefix", x)]).unwrap_or_default();
            let v = vars_op(store, Method::GET, &["refs"], &q, Value::Null)?;
            println!("{:<48} {:<9} {:<5} {:<8} UPDATED", "REFERENCE", "KIND", "REV", "STATE");
            for r in v["refs"].as_array().cloned().unwrap_or_default() {
                println!("{:<48} {:<9} {:<5} {:<8} {}", r["ref"].as_str().unwrap_or(""), r["kind"].as_str().unwrap_or(""), r["revision"], r["state"].as_str().unwrap_or(""), r["updated_at"].as_str().unwrap_or(""));
            }
            Ok(())
        }
        "target" => {
            let usage = "edge vars target ref://... --kind value|endpoint --value JSON";
            let r = p(2).ok_or(usage)?;
            let raw = need(args, "value", usage)?;
            let value: Value = serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string()));
            let v = vars_op(store, Method::POST, &["ref", "target"], &[], json!({"ref": r, "kind": args.get("kind").unwrap_or("value"), "value": value}))?;
            println!("{r}: revision {}", v["revision"]);
            Ok(())
        }
        "rotate" => {
            let r = p(2).ok_or("usage: edge vars rotate ref://...  (the secret is read from stdin)")?;
            let material = read_secret(&format!("New secret for {r}: "))?;
            let v = vars_op(store, Method::POST, &["ref", "secret"], &[], json!({"ref": r, "secret": material}))?;
            println!("{r}: secret stored by Resolver as revision {}", v["revision"]);
            Ok(())
        }
        "grants" => {
            let v = vars_op(store, Method::GET, &["grants"], &[], Value::Null)?;
            println!("{:<38} {:<26} PATTERN", "SUBJECT", "ACTIONS");
            for g in v["grants"].as_array().cloned().unwrap_or_default() {
                let acts = g["actions"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(",")).unwrap_or_default();
                println!("{:<38} {:<26} {}", g["subject"].as_str().unwrap_or(""), acts, g["pattern"].as_str().unwrap_or(""));
            }
            Ok(())
        }
        _ => Err("usage: edge vars connect|status|list|inspect|set|unset|history|rollback|validate|export|exec|refs|target|rotate|grants (see `edge help`)".into()),
    }
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

fn read_config_quietly(path: &std::path::Path) -> Option<config::Config> {
    config::read_untrusted(path).ok().map(|(c, _)| c)
}

/// The unprivileged user that owns Edge's config directory or state directory (the `edge` user
/// on an installed host): (uid, primary gid from the passwd entry). None when everything is
/// owned by root (or nothing is installed yet).
fn service_identity(store: &ConfigStore) -> Result<Option<(u32, u32)>, String> {
    let dir = store
        .path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let mut owners = vec![util::owner_of(dir)];
    if let Some(cfg) = read_config_quietly(&store.path) {
        owners.push(util::owner_of(&cfg.state_dir()));
    }
    // The system state directory counts even when the config is gone (e.g. deleted before a
    // restore): root must not write into a tree the service user controls.
    owners.push(util::owner_of(&config::Config::default().state_dir()));
    let users: std::collections::BTreeSet<u32> = owners
        .into_iter()
        .flatten()
        .map(|(u, _)| u)
        .filter(|u| *u != 0)
        .collect();
    match users.len() {
        0 => Ok(None),
        1 => {
            let uid = *users.iter().next().unwrap();
            let gid = util::primary_gid(uid)
                .ok_or_else(|| format!("uid {uid} owns Edge's files but has no passwd entry"))?;
            if gid == 0 {
                return Err(format!(
                    "the service user (uid {uid}) has primary group root; refusing to act for it"
                ));
            }
            Ok(Some((uid, gid)))
        }
        _ => Err(format!(
            "Edge's config and state directories are owned by different users ({users:?}); fix ownership (sudo edge install) first"
        )),
    }
}

/// Run this binary as the service user and return its stdout.
fn as_service_user(
    id: (u32, u32),
    store: &ConfigStore,
    args: &[&str],
    stdin: Option<Vec<u8>>,
) -> Result<Vec<u8>, String> {
    use std::io::Write;
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut child = std::process::Command::new(exe)
        .arg("--config")
        .arg(&store.path)
        .args(args)
        .uid(id.0)
        .gid(id.1)
        .current_dir("/")
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("LANG", "C.UTF-8")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start the unprivileged helper ({} as uid {}): {e}; the edge binary must be executable by the service user (e.g. /usr/local/bin/edge, mode 755)", std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default(), id.0))?;
    if let Some(input) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&input)
            .map_err(|e| e.to_string())?;
    } else {
        drop(child.stdin.take());
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        let err = printable(&String::from_utf8_lossy(&out.stderr));
        return Err(err.trim().trim_start_matches("error: ").to_string());
    }
    Ok(out.stdout)
}

/// Root must not act on files the service user controls (it could plant symlinks there, or
/// point the config at files root can read). Commands that only manage Edge's config and state
/// run as the service user; backup/restore split the work (see above); commands that need root
/// (install, upgrade, rollback) or whose identity the operator chooses (vars exec) keep it.
fn drop_root_if_managing(cmd: &str, args: &Args, store: &ConfigStore) -> Result<(), String> {
    if !is_root() {
        return Ok(());
    }
    let keeps_identity = matches!(
        cmd,
        "install" | "upgrade" | "rollback" | "help" | "version" | "backup" | "restore" | "env"
    ) || (cmd == "vars"
        && args.pos.get(1).map(|s| s.as_str()) == Some("exec"));
    if keeps_identity {
        return Ok(());
    }
    match service_identity(store)? {
        Some((uid, _)) if cmd == "run" => Err(format!(
            "refusing to run the server as root: its config and state belong to uid {uid}. Run it as that user (systemd does: systemctl start edge)"
        )),
        Some((uid, gid)) => util::drop_privileges(uid, gid)
            .map_err(|e| format!("cannot switch to the service user (uid {uid}): {e}")),
        None => Ok(()),
    }
}

/// Strip terminal control characters from text that came from files another user controls
/// (paths, names), so root's terminal never interprets escape sequences from them.
pub fn printable(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() && c != '\n' { '?' } else { c })
        .collect()
}
