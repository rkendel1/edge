//! Command-line interface. One way to do each thing; see docs/cli.md.

use http::Method;
use serde_json::Value;
use std::path::{Path, PathBuf};

use crate::admin::{self, AdminError};
use crate::config::{self, Config, ConfigStore, Route, TlsMode, Upstream};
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

Routes and certificates:
  route list                             Show routes
  route update <name> [options]          Change a route: --port P | --upstream U (repeatable),
                                         --domain D (repeatable), --path P, --health-path P,
                                         --tls auto|off
  route remove <name>                    Remove a route
  cert list                              Certificates, expiry and renewal state

Operations:
  status                                 Is the server running? Version, uptime, listeners
  health                                 Upstream health per route
  logs [-f] [-n N]                       Recent server log lines (-f: follow)
  reload                                 Re-read the config file without dropping connections
  validate                               Check the config file (including cert/key files)
  config history                         List saved previous configurations
  config rollback [ID]                   Restore a previous configuration (default: latest)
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

/// Ask the running daemon to reload; explain the outcome in plain words.
fn apply(store: &ConfigStore) -> Result<(), String> {
    let cfg = store.load()?;
    match block_on(admin::call(&cfg.admin_socket(), Method::POST, "/reload")) {
        Ok((_, v)) if v["ok"] == true => {
            println!("Applied: {}", v["message"].as_str().unwrap_or("reloaded"));
            Ok(())
        }
        Ok((_, v)) => Err(format!(
            "saved to {}, but the running server rejected it and kept its previous configuration:\n{}",
            store.path.display(),
            v["message"].as_str().unwrap_or("unknown error")
        )),
        Err(AdminError::NotRunning(_)) => {
            println!(
                "Saved to {}. The server is not running; it will use this when it starts.",
                store.path.display()
            );
            Ok(())
        }
        Err(AdminError::Other(e)) => Err(format!(
            "saved to {}, but could not reach the server to reload: {e}",
            store.path.display()
        )),
    }
}

fn is_dir_target(t: &str) -> bool {
    t.starts_with('/')
        || t.starts_with("./")
        || t.starts_with("../")
        || t == "."
        || Path::new(t).is_dir()
}

fn route_urls(r: &Route, cfg: &Config) -> Vec<String> {
    let s = &cfg.server;
    let (scheme, port, default) = if r.tls == TlsMode::Off {
        ("http", s.http_port, 80)
    } else {
        ("https", s.https_port, 443)
    };
    let port = if port == default {
        String::new()
    } else {
        format!(":{port}")
    };
    if r.domains.is_empty() {
        vec![format!("{scheme}://<any host>{port}{}", r.path)]
    } else {
        r.domains
            .iter()
            .map(|d| format!("{scheme}://{d}{port}{}", r.path))
            .collect()
    }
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
    if !config::valid_name(name) {
        return Err(format!(
            "invalid name {name:?}: use 1-63 lowercase letters, digits, '-' or '_'"
        ));
    }
    let domains: Vec<String> = args
        .all("domain")
        .iter()
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect();
    let mut route = Route {
        name: name.clone(),
        domains: domains.clone(),
        path: args.get("path").unwrap_or("/").to_string(),
        strip_path: args.has("strip-path"),
        tls: if args.has("no-tls") || domains.is_empty() {
            TlsMode::Off
        } else {
            TlsMode::Auto
        },
        health_path: args.get("health-path").unwrap_or("").to_string(),
        ..Default::default()
    };
    if is_dir_target(target) {
        let abs = std::fs::canonicalize(target).map_err(|e| format!("{target}: {e}"))?;
        if !abs.is_dir() {
            return Err(format!("{target} is not a directory"));
        }
        route.root = abs.display().to_string();
        route.spa = args.has("spa");
        route.browse = args.has("browse");
    } else {
        if args.has("spa") || args.has("browse") {
            return Err("--spa and --browse apply to directories, not upstreams".into());
        }
        let up = Upstream::parse(target).map_err(|e| format!("target {target:?}: {e}"))?;
        route.upstreams = vec![up.url()];
    }
    let saved = route.clone();
    store.update(move |cfg| {
        if cfg.route(&route.name).is_some() {
            return Err(format!(
                "route {:?} already exists; use `edge route update {}` or remove it first",
                route.name, route.name
            ));
        }
        cfg.routes.push(route);
        Ok(())
    })?;
    let cfg = store.load()?;
    println!(
        "Route {:?}: {} -> {}",
        saved.name,
        route_urls(&saved, &cfg).join(", "),
        saved.target_display()
    );
    if saved.tls == TlsMode::Auto {
        println!(
            "HTTPS certificates are obtained automatically. Point DNS for {} at this server; ports 80 and 443 must be reachable.",
            saved.domains.join(", ")
        );
    } else if saved.domains.is_empty() {
        println!(
            "No domain given, so this is served over plain HTTP. Add --domain for automatic HTTPS."
        );
    }
    apply(store)
}

fn cmd_route(args: &Args, store: &ConfigStore) -> Result<(), String> {
    match args.pos.get(1).map(|s| s.as_str()) {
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
            let health = block_on(admin::call(&cfg.admin_socket(), Method::GET, "/health"))
                .ok()
                .map(|(_, v)| v);
            println!("{:<16} {:<44} {:<32} {}", "NAME", "URL", "TARGET", "HEALTH");
            for r in &cfg.routes {
                let h = health
                    .as_ref()
                    .and_then(|h| {
                        h["routes"]
                            .as_array()?
                            .iter()
                            .find(|x| x["route"] == r.name.as_str())
                            .cloned()
                    })
                    .map(|x| {
                        let ups = x["upstreams"].as_array().cloned().unwrap_or_default();
                        let up = ups.iter().filter(|u| u["healthy"] == true).count();
                        format!("{up}/{} up", ups.len())
                    })
                    .unwrap_or_else(|| "-".into());
                println!(
                    "{:<16} {:<44} {:<32} {}",
                    r.name,
                    route_urls(r, &cfg).join(" "),
                    r.target_display(),
                    h
                );
            }
            Ok(())
        }
        Some("remove") => {
            args.only(&[])?;
            let name = args
                .pos
                .get(2)
                .ok_or("usage: edge route remove <name>")?
                .clone();
            store.update(|cfg| {
                let before = cfg.routes.len();
                cfg.routes.retain(|r| r.name != name);
                if cfg.routes.len() == before {
                    Err(format!("no route named {name:?}"))
                } else {
                    Ok(())
                }
            })?;
            println!("Removed route {name:?}.");
            apply(store)
        }
        Some("update") => {
            args.only(&[
                "port",
                "upstream",
                "domain",
                "path",
                "health-path",
                "tls",
                "strip-path",
            ])?;
            let name = args
                .pos
                .get(2)
                .ok_or(
                    "usage: edge route update <name> [--port P] [--upstream U] [--domain D] ...",
                )?
                .clone();
            if args.has("port") && args.has("upstream") {
                return Err("use either --port or --upstream".into());
            }
            let mut upstreams = Vec::new();
            if let Some(p) = args.get("port") {
                upstreams.push(
                    Upstream::parse(p)
                        .map_err(|e| format!("--port: {e}"))?
                        .url(),
                );
            }
            for u in args.all("upstream") {
                upstreams.push(
                    Upstream::parse(&u)
                        .map_err(|e| format!("--upstream {u}: {e}"))?
                        .url(),
                );
            }
            let tls = match args.get("tls") {
                None => None,
                Some("auto") => Some(TlsMode::Auto),
                Some("off") => Some(TlsMode::Off),
                Some(o) => {
                    return Err(format!(
                        "--tls must be auto or off (got {o:?}); manual certificates are set in the config file"
                    ));
                }
            };
            let domains: Vec<String> = args
                .all("domain")
                .iter()
                .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
                .collect();
            let updated = store.update(|cfg| {
                let r = cfg
                    .routes
                    .iter_mut()
                    .find(|r| r.name == name)
                    .ok_or_else(|| format!("no route named {name:?}"))?;
                if !upstreams.is_empty() {
                    if r.is_static() {
                        return Err(format!(
                            "route {name:?} serves files; remove it and expose the upstream instead"
                        ));
                    }
                    r.upstreams = upstreams;
                }
                if !domains.is_empty() {
                    r.domains = domains;
                }
                if let Some(p) = args.get("path") {
                    r.path = p.to_string();
                }
                if let Some(h) = args.get("health-path") {
                    r.health_path = h.to_string();
                }
                if args.has("strip-path") {
                    r.strip_path = true;
                }
                if let Some(t) = tls {
                    r.tls = t;
                }
                Ok(r.clone())
            })?;
            let cfg = store.load()?;
            println!(
                "Route {:?}: {} -> {}",
                updated.name,
                route_urls(&updated, &cfg).join(", "),
                updated.target_display()
            );
            apply(store)
        }
        _ => Err("usage: edge route list | update <name> ... | remove <name>".into()),
    }
}

fn daemon(store: &ConfigStore, path: &str) -> Result<Value, String> {
    let cfg = store.load()?;
    match block_on(admin::call(&cfg.admin_socket(), Method::GET, path)) {
        Ok((_, v)) => Ok(v),
        Err(AdminError::NotRunning(s)) => Err(format!(
            "edge is not running (no server at {s}). Start it with `systemctl start edge` or `edge run`."
        )),
        Err(AdminError::Other(e)) => Err(e),
    }
}

fn ago(ts: u64) -> String {
    let now = util::unix_now();
    let d = now.saturating_sub(ts);
    match d {
        0..=119 => format!("{d}s"),
        120..=7199 => format!("{}m", d / 60),
        7200..=172_799 => format!("{}h", d / 3600),
        _ => format!("{}d", d / 86_400),
    }
}

fn cmd_cert(args: &Args, store: &ConfigStore) -> Result<(), String> {
    if args.pos.get(1).map(|s| s.as_str()) != Some("list") {
        return Err("usage: edge cert list".into());
    }
    args.only(&["json"])?;
    let v = daemon(store, "/certs")?;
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
        "{:<36} {:<8} {:<9} {:<22} {}",
        "DOMAIN", "SOURCE", "STATE", "EXPIRES", "NOTE"
    );
    let now = util::unix_now();
    for c in list {
        let na = c["not_after"].as_u64().unwrap_or(0);
        let expires = if na == 0 {
            "-".into()
        } else {
            format!(
                "{} ({}d)",
                &util::fmt_rfc3339(na)[..10],
                (na.saturating_sub(now)) / 86_400
            )
        };
        let mut note = c["last_error"].as_str().unwrap_or("").to_string();
        let next = c["next_attempt"].as_u64().unwrap_or(0);
        if next > now {
            note = format!("retry in {}s: {note}", next - now);
        }
        println!(
            "{:<36} {:<8} {:<9} {:<22} {}",
            c["domain"].as_str().unwrap_or(""),
            c["source"].as_str().unwrap_or(""),
            c["state"].as_str().unwrap_or(""),
            expires,
            note
        );
    }
    Ok(())
}

fn cmd_logs(args: &Args, store: &ConfigStore) -> Result<(), String> {
    args.only(&["follow", "lines"])?;
    let n: u64 = args
        .get("lines")
        .map(|n| n.parse().map_err(|_| "-n needs a number"))
        .transpose()?
        .unwrap_or(50);
    let mut after = 0u64;
    let mut first = true;
    loop {
        let limit = if first { n } else { 1000 };
        let v = daemon(store, &format!("/logs?after={after}&limit={limit}"))?;
        for l in v["lines"].as_array().cloned().unwrap_or_default() {
            after = l[0].as_u64().unwrap_or(after);
            println!("{}", l[1].as_str().unwrap_or(""));
        }
        first = false;
        if !args.has("follow") {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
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
            let e = store.rollback(args.pos.get(2).map(|s| s.as_str()))?;
            println!(
                "Restored configuration {} (from {}). The replaced version was saved to history.",
                e.id,
                util::fmt_rfc3339(e.saved_at)
            );
            apply(store)
        }
        _ => Err("usage: edge config history | edge config rollback [ID]".into()),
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
            store.load()?;
            apply(&store)
        }
        "status" => {
            let cfg = store.load()?;
            match block_on(admin::call(&cfg.admin_socket(), Method::GET, "/status")) {
                Ok((_, v)) => {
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
                        "  listening: http {}, https {}",
                        v["listen_http"].as_str().unwrap_or(""),
                        v["listen_https"].as_str().unwrap_or("")
                    );
                    println!(
                        "  config:    {} (generation {}, loaded {} ago)",
                        v["config"].as_str().unwrap_or(""),
                        v["generation"],
                        ago(v["loaded_at"].as_u64().unwrap_or(0))
                    );
                    println!("  routes:    {}", v["routes"]);
                    println!("  requests:  {}", v["requests"]);
                    Ok(())
                }
                Err(AdminError::NotRunning(_)) => Err(format!(
                    "edge is not running. Config: {} ({} routes). Start it with `systemctl start edge` or `edge run`.",
                    store.path.display(),
                    cfg.routes.len()
                )),
                Err(AdminError::Other(e)) => Err(e),
            }
        }
        "health" => {
            let v = daemon(&store, "/health")?;
            for r in v["routes"].as_array().cloned().unwrap_or_default() {
                println!("{}", r["route"].as_str().unwrap_or(""));
                for u in r["upstreams"].as_array().cloned().unwrap_or_default() {
                    let ok = u["healthy"] == true;
                    let err = u["last_error"].as_str().unwrap_or("");
                    println!(
                        "  {} {}{}",
                        if ok { "UP  " } else { "DOWN" },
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
        "upgrade" => crate::ops::upgrade(&args, &store),
        "rollback" => crate::ops::rollback(&args, &store),
        other => Err(format!("unknown command {other:?}. Run `edge help`.")),
    }
}
