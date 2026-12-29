//! Management operations shared by every interface (API for the UI and CLI, and the
//! CLI directly when the server is not running). Each operation validates fully
//! (including filesystem checks) before writing, writes atomically under the config
//! lock, archives the previous version, and appends to the audit trail.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

use crate::config::{self, Config, ConfigStore, Route, TlsMode, Upstream};
use crate::util;

/// An error meant for people: what failed and how to fix it.
#[derive(Debug, Clone, Serialize)]
pub struct ApiError {
    #[serde(skip)]
    pub status: u16,
    pub error: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hint: String,
}

impl ApiError {
    pub fn new(status: u16, error: impl Into<String>, hint: impl Into<String>) -> ApiError {
        ApiError {
            status,
            error: error.into(),
            hint: hint.into(),
        }
    }
    pub fn bad(error: impl Into<String>, hint: impl Into<String>) -> ApiError {
        ApiError::new(400, error, hint)
    }
    pub fn not_found(what: &str) -> ApiError {
        ApiError::new(
            404,
            format!("no route named {what:?}"),
            "List routes with `edge route list` or the Routes screen.",
        )
    }
}

impl From<String> for ApiError {
    fn from(e: String) -> ApiError {
        let hint = if e.contains("refusing to save invalid") || e.contains("invalid configuration")
        {
            "Nothing was changed. Fix the listed problem and try again."
        } else {
            ""
        };
        ApiError::bad(e, hint)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.error)?;
        if !self.hint.is_empty() {
            write!(f, "\nhint: {}", self.hint)?;
        }
        Ok(())
    }
}

/// Route fields settable through the CLI/UI. On create, `name` and `targets` are required;
/// on update, omitted fields are left unchanged.
#[derive(Deserialize, Serialize, Default, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct RouteSpec {
    #[serde(default)]
    pub name: Option<String>,
    /// One directory, or one or more upstreams (`3000`, `host:port`, `http(s)://…`).
    #[serde(default)]
    pub targets: Option<Vec<String>>,
    #[serde(default)]
    pub domains: Option<Vec<String>>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub strip_path: Option<bool>,
    #[serde(default)]
    pub health_path: Option<String>,
    #[serde(default)]
    pub spa: Option<bool>,
    #[serde(default)]
    pub browse: Option<bool>,
    /// "auto" or "off". Manual certificates are configured in the config file.
    #[serde(default)]
    pub tls: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

pub fn is_dir_target(t: &str) -> bool {
    t.starts_with('/')
        || t.starts_with("./")
        || t.starts_with("../")
        || t == "."
        || Path::new(t).is_dir()
}

fn apply_spec(r: &mut Route, spec: &RouteSpec, creating: bool) -> Result<(), ApiError> {
    if let Some(targets) = &spec.targets {
        let targets: Vec<&str> = targets
            .iter()
            .map(|t| t.trim())
            .filter(|t| !t.is_empty())
            .collect();
        if targets.is_empty() {
            return Err(ApiError::bad(
                "a target is required",
                "Give a port (3000), host:port, http(s):// URL, or a directory.",
            ));
        }
        if targets.len() == 1 && is_dir_target(targets[0]) {
            let abs = std::fs::canonicalize(targets[0]).map_err(|e| {
                ApiError::bad(
                    format!("directory {}: {e}", targets[0]),
                    "Give an existing directory, as an absolute path.",
                )
            })?;
            if !abs.is_dir() {
                return Err(ApiError::bad(
                    format!("{} is not a directory", targets[0]),
                    "",
                ));
            }
            r.root = abs.display().to_string();
            r.upstreams.clear();
            r.health_path.clear();
        } else {
            let mut ups = Vec::new();
            for t in targets {
                if is_dir_target(t) {
                    return Err(ApiError::bad(
                        format!("{t} is a directory"),
                        "A route serves either one directory or a list of upstreams.",
                    ));
                }
                ups.push(
                    Upstream::parse(t)
                        .map_err(|e| {
                            ApiError::bad(
                                format!("target {t:?}: {e}"),
                                "Use a port (3000), host:port, or http(s)://host:port.",
                            )
                        })?
                        .url(),
                );
            }
            r.upstreams = ups;
            r.root.clear();
            r.spa = false;
            r.browse = false;
            r.cache_control.clear();
        }
        // A new target replaces a redirect or fixed response.
        r.redirect.clear();
        r.redirect_status = 0;
        r.respond = 0;
        if r.is_static() {
            r.compress = false;
            r.max_body_bytes = 0;
        }
    } else if creating {
        return Err(ApiError::bad(
            "a target is required",
            "Give a port (3000), host:port, http(s):// URL, or a directory.",
        ));
    }
    if let Some(d) = &spec.domains {
        r.domains = d
            .iter()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
    }
    if let Some(p) = &spec.path {
        r.path = if p.trim().is_empty() {
            "/".into()
        } else {
            p.trim().to_string()
        };
    }
    if let Some(v) = spec.strip_path {
        r.strip_path = v;
    }
    if let Some(h) = &spec.health_path {
        r.health_path = h.trim().to_string();
    }
    if let Some(v) = spec.spa {
        r.spa = v && r.is_static();
    }
    if let Some(v) = spec.browse {
        r.browse = v && r.is_static();
    }
    if let Some(v) = spec.enabled {
        r.disabled = !v;
    }
    match spec.tls.as_deref() {
        Some("auto") => r.tls = TlsMode::Auto,
        Some("off") => r.tls = TlsMode::Off,
        Some("manual") if r.tls == TlsMode::Manual => {}
        Some(o) => {
            return Err(ApiError::bad(
                format!("tls must be \"auto\" or \"off\" (got {o:?})"),
                "Manual certificates are set with cert_file/key_file in the config file (Settings → Advanced).",
            ));
        }
        None if creating => {
            r.tls = if r.domains.is_empty() {
                TlsMode::Off
            } else {
                TlsMode::Auto
            }
        }
        None => {}
    }
    if r.domains.is_empty() && r.tls == TlsMode::Auto {
        // HTTPS needs a domain; without one the route is plain HTTP.
        r.tls = TlsMode::Off;
    }
    Ok(())
}

fn check_deep(cfg: &Config) -> Result<(), String> {
    cfg.validate_deep()
        .map_err(|errs| format!("invalid configuration:\n  - {}", errs.join("\n  - ")))
}

// ---- audit trail ----

pub fn audit_path(state_dir: &Path) -> PathBuf {
    state_dir.join("audit.jsonl")
}

pub fn audit(
    store: &ConfigStore,
    actor: &str,
    action: &str,
    target: &str,
    result: &Result<(), &ApiError>,
) {
    let state_dir = store
        .load()
        .map(|c| c.state_dir())
        .unwrap_or_else(|_| PathBuf::from(config::DEFAULT_STATE_DIR));
    let (ok, detail) = match result {
        Ok(()) => (true, String::new()),
        Err(e) => (false, e.error.clone()),
    };
    let line = json!({"ts": util::unix_now(), "actor": actor, "action": action, "target": target, "ok": ok, "detail": detail});
    if let Err(e) = util::append_line(&audit_path(&state_dir), &line.to_string(), 0o600) {
        crate::warn!("cannot write audit trail: {e}");
    }
    if ok {
        crate::ev!(Info, "config", None, "{actor}: {action} {target}");
    } else {
        crate::ev!(
            Warn,
            "config",
            None,
            "{actor}: {action} {target} rejected: {detail}"
        );
    }
}

pub fn read_audit(state_dir: &Path, limit: usize) -> Vec<Value> {
    let text = std::fs::read_to_string(audit_path(state_dir)).unwrap_or_default();
    let mut v: Vec<Value> = text
        .lines()
        .rev()
        .take(limit)
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    v.reverse();
    v
}

fn audited<T>(
    store: &ConfigStore,
    actor: &str,
    action: &str,
    target: &str,
    r: Result<T, ApiError>,
) -> Result<T, ApiError> {
    audit(store, actor, action, target, &r.as_ref().map(|_| ()));
    r
}

// ---- operations ----

pub fn create_route(store: &ConfigStore, spec: &RouteSpec, actor: &str) -> Result<Route, ApiError> {
    let name = spec.name.clone().unwrap_or_default();
    let r = (|| {
        if !config::valid_name(&name) {
            return Err(ApiError::bad(
                format!("invalid name {name:?}"),
                "Use 1-63 lowercase letters, digits, '-' or '_'.",
            ));
        }
        let mut route = Route {
            name: name.clone(),
            path: "/".into(),
            ..Default::default()
        };
        apply_spec(&mut route, spec, true)?;
        store.update(|cfg| {
            if cfg.route(&name).is_some() {
                return Err(format!(
                    "route {name:?} already exists (edit it, or remove it first)"
                ));
            }
            cfg.routes.push(route.clone());
            check_deep(cfg)
        })?;
        Ok(route)
    })();
    audited(store, actor, "create route", &name, r)
}

pub fn update_route(
    store: &ConfigStore,
    name: &str,
    spec: &RouteSpec,
    actor: &str,
) -> Result<Route, ApiError> {
    let r = (|| {
        if spec.name.as_deref().is_some_and(|n| n != name) {
            return Err(ApiError::bad(
                "routes cannot be renamed",
                "Create a new route and remove the old one.",
            ));
        }
        let mut cur = store
            .load()?
            .route(name)
            .cloned()
            .ok_or_else(|| ApiError::not_found(name))?;
        apply_spec(&mut cur, spec, false)?;
        let updated = cur.clone();
        store.update(|cfg| {
            let slot = cfg
                .routes
                .iter_mut()
                .find(|r| r.name == updated.name)
                .ok_or_else(|| format!("no route named {:?}", updated.name))?;
            *slot = updated.clone();
            check_deep(cfg)
        })?;
        Ok(cur)
    })();
    audited(store, actor, "update route", name, r)
}

pub fn remove_route(store: &ConfigStore, name: &str, actor: &str) -> Result<(), ApiError> {
    let r = (|| {
        if store.load()?.route(name).is_none() {
            return Err(ApiError::not_found(name));
        }
        store.update(|cfg| {
            cfg.routes.retain(|r| r.name != name);
            Ok(())
        })?;
        Ok(())
    })();
    audited(store, actor, "remove route", name, r)
}

pub fn set_enabled(
    store: &ConfigStore,
    name: &str,
    enabled: bool,
    actor: &str,
) -> Result<Route, ApiError> {
    let spec = RouteSpec {
        enabled: Some(enabled),
        ..Default::default()
    };
    update_route(store, name, &spec, actor)
}

#[derive(Deserialize, Serialize, Default, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct SettingsPatch {
    pub http_port: Option<u16>,
    pub https_port: Option<u16>,
    pub bind: Option<String>,
    pub acme_email: Option<String>,
    pub acme_directory: Option<String>,
    pub renew_before_days: Option<u32>,
    pub access_log: Option<bool>,
    pub log_level: Option<String>,
    pub connect_timeout_secs: Option<u64>,
    pub upstream_timeout_secs: Option<u64>,
    pub health_interval_secs: Option<u64>,
    pub max_connections: Option<u32>,
    pub ui_listen: Option<String>,
    pub ui_domain: Option<String>,
}

/// Returns the names of changed settings that only take effect after a restart.
pub fn update_settings(
    store: &ConfigStore,
    patch: &SettingsPatch,
    actor: &str,
) -> Result<Vec<String>, ApiError> {
    let r = (|| {
        let restart = store.update(|cfg| {
            let before = cfg.server.clone();
            let s = &mut cfg.server;
            macro_rules! set { ($($f:ident),*) => { $( if let Some(v) = &patch.$f { s.$f = v.clone(); } )* } }
            set!(http_port, https_port, bind, acme_email, acme_directory, renew_before_days, access_log, log_level,
                 connect_timeout_secs, upstream_timeout_secs, health_interval_secs, max_connections, ui_listen, ui_domain);
            s.acme_email = s.acme_email.trim().to_string();
            s.ui_domain = s.ui_domain.trim().to_ascii_lowercase();
            check_deep(cfg)?;
            let s = &cfg.server;
            let mut restart = Vec::new();
            if s.http_port != before.http_port { restart.push("http_port".to_string()); }
            if s.https_port != before.https_port { restart.push("https_port".to_string()); }
            if s.bind != before.bind { restart.push("bind".to_string()); }
            if s.max_connections != before.max_connections { restart.push("max_connections".to_string()); }
            if s.ui_listen != before.ui_listen { restart.push("ui_listen".to_string()); }
            Ok(restart)
        })?;
        Ok(restart)
    })();
    audited(store, actor, "update settings", "server", r)
}

/// Only the host operator (the CLI over the admin socket, or offline) may repoint Edge's
/// credentials (Resolver, DNS API token) or move its state. Allowlisted, so every web session (local `ui:`,
/// remote `ui-remote:`) and any actor added later is refused by default.
fn is_host_operator(actor: &str) -> bool {
    matches!(actor, "cli" | "cli-offline")
}

fn operator_only_changed(a: &Config, b: &Config) -> bool {
    a.resolver != b.resolver
        || a.server.state_dir != b.server.state_dir
        || a.server.dns_api_token_file != b.server.dns_api_token_file
}

/// Replace the whole config file text (advanced editor). Validated like every other change.
pub fn replace_config_text(store: &ConfigStore, text: &str, actor: &str) -> Result<(), ApiError> {
    let r = (|| {
        let new = Config::parse(text)
            .map_err(|e| ApiError::bad(e, "Nothing was changed. Fix the TOML and save again."))?;
        store.update(|cfg| {
            // The web UI must not repoint Edge's credentials (the Resolver key to another host,
            // or any file Edge can read sent to Cloudflare as the DNS token) or move its state
            // (redirecting the audit trail): those are host-operator changes.
            if !is_host_operator(actor) && operator_only_changed(cfg, &new) {
                return Err("the [resolver] section, server.state_dir and server.dns_api_token_file can only be changed by the host operator (edit the file as root, then edge reload)".into());
            }
            *cfg = new.clone();
            check_deep(cfg)
        })?;
        Ok(())
    })();
    audited(store, actor, "replace config", "edge.toml", r)
}

pub fn rollback(store: &ConfigStore, id: Option<&str>, actor: &str) -> Result<String, ApiError> {
    let operator = is_host_operator(actor);
    let r = store
        .rollback_checked(id, |current, candidate| {
            if !operator && operator_only_changed(current, candidate) {
                return Err("this version has a different [resolver] section, server.state_dir or server.dns_api_token_file; only the host operator can restore it (sudo edge config rollback)".into());
            }
            // Old versions are held to today's rules (e.g. no static root over Edge's keys).
            check_deep(candidate)
        })
        .map(|e| e.id)
        .map_err(ApiError::from);
    audited(store, actor, "rollback config", id.unwrap_or("latest"), r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(tag: &str) -> (ConfigStore, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "edge-manage-{tag}-{}-{}",
            std::process::id(),
            util::unix_now_millis()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let s = ConfigStore::new(dir.join("edge.toml"));
        s.write_new(&Config {
            server: config::ServerConfig {
                state_dir: dir.join("state").display().to_string(),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
        (s, dir)
    }

    fn spec(name: &str, targets: &[&str], domains: &[&str]) -> RouteSpec {
        RouteSpec {
            name: Some(name.into()),
            targets: Some(targets.iter().map(|s| s.to_string()).collect()),
            domains: Some(domains.iter().map(|s| s.to_string()).collect()),
            ..Default::default()
        }
    }

    #[test]
    fn create_update_disable_remove_with_audit() {
        let (s, dir) = store("ops");
        let r = create_route(&s, &spec("web", &["3000"], &["Example.COM."]), "test").unwrap();
        assert_eq!(r.domains, vec!["example.com"]);
        assert_eq!(r.tls, TlsMode::Auto);
        let r = update_route(
            &s,
            "web",
            &RouteSpec {
                targets: Some(vec!["3001".into(), "10.0.0.2:80".into()]),
                ..Default::default()
            },
            "test",
        )
        .unwrap();
        assert_eq!(
            r.upstreams,
            vec!["http://127.0.0.1:3001", "http://10.0.0.2:80"]
        );
        assert!(set_enabled(&s, "web", false, "test").unwrap().disabled);
        assert!(
            s.load().unwrap().acme_domains().is_empty(),
            "disabled routes get no certificates"
        );
        let e = create_route(&s, &spec("web", &["1"], &[]), "test").unwrap_err();
        assert!(e.error.contains("already exists"));
        let e = update_route(&s, "nope", &RouteSpec::default(), "test").unwrap_err();
        assert_eq!(e.status, 404);
        remove_route(&s, "web", "test").unwrap();
        let audit = read_audit(&dir.join("state"), 100);
        let actions: Vec<_> = audit
            .iter()
            .map(|a| format!("{} {}", a["action"].as_str().unwrap(), a["ok"]))
            .collect();
        assert_eq!(
            actions,
            [
                "create route true",
                "update route true",
                "update route true",
                "create route false",
                "update route false",
                "remove route true"
            ]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn static_targets_and_tls_rules() {
        let (s, dir) = store("static");
        let www = dir.join("www");
        std::fs::create_dir_all(&www).unwrap();
        let mut sp = spec("site", &[www.to_str().unwrap()], &[]);
        sp.spa = Some(true);
        let r = create_route(&s, &sp, "test").unwrap();
        assert!(r.is_static() && r.spa && r.tls == TlsMode::Off);
        let e =
            create_route(&s, &spec("missing", &["/definitely/not/here"], &[]), "test").unwrap_err();
        assert!(e.error.contains("directory"), "{e}");
        let mut sp = spec("m", &["3000"], &["a.example.com"]);
        sp.tls = Some("manual".into());
        assert!(
            create_route(&s, &sp, "test")
                .unwrap_err()
                .hint
                .contains("cert_file")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn settings_validation_and_restart_flags() {
        let (s, dir) = store("settings");
        let restart = update_settings(
            &s,
            &SettingsPatch {
                http_port: Some(8080),
                access_log: Some(true),
                ..Default::default()
            },
            "t",
        )
        .unwrap();
        assert_eq!(restart, vec!["http_port"]);
        let e = update_settings(
            &s,
            &SettingsPatch {
                ui_listen: Some("0.0.0.0:9180".into()),
                ..Default::default()
            },
            "t",
        )
        .unwrap_err();
        assert!(e.error.contains("not a loopback address"), "{e}");
        let e = update_settings(
            &s,
            &SettingsPatch {
                log_level: Some("loud".into()),
                ..Default::default()
            },
            "t",
        )
        .unwrap_err();
        assert!(e.error.contains("log_level"));
        assert_eq!(s.load().unwrap().server.http_port, 8080);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn replace_text_is_validated() {
        let (s, dir) = store("text");
        let before = std::fs::read(&s.path).unwrap();
        assert!(replace_config_text(&s, "[[route]]\nname = \"x\"\n", "t").is_err());
        assert!(replace_config_text(&s, "not toml [", "t").is_err());
        assert_eq!(std::fs::read(&s.path).unwrap(), before);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Repointing [resolver], state_dir or dns_api_token_file is for the host operator only. Every web session
    /// (local and remote) and any unknown actor is refused, through the editor and rollback.
    #[test]
    fn only_the_host_operator_moves_state_or_resolver() {
        let (s, dir) = store("operator");
        let text = std::fs::read_to_string(&s.path).unwrap();
        let old = dir.join("state").display().to_string();
        let moved = text.replace(&old, &dir.join("elsewhere").display().to_string());
        let resolver = format!(
            "{text}\n[resolver]\nurl = \"https://attacker.example.net\"\napi_key_file = \"resolver.key\"\nenvironments = [\"prod\"]\n"
        );
        // Any file Edge can read would be sent to Cloudflare as a bearer token.
        let token = text.replacen(
            "[server]\n",
            &format!(
                "[server]\ndns_provider = \"cloudflare\"\ndns_api_token_file = \"{}\"\n",
                dir.join("state/resolver.key").display()
            ),
            1,
        );
        for changed in [&moved, &resolver, &token] {
            assert_ne!(*changed, text, "test must change something");
            for actor in ["ui:abc", "ui-remote:abc", "ui-remote", "agent", ""] {
                let e = replace_config_text(&s, changed, actor).unwrap_err();
                assert!(e.error.contains("host operator"), "{actor}: {e}");
                assert_eq!(std::fs::read_to_string(&s.path).unwrap(), text, "{actor}");
            }
        }
        // The operator can, and the previous version is then in history.
        replace_config_text(&s, &moved, "cli").unwrap();
        assert!(
            !std::fs::read_to_string(&s.path)
                .unwrap()
                .contains(&format!("\"{old}\""))
        );
        for actor in ["ui:abc", "ui-remote:abc"] {
            let e = rollback(&s, None, actor).unwrap_err();
            assert!(e.error.contains("host operator"), "{actor}: {e}");
        }
        rollback(&s, None, "cli-offline").unwrap();
        assert!(
            std::fs::read_to_string(&s.path)
                .unwrap()
                .contains(&format!("\"{old}\""))
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
