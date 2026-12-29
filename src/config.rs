//! Configuration model, validation, and the durable config store.
//!
//! The config file (default `/etc/edge/edge.toml`) is the single authoritative
//! source of routing intent. The daemon only reads it; the CLI edits it under a
//! file lock, validating before every write and keeping a history of previous
//! versions so any change can be rolled back.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::util;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/edge/edge.toml";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/edge";
pub const DEFAULT_UI_LISTEN: &str = "127.0.0.1:9180";
pub const LETS_ENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
const HISTORY_KEEP: usize = 50;

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default, skip_serializing_if = "is_default")]
    pub server: ServerConfig,
    /// Optional integration with @appport/resolver (ADR-0003). Absent = not used at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver: Option<ResolverConfig>,
    #[serde(default, rename = "route", skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<Route>,
}

/// Connection to an @appport/resolver instance used by the Variables feature.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ResolverConfig {
    /// Resolver origin, e.g. "https://resolver.internal:4300".
    pub url: String,
    /// File holding Edge's Resolver API key (readable only by the edge user). Never the key itself.
    pub api_key_file: String,
    /// Environments shown side by side; each is a reference namespace (ref://<env>/...).
    #[serde(default = "default_environments")]
    pub environments: Vec<String>,
    /// Mappings live at ref://<env>/<vars_prefix>/<application>.
    #[serde(default = "default_vars_prefix")]
    pub vars_prefix: String,
    #[serde(default = "default_resolver_timeout")]
    pub timeout_secs: u64,
    /// Optional PEM file of CA certificates to trust *instead of* the public (Mozilla) roots,
    /// for a Resolver whose certificate comes from a private CA. Verification is never disabled.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ca_file: String,
}

fn default_environments() -> Vec<String> {
    vec!["dev".into(), "staging".into(), "prod".into()]
}
fn default_vars_prefix() -> String {
    "vars".into()
}
fn default_resolver_timeout() -> u64 {
    10
}

/// A Resolver reference path segment: lowercase letters, digits, '.', '_', '-' (no leading/trailing punctuation).
pub fn valid_ref_segment(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(c))
}

/// `ref://<namespace>/<name>[/...]` with valid segments, at most 256 characters.
pub fn valid_ref(r: &str) -> bool {
    r.len() <= 256
        && r.strip_prefix("ref://").is_some_and(|rest| {
            rest.split('/').count() >= 2 && rest.split('/').all(valid_ref_segment)
        })
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct ServerConfig {
    /// Plain HTTP port (ACME HTTP-01 challenges, redirects, non-TLS routes).
    pub http_port: u16,
    /// HTTPS port.
    pub https_port: u16,
    /// Address to bind. Empty = all interfaces (IPv6 dual-stack, falling back to IPv4).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub bind: String,
    /// Directory for certificates, ACME account, and the admin socket.
    pub state_dir: String,
    /// Optional contact email for the ACME account.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub acme_email: String,
    /// ACME directory URL. Defaults to Let's Encrypt production.
    pub acme_directory: String,
    /// Extra PEM root certificate trusted for the ACME server (test CAs such as Pebble).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub acme_ca_root: String,
    /// "auto" (HTTP-01, then TLS-ALPN-01 on retry), "http-01", "tls-alpn-01", or "dns-01"
    /// (needs `dns_provider`). Wildcard names always use DNS-01.
    pub acme_challenge: String,
    /// Renew certificates this many days before expiry.
    pub renew_before_days: u32,
    /// How often the certificate manager checks for work, in seconds.
    pub cert_check_interval_secs: u64,
    /// Log every request.
    pub access_log: bool,
    pub connect_timeout_secs: u64,
    /// Max time to wait for upstream response headers.
    pub upstream_timeout_secs: u64,
    pub shutdown_timeout_secs: u64,
    pub health_interval_secs: u64,
    /// Ignored (kept so configs from 0.1 still load): release downloads are configured with
    /// EDGE_RELEASE_URL in the root-controlled service environment, because upgrades run as root
    /// and this file is writable by the edge user. `edge doctor` warns when it is set.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub release_url: String,
    /// Minimum log level: debug, info, warn, error.
    pub log_level: String,
    /// Maximum simultaneous client connections (0 = unlimited). Restart to change.
    pub max_connections: u32,
    /// DNS provider for DNS-01 challenges (wildcard certificates): "cloudflare".
    #[serde(skip_serializing_if = "String::is_empty")]
    pub dns_provider: String,
    /// File holding the DNS provider API token. Never the token itself.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub dns_api_token_file: String,
    /// Wait after creating a DNS-01 record before asking the CA to check it (default 30).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_propagation_secs: Option<u64>,
    /// Management UI listener; must be a loopback address. Empty disables the UI.
    pub ui_listen: String,
    /// Optional host name serving the management UI over HTTPS (remote access; needs a UI password).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ui_domain: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            http_port: 80,
            https_port: 443,
            bind: String::new(),
            state_dir: DEFAULT_STATE_DIR.into(),
            acme_email: String::new(),
            acme_directory: LETS_ENCRYPT_PRODUCTION.into(),
            acme_ca_root: String::new(),
            acme_challenge: "auto".into(),
            renew_before_days: 30,
            cert_check_interval_secs: 3600,
            access_log: false,
            connect_timeout_secs: 10,
            upstream_timeout_secs: 60,
            shutdown_timeout_secs: 30,
            health_interval_secs: 10,
            release_url: String::new(),
            dns_provider: String::new(),
            dns_api_token_file: String::new(),
            dns_propagation_secs: None,
            log_level: "info".into(),
            max_connections: 10_000,
            ui_listen: DEFAULT_UI_LISTEN.into(),
            ui_domain: String::new(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    /// Obtain and renew certificates automatically via ACME.
    #[default]
    Auto,
    /// Use certificate and key files supplied by the operator.
    Manual,
    /// Plain HTTP only.
    Off,
}

impl fmt::Display for TlsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TlsMode::Auto => "auto",
            TlsMode::Manual => "manual",
            TlsMode::Off => "off",
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub name: String,
    /// Host names this route answers. Empty = any host (plain HTTP only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// Path prefix. Default "/".
    #[serde(default = "default_path", skip_serializing_if = "is_root_path")]
    pub path: String,
    /// Remove the path prefix before proxying / file lookup.
    #[serde(default, skip_serializing_if = "is_default")]
    pub strip_path: bool,
    /// Reverse proxy targets, e.g. "http://127.0.0.1:3000".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstreams: Vec<String>,
    /// Upstream health check path. If unset, a TCP connect check is used.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub health_path: String,
    /// Static file root (mutually exclusive with upstreams).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub root: String,
    /// Serve index.html for unknown paths (single-page apps).
    #[serde(default, skip_serializing_if = "is_default")]
    pub spa: bool,
    /// Show directory listings when no index.html exists.
    #[serde(default, skip_serializing_if = "is_default")]
    pub browse: bool,
    /// Cache-Control header for static responses.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cache_control: String,
    #[serde(default, skip_serializing_if = "is_default")]
    pub tls: TlsMode,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cert_file: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_file: String,
    /// Answer with a redirect. `{uri}` is replaced by the request path and query.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub redirect: String,
    /// Redirect status: 301, 302, 303, 307 or 308 (default).
    #[serde(default, skip_serializing_if = "is_default")]
    pub redirect_status: u16,
    /// Answer with this status and no upstream, e.g. 404 to block a path.
    #[serde(default, skip_serializing_if = "is_default")]
    pub respond: u16,
    /// Largest request body passed upstream, in bytes (0 = unlimited).
    #[serde(default, skip_serializing_if = "is_default")]
    pub max_body_bytes: u64,
    /// gzip compressible upstream responses.
    #[serde(default, skip_serializing_if = "is_default")]
    pub compress: bool,
    /// A disabled route stays in the file but is not served.
    #[serde(default, skip_serializing_if = "is_default")]
    pub disabled: bool,
    /// Headers set on requests sent upstream.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub request_headers: BTreeMap<String, String>,
    /// Headers set on responses sent to clients.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub response_headers: BTreeMap<String, String>,
}

fn default_path() -> String {
    "/".into()
}
fn is_root_path(p: &String) -> bool {
    p == "/"
}

impl Route {
    pub fn is_static(&self) -> bool {
        !self.root.is_empty()
    }
    pub fn target_display(&self) -> String {
        if !self.redirect.is_empty() {
            format!("redirect:{}", self.redirect)
        } else if self.respond != 0 {
            format!("respond:{}", self.respond)
        } else if self.is_static() {
            format!("files:{}", self.root)
        } else {
            self.upstreams.join(", ")
        }
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        toml::from_str(text).map_err(|e| format!("config parse error: {e}"))
    }

    pub fn to_toml(&self) -> String {
        let body = toml::to_string_pretty(self).expect("config serializes");
        format!(
            "# edge configuration. Managed by the `edge` CLI; manual edits are allowed.\n\
             # Validate with `edge validate`, apply with `edge reload`.\n\n{body}"
        )
    }

    pub fn state_dir(&self) -> PathBuf {
        PathBuf::from(&self.server.state_dir)
    }

    pub fn admin_socket(&self) -> PathBuf {
        self.state_dir().join("admin.sock")
    }

    pub fn route(&self, name: &str) -> Option<&Route> {
        self.routes.iter().find(|r| r.name == name)
    }

    /// Domains that need an ACME-managed certificate.
    pub fn acme_domains(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        if !self.server.ui_domain.is_empty() {
            seen.insert(self.server.ui_domain.clone());
            out.push(self.server.ui_domain.clone());
        }
        for r in &self.routes {
            if r.tls == TlsMode::Auto && !r.disabled {
                for d in &r.domains {
                    if seen.insert(d.clone()) {
                        out.push(d.clone());
                    }
                }
            }
        }
        out
    }

    /// Structural validation (no filesystem access). Returns all problems found.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        let s = &self.server;
        if s.http_port == 0 || s.https_port == 0 {
            errs.push("server: ports must be non-zero".into());
        }
        if s.http_port == s.https_port {
            errs.push("server: http_port and https_port must differ".into());
        }
        if !s.bind.is_empty() && s.bind.parse::<IpAddr>().is_err() {
            errs.push(format!("server: bind {:?} is not an IP address", s.bind));
        }
        if s.state_dir.is_empty() {
            errs.push("server: state_dir must be set".into());
        }
        if !matches!(
            s.acme_challenge.as_str(),
            "auto" | "http-01" | "tls-alpn-01" | "dns-01"
        ) {
            errs.push(format!(
                "server: acme_challenge must be auto, http-01, tls-alpn-01 or dns-01 (got {:?})",
                s.acme_challenge
            ));
        }
        if !matches!(s.dns_provider.as_str(), "" | "cloudflare") {
            errs.push(format!(
                "server: dns_provider must be \"cloudflare\" (got {:?})",
                s.dns_provider
            ));
        }
        if !s.dns_provider.is_empty() && s.dns_api_token_file.is_empty() {
            errs.push("server: dns_provider needs dns_api_token_file".into());
        }
        if s.acme_challenge == "dns-01" && s.dns_provider.is_empty() {
            errs.push("server: acme_challenge = \"dns-01\" needs dns_provider".into());
        }
        if !(s.acme_directory.starts_with("https://") || s.acme_directory.starts_with("http://")) {
            errs.push("server: acme_directory must be a URL".into());
        }
        if s.renew_before_days == 0 {
            errs.push("server: renew_before_days must be at least 1".into());
        }
        for (field, v) in [
            ("connect_timeout_secs", s.connect_timeout_secs),
            ("upstream_timeout_secs", s.upstream_timeout_secs),
            ("health_interval_secs", s.health_interval_secs),
            ("cert_check_interval_secs", s.cert_check_interval_secs),
        ] {
            if v == 0 {
                errs.push(format!("server: {field} must be at least 1"));
            }
        }

        if crate::log::Level::parse(&s.log_level).is_none() {
            errs.push(format!(
                "server: log_level must be debug, info, warn or error (got {:?})",
                s.log_level
            ));
        }
        if !s.ui_listen.is_empty() {
            match s.ui_listen.parse::<std::net::SocketAddr>() {
                Ok(a) if a.ip().is_loopback() => {
                    if a.port() == s.http_port || a.port() == s.https_port {
                        errs.push("server: ui_listen port must differ from http_port and https_port".into());
                    }
                }
                Ok(_) => errs.push(format!(
                    "server: ui_listen {:?} is not a loopback address. The management UI only listens locally; \
                     for remote access set ui_domain (HTTPS + password) or use an SSH tunnel",
                    s.ui_listen
                )),
                Err(_) => errs.push(format!("server: ui_listen must look like 127.0.0.1:9180 (got {:?})", s.ui_listen)),
            }
        }
        if !s.ui_domain.is_empty() {
            if !is_public_name(&s.ui_domain) || !valid_host_pattern(&s.ui_domain) {
                errs.push(format!("server: ui_domain {:?} must be a public host name (it gets an automatic certificate)", s.ui_domain));
            }
            if self.routes.iter().any(|r| r.domains.contains(&s.ui_domain)) {
                errs.push(format!(
                    "server: ui_domain {:?} is also used by a route; use a dedicated name",
                    s.ui_domain
                ));
            }
        }
        let mut names = HashSet::new();
        let mut host_paths = HashSet::new();
        for r in &self.routes {
            let ctx = format!("route {:?}", r.name);
            if !valid_name(&r.name) {
                errs.push(format!(
                    "{ctx}: name must be 1-63 chars of a-z, 0-9, '-' or '_'"
                ));
            }
            if !names.insert(r.name.clone()) {
                errs.push(format!("{ctx}: duplicate route name"));
            }
            if !r.path.starts_with('/') || r.path.contains("..") || r.path.contains(['?', '#', ' '])
            {
                errs.push(format!(
                    "{ctx}: path must start with '/' and contain no '..', '?', '#' or spaces"
                ));
            }
            let targets = [
                !r.upstreams.is_empty(),
                !r.root.is_empty(),
                !r.redirect.is_empty(),
                r.respond != 0,
            ];
            match targets.iter().filter(|t| **t).count() {
                0 => errs.push(format!("{ctx}: needs upstreams, root, redirect or respond")),
                1 => {}
                _ => errs.push(format!(
                    "{ctx}: set only one of upstreams, root, redirect and respond"
                )),
            }
            if !r.redirect.is_empty()
                && (!["http://", "https://", "/"]
                    .iter()
                    .any(|p| r.redirect.starts_with(p))
                    || http::HeaderValue::from_str(&r.redirect).is_err())
            {
                errs.push(format!(
                    "{ctx}: redirect must be an http(s) URL or a path starting with '/'"
                ));
            }
            if !matches!(r.redirect_status, 0 | 301 | 302 | 303 | 307 | 308)
                || (r.redirect_status != 0 && r.redirect.is_empty())
            {
                errs.push(format!(
                    "{ctx}: redirect_status is 301, 302, 303, 307 or 308, with redirect"
                ));
            }
            if r.respond != 0 && !(200..=599).contains(&r.respond) {
                errs.push(format!("{ctx}: respond must be a status from 200 to 599"));
            }
            if r.upstreams.is_empty() && (r.compress || r.max_body_bytes != 0) {
                errs.push(format!(
                    "{ctx}: compress and max_body_bytes apply only to proxy (upstreams) routes"
                ));
            }
            for u in &r.upstreams {
                if let Err(e) = Upstream::parse(u) {
                    errs.push(format!("{ctx}: upstream {u:?}: {e}"));
                }
            }
            if !r.health_path.is_empty() && !r.health_path.starts_with('/') {
                errs.push(format!("{ctx}: health_path must start with '/'"));
            }
            if !r.is_static() && (r.spa || r.browse || !r.cache_control.is_empty()) {
                errs.push(format!(
                    "{ctx}: spa, browse and cache_control apply only to static (root) routes"
                ));
            }
            for d in &r.domains {
                if !valid_host_pattern(d) {
                    errs.push(format!("{ctx}: invalid domain {d:?} (use lowercase host names like example.com or *.example.com)"));
                }
            }
            match r.tls {
                TlsMode::Auto => {
                    if r.domains.is_empty() {
                        errs.push(format!("{ctx}: automatic HTTPS needs at least one domain (add a domain or set tls = \"off\")"));
                    }
                    for d in &r.domains {
                        // A CA issues wildcards only through DNS-01.
                        let name = match d.strip_prefix("*.") {
                            Some(base) if !s.dns_provider.is_empty() => base,
                            _ => d,
                        };
                        if !is_public_name(name) {
                            errs.push(format!(
                                "{ctx}: cannot obtain a public certificate for {d:?} (wildcards need [server] dns_provider; IPs and local names need tls = \"manual\" or \"off\")"
                            ));
                        }
                    }
                }
                TlsMode::Manual => {
                    if r.cert_file.is_empty() || r.key_file.is_empty() {
                        errs.push(format!(
                            "{ctx}: tls = \"manual\" requires cert_file and key_file"
                        ));
                    }
                    if r.domains.is_empty() {
                        errs.push(format!(
                            "{ctx}: tls = \"manual\" requires at least one domain"
                        ));
                    }
                }
                TlsMode::Off => {}
            }
            if r.tls != TlsMode::Manual && (!r.cert_file.is_empty() || !r.key_file.is_empty()) {
                errs.push(format!(
                    "{ctx}: cert_file/key_file are only used with tls = \"manual\""
                ));
            }
            for (k, v) in r.request_headers.iter().chain(r.response_headers.iter()) {
                if http::HeaderName::from_bytes(k.as_bytes()).is_err()
                    || http::HeaderValue::from_str(v).is_err()
                {
                    errs.push(format!("{ctx}: invalid header {k:?}"));
                }
            }
            let hosts: Vec<&str> = if r.domains.is_empty() {
                vec!["*any*"]
            } else {
                r.domains.iter().map(|s| s.as_str()).collect()
            };
            for h in hosts {
                if !host_paths.insert((h.to_string(), r.path.clone())) {
                    errs.push(format!(
                        "{ctx}: another route already serves {h} {}",
                        r.path
                    ));
                }
            }
        }
        // A host served with TLS by one route must not be served as plain HTTP by another.
        let tls_hosts: HashSet<&str> = self
            .routes
            .iter()
            .filter(|r| r.tls != TlsMode::Off)
            .flat_map(|r| r.domains.iter().map(|s| s.as_str()))
            .collect();
        for r in self.routes.iter().filter(|r| r.tls == TlsMode::Off) {
            for d in &r.domains {
                if tls_hosts.contains(d.as_str()) {
                    errs.push(format!("route {:?}: {d} is HTTPS in another route; mixing tls modes for one host is not supported", r.name));
                }
            }
        }
        if let Some(r) = &self.resolver {
            if let Err(e) = check_resolver_url(&r.url) {
                errs.push(e);
            }
            if r.api_key_file.is_empty() {
                errs.push(
                    "resolver: api_key_file must name a file holding Edge's Resolver API key"
                        .into(),
                );
            }
            if r.environments.is_empty() {
                errs.push("resolver: environments must list at least one environment".into());
            }
            let mut seen = HashSet::new();
            for e in &r.environments {
                if !valid_ref_segment(e) || !seen.insert(e) {
                    errs.push(format!("resolver: environment {e:?} must be a unique lowercase reference segment (a-z, 0-9, '.', '_', '-')"));
                }
            }
            if !valid_ref_segment(&r.vars_prefix) {
                errs.push(format!(
                    "resolver: vars_prefix {:?} is not a valid reference segment",
                    r.vars_prefix
                ));
            }
            if !r.ca_file.is_empty() && !r.url.starts_with("https://") {
                errs.push("resolver: ca_file only applies to an https:// url".into());
            }
            if r.timeout_secs == 0 || r.timeout_secs > 120 {
                errs.push("resolver: timeout_secs must be between 1 and 120".into());
            }
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }

    /// Validation that touches the filesystem: cert/key files and static roots.
    pub fn validate_deep(&self) -> Result<(), Vec<String>> {
        let mut errs = match self.validate() {
            Ok(()) => Vec::new(),
            Err(e) => e,
        };
        for r in &self.routes {
            if r.tls == TlsMode::Manual
                && !r.cert_file.is_empty()
                && let Err(e) =
                    crate::certs::load_pem_pair(Path::new(&r.cert_file), Path::new(&r.key_file))
            {
                errs.push(format!("route {:?}: {e}", r.name));
            }
            if r.is_static() && !Path::new(&r.root).is_dir() {
                errs.push(format!(
                    "route {:?}: root {:?} is not a directory",
                    r.name, r.root
                ));
            } else if r.is_static()
                && let Some(why) = self.sensitive_static_root(Path::new(&r.root))
            {
                errs.push(format!(
                    "route {:?}: refusing to serve {:?}: {why}",
                    r.name, r.root
                ));
            }
        }
        if !self.server.acme_ca_root.is_empty() && !Path::new(&self.server.acme_ca_root).is_file() {
            errs.push(format!(
                "server: acme_ca_root {:?} not found",
                self.server.acme_ca_root
            ));
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

impl Config {
    /// Why a static root must not be served, if it would expose Edge's own secrets or system
    /// files (security review H2: a UI admin must not be able to read the edge user's files).
    pub fn sensitive_static_root(&self, root: &Path) -> Option<String> {
        let root = canon(root);
        if root == Path::new("/") {
            return Some("the filesystem root".into());
        }
        // Whole trees that are never web content, and parents whose subdirectories may be.
        for sys in ["/etc", "/root", "/proc", "/sys", "/dev", "/boot"] {
            if root.starts_with(sys) {
                return Some(format!("{sys} is a system directory"));
            }
        }
        for parent in [
            "/var", "/var/lib", "/var/log", "/run", "/home", "/usr", "/tmp",
        ] {
            if root == Path::new(parent) {
                return Some(format!(
                    "{parent} is a system directory (serve a subdirectory)"
                ));
            }
        }
        for s in self
            .secret_paths()
            .iter()
            .chain(known_secret_paths().iter())
        {
            if s.starts_with(&root) || root.starts_with(s) {
                return Some(format!(
                    "it overlaps {} (Edge's keys or state)",
                    s.display()
                ));
            }
        }
        None
    }

    /// Paths holding Edge's own secrets or state (canonicalized). Every path seen is also
    /// remembered for the life of the process, so removing a manual-TLS route and then serving
    /// its key directory in a second step is still refused. Across restarts, config history
    /// and its pruned record (`history/secret-paths`) keep them (`remember_history_secrets`).
    pub fn secret_paths(&self) -> Vec<PathBuf> {
        let mut v = vec![canon(&self.state_dir())];
        if !self.server.dns_api_token_file.is_empty() {
            v.push(canon(Path::new(&self.server.dns_api_token_file)));
        }
        if let Some(r) = &self.resolver {
            v.push(canon(Path::new(&r.api_key_file)));
            if !r.ca_file.is_empty() {
                v.push(canon(Path::new(&r.ca_file)));
            }
        }
        for r in self
            .routes
            .iter()
            .filter(|r| r.tls == TlsMode::Manual && !r.key_file.is_empty())
        {
            v.push(canon(Path::new(&r.key_file)));
        }
        if let Ok(mut known) = KNOWN_SECRETS.lock() {
            known.extend(v.iter().cloned());
        }
        v
    }
}

/// Read a config file that someone else may control, the way a more privileged caller must:
/// one open without following a final symlink, ownership taken from that same descriptor (no
/// check-then-use race), a small regular file, and errors that never quote the content (a
/// parse error of a file swapped for /etc/shadow would print its first line).
pub fn read_untrusted(path: &Path) -> Result<(Config, u32), String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let generic = || {
        format!(
            "{} is not a readable edge config (it must be a regular file, not a link); check it with: sudo -u edge edge --config {} validate",
            path.display(),
            path.display()
        )
    };
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| generic())?;
    let m = f.metadata().map_err(|_| generic())?;
    if !m.is_file() || m.len() > 1 << 20 {
        return Err(generic());
    }
    let mut text = String::new();
    f.take(1 << 20)
        .read_to_string(&mut text)
        .map_err(|_| generic())?;
    let cfg = Config::parse(&text).map_err(|_| generic())?;
    Ok((cfg, m.uid()))
}

impl ResolverConfig {
    /// A Resolver pinned by the caller of `edge vars exec`: nothing taken from Edge's config.
    pub fn pinned(url: &str, ca_file: &str, env: &str, vars_prefix: &str) -> ResolverConfig {
        ResolverConfig {
            url: url.into(),
            api_key_file: String::new(),
            environments: vec![env.into()],
            vars_prefix: vars_prefix.into(),
            timeout_secs: default_resolver_timeout(),
            ca_file: ca_file.into(),
        }
    }
}

fn canon(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

static KNOWN_SECRETS: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

fn known_secret_paths() -> Vec<PathBuf> {
    KNOWN_SECRETS
        .lock()
        .map(|k| k.iter().cloned().collect())
        .unwrap_or_default()
}

/// Remember the secret paths of every archived config version, including pruned ones
/// (called at server start).
pub fn remember_history_secrets(store: &ConfigStore) {
    if let Ok(mut known) = KNOWN_SECRETS.lock() {
        known.extend(store.pruned_secret_paths());
    }
    for h in store.history() {
        if let Ok(c) = std::fs::read_to_string(&h.path)
            .map_err(|e| e.to_string())
            .and_then(|t| Config::parse(&t))
        {
            c.secret_paths();
        }
    }
}

/// A Resolver URL must be https, or plain http to a loopback address. Parsed, not prefix-matched:
/// `http://127.0.0.1@evil.example` is a request to evil.example.
pub fn check_resolver_url(url: &str) -> Result<(), String> {
    let uri: http::Uri = url
        .parse()
        .map_err(|_| format!("resolver: url {url:?} is not a valid URL"))?;
    let auth = uri
        .authority()
        .ok_or_else(|| format!("resolver: url {url:?} has no host"))?;
    if auth.as_str().contains('@') {
        return Err(format!(
            "resolver: url {url:?} must not contain user information"
        ));
    }
    let host = auth.host().trim_start_matches('[').trim_end_matches(']');
    match uri.scheme_str() {
        Some("https") => Ok(()),
        Some("http") => {
            let loopback = host == "localhost"
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            if loopback {
                Ok(())
            } else {
                Err(format!(
                    "resolver: url {url:?} must use https:// (plain http is only allowed to a loopback address: keys and secret material would travel in cleartext)"
                ))
            }
        }
        _ => Err(format!(
            "resolver: url must be an http(s) origin (got {url:?})"
        )),
    }
}

pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 63
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn valid_label(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 63
        && !l.starts_with('-')
        && !l.ends_with('-')
        && l.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Lowercase DNS name, optionally with a single leading `*.` wildcard label, or an IP.
pub fn valid_host_pattern(h: &str) -> bool {
    if h.parse::<IpAddr>().is_ok() {
        return true;
    }
    let rest = h.strip_prefix("*.").unwrap_or(h);
    !rest.is_empty() && rest.len() <= 253 && rest.split('.').all(valid_label)
}

/// Whether a public CA could plausibly issue a certificate for this name via HTTP-01/TLS-ALPN-01.
pub fn is_public_name(h: &str) -> bool {
    if h.starts_with("*.") || h.parse::<IpAddr>().is_ok() || !h.contains('.') {
        return false;
    }
    let tld = h.rsplit('.').next().unwrap_or("");
    !matches!(
        tld,
        "localhost"
            | "local"
            | "internal"
            | "test"
            | "invalid"
            | "example"
            | "lan"
            | "home"
            | "arpa"
    )
}

/// A parsed upstream address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Upstream {
    pub tls: bool,
    pub host: String,
    pub port: u16,
}

impl Upstream {
    /// Accepts "3000", "host:port", "http://host:port", "https://host[:port]".
    pub fn parse(s: &str) -> Result<Upstream, String> {
        let s = s.trim();
        if let Ok(port) = s.parse::<u16>() {
            if port == 0 {
                return Err("port must be non-zero".into());
            }
            return Ok(Upstream {
                tls: false,
                host: "127.0.0.1".into(),
                port,
            });
        }
        let (tls, rest) = if let Some(r) = s.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = s.strip_prefix("http://") {
            (false, r)
        } else if s.contains("://") {
            return Err("only http:// and https:// upstreams are supported".into());
        } else {
            (false, s)
        };
        let rest = rest.trim_end_matches('/');
        if rest.contains('/') {
            return Err("upstreams cannot contain a path".into());
        }
        let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
            let (h, after) = v6.split_once(']').ok_or("unterminated IPv6 address")?;
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse::<u16>().map_err(|_| "invalid port")?,
                None if after.is_empty() => {
                    if tls {
                        443
                    } else {
                        80
                    }
                }
                None => return Err("invalid address".into()),
            };
            (format!("[{h}]"), port)
        } else {
            match rest.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| "invalid port")?),
                None => (rest.to_string(), if tls { 443 } else { 80 }),
            }
        };
        if host.is_empty() {
            return Err("missing host".into());
        }
        if port == 0 {
            return Err("port must be non-zero".into());
        }
        Ok(Upstream { tls, host, port })
    }

    pub fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    pub fn url(&self) -> String {
        format!(
            "{}://{}:{}",
            if self.tls { "https" } else { "http" },
            self.host,
            self.port
        )
    }
}

/// Durable, versioned config storage.
pub struct ConfigStore {
    pub path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct HistoryEntry {
    pub id: String,
    pub path: PathBuf,
    pub saved_at: u64,
}

impl ConfigStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        ConfigStore { path: path.into() }
    }

    fn history_dir(&self) -> PathBuf {
        self.path.parent().unwrap_or(Path::new(".")).join("history")
    }

    fn lock_path(&self) -> PathBuf {
        util::path_with_suffix(&self.path, ".lock")
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Load and validate. A missing file yields the default (empty) config.
    pub fn load(&self) -> Result<Config, String> {
        let text = match fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
            Err(e) => return Err(format!("cannot read {}: {e}", self.path.display())),
        };
        let cfg = Config::parse(&text).map_err(|e| format!("{}: {e}", self.path.display()))?;
        cfg.validate().map_err(|errs| {
            format!(
                "{}: invalid configuration:\n  - {}",
                self.path.display(),
                errs.join("\n  - ")
            )
        })?;
        Ok(cfg)
    }

    /// Validate and durably write `cfg`, archiving the current file into history first.
    /// Caller must hold the lock (see `update`).
    fn save_locked(&self, cfg: &Config) -> Result<(), String> {
        cfg.validate().map_err(|errs| {
            format!(
                "refusing to save invalid configuration:\n  - {}",
                errs.join("\n  - ")
            )
        })?;
        let text = cfg.to_toml();
        // Round-trip check: what we write must parse back to the same config.
        let reparsed = Config::parse(&text)?;
        if &reparsed != cfg {
            return Err("internal error: configuration did not round-trip; not saving".into());
        }
        if let Ok(current) = fs::read(&self.path) {
            if current == text.as_bytes() {
                return Ok(());
            }
            let hist = self.history_dir();
            util::ensure_dir(&hist, 0o755)
                .map_err(|e| format!("cannot create {}: {e}", hist.display()))?;
            let id = format!("{}", util::unix_now_millis());
            util::atomic_write(&hist.join(format!("edge.toml.{id}")), &current, 0o644)
                .map_err(|e| format!("cannot archive previous config: {e}"))?;
            self.prune_history();
        }
        util::atomic_write(&self.path, text.as_bytes(), 0o644)
            .map_err(|e| format!("cannot write {}: {e}", self.path.display()))
    }

    /// Read-modify-write under an exclusive lock. The closure's changes are validated
    /// before anything is written; on any error the file is untouched.
    pub fn update<T>(&self, f: impl FnOnce(&mut Config) -> Result<T, String>) -> Result<T, String> {
        let _lock = util::FileLock::acquire(&self.lock_path())
            .map_err(|e| format!("cannot lock config: {e}"))?;
        let mut cfg = self.load()?;
        let out = f(&mut cfg)?;
        self.save_locked(&cfg)?;
        Ok(out)
    }

    /// Write a complete config (used by install for the initial file).
    pub fn write_new(&self, cfg: &Config) -> Result<(), String> {
        let _lock = util::FileLock::acquire(&self.lock_path())
            .map_err(|e| format!("cannot lock config: {e}"))?;
        self.save_locked(cfg)
    }

    pub fn history(&self) -> Vec<HistoryEntry> {
        let mut out: Vec<HistoryEntry> = fs::read_dir(self.history_dir())
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                let id = name.strip_prefix("edge.toml.")?.to_string();
                let millis: u128 = id.parse().ok()?;
                Some(HistoryEntry {
                    id,
                    path: e.path(),
                    saved_at: (millis / 1000) as u64,
                })
            })
            .collect();
        out.sort_by(|a, b| b.id.cmp(&a.id));
        out
    }

    /// Secret paths of pruned versions, kept so that ageing a key's location out of history
    /// (then restarting) cannot make it servable. One canonical path per line.
    fn pruned_secrets_path(&self) -> PathBuf {
        self.history_dir().join("secret-paths")
    }

    pub fn pruned_secret_paths(&self) -> Vec<PathBuf> {
        fs::read_to_string(self.pruned_secrets_path())
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.is_empty())
            .map(PathBuf::from)
            .collect()
    }

    fn prune_history(&self) {
        let old: Vec<HistoryEntry> = self.history().into_iter().skip(HISTORY_KEEP).collect();
        if old.is_empty() {
            return;
        }
        let mut keep: std::collections::BTreeSet<PathBuf> =
            self.pruned_secret_paths().into_iter().collect();
        let before = keep.len();
        for h in &old {
            if let Ok(c) = fs::read_to_string(&h.path)
                .map_err(|e| e.to_string())
                .and_then(|t| Config::parse(&t))
            {
                keep.extend(c.secret_paths());
            }
        }
        if keep.len() != before {
            let mut text = String::new();
            for p in &keep {
                text.push_str(&p.to_string_lossy());
                text.push('\n');
            }
            // Without the record, the versions stay: a location is never forgotten.
            if util::atomic_write(&self.pruned_secrets_path(), text.as_bytes(), 0o644).is_err() {
                return;
            }
        }
        for h in old {
            let _ = fs::remove_file(h.path);
        }
    }

    /// Restore a history entry (default: most recent). The current config is archived first,
    /// so a rollback can itself be rolled back.
    /// Rollback with an extra check of (current, candidate) before anything is written.
    pub fn rollback_checked(
        &self,
        id: Option<&str>,
        check: impl FnOnce(&Config, &Config) -> Result<(), String>,
    ) -> Result<HistoryEntry, String> {
        let _lock = util::FileLock::acquire(&self.lock_path())
            .map_err(|e| format!("cannot lock config: {e}"))?;
        let hist = self.history();
        let entry = match id {
            Some(id) => hist
                .into_iter()
                .find(|h| h.id == id)
                .ok_or_else(|| format!("no config history entry {id}"))?,
            None => hist
                .into_iter()
                .next()
                .ok_or("no previous configuration to roll back to")?,
        };
        let text = fs::read_to_string(&entry.path)
            .map_err(|e| format!("cannot read {}: {e}", entry.path.display()))?;
        let cfg = Config::parse(&text)?;
        cfg.validate().map_err(|errs| {
            format!(
                "history entry {} is invalid:\n  - {}",
                entry.id,
                errs.join("\n  - ")
            )
        })?;
        let current = self.load()?;
        check(&current, &cfg)?;
        self.save_locked(&cfg)?;
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(name: &str, domains: &[&str], up: &str) -> Route {
        Route {
            name: name.into(),
            domains: domains.iter().map(|s| s.to_string()).collect(),
            path: "/".into(),
            upstreams: vec![up.into()],
            ..Default::default()
        }
    }

    fn tmp_store(tag: &str) -> (ConfigStore, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "edge-cfg-{tag}-{}-{}",
            std::process::id(),
            util::unix_now_millis()
        ));
        fs::create_dir_all(&dir).unwrap();
        (ConfigStore::new(dir.join("edge.toml")), dir)
    }

    /// A key location that ages out of history is still refused as a static root after a
    /// restart (where only history and the pruned record are left to remember it).
    #[test]
    fn pruned_history_keeps_secret_locations() {
        let (s, dir) = tmp_store("prune");
        let keys = dir.join("keys");
        fs::create_dir_all(&keys).unwrap();
        let token = keys.join("cf.token");
        fs::write(&token, "t").unwrap();
        let mut cfg = Config::default();
        cfg.server.state_dir = dir.join("state").display().to_string();
        cfg.server.dns_provider = "cloudflare".into();
        cfg.server.dns_api_token_file = token.display().to_string();
        s.write_new(&cfg).unwrap();
        cfg.server.dns_provider.clear();
        cfg.server.dns_api_token_file.clear();
        for i in 0..=HISTORY_KEEP {
            cfg.server.renew_before_days = 10 + i as u32;
            s.write_new(&cfg).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(s.history().len(), HISTORY_KEEP);
        assert!(
            s.history()
                .iter()
                .all(|h| !fs::read_to_string(&h.path).unwrap().contains("cf.token")),
            "the version naming the token was pruned"
        );
        assert!(s.pruned_secret_paths().contains(&canon(&token)));
        // What a restart does: only durable records are consulted.
        KNOWN_SECRETS.lock().unwrap().clear();
        remember_history_secrets(&s);
        let why = cfg.sensitive_static_root(&keys).expect("refused");
        assert!(why.contains("cf.token"), "{why}");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn upstream_parsing() {
        assert_eq!(
            Upstream::parse("3000").unwrap().url(),
            "http://127.0.0.1:3000"
        );
        assert_eq!(
            Upstream::parse("10.0.0.2:8080").unwrap().url(),
            "http://10.0.0.2:8080"
        );
        assert_eq!(
            Upstream::parse("https://api.internal").unwrap().url(),
            "https://api.internal:443"
        );
        assert_eq!(
            Upstream::parse("http://[::1]:9000").unwrap().authority(),
            "[::1]:9000"
        );
        assert!(Upstream::parse("0").is_err());
        assert!(Upstream::parse("ftp://x:1").is_err());
        assert!(Upstream::parse("http://x:1/path").is_err());
        assert!(Upstream::parse("http://x:notaport").is_err());
    }

    #[test]
    fn minimal_config_roundtrips() {
        let mut c = Config::default();
        c.routes
            .push(route("app", &["example.com"], "http://127.0.0.1:3000"));
        let text = c.to_toml();
        assert!(
            !text.contains("http_port"),
            "defaults are not written: {text}"
        );
        assert_eq!(Config::parse(&text).unwrap(), c);
    }

    #[test]
    fn unknown_fields_rejected() {
        assert!(Config::parse("[server]\nhttp_prot = 80\n").is_err());
    }

    #[test]
    fn validation_catches_problems() {
        let mut c = Config::default();
        c.routes.push(route("app", &["example.com"], "3000"));
        c.routes.push(route("app", &["example.com"], "3001")); // dup name + dup host/path
        let mut no_target = route("x", &[], "1");
        no_target.upstreams.clear();
        c.routes.push(no_target);
        c.routes.push(route("local", &["localhost"], "3000")); // auto TLS for non-public
        c.routes.push(route("Bad Name", &[], "3000"));
        let errs = c.validate().unwrap_err().join("\n");
        assert!(errs.contains("duplicate route name"), "{errs}");
        assert!(errs.contains("already serves example.com /"), "{errs}");
        assert!(
            errs.contains("needs upstreams, root, redirect or respond"),
            "{errs}"
        );
        assert!(
            errs.contains("cannot obtain a public certificate for \"localhost\""),
            "{errs}"
        );
        assert!(errs.contains("name must be"), "{errs}");
    }

    #[test]
    fn mixed_tls_for_host_rejected() {
        let mut c = Config::default();
        c.routes.push(route("a", &["example.com"], "3000"));
        let mut b = route("b", &["example.com"], "3001");
        b.path = "/api".into();
        b.tls = TlsMode::Off;
        c.routes.push(b);
        assert!(
            c.validate()
                .unwrap_err()
                .join("")
                .contains("mixing tls modes")
        );
    }

    #[test]
    fn public_names() {
        assert!(is_public_name("example.com"));
        assert!(is_public_name("a.b.example.co.uk"));
        assert!(!is_public_name("localhost"));
        assert!(!is_public_name("app.localhost"));
        assert!(!is_public_name("*.example.com"));
        assert!(!is_public_name("10.0.0.1"));
        assert!(valid_host_pattern("*.example.com"));
        assert!(!valid_host_pattern("Example.com"));
        assert!(!valid_host_pattern("exa_mple.com"));
    }

    #[test]
    fn store_update_history_and_rollback() {
        let (store, dir) = tmp_store("hist");
        store
            .update(|c| {
                c.routes.push(route("one", &["one.example.com"], "3000"));
                Ok(())
            })
            .unwrap();
        store
            .update(|c| {
                c.routes.push(route("two", &["two.example.com"], "3001"));
                Ok(())
            })
            .unwrap();
        assert_eq!(store.load().unwrap().routes.len(), 2);
        assert_eq!(store.history().len(), 1);
        let restored = store.rollback_checked(None, |_, _| Ok(())).unwrap();
        assert!(restored.id.parse::<u128>().is_ok());
        let c = store.load().unwrap();
        assert_eq!(c.routes.len(), 1);
        assert_eq!(c.routes[0].name, "one");
        // The rollback archived the 2-route version, so it can be undone.
        assert_eq!(store.history().len(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn invalid_update_leaves_file_untouched() {
        let (store, dir) = tmp_store("invalid");
        store
            .update(|c| {
                c.routes.push(route("one", &["one.example.com"], "3000"));
                Ok(())
            })
            .unwrap();
        let before = fs::read(&store.path).unwrap();
        let err = store
            .update(|c| {
                c.routes.push(route("one", &["x.example.com"], "3000"));
                Ok(())
            })
            .unwrap_err();
        assert!(err.contains("duplicate route name"));
        assert_eq!(fs::read(&store.path).unwrap(), before);
        assert!(store.history().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn invalid_file_on_disk_is_reported_not_overwritten() {
        let (store, dir) = tmp_store("corrupt");
        fs::write(&store.path, "[[route]]\nname = \n").unwrap();
        assert!(store.load().is_err());
        assert!(store.update(|_| Ok(())).is_err());
        assert_eq!(
            fs::read_to_string(&store.path).unwrap(),
            "[[route]]\nname = \n"
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
