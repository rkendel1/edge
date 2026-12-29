//! The environment-file helper (ADR-0004). It runs as root, separately from the
//! internet-facing server, and touches only the files listed in a root-owned allowlist.
//! The files are the source of truth: nothing is cached, and every write names the
//! revision it was based on, so a change made outside edge is never overwritten.

use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::envfile::{EnvFile, valid_key};
use crate::http_util::{Body, full};

pub const DEFAULT_CONFIG: &str = "/etc/edge-env/env.toml";
pub const DEFAULT_SOCKET: &str = "/run/edge-env/agent.sock";
pub const DEFAULT_STATE: &str = "/var/lib/edge-env";
const MAX_FILE: u64 = 1 << 20;
const KEEP_BACKUPS: usize = 20;

pub fn socket_path() -> PathBuf {
    std::env::var_os("EDGE_ENV_SOCKET").map_or_else(|| DEFAULT_SOCKET.into(), PathBuf::from)
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Extra directories `edge env discover` searches (besides systemd units and compose
    /// projects). Empty = the generic defaults. `--root` adds to this list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roots: Vec<String>,
    #[serde(default, rename = "file")]
    pub files: Vec<Entry>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub name: String,
    pub path: String,
    #[serde(default)]
    pub stack: String,
    /// Command that makes consumers pick up changes (they read env files at start).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apply: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub apply_dir: String,
    #[serde(default)]
    pub read_only: bool,
}

/// The allowlist decides what root reads, writes and runs, so only root may change it.
pub fn load_config(path: &Path) -> Result<Config, String> {
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    let check = |p: &Path| -> Result<(), String> {
        let m = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if (m.uid() != me && m.uid() != 0) || m.mode() & 0o022 != 0 {
            return Err(format!(
                "{} must be owned by root and not writable by group or others",
                p.display()
            ));
        }
        Ok(())
    };
    check(path)?;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        check(dir)?;
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let cfg: Config = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    for f in &cfg.files {
        if !crate::config::valid_name(&f.name) || !Path::new(&f.path).is_absolute() {
            return Err(format!("file {:?}: bad name or relative path", f.name));
        }
    }
    Ok(cfg)
}

pub fn revision(text: &str) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.as_bytes());
    d.as_ref()[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// Read a listed file. The final component must be a regular file, never a link, so that
/// nobody who can write its directory can point root somewhere else.
pub fn read(path: &Path) -> Result<(String, std::fs::Metadata), String> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let m = f.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() || m.len() > MAX_FILE {
        return Err(format!(
            "{} is not a regular file under 1 MB",
            path.display()
        ));
    }
    let mut text = String::new();
    f.take(MAX_FILE)
        .read_to_string(&mut text)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((text, m))
}

/// Replace a file atomically, keeping its owner and mode.
fn replace(path: &Path, text: &str, like: &std::fs::Metadata) -> Result<(), String> {
    let tmp = crate::util::path_with_suffix(path, &format!(".edge-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        std::os::unix::fs::fchown(&f, Some(like.uid()), Some(like.gid()))?;
        f.set_permissions(std::fs::Permissions::from_mode(like.mode() & 0o777))?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("cannot write {}: {e}", path.display())
    })
}

type Reply = Result<Value, (u16, String)>;

fn bad(e: impl Into<String>) -> (u16, String) {
    (400, e.into())
}

pub struct Agent {
    pub config: PathBuf,
    pub state: PathBuf,
    write_lock: Mutex<()>,
}

impl Agent {
    pub fn new(config: PathBuf, state: PathBuf) -> Agent {
        Agent {
            config,
            state,
            write_lock: Mutex::new(()),
        }
    }

    /// Names only: who changed which variable of which file. Never values.
    fn audit(&self, actor: &str, action: &str, file: &str, key: &str) {
        let line = json!({"ts": crate::util::unix_now(), "actor": actor, "action": action, "file": file, "key": key});
        let _ = crate::util::append_line(&self.state.join("audit.jsonl"), &line.to_string(), 0o600);
    }

    fn backups(&self, name: &str) -> Vec<String> {
        let mut ids: Vec<String> = std::fs::read_dir(self.state.join("backups").join(name))
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        ids.sort();
        ids.reverse();
        ids
    }

    /// Change a file, provided it still is what the caller saw.
    fn change(
        &self,
        e: &Entry,
        expected: &str,
        edit: impl FnOnce(&str) -> Result<String, String>,
    ) -> Reply {
        if e.read_only {
            return Err((403, format!("{} is marked read_only", e.name)));
        }
        let _g = self.write_lock.lock().map_err(|_| bad("lock poisoned"))?;
        let path = Path::new(&e.path);
        let (old, meta) = read(path).map_err(bad)?;
        if revision(&old) != expected {
            return Err((
                409,
                format!("{} changed since it was read; load it again", e.name),
            ));
        }
        let new = edit(&old).map_err(bad)?;
        if new == old {
            return Ok(json!({"revision": expected, "changed": false}));
        }
        let dir = self.state.join("backups").join(&e.name);
        crate::util::ensure_dir(&dir, 0o700).map_err(|x| bad(x.to_string()))?;
        let id = crate::util::unix_now_millis().to_string();
        crate::util::atomic_write(&dir.join(id), old.as_bytes(), 0o600)
            .map_err(|x| bad(format!("cannot back up: {x}")))?;
        for stale in self.backups(&e.name).into_iter().skip(KEEP_BACKUPS) {
            let _ = std::fs::remove_file(dir.join(stale));
        }
        replace(path, &new, &meta).map_err(bad)?;
        Ok(json!({"revision": revision(&new), "changed": true}))
    }

    fn summary(e: &Entry) -> Value {
        let mut v = json!({"name": e.name, "path": e.path, "stack": e.stack, "apply": e.apply.join(" "), "read_only": e.read_only});
        match read(Path::new(&e.path)) {
            Ok((text, m)) => {
                let f = EnvFile::parse(&text);
                v["keys"] = json!(f.keys());
                v["revision"] = json!(revision(&text));
                v["modified"] = json!(m.mtime());
                v["read_only"] = json!(e.read_only || !f.editable());
            }
            Err(x) => v["error"] = json!(x),
        }
        v
    }

    pub fn call(&self, method: &Method, segs: &[&str], body: &Value) -> Reply {
        let cfg = load_config(&self.config).map_err(|e| (500, e))?;
        let actor = body["actor"].as_str().unwrap_or("unknown");
        let text = |k: &str| {
            body[k]
                .as_str()
                .ok_or_else(|| bad(format!("{k} is required")))
        };
        let find = |name: &str| {
            cfg.files
                .iter()
                .find(|f| f.name == name)
                .ok_or_else(|| (404, format!("no environment file named {name:?}")))
        };
        match (method, segs) {
            (&Method::GET, ["env"]) => Ok(cfg.files.iter().map(Self::summary).collect()),
            (&Method::GET, ["env", name]) => {
                let e = find(name)?;
                let mut v = Self::summary(e);
                v["history"] = json!(self.backups(&e.name));
                Ok(v)
            }
            (&Method::POST, ["env", name, "reveal"]) => {
                let e = find(name)?;
                let key = text("key")?;
                let (content, _) = read(Path::new(&e.path)).map_err(bad)?;
                let value = EnvFile::parse(&content)
                    .get(key)
                    .ok_or_else(|| (404, format!("{key} is not set in {name}")))?;
                self.audit(actor, "reveal", name, key);
                Ok(json!({"key": key, "value": value, "revision": revision(&content)}))
            }
            (&Method::PUT | &Method::DELETE, ["env", name, "keys", key]) => {
                let e = find(name)?;
                // LD_* would let an env edit load code into a root service.
                if !valid_key(key) || key.starts_with("LD_") {
                    return Err(bad(format!("{key} cannot be set through edge")));
                }
                let delete = method == Method::DELETE;
                let value = if delete { "" } else { text("value")? };
                let done = self.change(e, text("revision")?, |old| {
                    let mut f = EnvFile::parse(old);
                    if delete {
                        f.unset(key)?;
                    } else {
                        f.set(key, value)?;
                    }
                    Ok(f.render())
                })?;
                self.audit(actor, if delete { "unset" } else { "set" }, name, key);
                Ok(done)
            }
            (&Method::POST, ["env", name, "restore"]) => {
                let e = find(name)?;
                let id = text("id")?;
                if !self.backups(&e.name).iter().any(|b| b == id) {
                    return Err((404, "no such backup".into()));
                }
                let old =
                    std::fs::read_to_string(self.state.join("backups").join(&e.name).join(id))
                        .map_err(|x| bad(x.to_string()))?;
                let done = self.change(e, text("revision")?, |_| Ok(old))?;
                self.audit(actor, "restore", name, id);
                Ok(done)
            }
            (&Method::POST, ["env", name, "apply"]) => {
                let e = find(name)?;
                let dry = body["dry_run"].as_bool().unwrap_or(false);
                let Some((program, args)) = e.apply.split_first() else {
                    return Err(bad(format!("{name} has no apply command")));
                };
                if dry {
                    return Ok(json!({"ok": true, "command": e.apply.join(" "), "output": ""}));
                }
                let mut cmd = std::process::Command::new(program);
                cmd.args(args).stdin(std::process::Stdio::null());
                if !e.apply_dir.is_empty() {
                    cmd.current_dir(&e.apply_dir);
                }
                let out = cmd.output().map_err(|x| bad(format!("{program}: {x}")))?;
                self.audit(actor, "apply", name, "");
                let all = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                let lines: Vec<&str> = all.lines().collect();
                Ok(
                    json!({"ok": out.status.success(), "command": e.apply.join(" "),
                    "output": lines[lines.len().saturating_sub(20)..].join("\n")}),
                )
            }
            _ => Err((404, "unknown request".into())),
        }
    }
}

async fn serve_one(agent: Arc<Agent>, req: Request<hyper::body::Incoming>) -> Response<Body> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let body = Limited::new(req.into_body(), 2 << 20)
        .collect()
        .await
        .ok()
        .and_then(|b| serde_json::from_slice(&b.to_bytes()).ok())
        .unwrap_or(Value::Null);
    let result = tokio::task::spawn_blocking(move || {
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        agent.call(&method, &segs, &body)
    })
    .await
    .unwrap_or_else(|_| Err((500, "helper failed".into())));
    let (status, v) = match result {
        Ok(v) => (200, v),
        Err((s, e)) => (s, json!({"error": e})),
    };
    let mut r = Response::new(full(v.to_string()));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    r
}

fn group_id(name: &str) -> Option<u32> {
    let groups = std::fs::read_to_string("/etc/group").ok()?;
    groups.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next() == Some(name))
            .then(|| f.nth(1)?.parse().ok())
            .flatten()
    })
}

/// Listen for edge (members of the `edge` group) and root.
pub fn run(config: PathBuf, socket: PathBuf, state: PathBuf) -> Result<(), String> {
    load_config(&config)?;
    crate::util::ensure_dir(&state, 0o700).map_err(|e| e.to_string())?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async move {
        let _ = std::fs::remove_file(&socket);
        let listener = tokio::net::UnixListener::bind(&socket)
            .map_err(|e| format!("cannot bind {}: {e}", socket.display()))?;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660))
            .map_err(|e| e.to_string())?;
        if let Some(gid) = group_id("edge") {
            let _ = std::os::unix::fs::chown(&socket, None, Some(gid));
            if let Some(dir) = socket.parent() {
                let _ = std::os::unix::fs::chown(dir, None, Some(gid));
            }
        }
        let agent = Arc::new(Agent::new(config, state));
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let agent = agent.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let agent = agent.clone();
                    async move { Ok::<_, std::convert::Infallible>(serve_one(agent, req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    })
}
