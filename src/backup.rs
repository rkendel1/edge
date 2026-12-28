//! `edge backup <dir>` / `edge restore <dir>`: Edge-owned state only.
//!
//! Included: the config file and its history, certificates (key + chain bundles, status),
//! the ACME account, the audit trail, the UI password hash, and certificate/key files that
//! manual-TLS routes reference.
//! Excluded on purpose: everything Resolver owns (references, mappings, history, secrets,
//! grants: back those up with `resolver backup`), and Edge's Resolver API key (a credential
//! issued by Resolver; re-provision it from your secret manager).
//!
//! Safety: written to `<dir>.partial` and renamed only when complete (an interrupted backup
//! is never mistaken for a good one); directory 0700, files 0600; every file is listed with
//! its SHA-256 in MANIFEST.json, and restore verifies all of them before changing anything.

use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::config::{ConfigStore, TlsMode};
use crate::util;

fn sha256(data: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// (role, absolute source path) of each file to back up.
type Inventory = Vec<(String, PathBuf)>;

/// Files to back up, plus what is deliberately excluded (and how to back that up instead).
fn inventory(store: &ConfigStore) -> Result<(Inventory, Vec<Value>), String> {
    let cfg = store.load()?;
    let state = cfg.state_dir();
    let mut files: Vec<(String, PathBuf)> = vec![("config".into(), store.path.clone())];
    for h in store.history() {
        files.push(("config-history".into(), h.path));
    }
    let mut add_dir = |role: &str, dir: &Path, filter: &dyn Fn(&str) -> bool| {
        if let Ok(rd) = std::fs::read_dir(dir) {
            let mut v: Vec<_> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file() && p.file_name().is_some_and(|n| filter(&n.to_string_lossy()))
                })
                .collect();
            v.sort();
            for p in v {
                files.push((role.to_string(), p));
            }
        }
    };
    add_dir("certificates", &state.join("certs"), &|n| {
        n.ends_with(".pem") || n.ends_with(".pem.prev") || n.ends_with(".json")
    });
    add_dir("acme-account", &state.join("acme"), &|n| {
        n == "account.json"
    });
    add_dir("audit", &state, &|n| n == "audit.jsonl");
    add_dir("ui-password-hash", &state, &|n| n == "ui-password.json");
    for r in cfg.routes.iter().filter(|r| r.tls == TlsMode::Manual) {
        for f in [&r.cert_file, &r.key_file] {
            let p = PathBuf::from(f);
            if p.is_file() && !files.iter().any(|(_, x)| x == &p) {
                files.push(("manual-certificate".into(), p));
            }
        }
    }
    let mut excluded = vec![
        json!({"what": "Resolver-owned data (references, mappings and their history, secrets, grants)", "how": "resolver backup <dir> on the Resolver host"}),
    ];
    if let Some(rc) = &cfg.resolver {
        excluded.push(json!({"what": "Edge's Resolver API key", "path": rc.api_key_file, "how": "re-provision from your secret manager (or create a new key in Resolver) before starting Edge"}));
    }
    excluded.push(json!({"what": "runtime-only state (admin socket, UI sessions, metrics, logs ring)", "how": "recreated at start"}));
    Ok((files, excluded))
}

/// Read every file to back up (as whoever owns Edge's files). Regular files only, opened
/// without following a final symlink; output is JSON so a root parent can receive it from an
/// unprivileged child (privilege separation: root never reads the service user's tree).
pub fn collect(store: &ConfigStore) -> Result<Value, String> {
    let (files, excluded) = inventory(store)?;
    let mut out = Vec::new();
    for (role, src) in files {
        let meta = std::fs::symlink_metadata(&src)
            .map_err(|e| format!("cannot read {}: {e}", src.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "{} is not a regular file (symlink?); refusing to back it up",
                src.display()
            ));
        }
        let data = {
            use std::io::Read;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&src)
                .map_err(|e| format!("cannot read {}: {e}", src.display()))?;
            let mut v = Vec::new();
            f.read_to_end(&mut v).map_err(|e| e.to_string())?;
            v
        };
        out.push(json!({"role": role, "path": src.display().to_string(), "mode": format!("{:o}", meta.permissions().mode() & 0o777), "data": hex(&data)}));
    }
    Ok(json!({"files": out, "excluded": excluded, "config_path": store.path.display().to_string()}))
}

/// Write a collected file set as a new backup directory (0700, files 0600, SHA-256 manifest).
pub fn write(collected: &Value, target: &Path) -> Result<Value, String> {
    if target.exists() {
        return Err(format!(
            "{} already exists; choose a new directory (backups are never overwritten)",
            target.display()
        ));
    }
    let partial = util::path_with_suffix(target, ".partial");
    if partial.exists() {
        // A previous backup was interrupted: it is incomplete by construction.
        std::fs::remove_dir_all(&partial)
            .map_err(|e| format!("cannot remove stale {}: {e}", partial.display()))?;
    }
    util::ensure_dir(&partial, 0o700)
        .map_err(|e| format!("cannot create {}: {e}", partial.display()))?;
    std::fs::set_permissions(&partial, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    let mut entries = Vec::new();
    for (i, f) in collected["files"]
        .as_array()
        .ok_or("nothing collected")?
        .iter()
        .enumerate()
    {
        let src = f["path"].as_str().unwrap_or("");
        let data = unhex(f["data"].as_str().unwrap_or("")).ok_or("corrupt collected data")?;
        let name = format!(
            "{i:04}-{}",
            Path::new(src)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default()
        );
        util::atomic_write(&partial.join(&name), &data, 0o600)
            .map_err(|e| format!("cannot write backup file: {e}"))?;
        entries.push(json!({"role": f["role"], "file": name, "restore_to": src, "mode": f["mode"], "sha256": sha256(&data), "bytes": data.len()}));
    }
    let manifest = json!({
        "format": "edge-backup/1",
        "created_at": util::unix_now(),
        "edge_version": env!("CARGO_PKG_VERSION"),
        "config_path": collected["config_path"],
        "files": entries,
        "excluded": collected["excluded"],
    });
    util::atomic_write(
        &partial.join("MANIFEST.json"),
        serde_json::to_string_pretty(&manifest).unwrap().as_bytes(),
        0o600,
    )
    .map_err(|e| e.to_string())?;
    std::fs::rename(&partial, target).map_err(|e| format!("cannot finalize backup: {e}"))?;
    Ok(manifest)
}

/// Record the last successful backup in the state directory (run as the service user).
pub fn record(store: &ConfigStore, target: &str, files: u64) {
    if let Ok(cfg) = store.load() {
        let rec = json!({"at": util::unix_now(), "dir": target, "files": files});
        let _ = util::atomic_write(
            &cfg.state_dir().join("last-backup.json"),
            rec.to_string().as_bytes(),
            0o600,
        );
    }
}

/// Collect, write and record in one process (no privilege boundary to cross).
pub fn backup(store: &ConfigStore, target: &Path) -> Result<Value, String> {
    let m = write(&collect(store)?, target)?;
    record(
        store,
        &target.display().to_string(),
        m["files"].as_array().map(|a| a.len()).unwrap_or(0) as u64,
    );
    Ok(m)
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
        .collect()
}

/// Verify a backup completely; returns the manifest.
pub fn verify(dir: &Path) -> Result<Value, String> {
    if dir
        .to_string_lossy()
        .trim_end_matches('/')
        .ends_with(".partial")
    {
        return Err(format!(
            "{} is an incomplete (interrupted) backup",
            dir.display()
        ));
    }
    let m: Value =
        serde_json::from_slice(&std::fs::read(dir.join("MANIFEST.json")).map_err(|e| {
            format!(
                "{}: no readable MANIFEST.json ({e}); not a complete edge backup",
                dir.display()
            )
        })?)
        .map_err(|e| format!("MANIFEST.json is corrupt: {e}"))?;
    if m["format"] != "edge-backup/1" {
        return Err(format!("unsupported backup format {}", m["format"]));
    }
    for f in m["files"]
        .as_array()
        .ok_or("MANIFEST.json lists no files")?
    {
        let name = f["file"].as_str().ok_or("bad manifest entry")?;
        if name.contains('/') || name.contains("..") {
            return Err(format!("unsafe file name in manifest: {name:?}"));
        }
        let data = std::fs::read(dir.join(name)).map_err(|e| format!("{name}: {e}"))?;
        if sha256(&data) != f["sha256"].as_str().unwrap_or("") {
            return Err(format!(
                "{name} does not match its checksum: the backup is damaged or was modified; nothing was restored"
            ));
        }
    }
    Ok(m)
}

/// Verify a backup and load everything a restore needs (read by its owner, normally root).
pub fn load_for_restore(dir: &Path) -> Result<Value, String> {
    let m = verify(dir)?;
    let mut data = serde_json::Map::new();
    for f in m["files"].as_array().unwrap() {
        let name = f["file"].as_str().unwrap();
        let d = std::fs::read(dir.join(name)).map_err(|e| e.to_string())?;
        if sha256(&d) != f["sha256"].as_str().unwrap_or("") {
            return Err(format!(
                "{name} changed while reading; nothing was restored"
            ));
        }
        data.insert(name.to_string(), Value::String(hex(&d)));
    }
    Ok(json!({"dir": dir.display().to_string(), "manifest": m, "data": data}))
}

pub fn restore(
    dir: &Path,
    store: &ConfigStore,
    force: bool,
    confirm_state: Option<&Path>,
) -> Result<Value, String> {
    apply(&load_for_restore(dir)?, store, force, confirm_state)
}

/// Apply a verified backup to this installation (run as the service user on an installed host).
pub fn apply(
    payload: &Value,
    store: &ConfigStore,
    force: bool,
    confirm_state: Option<&Path>,
) -> Result<Value, String> {
    let m = &payload["manifest"];
    let dir = Path::new(payload["dir"].as_str().unwrap_or(""));
    let file_data = |name: &str| {
        unhex(payload["data"][name].as_str().unwrap_or(""))
            .ok_or_else(|| format!("{name}: missing data"))
    };
    // Never restore under a running server.
    let cfg_now = store.load().ok();
    if let Some(cfg) = &cfg_now {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        if rt
            .block_on(crate::admin::call(
                &cfg.admin_socket(),
                http::Method::GET,
                "/api/status",
                None,
            ))
            .is_ok()
        {
            return Err(
                "edge is running; stop it first (systemctl stop edge), then restore".into(),
            );
        }
    }
    let config_dest = PathBuf::from(m["config_path"].as_str().unwrap_or(""));
    if config_dest != store.path {
        return Err(format!(
            "this backup is for config {}, not {}; pass --config {}",
            config_dest.display(),
            store.path.display(),
            config_dest.display()
        ));
    }
    if store.path.exists() && !force {
        return Err(format!(
            "{} exists; restoring would replace this installation's state. Re-run with --force to replace it",
            store.path.display()
        ));
    }
    // Only these destinations are acceptable, whatever the manifest says: the config path, its
    // history directory, the backed-up config's state directory, and the manual cert/key files
    // that config names. A modified manifest cannot direct the restore to write elsewhere.
    let (allowed, manual_elsewhere) = allowed_destinations(&file_data, m, store, confirm_state)?;
    for f in m["files"].as_array().unwrap() {
        let dest = PathBuf::from(f["restore_to"].as_str().unwrap_or(""));
        if !allowed(&dest) {
            return Err(format!(
                "refusing to restore to {}: not a location this backup may write; nothing was restored",
                dest.display()
            ));
        }
    }
    let mut restored = 0;
    let mut copy_manually = Vec::new();
    for f in m["files"].as_array().unwrap() {
        let data = file_data(f["file"].as_str().unwrap())?;
        let dest = PathBuf::from(f["restore_to"].as_str().unwrap_or(""));
        if manual_elsewhere.contains(&dest) {
            copy_manually.push(json!({"from": dir.join(f["file"].as_str().unwrap()).display().to_string(), "to": dest.display().to_string()}));
            continue;
        }
        if !dest.is_absolute() {
            return Err(format!("refusing relative restore path {}", dest.display()));
        }
        let mode = u32::from_str_radix(f["mode"].as_str().unwrap_or("600"), 8).unwrap_or(0o600);
        // Secrets-bearing roles never restore wider than 0600.
        let mode = match f["role"].as_str().unwrap_or("") {
            "config" | "config-history" => mode & 0o644,
            "manual-certificate" if !f["restore_to"].as_str().unwrap_or("").ends_with(".key") => {
                mode & 0o644
            }
            _ => 0o600,
        };
        if let Some(parent) = dest.parent() {
            let private = parent.ends_with("certs") || parent.ends_with("acme");
            util::ensure_dir(parent, if private { 0o700 } else { 0o755 })
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        util::atomic_write(&dest, &data, mode)
            .map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
        restored += 1;
    }
    if let Ok(cfg) = store.load() {
        let _ = util::ensure_dir(&cfg.state_dir(), 0o700);
        crate::manage::audit(
            store,
            "cli",
            "restore from backup",
            &dir.display().to_string(),
            &Ok(()),
        );
    }
    Ok(
        json!({"restored_files": restored, "excluded": m["excluded"], "copy_manually": copy_manually}),
    )
}

/// Where a restore may write, whatever the manifest says: the target config path and its
/// history, and the state directory (this installation's, or for a first restore the backup's
/// own, unless that is a system location). Manual certificate files are restored only inside
/// the config or state directory; others are listed for the operator to copy (the second value).
type Allowed = (Box<dyn Fn(&Path) -> bool>, Vec<PathBuf>);

fn allowed_destinations(
    file_data: &dyn Fn(&str) -> Result<Vec<u8>, String>,
    m: &Value,
    store: &ConfigStore,
    confirm_state: Option<&Path>,
) -> Result<Allowed, String> {
    let cfg_entry = m["files"]
        .as_array()
        .and_then(|a| a.iter().find(|f| f["role"] == "config"))
        .ok_or("backup has no config file")?;
    let text = String::from_utf8(file_data(cfg_entry["file"].as_str().unwrap_or(""))?)
        .map_err(|e| e.to_string())?;
    let backed_up = crate::config::Config::parse(&text)?;
    let state = match store.load() {
        Ok(installed) if store.path.exists() => {
            if installed.state_dir() != backed_up.state_dir() {
                return Err(format!(
                    "the backup's state_dir {} differs from this installation's {}; nothing was restored",
                    backed_up.state_dir().display(),
                    installed.state_dir().display()
                ));
            }
            installed.state_dir()
        }
        // No installation to compare with: the backup names its own state directory, and a
        // modified backup must not choose where files go. Accept the standard location, or a
        // path the operator confirms explicitly.
        _ => {
            let st = backed_up.state_dir();
            let standard = crate::config::Config::default().state_dir();
            if st != standard && confirm_state != Some(st.as_path()) {
                return Err(format!(
                    "the backup's state_dir is {} (not the standard {}); if that is intended, re-run with --state-dir {}. Nothing was restored",
                    st.display(),
                    standard.display(),
                    st.display()
                ));
            }
            st
        }
    };
    if let Some(why) = system_location(&state) {
        return Err(format!(
            "refusing to restore state into {}: {why}; nothing was restored",
            state.display()
        ));
    }
    let config_path = store.path.clone();
    let config_dir = config_path.parent().unwrap_or(Path::new("/")).to_path_buf();
    let history = config_dir.join("history");
    // Manual-TLS certificate files are never written by a restore (their paths come from the
    // backed-up config): each is listed for the operator to check and copy.
    let manual_elsewhere: Vec<PathBuf> = backed_up
        .routes
        .iter()
        .filter(|r| r.tls == TlsMode::Manual)
        .flat_map(|r| [PathBuf::from(&r.cert_file), PathBuf::from(&r.key_file)])
        .collect();
    let elsewhere = manual_elsewhere.clone();
    let allowed = move |p: &Path| {
        let clean = p.is_absolute()
            && !p
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir));
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        clean
            && (p == config_path
                || (p.parent() == Some(history.as_path()) && name.starts_with("edge.toml."))
                || (p.parent() == Some(state.join("certs").as_path())
                    && (name.ends_with(".pem")
                        || name.ends_with(".pem.prev")
                        || name.ends_with(".json")))
                || p == state.join("acme").join("account.json")
                || p == state.join("audit.jsonl")
                || p == state.join("ui-password.json")
                || elsewhere.iter().any(|m| m == p))
    };
    Ok((Box::new(allowed), manual_elsewhere))
}

/// Why `p` must not receive restored state, if it is a system location.
fn system_location(p: &Path) -> Option<String> {
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Some("not a clean absolute path".into());
    }
    for sys in [
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib32",
        "/lib64",
        "/boot",
        "/proc",
        "/sys",
        "/dev",
        "/root",
        "/run",
        "/var/spool",
        "/var/cache",
        "/var/log",
    ] {
        if p.starts_with(sys) {
            return Some(format!("{sys} is a system directory"));
        }
    }
    for exact in ["/", "/var", "/var/lib", "/home", "/tmp", "/opt", "/srv"] {
        if p == Path::new(exact) {
            return Some(format!("{exact} is a system directory"));
        }
    }
    None
}
