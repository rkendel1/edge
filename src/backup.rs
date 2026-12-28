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

pub fn backup(store: &ConfigStore, target: &Path) -> Result<Value, String> {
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
    let (files, excluded) = inventory(store)?;
    util::ensure_dir(&partial, 0o700)
        .map_err(|e| format!("cannot create {}: {e}", partial.display()))?;
    std::fs::set_permissions(&partial, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    let mut entries = Vec::new();
    for (i, (role, src)) in files.iter().enumerate() {
        // Regular files only, opened without following symlinks: a link planted in the state
        // directory must not pull another file (e.g. /etc/shadow) into a root-made backup.
        let meta = std::fs::symlink_metadata(src)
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
                .open(src)
                .map_err(|e| format!("cannot read {}: {e}", src.display()))?;
            let mut v = Vec::new();
            f.read_to_end(&mut v).map_err(|e| e.to_string())?;
            v
        };
        let mode = std::fs::metadata(src)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o600);
        let name = format!(
            "{i:04}-{}",
            src.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default()
        );
        util::atomic_write(&partial.join(&name), &data, 0o600)
            .map_err(|e| format!("cannot write backup file: {e}"))?;
        entries.push(json!({"role": role, "file": name, "restore_to": src.display().to_string(), "mode": format!("{mode:o}"), "sha256": sha256(&data), "bytes": data.len()}));
    }
    let manifest = json!({
        "format": "edge-backup/1",
        "created_at": util::unix_now(),
        "edge_version": env!("CARGO_PKG_VERSION"),
        "config_path": store.path.display().to_string(),
        "files": entries,
        "excluded": excluded,
    });
    util::atomic_write(
        &partial.join("MANIFEST.json"),
        serde_json::to_string_pretty(&manifest).unwrap().as_bytes(),
        0o600,
    )
    .map_err(|e| e.to_string())?;
    std::fs::rename(&partial, target).map_err(|e| format!("cannot finalize backup: {e}"))?;
    if let Ok(cfg) = store.load() {
        let rec = json!({"at": util::unix_now(), "dir": target.display().to_string(), "files": files.len()});
        let _ = util::atomic_write(
            &cfg.state_dir().join("last-backup.json"),
            rec.to_string().as_bytes(),
            0o600,
        );
    }
    Ok(manifest)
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

pub fn restore(dir: &Path, store: &ConfigStore, force: bool) -> Result<Value, String> {
    let m = verify(dir)?;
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
    let allowed = allowed_destinations(dir, &m, &store.path)?;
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
    for f in m["files"].as_array().unwrap() {
        let data =
            std::fs::read(dir.join(f["file"].as_str().unwrap())).map_err(|e| e.to_string())?;
        let dest = PathBuf::from(f["restore_to"].as_str().unwrap_or(""));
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
    Ok(json!({"restored_files": restored, "excluded": m["excluded"]}))
}

/// The destination policy for a restore, derived from the backed-up config itself.
fn allowed_destinations(
    dir: &Path,
    m: &Value,
    config_path: &Path,
) -> Result<impl Fn(&Path) -> bool, String> {
    let cfg_entry = m["files"]
        .as_array()
        .and_then(|a| a.iter().find(|f| f["role"] == "config"))
        .ok_or("backup has no config file")?;
    let text = std::fs::read_to_string(dir.join(cfg_entry["file"].as_str().unwrap_or("")))
        .map_err(|e| e.to_string())?;
    let cfg = crate::config::Config::parse(&text)?;
    let state = cfg.state_dir();
    let history = config_path
        .parent()
        .unwrap_or(Path::new("/"))
        .join("history");
    let manual: Vec<PathBuf> = cfg
        .routes
        .iter()
        .filter(|r| r.tls == TlsMode::Manual)
        .flat_map(|r| [PathBuf::from(&r.cert_file), PathBuf::from(&r.key_file)])
        .collect();
    let config_path = config_path.to_path_buf();
    Ok(move |p: &Path| {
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
                || manual.iter().any(|m| m == p))
    })
}
