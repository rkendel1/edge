//! Installation, binary upgrade, and rollback.

use http::Method;
use http_body_util::BodyExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::cli::Args;
use crate::config::{self, Config, ConfigStore};
use crate::util;

pub const DEFAULT_RELEASE_URL: &str = "https://github.com/rkendel1/edge/releases";

pub fn version_string() -> String {
    format!(
        "edge {} ({}, {}/{})",
        env!("CARGO_PKG_VERSION"),
        option_env!("EDGE_GIT_COMMIT").unwrap_or("dev"),
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

/// Release asset name for this platform, e.g. `edge-x86_64-linux`.
pub fn asset_name() -> String {
    format!("edge-{}-{}", std::env::consts::ARCH, std::env::consts::OS)
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

pub const SYSTEMD_UNIT: &str = "\
[Unit]
Description=edge web server and reverse proxy
Documentation=https://github.com/rkendel1/edge
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/edge run --config /etc/edge/edge.toml
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=2
TimeoutStopSec=40
LimitNOFILE=1048576
DynamicUser=yes
StateDirectory=edge
StateDirectoryMode=0700
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LockPersonality=yes

[Install]
WantedBy=multi-user.target
";

fn has_systemd(root: &Path) -> bool {
    root == Path::new("/")
        && Path::new("/run/systemd/system").is_dir()
        && Command::new("systemctl").arg("--version").output().is_ok()
}

fn systemctl(args: &[&str]) -> Result<(), String> {
    let out = Command::new("systemctl")
        .args(args)
        .output()
        .map_err(|e| format!("systemctl: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "systemctl {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn copy_atomic(src: &Path, dst: &Path, mode: u32) -> Result<(), String> {
    let data = std::fs::read(src).map_err(|e| format!("cannot read {}: {e}", src.display()))?;
    util::atomic_write(dst, &data, mode).map_err(|e| format!("cannot write {}: {e}", dst.display()))
}

pub fn install(args: &Args, store: &ConfigStore) -> Result<(), String> {
    let root = PathBuf::from(args.get("root").unwrap_or("/"));
    let real = root == Path::new("/");
    if real && !is_root() {
        return Err("`edge install` must run as root (try: sudo edge install)".into());
    }
    let bin = root.join("usr/local/bin/edge");
    let conf = if real {
        store.path.clone()
    } else {
        root.join("etc/edge/edge.toml")
    };
    let unit = root.join("etc/systemd/system/edge.service");

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let same = std::fs::canonicalize(&exe).ok() == std::fs::canonicalize(&bin).ok();
    if !same {
        copy_atomic(&exe, &bin, 0o755)?;
        println!("Installed binary      {}", bin.display());
    } else {
        println!("Binary already at     {}", bin.display());
    }

    let conf_store = ConfigStore::new(&conf);
    if conf_store.exists() {
        conf_store
            .load()
            .map_err(|e| format!("existing config is invalid; fix it before installing: {e}"))?;
        println!("Kept existing config  {}", conf.display());
    } else {
        util::ensure_dir(conf.parent().unwrap(), 0o755).map_err(|e| e.to_string())?;
        let mut cfg = Config::default();
        if let Some(e) = args.get("email") {
            cfg.server.acme_email = e.to_string();
        }
        if args.has("staging") {
            cfg.server.acme_directory = config::LETS_ENCRYPT_STAGING.into();
        }
        conf_store.write_new(&cfg)?;
        println!("Created config        {}", conf.display());
    }

    let existing_unit = std::fs::read_to_string(&unit).ok();
    if existing_unit.as_deref() != Some(SYSTEMD_UNIT) {
        util::ensure_dir(unit.parent().unwrap(), 0o755).map_err(|e| e.to_string())?;
        util::atomic_write(&unit, SYSTEMD_UNIT.as_bytes(), 0o644).map_err(|e| e.to_string())?;
        println!(
            "{} systemd unit  {}",
            if existing_unit.is_some() {
                "Updated"
            } else {
                "Wrote  "
            },
            unit.display()
        );
    }

    if !has_systemd(&root) {
        if real {
            println!(
                "systemd not detected. Start the server with: {} run --config {}",
                bin.display(),
                conf.display()
            );
        }
        return Ok(());
    }
    systemctl(&["daemon-reload"])?;
    if args.has("no-start") {
        systemctl(&["enable", "edge"])?;
        println!("Enabled edge.service (not started).");
        return Ok(());
    }
    systemctl(&["enable", "--now", "edge"])?;
    if existing_unit.is_some() {
        systemctl(&["restart", "edge"])?;
    }
    let cfg = conf_store.load()?;
    if wait_for_version(&cfg, None, Duration::from_secs(15)).is_ok() {
        println!("edge is running. Next: edge expose <name> <port> --domain <your-domain>");
        Ok(())
    } else {
        Err("edge.service did not come up; check `journalctl -u edge -n 50`".into())
    }
}

/// Wait until the daemon answers on the admin socket (optionally with a given version).
fn wait_for_version(cfg: &Config, version: Option<&str>, timeout: Duration) -> Result<(), String> {
    let deadline = std::time::Instant::now() + timeout;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    loop {
        if let Ok((_, v)) = rt.block_on(crate::admin::call(
            &cfg.admin_socket(),
            Method::GET,
            "/status",
        )) {
            match version {
                Some(want) if v["version"].as_str() != Some(want) => {}
                _ => return Ok(()),
            }
        }
        if std::time::Instant::now() > deadline {
            return Err("server did not become ready".into());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn sha256_hex(data: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

async fn download(url: &str) -> Result<Vec<u8>, String> {
    let client = crate::proxy::build_client(Duration::from_secs(15));
    let mut url = url.to_string();
    for _ in 0..8 {
        let req = http::Request::get(&url)
            .header(
                http::header::USER_AGENT,
                format!("edge/{}", env!("CARGO_PKG_VERSION")),
            )
            .body(crate::http_util::empty())
            .map_err(|e| e.to_string())?;
        let resp = tokio::time::timeout(Duration::from_secs(120), client.request(req))
            .await
            .map_err(|_| format!("timed out fetching {url}"))?
            .map_err(|e| format!("cannot fetch {url}: {e}"))?;
        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|l| l.to_str().ok())
                .ok_or("redirect without location")?;
            url = if loc.starts_with("http") {
                loc.to_string()
            } else {
                format!(
                    "{}{}",
                    url.split('/').take(3).collect::<Vec<_>>().join("/"),
                    loc
                )
            };
            continue;
        }
        if !resp.status().is_success() {
            return Err(format!("{url}: HTTP {}", resp.status()));
        }
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        return Ok(body.to_vec());
    }
    Err("too many redirects".into())
}

/// Return (binary bytes, version label) for the requested upgrade source.
fn fetch_new_binary(args: &Args, cfg: &Config) -> Result<Vec<u8>, String> {
    if let Some(file) = args.get("file") {
        let data = std::fs::read(file).map_err(|e| format!("cannot read {file}: {e}"))?;
        if let Some(want) = args.get("sha256") {
            let got = sha256_hex(&data);
            if got != want.to_ascii_lowercase() {
                return Err(format!(
                    "checksum mismatch for {file}: expected {want}, got {got}"
                ));
            }
        }
        return Ok(data);
    }
    let base = if cfg.server.release_url.is_empty() {
        DEFAULT_RELEASE_URL
    } else {
        cfg.server.release_url.as_str()
    };
    let base = base.trim_end_matches('/');
    let dir = match args.get("version") {
        Some(v) => format!("{base}/download/v{}", v.trim_start_matches('v')),
        None => format!("{base}/latest/download"),
    };
    let asset = asset_name();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    println!("Downloading {dir}/{asset}");
    let sums = rt.block_on(download(&format!("{dir}/SHA256SUMS")))?;
    let sums = String::from_utf8_lossy(&sums);
    let want = sums
        .lines()
        .find_map(|l| {
            let mut it = l.split_whitespace();
            let (h, f) = (it.next()?, it.next()?);
            (f.trim_start_matches('*') == asset).then(|| h.to_string())
        })
        .ok_or_else(|| format!("SHA256SUMS has no entry for {asset}"))?;
    let data = rt.block_on(download(&format!("{dir}/{asset}")))?;
    let got = sha256_hex(&data);
    if got != want {
        return Err(format!(
            "checksum mismatch for {asset}: expected {want}, got {got}; nothing was changed"
        ));
    }
    println!("Checksum verified ({got})");
    Ok(data)
}

fn exe_paths() -> Result<(PathBuf, PathBuf, PathBuf), String> {
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|e| format!("cannot locate current binary: {e}"))?;
    Ok((
        exe.clone(),
        util::path_with_suffix(&exe, ".new"),
        util::path_with_suffix(&exe, ".prev"),
    ))
}

/// Run `<bin> version` and return the reported semantic version.
fn probe_version(bin: &Path) -> Result<String, String> {
    let out = Command::new(bin)
        .arg("version")
        .output()
        .map_err(|e| format!("new binary does not run: {e}"))?;
    let s = String::from_utf8_lossy(&out.stdout);
    let v = s
        .strip_prefix("edge ")
        .and_then(|r| r.split_whitespace().next())
        .map(str::to_string);
    match (out.status.success(), v) {
        (true, Some(v)) => Ok(v),
        _ => Err(format!(
            "new binary failed its self-check (`version` printed {:?})",
            s.trim()
        )),
    }
}

fn service_active() -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", "edge"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn swap_in(exe: &Path, new: &Path, prev: &Path) -> Result<(), String> {
    copy_atomic(exe, prev, 0o755)?;
    std::fs::rename(new, exe).map_err(|e| format!("cannot replace {}: {e}", exe.display()))
}

pub fn upgrade(args: &Args, store: &ConfigStore) -> Result<(), String> {
    let cfg = store.load()?;
    let (exe, new, prev) = exe_paths()?;
    let data = fetch_new_binary(args, &cfg)?;
    util::atomic_write(&new, &data, 0o755)
        .map_err(|e| format!("cannot write {}: {e}", new.display()))?;
    let new_version = match probe_version(&new) {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&new);
            return Err(format!("{e}; nothing was changed"));
        }
    };
    let old_version = env!("CARGO_PKG_VERSION");
    swap_in(&exe, &new, &prev)?;
    println!(
        "Installed edge {new_version} at {} (previous {old_version} kept at {})",
        exe.display(),
        prev.display()
    );
    if args.has("no-restart") || !service_active() {
        println!(
            "Not restarting the service. Restart it to run the new version (`systemctl restart edge`)."
        );
        return Ok(());
    }
    systemctl(&["restart", "edge"])?;
    match wait_for_version(&cfg, Some(&new_version), Duration::from_secs(20)) {
        Ok(()) => {
            println!("edge {new_version} is running.");
            Ok(())
        }
        Err(_) => {
            eprintln!("edge {new_version} did not become healthy; rolling back to {old_version}");
            restore_previous(&exe, &prev)?;
            systemctl(&["restart", "edge"])?;
            wait_for_version(&cfg, Some(old_version), Duration::from_secs(20)).map_err(|_| {
                "rollback did not come up either; check `journalctl -u edge`".to_string()
            })?;
            Err(format!(
                "upgrade to {new_version} failed and was rolled back; edge {old_version} is running"
            ))
        }
    }
}

/// Exchange current and previous binaries (so a rollback can be undone the same way).
fn restore_previous(exe: &Path, prev: &Path) -> Result<(), String> {
    if !prev.is_file() {
        return Err(format!("no previous binary at {}", prev.display()));
    }
    let tmp = util::path_with_suffix(exe, ".swap");
    std::fs::rename(exe, &tmp).map_err(|e| e.to_string())?;
    if let Err(e) = std::fs::rename(prev, exe) {
        let _ = std::fs::rename(&tmp, exe);
        return Err(format!("cannot restore previous binary: {e}"));
    }
    std::fs::rename(&tmp, prev).map_err(|e| e.to_string())?;
    let _ = std::fs::set_permissions(exe, std::fs::Permissions::from_mode(0o755));
    Ok(())
}

pub fn rollback(args: &Args, store: &ConfigStore) -> Result<(), String> {
    let (exe, _, prev) = exe_paths()?;
    let target = probe_version(&prev).map_err(|e| format!("previous binary unusable: {e}"))?;
    restore_previous(&exe, &prev)?;
    println!(
        "Rolled back to edge {target} ({}); the replaced binary is kept at {}",
        exe.display(),
        prev.display()
    );
    if args.has("no-restart") || !service_active() {
        println!("Not restarting the service. Restart it to run the restored version.");
        return Ok(());
    }
    systemctl(&["restart", "edge"])?;
    let cfg = store.load()?;
    wait_for_version(&cfg, Some(&target), Duration::from_secs(20))?;
    println!("edge {target} is running.");
    Ok(())
}
