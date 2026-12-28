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
User=edge
Group=edge
StateDirectory=edge
StateDirectoryMode=0700
ReadWritePaths=/etc/edge /var/lib/edge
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

/// Root-run oneshot helper so the (unprivileged, sandboxed) server can request an
/// upgrade or rollback from the UI without ever being able to write its own binary.
pub const UPGRADE_PATH_UNIT: &str = "\
[Unit]
Description=edge upgrade requests from the management UI

[Path]
PathExists=/var/lib/edge/upgrade-request.json
Unit=edge-upgrade.service

[Install]
WantedBy=multi-user.target
";

pub const UPGRADE_SERVICE_UNIT: &str = "\
[Unit]
Description=edge upgrade/rollback (requested from the management UI)

[Service]
Type=oneshot
ExecStart=/usr/local/bin/edge --config /etc/edge/edge.toml upgrade --from-request /var/lib/edge/upgrade-request.json
";

const SERVICE_USER: &str = "edge";

fn user_ids(name: &str) -> Option<(u32, u32)> {
    let out = Command::new("id").args(["-u", name]).output().ok()?;
    let uid = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    let out = Command::new("id").args(["-g", name]).output().ok()?;
    let gid = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    Some((uid, gid))
}

fn ensure_service_user() -> Result<(u32, u32), String> {
    if let Some(ids) = user_ids(SERVICE_USER) {
        return Ok(ids);
    }
    let nologin = ["/usr/sbin/nologin", "/sbin/nologin", "/bin/false"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or("/bin/false");
    let st = Command::new("useradd")
        .args([
            "--system",
            "--user-group",
            "--no-create-home",
            "--home-dir",
            "/var/lib/edge",
            "--shell",
            nologin,
            SERVICE_USER,
        ])
        .status()
        .map_err(|e| format!("cannot run useradd: {e}"))?;
    if !st.success() {
        return Err(
            "useradd failed; create a system user named `edge` and run install again".into(),
        );
    }
    println!("Created system user   {SERVICE_USER}");
    user_ids(SERVICE_USER).ok_or_else(|| "user edge was not created".into())
}

/// Give a fixed directory, its entries and the named one-level subdirectories to the
/// service user, without ever following a symlink: everything is done relative to directory
/// file descriptors opened with O_NOFOLLOW, and entries are changed with AT_SYMLINK_NOFOLLOW.
fn chown_fixed_tree(path: &Path, uid: u32, gid: u32, subdirs: &[&str]) -> Result<(), String> {
    use std::ffi::CString;
    let c = CString::new(path.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
    // SAFETY: open/fchown/fchownat/openat/close on valid C strings and descriptors we own.
    unsafe {
        let fd = libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        );
        if fd < 0 {
            return Err(format!(
                "{}: {} (must be a real directory, not a symlink)",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        let r = chown_dir_fd(fd, uid, gid, subdirs, path);
        libc::close(fd);
        r
    }
}

unsafe fn chown_dir_fd(
    fd: libc::c_int,
    uid: u32,
    gid: u32,
    subdirs: &[&str],
    shown: &Path,
) -> Result<(), String> {
    use std::ffi::CString;
    // SAFETY: fd is an open directory descriptor owned by the caller.
    unsafe {
        if libc::fchown(fd, uid, gid) != 0 {
            return Err(format!(
                "chown {}: {}",
                shown.display(),
                std::io::Error::last_os_error()
            ));
        }
        let names: Vec<String> = std::fs::read_dir(format!("/proc/self/fd/{fd}"))
            .map_err(|e| e.to_string())?
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        for name in names {
            let cname = CString::new(name.as_bytes()).map_err(|e| e.to_string())?;
            if subdirs.contains(&name.as_str()) {
                let sub = libc::openat(
                    fd,
                    cname.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                );
                if sub >= 0 {
                    let r = chown_dir_fd(sub, uid, gid, &[], &shown.join(&name));
                    libc::close(sub);
                    r?;
                    continue;
                }
            }
            // A hard link to a file elsewhere (e.g. /etc/shadow, where protected_hardlinks is
            // off) must not be given away: refuse multiply-linked regular files.
            let mut st: libc::stat = std::mem::zeroed();
            if libc::fstatat(fd, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) == 0
                && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
                && st.st_nlink > 1
            {
                return Err(format!(
                    "{} has {} hard links; refusing to change its owner (remove the extra links)",
                    shown.join(&name).display(),
                    st.st_nlink
                ));
            }
            if libc::fchownat(fd, cname.as_ptr(), uid, gid, libc::AT_SYMLINK_NOFOLLOW) != 0 {
                return Err(format!(
                    "chown {}: {}",
                    shown.join(&name).display(),
                    std::io::Error::last_os_error()
                ));
            }
        }
    }
    Ok(())
}

pub fn upgrade_helper_installed() -> bool {
    Path::new("/etc/systemd/system/edge-upgrade.path").exists()
}

fn write_unit(path: &Path, content: &str) -> Result<bool, String> {
    let existing = std::fs::read_to_string(path).ok();
    if existing.as_deref() == Some(content) {
        return Ok(false);
    }
    util::ensure_dir(path.parent().unwrap(), 0o755).map_err(|e| e.to_string())?;
    util::atomic_write(path, content.as_bytes(), 0o644).map_err(|e| e.to_string())?;
    println!(
        "{} {}",
        if existing.is_some() {
            "Updated unit         "
        } else {
            "Wrote unit           "
        },
        path.display()
    );
    Ok(true)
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
        // Root reads a file the service user owns: never through a link, never quoting it.
        config::read_untrusted(&conf)?;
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
    write_unit(&unit, SYSTEMD_UNIT)?;
    write_unit(
        &root.join("etc/systemd/system/edge-upgrade.path"),
        UPGRADE_PATH_UNIT,
    )?;
    write_unit(
        &root.join("etc/systemd/system/edge-upgrade.service"),
        UPGRADE_SERVICE_UNIT,
    )?;

    if real {
        // The service runs as the unprivileged `edge` user, which must own its config
        // (UI changes are saved by the server) and state (certificates, account).
        let (uid, gid) = ensure_service_user()?;
        let state = config::read_untrusted(&conf)?.0.state_dir();
        // Only the fixed locations the service unit uses are ever given to the service user:
        // never a path taken from the (edge-writable) config.
        if conf != Path::new("/etc/edge/edge.toml") || state != Path::new("/var/lib/edge") {
            return Err(format!(
                "a system install uses /etc/edge/edge.toml and state_dir /var/lib/edge (found {} and {}); fix the config or use --root for a non-system install",
                conf.display(),
                state.display()
            ));
        }
        util::ensure_dir(&state, 0o700).map_err(|e| e.to_string())?;
        chown_fixed_tree(Path::new("/etc/edge"), uid, gid, &["history"])?;
        chown_fixed_tree(Path::new("/var/lib/edge"), uid, gid, &["certs", "acme"])?;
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
    systemctl(&["enable", "--now", "edge-upgrade.path"])?;
    systemctl(&["enable", "--now", "edge"])?;
    if existing_unit.is_some() {
        systemctl(&["restart", "edge"])?;
    }
    let cfg = health_socket(&conf_store);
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
            "/api/status",
            None,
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
            let https_before = url.starts_with("https://");
            url = if loc.starts_with("http") {
                if https_before && !loc.starts_with("https://") {
                    return Err(format!("refusing redirect from HTTPS to {loc}"));
                }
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
    let _ = cfg; // release location is never taken from the (edge-writable) config
    let base = release_base();
    let base = base.trim_end_matches('/');
    let dir = match args.get("version") {
        Some(v) => {
            let v = strict_version(v).ok_or_else(|| {
                format!("invalid version {v:?} (expected e.g. 0.2.0 or 0.2.0-rc.1)")
            })?;
            format!("{base}/download/v{v}")
        }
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

/// Where to check that the restarted service is healthy. Root never reads the config to find
/// out (the file is writable by the edge user and could be a symlink to a secret, whose
/// content would surface in error messages): it uses the fixed system location.
fn health_socket(store: &ConfigStore) -> Config {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return Config::default();
    }
    store.load().unwrap_or_default()
}

pub fn upgrade(args: &Args, store: &ConfigStore) -> Result<(), String> {
    let cfg = health_socket(store);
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
    // The env helper is the same binary; restart it too if it is installed.
    let _ = systemctl(&["try-restart", "edge-env"]);
    match wait_for_version(&cfg, Some(&new_version), Duration::from_secs(20)) {
        Ok(()) => {
            println!("edge {new_version} is running.");
            Ok(())
        }
        Err(_) => {
            eprintln!("edge {new_version} did not become healthy; rolling back to {old_version}");
            restore_previous(&exe, &prev)?;
            systemctl(&["restart", "edge"])?;
            // The env helper is the same binary; restart it too if it is installed.
            let _ = systemctl(&["try-restart", "edge-env"]);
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
    // The env helper is the same binary; restart it too if it is installed.
    let _ = systemctl(&["try-restart", "edge-env"]);
    let cfg = health_socket(store);
    wait_for_version(&cfg, Some(&target), Duration::from_secs(20))?;
    println!("edge {target} is running.");
    Ok(())
}

// ---------- update checks and UI-requested upgrades ----------

/// Parse "1.2.3" (optionally "v1.2.3") into numbers.
/// Where releases are downloaded from: `EDGE_RELEASE_URL` (set by root in the service
/// environment, e.g. for a mirror) or the official GitHub releases. Deliberately NOT a config
/// setting: the config is writable by the edge user and the UI, and root acts on this value.
pub fn release_base() -> String {
    std::env::var("EDGE_RELEASE_URL")
        .ok()
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_RELEASE_URL.to_string())
}

/// `MAJOR.MINOR.PATCH` with an optional `-<word>.<n>` pre-release (e.g. `-rc.1`); nothing else
/// (no path characters can reach a download URL).
pub fn strict_version(v: &str) -> Option<String> {
    let v = v.trim().trim_start_matches('v');
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let nums: Vec<&str> = core.split('.').collect();
    let ok_core = nums.len() == 3
        && nums
            .iter()
            .all(|n| !n.is_empty() && n.len() <= 6 && n.bytes().all(|b| b.is_ascii_digit()));
    let ok_pre = pre.is_none_or(|p| {
        p.split_once('.').is_some_and(|(w, n)| {
            !w.is_empty()
                && w.len() <= 8
                && w.bytes().all(|b| b.is_ascii_lowercase())
                && !n.is_empty()
                && n.len() <= 4
                && n.bytes().all(|b| b.is_ascii_digit())
        })
    });
    (ok_core && ok_pre).then(|| v.to_string())
}

fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v
        .trim()
        .trim_start_matches('v')
        .split(['.', '-'])
        .map(|p| p.parse::<u64>());
    Some((it.next()?.ok()?, it.next()?.ok()?, it.next()?.ok()?))
}

/// Semantic-version ordering including pre-releases: 0.2.0-rc.1 < 0.2.0-rc.2 < 0.2.0 < 0.2.1.
pub fn version_newer(candidate: &str, current: &str) -> bool {
    match (semver_key(candidate), semver_key(current)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

/// ((major, minor, patch), is-final, pre-release word, pre-release number)
type SemverKey = ((u64, u64, u64), bool, String, u64);

fn semver_key(v: &str) -> Option<SemverKey> {
    let core = parse_version(v)?;
    match v.trim().trim_start_matches('v').split_once('-') {
        None => Some((core, true, String::new(), 0)),
        Some((_, p)) => {
            let (w, n) = p.split_once('.').unwrap_or((p, "0"));
            Some((core, false, w.to_string(), n.parse().unwrap_or(0)))
        }
    }
}

/// Latest release version, from the `<release_url>/latest` redirect (GitHub-style).
pub async fn check_latest(cfg: &Config) -> Result<String, crate::manage::ApiError> {
    use crate::manage::ApiError;
    let _ = cfg;
    let base = release_base();
    let base = base.as_str();
    let url = format!("{}/latest", base.trim_end_matches('/'));
    let client = crate::proxy::build_client(Duration::from_secs(10));
    let req = http::Request::get(&url)
        .header(
            http::header::USER_AGENT,
            format!("edge/{}", env!("CARGO_PKG_VERSION")),
        )
        .body(crate::http_util::empty())
        .map_err(|e| ApiError::bad(e.to_string(), ""))?;
    let resp = tokio::time::timeout(Duration::from_secs(15), client.request(req))
        .await
        .map_err(|_| {
            ApiError::new(
                502,
                format!("timed out contacting {url}"),
                "Check outbound HTTPS access from this server.",
            )
        })?
        .map_err(|e| {
            ApiError::new(
                502,
                format!("cannot contact {url}: {e}"),
                "Check outbound HTTPS access from this server.",
            )
        })?;
    let loc = resp
        .headers()
        .get(http::header::LOCATION)
        .and_then(|l| l.to_str().ok())
        .unwrap_or("");
    let tag = loc.rsplit('/').next().unwrap_or("");
    if parse_version(tag).is_none() {
        return Err(ApiError::new(
            502,
            format!(
                "{url} did not point to a release (status {})",
                resp.status()
            ),
            "No release may be published yet.",
        ));
    }
    Ok(tag.trim_start_matches('v').to_string())
}

/// Queue an upgrade/rollback for the root helper unit.
pub fn request_upgrade(
    cfg: &Config,
    action: &str,
    version: Option<&str>,
    actor: &str,
) -> Result<String, crate::manage::ApiError> {
    use crate::manage::ApiError;
    if action != "upgrade" {
        return Err(ApiError::new(
            403,
            "binary rollback is not available from the web UI",
            "The previous binary may predate security fixes; run `sudo edge rollback` on the server.",
        ));
    }
    if !upgrade_helper_installed() {
        return Err(ApiError::new(
            409,
            "in-UI upgrades are not available on this host",
            format!(
                "Run `sudo edge {action}` on the server, or re-run `sudo edge install` to add the upgrade helper (systemd)."
            ),
        ));
    }
    let path = cfg.state_dir().join("upgrade-request.json");
    if path.exists() {
        return Err(ApiError::new(
            409,
            "an upgrade or rollback is already in progress",
            "Wait for it to finish (see System).",
        ));
    }
    if let Some(v) = version
        && parse_version(v).is_none()
    {
        return Err(ApiError::bad(
            format!("invalid version {v:?}"),
            "Use a version like 1.2.3.",
        ));
    }
    let req = serde_json::json!({"action": action, "version": version, "actor": actor, "requested_at": util::unix_now()});
    util::atomic_write(&path, req.to_string().as_bytes(), 0o600)
        .map_err(|e| ApiError::new(500, format!("cannot write upgrade request: {e}"), ""))?;
    Ok(format!(
        "{action} requested; edge restarts when it completes"
    ))
}

/// Executed by edge-upgrade.service (as root): perform the queued request, record the result.
pub fn run_request(path: &Path, store: &ConfigStore) -> Result<(), String> {
    let text = read_request_file(path);
    let _ = std::fs::remove_file(path);
    let text = text?;
    let req: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    let action = req["action"].as_str().unwrap_or("").to_string();
    let latest = || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        rt.block_on(check_latest(&Config::default()))
            .map_err(|e| e.error)
    };
    let result = validate_request(&req, &latest).and_then(|args| upgrade(&args, store));
    let rec = serde_json::json!({
        "action": action, "ok": result.is_ok(), "actor": req["actor"], "finished_at": util::unix_now(),
        "message": match &result { Ok(()) => format!("{action} completed; running {}", current_version_on_disk()), Err(e) => e.clone() },
    });
    let out = path.with_file_name("upgrade-result.json");
    util::atomic_write(&out, rec.to_string().as_bytes(), 0o600).map_err(|e| e.to_string())?;
    result
}

/// The request file is written by the (unprivileged) edge user and acted on by root:
/// accept only a known action and a strict version that is newer than the installed one.
/// Read the (edge-user-writable) request as root: a small regular file, never through a link.
fn read_request_file(path: &Path) -> Result<String, String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("cannot open the request: {e}"))?;
    let m = f.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() || m.len() > 4096 {
        return Err("refusing request: not a small regular file".into());
    }
    let mut text = String::new();
    f.take(4096)
        .read_to_string(&mut text)
        .map_err(|_| "refusing request: unreadable".to_string())?;
    Ok(text)
}

fn validate_request(
    req: &serde_json::Value,
    latest: &dyn Fn() -> Result<String, String>,
) -> Result<Args, String> {
    let action = req["action"].as_str().unwrap_or("");
    // Only upgrades to a newer release. Rollback installs whatever binary was there before,
    // which may predate security fixes, so it needs the host operator: `sudo edge rollback`.
    if action != "upgrade" {
        return Err(format!(
            "refusing request: {action:?} is not allowed from the web UI; run `sudo edge rollback` on the server"
        ));
    }
    let mut flags = Vec::new();
    // "Latest" is resolved to a concrete version first, so it is held to the same rule: the
    // latest stable release may be older than an installed release candidate.
    let requested = match req["version"].as_str() {
        Some(v) => v.to_string(),
        None => latest()
            .map_err(|e| format!("refusing request: cannot determine the latest release: {e}"))?,
    };
    {
        let v = requested.as_str();
        let v =
            strict_version(v).ok_or_else(|| format!("refusing request: invalid version {v:?}"))?;
        if !version_newer(&v, env!("CARGO_PKG_VERSION")) {
            return Err(format!(
                "refusing request: {v} is not newer than the installed {}; downgrades require `sudo edge upgrade --version`",
                env!("CARGO_PKG_VERSION")
            ));
        }
        flags.push(("version".to_string(), v));
    }
    Ok(Args { pos: vec![], flags })
}

fn current_version_on_disk() -> String {
    exe_paths()
        .ok()
        .and_then(|(exe, _, _)| probe_version(&exe).ok())
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_versions_and_helper_requests() {
        assert_eq!(strict_version("v0.2.0").as_deref(), Some("0.2.0"));
        assert_eq!(strict_version("0.2.0-rc.1").as_deref(), Some("0.2.0-rc.1"));
        for bad in [
            "1.2.3-x/../../evil/v1",
            "1.2",
            "1.2.3.4",
            "1.2.3-rc",
            "1.2.3-RC.1",
            "../1.2.3",
            "1.2.3 ",
            "1.2.3?x=1",
            "",
        ] {
            assert!(
                strict_version(bad.trim_end_matches(' ')).is_none() || bad.ends_with(' '),
                "{bad:?} accepted"
            );
        }
        let req = |v: serde_json::Value| validate_request(&v, &|| Ok("0.1.0".to_string()));
        assert!(req(serde_json::json!({"action": "x"})).is_err());
        assert!(
            req(serde_json::json!({"action": "upgrade", "version": "1.2.3-x/../../evil/v1"}))
                .is_err()
        );
        assert!(
            req(serde_json::json!({"action": "upgrade", "version": "0.0.1"}))
                .err()
                .unwrap()
                .contains("not newer"),
            "no downgrades from the helper"
        );
        assert!(
            req(serde_json::json!({"action": "rollback"})).is_err(),
            "rollback needs the root CLI"
        );
        assert!(
            version_newer("0.2.0", "0.2.0-rc.1")
                && version_newer("0.2.0-rc.2", "0.2.0-rc.1")
                && version_newer("0.2.1-rc.1", "0.2.0")
        );
        assert!(
            !version_newer("0.2.0-rc.1", "0.2.0")
                && !version_newer("0.2.0", "0.2.0")
                && !version_newer("0.1.9", "0.2.0-rc.1")
        );
        assert_eq!(
            req(serde_json::json!({"action": "upgrade", "version": "99.0.0"}))
                .unwrap()
                .get("version"),
            Some("99.0.0")
        );
        assert!(
            req(serde_json::json!({"action": "upgrade"}))
                .err()
                .unwrap()
                .contains("not newer"),
            "a 'latest' older than the installed version is refused"
        );
        assert_eq!(
            validate_request(&serde_json::json!({"action": "upgrade"}), &|| Ok(
                "99.0.0".into()
            ))
            .unwrap()
            .get("version"),
            Some("99.0.0")
        );
    }

    #[test]
    fn helper_reads_only_small_regular_request_files() {
        let d = std::env::temp_dir().join(format!(
            "edge-req-{}-{}",
            std::process::id(),
            util::unix_now_millis()
        ));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("secret"), "root:$y$hash").unwrap();
        std::os::unix::fs::symlink(d.join("secret"), d.join("link.json")).unwrap();
        assert!(
            read_request_file(&d.join("link.json")).is_err(),
            "never through a symlink"
        );
        std::fs::write(d.join("big.json"), vec![b' '; 5000]).unwrap();
        assert!(read_request_file(&d.join("big.json")).is_err(), "size cap");
        std::fs::write(d.join("ok.json"), r#"{"action":"upgrade"}"#).unwrap();
        assert!(read_request_file(&d.join("ok.json")).is_ok());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn versions() {
        assert!(version_newer("0.2.0", "0.1.9"));
        assert!(version_newer("v1.0.0", "0.9.9"));
        assert!(!version_newer("0.1.0", "0.1.0"));
        assert!(!version_newer("garbage", "0.1.0"));
    }
}
