mod common;
use common::*;

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn sha(p: &std::path::Path) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &std::fs::read(p).unwrap())
        .as_ref()
        .to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expose_update_remove_with_running_server() {
    let a = upstream("a").await;
    let b = upstream("b").await;
    let edge = Edge::start("cli", "", "");

    let out = edge.cli_ok(&["expose", "myapp", &a.to_string()]);
    assert!(out.contains("Applied"), "{out}");
    assert!(
        out.contains("plain HTTP"),
        "domain-less expose explains HTTP-only: {out}"
    );
    assert_eq!(get(edge.http_port, "anything", "/id").await.text(), "a");

    let out = edge.cli_ok(&[
        "expose",
        "api",
        &format!("127.0.0.1:{b}"),
        "--domain",
        "api.example.com",
        "--no-tls",
    ]);
    assert!(out.contains("http://api.example.com"), "{out}");
    assert_eq!(
        get(edge.http_port, "api.example.com", "/id").await.text(),
        "b"
    );

    let list = edge.cli_ok(&["route", "list"]);
    assert!(
        list.contains("myapp") && list.contains("api") && list.contains("1/1 up"),
        "{list}"
    );

    edge.cli_ok(&["route", "update", "myapp", "--port", &b.to_string()]);
    assert_eq!(get(edge.http_port, "anything", "/id").await.text(), "b");

    // Invalid mutations are rejected and leave the file untouched.
    let before = std::fs::read(&edge.config).unwrap();
    for bad in [
        vec!["expose", "myapp", "3000"], // duplicate name
        vec!["expose", "other", "3000"], // second catch-all for any host + "/"
        vec!["expose", "x", "3000", "--domain", "localhost"], // no public cert possible
        vec!["expose", "Bad Name", "3000"], // invalid name
        vec!["route", "update", "nope", "--port", "1"], // unknown route
        vec!["route", "remove", "nope"], // unknown route
        vec!["expose", "y", "ftp://x:1"], // bad target
    ] {
        let o = edge.cli(&bad);
        assert!(!o.status.success(), "{bad:?} should fail");
        assert_eq!(
            std::fs::read(&edge.config).unwrap(),
            before,
            "{bad:?} modified the config"
        );
    }

    edge.cli_ok(&["route", "remove", "myapp"]);
    assert_eq!(get(edge.http_port, "anything", "/id").await.status, 404);

    // Every change was archived; rollback restores the previous version and applies it.
    let hist = edge.cli_ok(&["config", "history"]);
    assert!(hist.lines().count() >= 3, "{hist}");
    edge.cli_ok(&["config", "rollback"]);
    assert_eq!(get(edge.http_port, "anything", "/id").await.text(), "b");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_expose_and_cli_without_running_server() {
    let dir = temp_dir("cli-offline");
    let www = dir.join("www");
    write_file(&www.join("index.html"), b"static ok");
    let edge = Edge::configure(dir.clone(), "", "");
    // Server not running: the change is saved and the user is told so.
    let o = edge.cli(&["expose", "site", www.to_str().unwrap(), "--spa"]);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(o.status.success() && out.contains("not running"), "{out}");
    assert!(!edge.cli(&["status"]).status.success());
    assert!(edge.cli_ok(&["validate"]).contains("OK (1 routes)"));
    let edge = edge.spawn();
    assert_eq!(
        get(edge.http_port, "x", "/deep/link").await.text(),
        "static ok"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_interface_is_local_only() {
    let edge = Edge::start("admin", "", "");
    let sock = edge.dir.join("state/admin.sock");
    assert_eq!(
        std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // The process must listen on exactly the two configured TCP ports and nothing else.
    let inodes: std::collections::HashSet<String> =
        std::fs::read_dir(format!("/proc/{}/fd", edge.pid()))
            .unwrap()
            .flatten()
            .filter_map(|e| std::fs::read_link(e.path()).ok())
            .filter_map(|l| {
                l.to_string_lossy()
                    .strip_prefix("socket:[")
                    .map(|s| s.trim_end_matches(']').to_string())
            })
            .collect();
    let mut ports = Vec::new();
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
        for line in std::fs::read_to_string(f)
            .unwrap_or_default()
            .lines()
            .skip(1)
        {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.get(3) == Some(&"0A") && inodes.contains(cols[9]) {
                let port = u16::from_str_radix(cols[1].rsplit(':').next().unwrap(), 16).unwrap();
                ports.push(port);
            }
        }
    }
    ports.sort();
    let mut want = vec![edge.http_port, edge.https_port, edge.ui_port];
    want.sort();
    assert_eq!(ports, want, "unexpected TCP listeners");
    // The management UI listener is bound to loopback only.
    let ui_hex = format!("0100007F:{:04X}", edge.ui_port);
    assert!(
        std::fs::read_to_string("/proc/net/tcp")
            .unwrap()
            .lines()
            .any(|l| l.split_whitespace().nth(1) == Some(ui_hex.as_str())),
        "UI not on 127.0.0.1"
    );
    // A second instance refuses to start rather than stealing the socket.
    let o = Command::new(BIN)
        .args(["--config", edge.config.to_str().unwrap(), "run"])
        .output()
        .unwrap();
    assert!(!o.status.success());
}

#[test]
fn install_into_root_is_idempotent_and_preserves_config() {
    let root = temp_dir("install");
    let run = |extra: &[&str]| {
        Command::new(BIN)
            .args(["install", "--root", root.to_str().unwrap()])
            .args(extra)
            .output()
            .unwrap()
    };
    let o = run(&["--email", "ops@example.com", "--staging"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let bin = root.join("usr/local/bin/edge");
    let conf = root.join("etc/edge/edge.toml");
    let unit = root.join("etc/systemd/system/edge.service");
    assert_eq!(sha(&bin), sha(std::path::Path::new(BIN)));
    assert_eq!(
        std::fs::metadata(&bin).unwrap().permissions().mode() & 0o777,
        0o755
    );
    let c = std::fs::read_to_string(&conf).unwrap();
    assert!(
        c.contains("ops@example.com") && c.contains("acme-staging"),
        "{c}"
    );
    let u = std::fs::read_to_string(&unit).unwrap();
    assert!(
        u.contains("User=edge")
            && u.contains("ReadWritePaths=/etc/edge /var/lib/edge")
            && u.contains("CAP_NET_BIND_SERVICE")
            && u.contains("ExecReload"),
        "{u}"
    );
    let helper =
        std::fs::read_to_string(root.join("etc/systemd/system/edge-upgrade.service")).unwrap();
    assert!(helper.contains("upgrade --from-request"), "{helper}");
    assert!(root.join("etc/systemd/system/edge-upgrade.path").is_file());
    // Re-running install keeps the (possibly edited) config.
    std::fs::write(
        &conf,
        format!(
            "{c}\n[[route]]\nname = \"keep\"\nupstreams = [\"http://127.0.0.1:1\"]\ntls = \"off\"\n"
        ),
    )
    .unwrap();
    let edited = std::fs::read(&conf).unwrap();
    let o = run(&[]);
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout).contains("Kept existing config"));
    assert_eq!(std::fs::read(&conf).unwrap(), edited);
}

#[test]
fn upgrade_verifies_and_rollback_restores() {
    let dir = temp_dir("upgrade");
    let bin = dir.join("bin/edge");
    std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
    std::fs::copy(BIN, &bin).unwrap();
    let original = sha(&bin);
    let conf = dir.join("edge.toml");
    std::fs::write(
        &conf,
        format!(
            "[server]\nstate_dir = \"{}\"\n",
            dir.join("state").display()
        ),
    )
    .unwrap();
    let edge = |args: &[&str]| {
        Command::new(&bin)
            .arg("--config")
            .arg(&conf)
            .args(args)
            .output()
            .unwrap()
    };

    // "New" build: same program with extra trailing bytes (still a valid ELF).
    let new = dir.join("edge-new");
    let mut data = std::fs::read(BIN).unwrap();
    data.extend_from_slice(b"\0edge-test-new-build");
    std::fs::write(&new, &data).unwrap();
    let new_sha = sha(&new);
    let hex: String = new_sha.iter().map(|b| format!("{b:02x}")).collect();

    // Wrong checksum: rejected, nothing changes.
    let o = edge(&[
        "upgrade",
        "--file",
        new.to_str().unwrap(),
        "--sha256",
        &"0".repeat(64),
        "--no-restart",
    ]);
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("checksum mismatch")
    );
    assert_eq!(sha(&bin), original);

    // Broken binary: fails its self-check, nothing changes.
    let broken = dir.join("broken");
    std::fs::write(&broken, "#!/bin/sh\nexit 3\n").unwrap();
    std::fs::set_permissions(&broken, std::fs::Permissions::from_mode(0o755)).unwrap();
    let o = edge(&[
        "upgrade",
        "--file",
        broken.to_str().unwrap(),
        "--no-restart",
    ]);
    assert!(
        !o.status.success(),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    assert_eq!(sha(&bin), original);
    assert!(!dir.join("bin/edge.new").exists());

    // Good upgrade: new binary in place, previous kept.
    let o = edge(&[
        "upgrade",
        "--file",
        new.to_str().unwrap(),
        "--sha256",
        &hex,
        "--no-restart",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(sha(&bin), new_sha);
    assert_eq!(sha(&dir.join("bin/edge.prev")), original);

    // Rollback restores the byte-identical previous binary; rolling back again re-applies the upgrade.
    let o = edge(&["rollback", "--no-restart"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(sha(&bin), original);
    assert_eq!(sha(&dir.join("bin/edge.prev")), new_sha);
    let o = edge(&["rollback", "--no-restart"]);
    assert!(o.status.success());
    assert_eq!(sha(&bin), new_sha);
}

#[test]
fn version_and_help() {
    let o = Command::new(BIN).arg("version").output().unwrap();
    assert!(
        String::from_utf8_lossy(&o.stdout)
            .starts_with(&format!("edge {} (", env!("CARGO_PKG_VERSION")))
    );
    let o = Command::new(BIN).arg("help").output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("expose <name> <target>"));
    let o = Command::new(BIN).arg("frobnicate").output().unwrap();
    assert!(!o.status.success());
}

/// Harness self-test: a port taken between choosing it and edge binding it is retried on fresh
/// ports (a CI flake seen on GitHub runners), instead of failing an unrelated test.
#[test]
fn harness_recovers_when_a_chosen_port_is_taken_before_edge_binds() {
    let mut edge = Edge::configure(temp_dir("harness-port"), "", "");
    let thief = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = thief.local_addr().unwrap().port();
    edge.http_port = taken;
    edge.write_config("", "");
    let edge = edge.spawn();
    assert_ne!(edge.http_port, taken, "moved to a fresh port");
    assert!(
        edge.logs()
            .contains(&format!("cannot listen on port {taken}"))
    );
    assert!(edge.cli(&["status"]).status.success());
}
