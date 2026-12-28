//! Root must never be steered by files the service user controls (security review C2, M1).
//! Runs only as root (CI runs it with sudo and EDGE_REQUIRE_ROOT=1).

mod common;
use common::*;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

const SERVICE_UID: u32 = 65534; // "nobody": stands in for the edge service user

fn root_or_skip(test: &str) -> bool {
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    if std::env::var("EDGE_REQUIRE_ROOT").as_deref() == Ok("1") {
        panic!("{test} must run as root");
    }
    eprintln!("SKIP {test}: needs root (CI runs it with sudo)");
    false
}

fn chown_tree(p: &Path) {
    Command::new("chown")
        .args([
            "-R",
            &format!("{SERVICE_UID}:{SERVICE_UID}"),
            p.to_str().unwrap(),
        ])
        .status()
        .unwrap();
}

#[test]
fn root_cli_drops_to_service_user_and_never_follows_planted_links() {
    if !root_or_skip("root_cli_drops_to_service_user_and_never_follows_planted_links") {
        return;
    }
    let base = temp_dir("root-drop");
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
    let etc = base.join("etc-edge");
    std::fs::create_dir_all(etc.join("state")).unwrap();
    let cfg = etc.join("edge.toml");
    std::fs::write(
        &cfg,
        format!(
            "[server]\nstate_dir = \"{}\"\nui_listen = \"\"\n",
            etc.join("state").display()
        ),
    )
    .unwrap();
    chown_tree(&etc);
    // A root-owned file elsewhere, and the service user's planted symlink to it.
    let victim = base.join("victim");
    std::fs::write(&victim, "root data").unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&victim, etc.join("edge.toml.lock")).unwrap();
    let run = |args: &[&str]| {
        Command::new(BIN)
            .arg("--config")
            .arg(&cfg)
            .args(args)
            .output()
            .unwrap()
    };
    let o = run(&[
        "expose",
        "app",
        "3000",
        "--domain",
        "app.example.com",
        "--no-tls",
    ]);
    assert!(
        !o.status.success(),
        "the planted lock symlink must be refused"
    );
    let vm = std::fs::metadata(&victim).unwrap();
    assert_eq!(
        (vm.uid(), std::fs::read_to_string(&victim).unwrap().as_str()),
        (0, "root data"),
        "victim untouched"
    );
    // Without the planted link, root's change succeeds and the files belong to the service user.
    std::fs::remove_file(etc.join("edge.toml.lock")).unwrap();
    let o = run(&[
        "expose",
        "app",
        "3000",
        "--domain",
        "app.example.com",
        "--no-tls",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    for p in [
        cfg.clone(),
        etc.join("edge.toml.lock"),
        etc.join("state/audit.jsonl"),
    ] {
        assert_eq!(
            std::fs::metadata(&p).unwrap().uid(),
            SERVICE_UID,
            "{} must be owned by the service user",
            p.display()
        );
    }
    // A dangling link where the audit trail goes (classic create-as-root trick) is refused too.
    std::fs::remove_file(etc.join("state/audit.jsonl")).unwrap();
    let target = base.join("would-be-created");
    std::os::unix::fs::symlink(&target, etc.join("state/audit.jsonl")).unwrap();
    let _ = run(&["route", "update", "app", "--path", "/x"]);
    assert!(
        !target.exists(),
        "root must not create files through the service user's links"
    );
}

#[test]
fn backup_refuses_links_and_restore_refuses_foreign_destinations() {
    if !root_or_skip("backup_refuses_links_and_restore_refuses_foreign_destinations") {
        return;
    }
    let base = temp_dir("root-backup");
    let state = base.join("state");
    std::fs::create_dir_all(state.join("certs")).unwrap();
    let cfg = base.join("edge.toml");
    std::fs::write(
        &cfg,
        format!(
            "[server]\nstate_dir = \"{}\"\nui_listen = \"\"\n",
            state.display()
        ),
    )
    .unwrap();
    let run = |args: &[&str]| {
        Command::new(BIN)
            .arg("--config")
            .arg(&cfg)
            .args(args)
            .output()
            .unwrap()
    };
    // A link in the certificate directory pointing at a root-only file.
    let secret = base.join("root-only");
    std::fs::write(&secret, "shadow-like").unwrap();
    std::os::unix::fs::symlink(&secret, state.join("certs/evil.example.com.pem")).unwrap();
    let o = run(&["backup", base.join("b1").to_str().unwrap()]);
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("not a regular file"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    std::fs::remove_file(state.join("certs/evil.example.com.pem")).unwrap();
    // A good backup, then a manifest edited to send a file somewhere else.
    let b = base.join("b2");
    assert!(run(&["backup", b.to_str().unwrap()]).status.success());
    let mpath = b.join("MANIFEST.json");
    let mut m: serde_json::Value = serde_json::from_slice(&std::fs::read(&mpath).unwrap()).unwrap();
    let evil = base.join("etc-cron-d-evil");
    m["files"][0]["restore_to"] = serde_json::json!(evil.display().to_string());
    std::fs::write(&mpath, serde_json::to_vec(&m).unwrap()).unwrap();
    std::fs::remove_file(&cfg).unwrap();
    let o = run(&["restore", b.to_str().unwrap()]);
    assert!(
        !o.status.success()
            && String::from_utf8_lossy(&o.stderr).contains("not a location this backup may write"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!evil.exists() && !cfg.exists(), "nothing was restored");
}
