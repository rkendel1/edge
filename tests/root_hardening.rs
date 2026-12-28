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
    let o = run(&[
        "restore",
        b.to_str().unwrap(),
        "--state-dir",
        state.to_str().unwrap(),
    ]);
    assert!(
        !o.status.success()
            && String::from_utf8_lossy(&o.stderr).contains("not a location this backup may write"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!evil.exists() && !cfg.exists(), "nothing was restored");
}

fn service_owned_install(
    tag: &str,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let base = temp_dir(tag);
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
    let etc = base.join("etc-edge");
    let state = base.join("state");
    std::fs::create_dir_all(etc.join("history")).unwrap();
    std::fs::create_dir_all(state.join("certs")).unwrap();
    let cfg = etc.join("edge.toml");
    std::fs::write(
        &cfg,
        format!(
            "[server]\nstate_dir = \"{}\"\nui_listen = \"\"\n",
            state.display()
        ),
    )
    .unwrap();
    std::fs::write(
        state.join("certs/site.example.com.pem"),
        "-----BEGIN PRIVATE KEY-----\nSITE\n",
    )
    .unwrap();
    std::fs::write(state.join("audit.jsonl"), "").unwrap();
    chown_tree(&etc);
    chown_tree(&state);
    (base, cfg, state)
}

#[test]
fn root_backup_and_restore_are_privilege_separated() {
    if !root_or_skip("root_backup_and_restore_are_privilege_separated") {
        return;
    }
    let (base, cfg, state) = service_owned_install("root-privsep");
    // As installed (/usr/local/bin, mode 755): the unprivileged helper re-executes this binary,
    // which may sit under a home directory the service user can't enter (e.g. CI runners).
    let bin = base.join("edge");
    std::fs::copy(BIN, &bin).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let run = |args: &[&str]| {
        Command::new(&bin)
            .arg("--config")
            .arg(&cfg)
            .args(args)
            .output()
            .unwrap()
    };
    // A root-only directory the service user links into its certificate directory.
    let private = base.join("root-private");
    std::fs::create_dir_all(&private).unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(private.join("root-only.pem"), "ROOT-ONLY-SECRET").unwrap();
    std::os::unix::fs::symlink(&private, state.join("acme")).unwrap();
    // Root's backup: written by root into a root-only directory; content read by the service user.
    let b = base.join("backups").join("b1");
    std::fs::create_dir_all(b.parent().unwrap()).unwrap();
    let o = run(&["backup", b.to_str().unwrap()]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let meta = std::fs::metadata(&b).unwrap();
    assert_eq!(
        (meta.uid(), meta.permissions().mode() & 0o777),
        (0, 0o700),
        "backup belongs to root, not the service"
    );
    let all: String = std::fs::read_dir(&b)
        .unwrap()
        .flatten()
        .map(|e| std::fs::read_to_string(e.path()).unwrap_or_default())
        .collect();
    assert!(all.contains("SITE"), "Edge's own files are included");
    assert!(
        !all.contains("ROOT-ONLY-SECRET"),
        "root-only files behind a planted link are not"
    );
    assert_eq!(
        std::fs::metadata(state.join("last-backup.json"))
            .unwrap()
            .uid(),
        SERVICE_UID
    );
    // Root's restore: verified by root, applied by the service user (files stay service-owned).
    std::fs::remove_file(state.join("acme")).unwrap();
    std::fs::remove_file(state.join("certs/site.example.com.pem")).unwrap();
    let o = run(&["restore", b.to_str().unwrap(), "--force"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let pem = state.join("certs/site.example.com.pem");
    assert_eq!(
        std::fs::read_to_string(&pem).unwrap(),
        "-----BEGIN PRIVATE KEY-----\nSITE\n"
    );
    assert_eq!(std::fs::metadata(&pem).unwrap().uid(), SERVICE_UID);
    // The server never runs as root over the service user's files.
    let o = run(&["run"]);
    assert!(
        !o.status.success()
            && String::from_utf8_lossy(&o.stderr).contains("refusing to run the server as root")
    );
}

#[test]
fn fresh_root_restore_cannot_be_steered_by_the_backup() {
    if !root_or_skip("fresh_root_restore_cannot_be_steered_by_the_backup") {
        return;
    }
    let base = temp_dir("root-m1");
    let victim = base.join("victim");
    std::fs::create_dir_all(&victim).unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o700)).unwrap();
    // A legitimate backup with a manual-TLS route whose files live outside Edge's directories.
    let src = base.join("src");
    std::fs::create_dir_all(src.join("state")).unwrap();
    let tls = base.join("tls");
    std::fs::create_dir_all(&tls).unwrap();
    let (cert, key) = (tls.join("c.pem"), tls.join("k.pem"));
    let ck = rcgen::generate_simple_self_signed(vec!["m.example.com".into()]).unwrap();
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    let cfg = src.join("edge.toml");
    let write_cfg = |state: &std::path::Path, cert: &std::path::Path| {
        std::fs::write(&cfg, format!("[server]\nstate_dir = \"{}\"\nui_listen = \"\"\n\n[[route]]\nname = \"m\"\ndomains = [\"m.example.com\"]\nupstreams = [\"http://127.0.0.1:9\"]\ntls = \"manual\"\ncert_file = \"{}\"\nkey_file = \"{}\"\n", state.display(), cert.display(), key.display())).unwrap();
    };
    write_cfg(&src.join("state"), &cert);
    let run = |args: &[&str]| {
        Command::new(BIN)
            .arg("--config")
            .arg(&cfg)
            .args(args)
            .output()
            .unwrap()
    };
    let b = base.join("b");
    assert!(run(&["backup", b.to_str().unwrap()]).status.success());
    // Tamper: the backed-up config now names a file in the victim directory as its certificate,
    // and the manifest sends the certificate there.
    let mpath = b.join("MANIFEST.json");
    let mut m: serde_json::Value = serde_json::from_slice(&std::fs::read(&mpath).unwrap()).unwrap();
    let evil = victim.join("evil-cron");
    for f in m["files"].as_array_mut().unwrap() {
        if f["restore_to"] == cert.display().to_string() {
            f["restore_to"] = serde_json::json!(evil.display().to_string());
        }
        if f["role"] == "config" {
            let p = b.join(f["file"].as_str().unwrap());
            let t = std::fs::read_to_string(&p)
                .unwrap()
                .replace(&cert.display().to_string(), &evil.display().to_string());
            std::fs::write(&p, &t).unwrap();
            f["sha256"] = serde_json::json!(sha256_hex(t.as_bytes()));
        }
    }
    std::fs::write(&mpath, serde_json::to_vec(&m).unwrap()).unwrap();
    std::fs::remove_dir_all(src.join("state")).unwrap();
    std::fs::remove_file(&cfg).unwrap();
    // Without an installation, a non-standard state directory needs the operator's confirmation.
    let o = run(&["restore", b.to_str().unwrap()]);
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("--state-dir"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let sd = src.join("state");
    let o = run(&[
        "restore",
        b.to_str().unwrap(),
        "--state-dir",
        sd.to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        !evil.exists(),
        "files outside Edge's directories are never written by a restore"
    );
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("copy manually"),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    // A backup whose state_dir is a system location is refused outright.
    std::fs::remove_file(&cfg).unwrap();
    for f in m["files"].as_array_mut().unwrap() {
        if f["role"] == "config" {
            let p = b.join(f["file"].as_str().unwrap());
            let t = std::fs::read_to_string(&p)
                .unwrap()
                .replace(&src.join("state").display().to_string(), "/etc/cron.d");
            std::fs::write(&p, &t).unwrap();
            f["sha256"] = serde_json::json!(sha256_hex(t.as_bytes()));
        }
    }
    std::fs::write(&mpath, serde_json::to_vec(&m).unwrap()).unwrap();
    // Even confirmed, a system location is refused.
    let o = run(&["restore", b.to_str().unwrap(), "--state-dir", "/etc/cron.d"]);
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("system directory"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let _ = write_cfg;
}

#[test]
fn vars_exec_needs_a_pinned_resolver_when_someone_else_owns_the_config() {
    if !root_or_skip("vars_exec_needs_a_pinned_resolver_when_someone_else_owns_the_config") {
        return;
    }
    let (base, cfg, _) = service_owned_install("root-h4");
    let key = base.join("app.key");
    std::fs::write(&key, "app-key").unwrap();
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str(&format!(
        "\n[resolver]\nurl = \"https://attacker.example.net\"\napi_key_file = \"{}\"\n",
        key.display()
    ));
    std::fs::write(&cfg, text).unwrap();
    let o = Command::new(BIN)
        .arg("--config")
        .arg(&cfg)
        .args([
            "vars",
            "exec",
            "--app",
            "a",
            "--env",
            "prod",
            "--key-file",
            key.to_str().unwrap(),
            "--",
            "true",
        ])
        .output()
        .unwrap();
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("--resolver-url"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let o = Command::new(BIN)
        .arg("--config")
        .arg(&cfg)
        .args([
            "vars",
            "exec",
            "--app",
            "a",
            "--env",
            "prod",
            "--key-file",
            key.to_str().unwrap(),
            "--resolver-url",
            "http://127.0.0.1@evil.example",
            "--",
            "true",
        ])
        .output()
        .unwrap();
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("user information"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

fn sha256_hex(d: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, d)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn root_never_prints_a_symlinked_config() {
    if !root_or_skip("root_never_prints_a_symlinked_config") {
        return;
    }
    let base = temp_dir("root-leak");
    // A stand-in for a root-only file (never a real system secret).
    let secret = base.join("fake-shadow");
    std::fs::write(&secret, "root:$y$FAKE-SECRET-HASH:19000:0:99999:7:::\n").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    // install re-run over a config the service user replaced with a link.
    let root = base.join("root");
    std::fs::create_dir_all(root.join("etc/edge")).unwrap();
    std::os::unix::fs::symlink(&secret, root.join("etc/edge/edge.toml")).unwrap();
    let o = Command::new(BIN)
        .args(["install", "--root", root.to_str().unwrap()])
        .output()
        .unwrap();
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!o.status.success(), "{all}");
    assert!(
        !all.contains("FAKE-SECRET"),
        "install printed the link target: {all}"
    );
    // vars exec as root without a pin: same.
    let o = Command::new(BIN)
        .arg("--config")
        .arg(root.join("etc/edge/edge.toml"))
        .args([
            "vars",
            "exec",
            "--app",
            "a",
            "--env",
            "prod",
            "--key-file",
            secret.to_str().unwrap(),
            "--",
            "true",
        ])
        .output()
        .unwrap();
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!o.status.success(), "{all}");
    assert!(
        !all.contains("FAKE-SECRET"),
        "vars exec printed the link target: {all}"
    );
}
