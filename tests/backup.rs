//! Disaster recovery: back up a real installation, destroy it, restore, verify.
//! Uses Pebble (real ACME certificate) and a real Resolver; both are required in CI.

mod common;
use common::pebble::*;
use common::resolver::*;
use common::tls::*;
use common::*;

use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_destroy_restore_recover() {
    let up = upstream("a").await;
    let mut edge = Edge::configure(temp_dir("dr"), "", "");
    let Some(pebble) = start_pebble("dr", edge.http_port, edge.https_port) else {
        skip_or_fail("backup_destroy_restore_recover");
        return;
    };
    let Some(r) = start_resolver("dr") else {
        skip("backup_destroy_restore_recover");
        return;
    };
    r.admin("resolver.put", json!({"ref":"ref://prod/database/url","kind":"value","binding":{"value":"postgres://prod/app"},"expectedRevision":0}));
    let edge_key = r.key("edge", &[(&["read", "write"], "ref://prod/*")]);
    // The Resolver key lives with the operator's secret manager, outside Edge's backup.
    let secret_manager = temp_dir("dr-secret-manager");
    write_secret_file(&secret_manager.join("edge.key"), &edge_key);
    let kf = edge.dir.join("resolver.key");
    write_secret_file(&kf, &edge_key);

    // ---- 1. Installation with routes, an ACME certificate, history, mappings, UI password ----
    let domain = "dr.example.org";
    let routes = format!(
        "[[route]]\nname = \"app\"\ndomains = [\"{domain}\"]\nupstreams = [\"http://127.0.0.1:{up}\"]\n\n[resolver]\nurl = \"{}\"\napi_key_file = \"{}\"\nenvironments = [\"prod\"]\n",
        r.url,
        kf.display()
    );
    edge.write_config(&pebble.server_config("http-01", ""), &routes);
    edge = edge.spawn();
    wait_for_cert(&edge, &pebble, domain);
    let root = pebble.issuing_root();
    let (_, st, body, cert_before) =
        tls_get(edge.https_port, domain, client_config(&[&root], &[]), "/id")
            .await
            .unwrap();
    assert_eq!((st, body.as_str()), (200, "a"));
    edge.cli_ok(&["route", "update", "app", "--health-path", "/health"]); // creates config history
    edge.cli_ok(&[
        "vars",
        "set",
        "DATABASE_URL",
        "ref://prod/database/url",
        "--app",
        "shop",
        "--env",
        "prod",
    ]);
    let mut c = Command::new(BIN)
        .args(["--config", edge.config.to_str().unwrap(), "ui", "password"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut c.stdin.take().unwrap(), b"disaster recovery pw\n").unwrap();
    assert!(c.wait().unwrap().success());
    let audit_before = std::fs::read_to_string(edge.dir.join("state/audit.jsonl")).unwrap();
    let password_before =
        std::fs::read(edge.dir.join("state/ui-password.json")).expect("UI password set");
    let history_before = edge.cli_ok(&["config", "history"]).lines().count();

    // ---- 2. Backup (while running) ----
    let vault = temp_dir("dr-backups");
    let b = vault.join("edge-backup");
    // An earlier interrupted backup leaves a .partial directory; it must never be used.
    std::fs::create_dir_all(util_partial(&b)).unwrap();
    let out = edge.cli_ok(&["backup", b.to_str().unwrap()]);
    assert!(
        out.contains("not included: Edge's Resolver API key"),
        "{out}"
    );
    assert!(!util_partial(&b).exists(), "stale partial removed");
    assert_eq!(mode(&b), 0o700);
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(b.join("MANIFEST.json")).unwrap()).unwrap();
    let roles: Vec<&str> = manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["role"].as_str().unwrap())
        .collect();
    for role in [
        "config",
        "config-history",
        "certificates",
        "acme-account",
        "audit",
        "ui-password-hash",
    ] {
        assert!(
            roles.contains(&role),
            "{role} missing from backup: {roles:?}"
        );
    }
    for e in std::fs::read_dir(&b).unwrap().flatten() {
        assert_eq!(
            mode(&e.path()),
            0o600,
            "{} must be 0600",
            e.path().display()
        );
        let content = std::fs::read(e.path()).unwrap();
        assert!(
            !String::from_utf8_lossy(&content).contains(&edge_key),
            "Resolver key must not be in the backup"
        );
    }
    assert!(
        edge.cli_ok(&["preflight"]).contains("last backup"),
        "preflight sees the backup"
    );
    edge.cli_ok(&["restore", b.to_str().unwrap(), "--dry-run"]);
    // A damaged copy is detected before anything changes.
    let damaged = vault.join("damaged");
    Command::new("cp")
        .args(["-a", b.to_str().unwrap(), damaged.to_str().unwrap()])
        .status()
        .unwrap();
    let victim = std::fs::read_dir(&damaged)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .contains("edge.toml")
        })
        .unwrap();
    std::fs::write(&victim, "tampered").unwrap();
    let o = edge.cli(&["restore", damaged.to_str().unwrap(), "--dry-run"]);
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("checksum"));
    // Restoring under a running server is refused.
    assert!(
        String::from_utf8_lossy(
            &edge
                .cli(&["restore", b.to_str().unwrap(), "--force"])
                .stderr
        )
        .contains("running")
    );

    // ---- 3. Destroy the installation ----
    edge.stop();
    std::fs::remove_dir_all(edge.dir.join("state")).unwrap();
    std::fs::remove_dir_all(edge.dir.join("history")).unwrap();
    std::fs::remove_file(&edge.config).unwrap();
    std::fs::remove_file(&kf).unwrap();
    drop(pebble); // the CA is gone too: the certificate must come from the backup, not reissuance

    // ---- 4. Restore ----
    // With no installation left, a non-standard state directory must be confirmed explicitly
    // (a modified backup must not choose where root writes).
    let o = edge.cli(&["restore", b.to_str().unwrap()]);
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("--state-dir"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let sd = edge.dir.join("state");
    let out = edge.cli_ok(&[
        "restore",
        b.to_str().unwrap(),
        "--state-dir",
        sd.to_str().unwrap(),
    ]);
    assert!(
        out.contains("restore separately: Edge's Resolver API key"),
        "{out}"
    );
    let o = edge.cli(&["restore", b.to_str().unwrap()]);
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("--force"),
        "no silent overwrite"
    );
    for p in std::fs::read_dir(edge.dir.join("state/certs"))
        .unwrap()
        .flatten()
    {
        assert_eq!(
            mode(&p.path()),
            0o600,
            "{} restored wider than 0600",
            p.path().display()
        );
    }
    // Operator re-provisions the Resolver credential from the secret manager.
    std::fs::copy(secret_manager.join("edge.key"), &kf).unwrap();
    std::fs::set_permissions(&kf, std::fs::Permissions::from_mode(0o600)).unwrap();

    // ---- 5-10. Restart and verify ----
    edge = edge.spawn();
    let (_, st, body, cert_after) =
        tls_get(edge.https_port, domain, client_config(&[&root], &[]), "/id")
            .await
            .unwrap();
    assert_eq!((st, body.as_str()), (200, "a"), "route works after restore");
    assert_eq!(
        cert_after, cert_before,
        "same certificate served (restored, not reissued)"
    );
    assert!(edge.cli_ok(&["route", "list"]).contains("app"));
    let status = edge.cli_ok(&["vars", "status"]);
    assert!(status.contains("authenticated: true"), "{status}");
    assert!(
        edge.cli_ok(&["vars", "inspect", "DATABASE_URL", "--app", "shop"])
            .contains("ref://prod/database/url  value r1")
    );
    let audit_after = std::fs::read_to_string(edge.dir.join("state/audit.jsonl")).unwrap();
    assert!(
        audit_after.starts_with(&audit_before),
        "audit history preserved"
    );
    assert!(
        audit_after.contains("restore from backup"),
        "restore is itself audited"
    );
    assert_eq!(
        std::fs::read(edge.dir.join("state/ui-password.json")).unwrap(),
        password_before,
        "UI password hash restored"
    );
    assert_eq!(
        edge.cli_ok(&["config", "history"]).lines().count(),
        history_before,
        "config history preserved"
    );
    let doc = edge.cli(&["doctor", "--json"]);
    let v: Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(
        v["edge"],
        "PASS",
        "{}",
        String::from_utf8_lossy(&doc.stdout)
    );
    assert_eq!(v["resolver_integration"], "PASS");
}

fn util_partial(p: &Path) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("{}.partial", p.display()))
}
