//! Environment files end to end: the helper process, the CLI and the management API.

mod common;
use common::*;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Helper(Child);
impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn reads_writes_and_refuses_stale_changes() {
    // Short, because Unix socket paths are limited to about 100 bytes.
    let dir = std::path::PathBuf::from(format!("/tmp/edge-env-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = dir.join("app.env");
    write_file(&file, b"# keep me\nTOKEN=old-secret\nOTHER='x y'\n");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
    let link = dir.join("linked.env");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    let config = dir.join("env.toml");
    write_file(
        &config,
        format!(
            "[[file]]\nname = \"app\"\npath = \"{}\"\napply = [\"echo\", \"restarted\"]\n[[file]]\nname = \"linked\"\npath = \"{}\"\n",
            file.display(),
            link.display()
        )
        .as_bytes(),
    );
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();

    let socket = dir.join("s");
    let flags = [
        "--env-config".to_string(),
        config.display().to_string(),
        "--env-state".to_string(),
        dir.join("state").display().to_string(),
    ];
    let _helper = Helper(
        Command::new(BIN)
            .args(["env", "agent"])
            .args(&flags)
            .env("EDGE_ENV_SOCKET", &socket)
            .spawn()
            .unwrap(),
    );
    assert!(wait_until(Duration::from_secs(10), || socket.exists()));

    let env = |args: &[&str], stdin: &str| -> (bool, String) {
        let mut c = Command::new(BIN)
            .arg("env")
            .args(args)
            .env("EDGE_ENV_SOCKET", &socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
        let o = c.wait_with_output().unwrap();
        let text = [o.stdout, o.stderr].concat();
        (o.status.success(), String::from_utf8_lossy(&text).into())
    };

    // Listing and showing never print values.
    let (ok, shown) = env(&["show", "app"], "");
    assert!(
        ok && shown.contains("TOKEN") && !shown.contains("old-secret"),
        "{shown}"
    );
    assert_eq!(env(&["get", "app", "TOKEN"], "").1, "old-secret\n");

    // A change made outside edge is what edge reads next.
    write_file(&file, b"# keep me\nTOKEN=edited-by-hand\nOTHER='x y'\n");
    assert_eq!(env(&["get", "app", "TOKEN"], "").1, "edited-by-hand\n");

    let (ok, out) = env(&["set", "app", "TOKEN"], "new-secret\n");
    assert!(ok, "{out}");
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "# keep me\nTOKEN=new-secret\nOTHER='x y'\n"
    );
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o640
    );
    let audit = std::fs::read_to_string(dir.join("state/audit.jsonl")).unwrap();
    assert!(
        audit.contains("TOKEN") && !audit.contains("secret"),
        "{audit}"
    );

    let (_, history) = env(&["history", "app"], "");
    let (ok, out) = env(&["restore", "app", history.lines().next().unwrap()], "");
    assert!(ok, "{out}");
    assert_eq!(env(&["get", "app", "TOKEN"], "").1, "edited-by-hand\n");

    assert!(env(&["apply", "app"], "").1.contains("restarted"));
    assert!(!env(&["set", "app", "LD_PRELOAD"], "x").0);
    assert!(
        !env(&["set", "linked", "TOKEN"], "x").0,
        "links are not followed"
    );

    // Through the management API, a write based on an old read is refused.
    let mut edge = Edge::configure(temp_dir("env-ui"), "", "");
    edge.env
        .push(("EDGE_ENV_SOCKET".into(), socket.display().to_string()));
    let edge = edge.spawn();
    let api = |method: &str, path: &str, body: serde_json::Value| {
        let admin = edge.dir.join("state/admin.sock");
        let out = Command::new("curl")
            .args(["-s", "--unix-socket", admin.to_str().unwrap(), "-X", method])
            .args([
                "-H",
                "content-type: application/json",
                "-d",
                &body.to_string(),
            ])
            .arg(format!("http://edge{path}"))
            .output()
            .unwrap();
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let seen = api("GET", "/api/env/app", serde_json::json!({}));
    write_file(&file, b"TOKEN=changed-meanwhile\n");
    let stale = api(
        "PUT",
        "/api/env/app/keys/TOKEN",
        serde_json::json!({"value": "mine", "revision": seen["revision"]}),
    );
    assert!(
        stale["error"].as_str().unwrap().contains("changed since"),
        "{stale}"
    );
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "TOKEN=changed-meanwhile\n"
    );

    let (ok, out) = env(&["check", "--env-config", config.to_str().unwrap()], "");
    assert!(!ok && out.contains("FAIL"), "the link is reported: {out}");
    drop(edge);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Directories given with `--root` are recorded in env.toml and searched again by later runs;
/// nothing outside them (and systemd/compose) is assumed about the host's layout.
#[test]
fn discover_remembers_roots() {
    let dir = std::path::PathBuf::from(format!("/tmp/edge-envroots-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let stack = dir.join("apps/shop");
    std::fs::create_dir_all(&stack).unwrap();
    write_file(&stack.join("app.env"), b"A=1\n");
    let config = dir.join("env.toml");
    let discover = |extra: &[&str]| -> String {
        let o = Command::new(BIN)
            .args(["env", "discover", "--env-config"])
            .arg(&config)
            .args(extra)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).to_string();
        assert!(o.status.success(), "{text}");
        text
    };
    let root = dir.join("apps").display().to_string();
    // Only this test's files are asserted on: the host's own systemd units and compose
    // projects are discovered too (a CI runner lists /etc/default/chrony, for example).
    let app = format!("+ {}", stack.join("app.env").display());
    let worker = format!("+ {}", stack.join("worker.env").display());
    let out = discover(&["--root", &root]);
    assert!(out.contains(&app), "{out}");
    let saved = std::fs::read_to_string(&config).unwrap();
    assert!(saved.contains(&format!("roots = [\"{root}\"]")), "{saved}");
    assert!(saved.contains("name = \"tmp-edge-envroots"), "{saved}");

    // A file that appears later is found without repeating --root.
    write_file(&stack.join("worker.env"), b"B=2\n");
    let out = discover(&[]);
    assert!(out.contains(&worker) && !out.contains(&app), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}
