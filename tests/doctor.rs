//! `edge doctor` and `edge preflight`: real installations, real failures.

mod common;
use common::*;

use serde_json::Value;
use std::os::unix::fs::PermissionsExt;

fn run_json(edge: &Edge, args: &[&str]) -> (bool, Value, String) {
    let o = edge.cli(args);
    let out = String::from_utf8_lossy(&o.stdout).to_string();
    (
        o.status.success(),
        serde_json::from_str(&out).unwrap_or(Value::Null),
        out,
    )
}

fn check<'a>(v: &'a Value, section: &str, name: &str) -> &'a Value {
    v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["section"] == section && c["name"] == name)
        .unwrap_or_else(|| panic!("no check {section}/{name} in {v}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doctor_separates_edge_health_from_optional_resolver() {
    // Not running: Edge fails, Resolver is simply not configured.
    let dir = temp_dir("doctor-basic");
    let mut edge = Edge::configure(dir.clone(), "", "");
    let (ok, v, _) = run_json(&edge, &["doctor", "--json"]);
    assert!(!ok);
    assert_eq!(v["edge"], "FAIL");
    assert_eq!(v["resolver_integration"], "NOT CONFIGURED");
    assert_eq!(check(&v, "server", "running")["level"], "FAIL");
    assert!(
        check(&v, "server", "running")["remedy"]
            .as_str()
            .unwrap()
            .contains("systemctl start edge")
    );

    // Running and healthy.
    edge = edge.spawn();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let (ok, v, out) = run_json(&edge, &["doctor", "--json"]);
    assert!(ok, "{out}");
    assert_eq!(v["edge"], "PASS", "{out}");
    assert_eq!(check(&v, "management", "admin socket")["level"], "PASS");
    assert_eq!(check(&v, "resolver", "configured")["level"], "INFO");
    let res = check(&v, "server", "resources")["detail"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        res.contains("MB") && !res.contains("null"),
        "real memory figure, not a placeholder: {res}"
    );

    // World-readable private key material is a failure with a fix.
    let certs = dir.join("state/certs");
    std::fs::create_dir_all(&certs).unwrap();
    std::fs::write(certs.join("x.example.com.pem"), "not really a key").unwrap();
    std::fs::set_permissions(
        certs.join("x.example.com.pem"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    std::fs::set_permissions(&certs, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (ok, v, out) = run_json(&edge, &["doctor", "--json"]);
    assert!(!ok, "{out}");
    let ks = check(&v, "https", "key storage");
    assert_eq!(ks["level"], "FAIL");
    assert!(ks["remedy"].as_str().unwrap().contains("chmod 600"));
    let human = String::from_utf8_lossy(&edge.cli(&["doctor"]).stdout).to_string();
    assert!(
        human.contains("FAIL     key storage") && human.contains("Edge: FAIL"),
        "{human}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolver_failure_is_an_integration_failure_not_an_edge_failure() {
    let dir = temp_dir("doctor-resolver");
    let kf = dir.join("resolver.key");
    std::fs::write(&kf, "app_live_SENTINEL_KEY_MATERIAL").unwrap();
    std::fs::set_permissions(&kf, std::fs::Permissions::from_mode(0o644)).unwrap();
    let section = format!(
        "\n[resolver]\nurl = \"http://127.0.0.1:{}\"\napi_key_file = \"{}\"\ntimeout_secs = 2\n",
        free_port(),
        kf.display()
    );
    let edge = Edge::configure(dir.clone(), "", &section).spawn();
    let (ok, v, out) = run_json(&edge, &["doctor", "--json"]);
    assert!(ok, "Resolver problems alone do not fail Edge: {out}");
    assert_eq!(v["edge"], "PASS");
    assert_eq!(v["resolver_integration"], "FAIL");
    assert_eq!(
        check(&v, "resolver", "credentials")["level"],
        "FAIL",
        "key file readable by others"
    );
    assert_eq!(check(&v, "resolver", "reachable")["level"], "FAIL");
    assert!(
        check(&v, "resolver", "reachable")["remedy"]
            .as_str()
            .unwrap()
            .contains("unaffected")
    );
    assert!(
        !out.contains("SENTINEL_KEY_MATERIAL"),
        "doctor must never print key material"
    );
    assert!(
        !edge.cli(&["doctor", "--strict"]).status.success(),
        "--strict includes the integration"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preflight_checks_ports_and_never_assumes_external_reachability() {
    let dir = temp_dir("preflight");
    let routes = "[[route]]\nname = \"app\"\ndomains = [\"app.example.org\"]\nupstreams = [\"http://127.0.0.1:9\"]\n";
    let mut edge = Edge::configure(dir.clone(), "", routes);
    // Someone else holds the HTTP port (bound first, then given to edge's config: binding a
    // port that was free a moment ago could race with other sockets in the test run).
    let squatter = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    edge.http_port = squatter.local_addr().unwrap().port();
    edge.write_config("", routes);
    let (ok, v, out) = run_json(&edge, &["preflight", "--json"]);
    assert!(!ok, "{out}");
    assert_eq!(check(&v, "local", "HTTP port")["level"], "FAIL");
    assert_eq!(check(&v, "local", "HTTPS port")["level"], "PASS");
    assert_eq!(
        check(&v, "local", "ACME prerequisites")["level"],
        "WARN",
        "non-standard ports flagged"
    );
    assert_eq!(
        check(&v, "external", "DNS app.example.org")["level"],
        "UNTESTED"
    );
    assert_eq!(
        check(&v, "external", "reachability app.example.org")["level"],
        "UNTESTED"
    );
    assert!(
        check(&v, "external", "reachability app.example.org")["remedy"]
            .as_str()
            .unwrap()
            .contains("curl")
    );
    assert_eq!(check(&v, "local", "backup")["level"], "WARN");
    drop(squatter);
    let (_, v, _) = run_json(&edge, &["preflight", "--json"]);
    assert_eq!(check(&v, "local", "HTTP port")["level"], "PASS");
}
