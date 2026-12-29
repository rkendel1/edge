//! `edge env …`: the command line for the environment-file helper.

use http::Method;
use serde_json::{Value, json};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::cli::{Args, printable};
use crate::envagent::{self, Config};
use crate::envdiscover;
use crate::envfile::EnvFile;

const UNIT: &str = "\
[Unit]
Description=edge environment-file helper (root; serves only the files in /etc/edge-env/env.toml)
After=local-fs.target

[Service]
ExecStart=/usr/local/bin/edge env agent
RuntimeDirectory=edge-env
RuntimeDirectoryMode=0750
StateDirectory=edge-env
StateDirectoryMode=0700
NoNewPrivileges=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
";

fn call(method: Method, path: &str, mut body: Value) -> Result<Value, String> {
    body["actor"] = json!("cli");
    let socket = envagent::socket_path();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    match rt.block_on(crate::admin::call(&socket, method, path, Some(&body))) {
        Ok((status, v)) if status.is_success() => Ok(v),
        Ok((_, v)) => Err(v["error"].as_str().unwrap_or("request failed").to_string()),
        Err(crate::admin::AdminError::NotRunning) => {
            Err("the env helper is not running (sudo edge env install)".into())
        }
        Err(crate::admin::AdminError::Other(e)) => Err(e),
    }
}

fn config_path(args: &Args) -> PathBuf {
    args.get("env-config")
        .unwrap_or(envagent::DEFAULT_CONFIG)
        .into()
}

fn discover(args: &Args) -> Result<(), String> {
    let path = config_path(args);
    let mut cfg = if path.exists() {
        envagent::load_config(&path)?
    } else {
        Config::default()
    };
    // `--root` is remembered in env.toml, so a later discover (or install) searches it too.
    for r in args.all("root") {
        if !cfg.roots.contains(&r) {
            cfg.roots.push(r);
        }
    }
    let roots: Vec<PathBuf> = if cfg.roots.is_empty() {
        envdiscover::DEFAULT_ROOTS.map(PathBuf::from).to_vec()
    } else {
        cfg.roots.iter().map(PathBuf::from).collect()
    };
    let added = envdiscover::discover(&mut cfg, &roots, Path::new("/etc/systemd/system"));
    for p in &added {
        println!("+ {}", printable(p));
    }
    println!("{} new, {} listed", added.len(), cfg.files.len());
    if args.has("dry-run") {
        return Ok(());
    }
    let text = format!(
        "# Files edge may read and write, and the commands it may run. Root only.\n\n{}",
        toml::to_string_pretty(&cfg).map_err(|e| e.to_string())?
    );
    crate::util::atomic_write(&path, text.as_bytes(), 0o600).map_err(|e| e.to_string())
}

/// Read every listed file and prove edge would preserve it: the parse gives the original
/// bytes back, and writing each current value again changes nothing. Prints no values.
fn check(args: &Args) -> Result<(), String> {
    let cfg = envagent::load_config(&config_path(args))?;
    let (mut keys, mut failed) = (0, 0);
    for e in &cfg.files {
        let outcome = envagent::read(Path::new(&e.path)).and_then(|(text, _)| {
            let mut f = EnvFile::parse(&text);
            if !f.editable() {
                return Ok((f.keys().len(), "read-only (multi-line value)"));
            }
            for k in f.keys() {
                let v = f.get(&k).ok_or("unreadable value")?;
                f.set(&k, &v)?;
            }
            if f.render() != text {
                return Err("rewriting it would change its bytes".into());
            }
            Ok((f.keys().len(), "ok"))
        });
        match outcome {
            Ok((n, state)) => {
                keys += n;
                println!("{state:<4} {n:>3} keys  {}", printable(&e.path));
            }
            Err(x) => {
                failed += 1;
                println!("FAIL          {}: {}", printable(&e.path), printable(&x));
            }
        }
    }
    println!(
        "{} files, {keys} variables, {failed} failed",
        cfg.files.len()
    );
    if failed > 0 {
        return Err("some files cannot be managed".into());
    }
    Ok(())
}

fn install(args: &Args) -> Result<(), String> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Err("run as root: sudo edge env install".into());
    }
    let path = config_path(args);
    crate::util::ensure_dir(path.parent().ok_or("bad config path")?, 0o700)
        .map_err(|e| e.to_string())?;
    discover(args)?;
    crate::util::atomic_write(
        Path::new("/etc/systemd/system/edge-env.service"),
        UNIT.as_bytes(),
        0o644,
    )
    .map_err(|e| e.to_string())?;
    for cmd in [
        &["daemon-reload"][..],
        &["enable", "edge-env.service"],
        &["restart", "edge-env.service"],
    ] {
        let ok = std::process::Command::new("systemctl")
            .args(cmd)
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            return Err(format!("systemctl {} failed", cmd.join(" ")));
        }
    }
    println!("edge-env.service is running. Review {}.", path.display());
    Ok(())
}

pub fn run(args: &Args) -> Result<(), String> {
    args.only(&["env-config", "env-state", "root", "dry-run"])?;
    let arg = |i: usize, what: &str| {
        args.pos
            .get(i)
            .map(String::as_str)
            .filter(|s| !s.contains(['/', '?', '#', ' ']))
            .ok_or_else(|| format!("missing {what} (edge env --help)"))
    };
    let show = |v: &Value| println!("{}", printable(v.as_str().unwrap_or("")));
    match args.pos.get(1).map(String::as_str) {
        Some("agent") => envagent::run(
            config_path(args),
            envagent::socket_path(),
            args.get("env-state")
                .unwrap_or(envagent::DEFAULT_STATE)
                .into(),
        ),
        Some("install") => install(args),
        Some("discover") => discover(args),
        Some("check") => check(args),
        Some("list") => {
            for f in call(Method::GET, "/env", json!({}))?
                .as_array()
                .into_iter()
                .flatten()
            {
                println!(
                    "{:<40} {:>3}  {}",
                    printable(f["name"].as_str().unwrap_or("")),
                    f["keys"].as_array().map_or(0, Vec::len),
                    printable(f["error"].as_str().or(f["path"].as_str()).unwrap_or("")),
                );
            }
            Ok(())
        }
        Some("show") => {
            let f = call(
                Method::GET,
                &format!("/env/{}", arg(2, "file name")?),
                json!({}),
            )?;
            show(&f["path"]);
            for k in f["keys"].as_array().into_iter().flatten() {
                show(k);
            }
            Ok(())
        }
        Some("get") => {
            let path = format!("/env/{}/reveal", arg(2, "file name")?);
            let v = call(Method::POST, &path, json!({"key": arg(3, "variable")?}))?;
            println!("{}", v["value"].as_str().unwrap_or(""));
            Ok(())
        }
        Some(action @ ("set" | "unset")) => {
            let (file, key) = (arg(2, "file name")?, arg(3, "variable")?);
            let revision =
                call(Method::GET, &format!("/env/{file}"), json!({}))?["revision"].clone();
            let mut body = json!({"revision": revision});
            let method = if action == "set" {
                // From stdin, so that secrets stay out of shell history and `ps`.
                let mut value = String::new();
                std::io::stdin()
                    .read_to_string(&mut value)
                    .map_err(|e| e.to_string())?;
                body["value"] = json!(value.strip_suffix('\n').unwrap_or(&value));
                Method::PUT
            } else {
                Method::DELETE
            };
            let v = call(method, &format!("/env/{file}/keys/{key}"), body)?;
            println!(
                "{}",
                if v["changed"] == true {
                    "written (run `edge env apply` for running services to see it)"
                } else {
                    "unchanged"
                }
            );
            Ok(())
        }
        Some("history") => {
            let f = call(
                Method::GET,
                &format!("/env/{}", arg(2, "file name")?),
                json!({}),
            )?;
            for id in f["history"].as_array().into_iter().flatten() {
                show(id);
            }
            Ok(())
        }
        Some("restore") => {
            let file = arg(2, "file name")?;
            let revision =
                call(Method::GET, &format!("/env/{file}"), json!({}))?["revision"].clone();
            let body = json!({"revision": revision, "id": arg(3, "backup id")?});
            call(Method::POST, &format!("/env/{file}/restore"), body)?;
            println!("restored");
            Ok(())
        }
        Some("apply") => {
            let path = format!("/env/{}/apply", arg(2, "file name")?);
            let v = call(Method::POST, &path, json!({"dry_run": args.has("dry-run")}))?;
            show(&v["command"]);
            show(&v["output"]);
            if v["ok"] != true {
                return Err("the apply command failed".into());
            }
            Ok(())
        }
        _ => Err(
            "usage: edge env install|discover|check|list|show|get|set|unset|history|restore|apply"
                .into(),
        ),
    }
}
