//! Find the env files of a host, and the command that makes each take effect.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::envagent::{Config, Entry};

/// Searched when env.toml lists no `roots`. Files under /etc are found through the systemd
/// units and compose projects that read them; list other directories as `roots`.
pub const DEFAULT_ROOTS: [&str; 2] = ["/opt", "/srv"];

pub fn is_env_file(name: &str) -> bool {
    (name.ends_with(".env") || name == "env")
        && !name.starts_with("._")
        && ![".bak", ".prev", ".example", ".before", ".failed", ".sample"]
            .iter()
            .any(|s| name.contains(s))
}

fn walk(dir: &Path, depth: u8, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(kind) = e.file_type() else { continue };
        if kind.is_file() && is_env_file(&name) {
            out.push(e.path());
        } else if depth > 0
            // Old releases are history; the `active`/`current` link is what runs.
            && ((kind.is_dir()
                && !["node_modules", "releases", ".git"].contains(&name.as_str())
                && !name.ends_with(".prev"))
                || (kind.is_symlink() && ["active", "current"].contains(&name.as_str())))
        {
            walk(&e.path(), depth - 1, out);
        }
    }
}

/// `env_file:` paths of a compose file, with `${VAR:-default}` replaced by the default.
pub fn compose_env_files(text: &str, dir: &Path) -> Vec<PathBuf> {
    let expand = |s: &str| -> String {
        let mut s = s.trim().trim_matches(['"', '\'']).to_string();
        while let Some(a) = s.find("${") {
            let Some(len) = s[a..].find('}') else { break };
            let inner = &s[a + 2..a + len];
            let value = inner.split_once(":-").map_or("", |(_, d)| d).to_string();
            s.replace_range(a..=a + len, &value);
        }
        s
    };
    let mut refs = Vec::new();
    let mut listing = false;
    for line in text.lines() {
        let t = line.split(" #").next().unwrap_or("").trim();
        if let Some(rest) = t.strip_prefix("env_file:") {
            let rest = rest.trim();
            listing = rest.is_empty();
            if let Some(list) = rest.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
                refs.extend(list.split(',').map(&expand));
            } else if !rest.is_empty() {
                refs.push(expand(rest));
            }
        } else if listing {
            match t.strip_prefix("- ") {
                Some(item) => refs.push(expand(item.trim_start_matches("path:"))),
                None => listing = false,
            }
        }
    }
    refs.into_iter()
        .filter(|r| !r.is_empty())
        .map(|r| {
            let p = Path::new(r.trim_start_matches("./"));
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                dir.join(p)
            }
        })
        .collect()
}

type Apply = (Vec<String>, String);

/// From running containers: which compose project reads which env files.
fn compose_applies() -> BTreeMap<PathBuf, Apply> {
    let mut map = BTreeMap::new();
    let format = "{{.Label \"com.docker.compose.project\"}}|{{.Label \"com.docker.compose.project.working_dir\"}}|{{.Label \"com.docker.compose.project.config_files\"}}";
    let Ok(out) = Command::new("docker")
        .args(["ps", "-a", "--format", format])
        .output()
    else {
        return map;
    };
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let [project, dir, files] = line.split('|').collect::<Vec<_>>()[..] else {
            continue;
        };
        if project.is_empty() || dir.is_empty() {
            continue;
        }
        let mut cmd = vec![
            "docker",
            "compose",
            "-p",
            project,
            "--project-directory",
            dir,
        ];
        for f in files.split(',') {
            cmd.extend(["-f", f]);
        }
        cmd.extend(["up", "-d", "--no-build"]);
        let apply: Apply = (cmd.iter().map(|s| s.to_string()).collect(), dir.into());
        map.insert(Path::new(dir).join(".env"), apply.clone());
        for f in files.split(',') {
            let Ok(text) = std::fs::read_to_string(f) else {
                continue;
            };
            for env in compose_env_files(&text, Path::new(dir)) {
                map.insert(env, apply.clone());
            }
        }
    }
    map
}

/// From systemd units: `EnvironmentFile=` and, for long-running services, a restart.
fn unit_files(dir: &Path) -> BTreeMap<PathBuf, Option<Apply>> {
    let mut map = BTreeMap::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return map;
    };
    for e in rd.flatten() {
        let unit = e.file_name().to_string_lossy().into_owned();
        if !unit.ends_with(".service") || unit.starts_with("edge") {
            continue;
        }
        let text = std::fs::read_to_string(e.path()).unwrap_or_default();
        // Restarting a oneshot (a backup, a restore drill) would run the job.
        let oneshot = text.lines().any(|l| l.trim() == "Type=oneshot");
        for l in text.lines() {
            if let Some(p) = l.trim().strip_prefix("EnvironmentFile=") {
                let apply = (!oneshot).then(|| {
                    let cmd = ["systemctl", "try-restart", unit.as_str()];
                    (cmd.map(String::from).to_vec(), String::new())
                });
                let entry = map
                    .entry(PathBuf::from(p.trim_start_matches('-')))
                    .or_insert(None);
                if apply.is_some() {
                    *entry = apply;
                }
            }
        }
    }
    map
}

fn slug(path: &Path, taken: &[Entry]) -> (String, String) {
    let parts: Vec<String> = path
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .filter(|c| !["/", "etc", "opt", "srv"].contains(c))
        .map(|c| {
            c.to_ascii_lowercase()
                .chars()
                .map(|x| if x.is_ascii_alphanumeric() { x } else { '-' })
                .collect::<String>()
                .trim_matches('-')
                .to_string()
        })
        .collect();
    let stack = parts.first().cloned().unwrap_or_default();
    let mut base: String = parts.join("-");
    base.truncate(58);
    let mut name = base.clone();
    let mut n = 2;
    while taken.iter().any(|e| e.name == name) {
        name = format!("{base}-{n}");
        n += 1;
    }
    (name, stack)
}

/// Add files that are not listed yet. Existing entries are left as the operator has them.
pub fn discover(cfg: &mut Config, roots: &[PathBuf], units: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for r in roots {
        walk(r, 6, &mut found);
    }
    let compose = compose_applies();
    let systemd = unit_files(units);
    found.extend(systemd.keys().filter(|p| p.is_file()).cloned());
    found.extend(compose.keys().filter(|p| p.is_file()).cloned());
    found.sort();
    found.dedup();
    let mut added = Vec::new();
    for p in found {
        let path = p.display().to_string();
        // `active` and `current` often link to the same release: list a file once.
        let real = |x: &Path| std::fs::canonicalize(x).unwrap_or_else(|_| x.to_path_buf());
        if cfg
            .files
            .iter()
            .any(|e| real(Path::new(&e.path)) == real(&p))
        {
            continue;
        }
        let (name, stack) = slug(&p, &cfg.files);
        let (apply, apply_dir) = systemd
            .get(&p)
            .cloned()
            .flatten()
            .or_else(|| compose.get(&p).cloned())
            .unwrap_or_default();
        added.push(path.clone());
        cfg.files.push(Entry {
            name,
            path,
            stack,
            apply,
            apply_dir,
            read_only: false,
        });
    }
    added
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_env_file_forms() {
        let y = "a:\n  env_file: ${ETC:-/etc/x}/secrets/a.env # c\nb:\n  env_file: [secrets/b.env, ./env]\nc:\n  env_file:\n    - .env\n    - path: c.env\n  ports: []\n";
        let got = compose_env_files(y, Path::new("/opt/p"));
        let want = [
            "/etc/x/secrets/a.env",
            "/opt/p/secrets/b.env",
            "/opt/p/env",
            "/opt/p/.env",
            "/opt/p/c.env",
        ];
        assert_eq!(got, want.map(PathBuf::from));
    }

    #[test]
    fn which_files_count() {
        for yes in [".env", "portal.env", "env", "release.env"] {
            assert!(is_env_file(yes), "{yes}");
        }
        for no in [
            ".env.example",
            ".env.prev",
            "._.env",
            "a.env.bak-1",
            ".env.before-x",
            "environment",
        ] {
            assert!(!is_env_file(no), "{no}");
        }
    }
}
