//! Small shared helpers: time formatting, durable atomic file writes, file locks.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn unix_now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Days since 1970-01-01 -> (year, month, day). Howard Hinnant's civil_from_days.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// (year, month, day) -> days since epoch.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Format unix seconds as RFC 3339 UTC, e.g. `2026-12-28T01:02:03Z`.
pub fn fmt_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Write `data` to `path` durably and atomically: temp file in the same directory,
/// fsync, rename over the target, fsync the directory. Readers see either the old
/// or the new content, never a partial file.
pub fn atomic_write(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::other("path has no file name"))?;
    // Unpredictable name, created exclusively and never through a symlink: a planted
    // `.name.tmp-*` link cannot redirect the write.
    let tmp = dir.join(format!(
        ".{}.tmp-{}-{}",
        file_name.to_string_lossy(),
        std::process::id(),
        random_suffix()
    ));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        f.write_all(data)?;
        give_to_dir_owner(&f, dir);
        f.sync_all()?;
    }
    // rename(2) replaces a symlink at `path` rather than following it.
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn random_suffix() -> String {
    use aws_lc_rs::rand::SecureRandom;
    let mut b = [0u8; 8];
    let _ = aws_lc_rs::rand::SystemRandom::new().fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// When running as root (CLI under sudo), give files we create the owner of the
/// directory they live in, so the unprivileged service user can still update them.
pub fn give_to_dir_owner(f: &File, dir: &Path) {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    // fchown on the open descriptor: never follows a path an unprivileged user could swap.
    if let Ok(m) = fs::metadata(dir) {
        let _ = std::os::unix::fs::fchown(f, Some(m.uid()), Some(m.gid()));
    }
}

/// Append one line (durably) to a file created with `mode` if missing.
pub fn append_line(path: &Path, line: &str, mode: u32) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    // O_NOFOLLOW: a symlink (even a dangling one) at `path` is refused, never followed.
    let mut f = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    give_to_dir_owner(&f, dir);
    f.write_all(format!("{line}\n").as_bytes())?;
    f.sync_data()
}

/// An exclusive advisory lock (flock) held until dropped.
pub struct FileLock {
    _file: File,
}

impl FileLock {
    pub fn acquire(path: &Path) -> io::Result<FileLock> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        if let Some(dir) = path.parent() {
            give_to_dir_owner(&file, dir);
        }
        // SAFETY: flock on a valid, owned fd.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(FileLock { _file: file })
    }
}

pub fn ensure_dir(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if path.is_dir() {
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(path)
}

pub fn path_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_known_values() {
        assert_eq!(fmt_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(fmt_rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(fmt_rfc3339(1_798_416_000), "2026-12-28T00:00:00Z");
    }

    #[test]
    fn civil_roundtrip() {
        for days in [-1000i64, 0, 1, 10_957, 20_000, 60_000] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
    }

    #[test]
    fn atomic_write_replaces() {
        let dir = std::env::temp_dir().join(format!("edge-util-{}", unix_now_millis()));
        let p = dir.join("f.txt");
        atomic_write(&p, b"one", 0o600).unwrap();
        atomic_write(&p, b"two", 0o600).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");
        assert_eq!(
            fs::read_dir(&dir).unwrap().count(),
            1,
            "no temp files left behind"
        );
        fs::remove_dir_all(dir).unwrap();
    }
}

/// Owner (uid, gid) of `dir`, if it exists.
pub fn owner_of(dir: &Path) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(dir).ok().map(|m| (m.uid(), m.gid()))
}

/// Primary group of `uid` from the passwd database.
pub fn primary_gid(uid: u32) -> Option<u32> {
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16384];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: getpwuid_r with valid buffers; result checked.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) };
    (rc == 0 && !out.is_null()).then_some(pw.pw_gid)
}

/// Irreversibly switch this process to `uid`/`gid` (supplementary groups cleared).
pub fn drop_privileges(uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: plain libc identity calls; results checked below.
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0
            || libc::setgid(gid) != 0
            || libc::setuid(uid) != 0
        {
            return Err(io::Error::last_os_error());
        }
        if libc::getuid() != uid || libc::geteuid() != uid || libc::setuid(0) == 0 {
            return Err(io::Error::other("privilege drop did not take effect"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn writes_never_follow_planted_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "edge-nofollow-{}-{}",
            std::process::id(),
            unix_now_millis()
        ));
        fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        fs::write(&victim, "original").unwrap();
        // append_line refuses a symlink at the target (also a dangling one).
        std::os::unix::fs::symlink(&victim, dir.join("audit.jsonl")).unwrap();
        assert!(append_line(&dir.join("audit.jsonl"), "x", 0o600).is_err());
        std::os::unix::fs::symlink(dir.join("nonexistent"), dir.join("dangling")).unwrap();
        assert!(append_line(&dir.join("dangling"), "x", 0o600).is_err());
        assert!(!dir.join("nonexistent").exists());
        // FileLock refuses a symlinked lock file.
        std::os::unix::fs::symlink(&victim, dir.join("cfg.lock")).unwrap();
        assert!(FileLock::acquire(&dir.join("cfg.lock")).is_err());
        // atomic_write replaces a symlink at the destination instead of writing through it.
        std::os::unix::fs::symlink(&victim, dir.join("state.json")).unwrap();
        atomic_write(&dir.join("state.json"), b"new", 0o600).unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "original");
        assert!(
            !fs::symlink_metadata(dir.join("state.json"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
