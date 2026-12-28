//! Minimal logger: lines go to stderr (journald captures them under systemd)
//! and into an in-memory ring buffer served by the admin socket (`edge logs`).

use std::collections::VecDeque;
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

const RING_CAPACITY: usize = 2000;

pub struct LogRing {
    lines: Mutex<VecDeque<(u64, String)>>,
    seq: AtomicU64,
}

pub static RING: LogRing = LogRing {
    lines: Mutex::new(VecDeque::new()),
    seq: AtomicU64::new(0),
};

impl LogRing {
    pub fn push(&self, line: String) {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let mut l = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        if l.len() >= RING_CAPACITY {
            l.pop_front();
        }
        l.push_back((seq, line));
    }

    /// Lines with sequence number > `after`, at most `limit` (the newest ones).
    pub fn since(&self, after: u64, limit: usize) -> Vec<(u64, String)> {
        let l = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        let v: Vec<_> = l.iter().filter(|(s, _)| *s > after).cloned().collect();
        let skip = v.len().saturating_sub(limit);
        v.into_iter().skip(skip).collect()
    }
}

pub fn write(level: &str, msg: std::fmt::Arguments<'_>) {
    let line = format!(
        "{} {level} {msg}",
        crate::util::fmt_rfc3339(crate::util::unix_now())
    );
    let _ = writeln!(std::io::stderr().lock(), "{line}");
    RING.push(line);
}

#[macro_export]
macro_rules! info { ($($t:tt)*) => { $crate::log::write("INFO", format_args!($($t)*)) } }
#[macro_export]
macro_rules! warn { ($($t:tt)*) => { $crate::log::write("WARN", format_args!($($t)*)) } }
#[macro_export]
macro_rules! error { ($($t:tt)*) => { $crate::log::write("ERROR", format_args!($($t)*)) } }
