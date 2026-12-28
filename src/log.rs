//! Structured event log: every line goes to stderr (journald under systemd) and
//! into an in-memory ring buffer that the management API serves (CLI `edge logs`,
//! UI logs screen), with filtering by level, category, route and text.

use serde::Serialize;
use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

const RING_CAPACITY: usize = 5000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
}

impl Level {
    pub fn parse(s: &str) -> Option<Level> {
        match s {
            "debug" => Some(Level::Debug),
            "info" => Some(Level::Info),
            "warn" => Some(Level::Warn),
            "error" => Some(Level::Error),
            _ => None,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        }
    }
}

/// Event categories. `access` = one line per request (only when access_log is on).
pub const CATEGORIES: &[&str] = &["system", "access", "config", "cert", "health"];

#[derive(Clone, Debug, Serialize)]
pub struct Entry {
    pub seq: u64,
    pub ts: u64,
    pub level: Level,
    pub category: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    pub msg: String,
}

impl Entry {
    pub fn line(&self) -> String {
        let route = self
            .route
            .as_deref()
            .map(|r| format!(" route={r}"))
            .unwrap_or_default();
        format!(
            "{} {} [{}]{route} {}",
            crate::util::fmt_rfc3339(self.ts),
            self.level.label(),
            self.category,
            self.msg
        )
    }
}

pub struct Ring {
    entries: Mutex<VecDeque<Entry>>,
    seq: AtomicU64,
}

pub static RING: Ring = Ring {
    entries: Mutex::new(VecDeque::new()),
    seq: AtomicU64::new(0),
};
static MIN_LEVEL: AtomicU8 = AtomicU8::new(Level::Info as u8);

fn notify() -> &'static tokio::sync::Notify {
    static N: OnceLock<tokio::sync::Notify> = OnceLock::new();
    N.get_or_init(tokio::sync::Notify::new)
}

pub fn set_level(l: Level) {
    MIN_LEVEL.store(l as u8, Ordering::Relaxed);
}

#[derive(Default, Debug, Clone)]
pub struct Filter {
    pub after: u64,
    pub limit: usize,
    pub min_level: Option<Level>,
    pub category: Option<String>,
    /// Entries for this route: tagged with it, or mentioning one of `route_terms`.
    pub route: Option<String>,
    pub route_terms: Vec<String>,
    pub text: Option<String>,
}

impl Filter {
    fn matches(&self, e: &Entry) -> bool {
        if e.seq <= self.after {
            return false;
        }
        if self.min_level.is_some_and(|l| e.level < l) {
            return false;
        }
        if self.category.as_deref().is_some_and(|c| c != e.category) {
            return false;
        }
        if let Some(r) = &self.route {
            let tagged = e.route.as_deref() == Some(r.as_str());
            if !tagged && !self.route_terms.iter().any(|t| e.msg.contains(t.as_str())) {
                return false;
            }
        }
        if let Some(t) = &self.text {
            if !e.msg.to_ascii_lowercase().contains(&t.to_ascii_lowercase())
                && !e.route.as_deref().is_some_and(|r| r.contains(t.as_str()))
            {
                return false;
            }
        }
        true
    }
}

impl Ring {
    pub fn push(&self, mut e: Entry) {
        let mut l = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        e.seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        if l.len() >= RING_CAPACITY {
            l.pop_front();
        }
        l.push_back(e);
        drop(l);
        notify().notify_waiters();
    }

    pub fn last_seq(&self) -> u64 {
        self.seq.load(Ordering::Relaxed)
    }

    /// Newest `limit` entries matching the filter, oldest first.
    pub fn query(&self, f: &Filter) -> Vec<Entry> {
        let l = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let limit = if f.limit == 0 { 200 } else { f.limit };
        let mut out: Vec<Entry> = l
            .iter()
            .rev()
            .filter(|e| f.matches(e))
            .take(limit)
            .cloned()
            .collect();
        out.reverse();
        out
    }

    /// Like `query`, but if nothing matches yet, wait up to `wait` for new entries.
    pub async fn wait_query(&self, f: &Filter, wait: std::time::Duration) -> Vec<Entry> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let notified = notify().notified();
            let r = self.query(f);
            if !r.is_empty() || tokio::time::Instant::now() >= deadline {
                return r;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.query(f);
            }
        }
    }
}

pub fn event(
    level: Level,
    category: &'static str,
    route: Option<&str>,
    msg: std::fmt::Arguments<'_>,
) {
    if (level as u8) < MIN_LEVEL.load(Ordering::Relaxed) {
        return;
    }
    let e = Entry {
        seq: 0,
        ts: crate::util::unix_now(),
        level,
        category,
        route: route.map(str::to_string),
        msg: msg.to_string(),
    };
    let _ = writeln!(std::io::stderr().lock(), "{}", e.line());
    RING.push(e);
}

#[macro_export]
macro_rules! info { ($($t:tt)*) => { $crate::log::event($crate::log::Level::Info, "system", None, format_args!($($t)*)) } }
#[macro_export]
macro_rules! warn { ($($t:tt)*) => { $crate::log::event($crate::log::Level::Warn, "system", None, format_args!($($t)*)) } }
#[macro_export]
macro_rules! error { ($($t:tt)*) => { $crate::log::event($crate::log::Level::Error, "system", None, format_args!($($t)*)) } }
/// `ev!(Level::Warn, "health", Some(route), "...")`
#[macro_export]
macro_rules! ev { ($lvl:ident, $cat:expr, $route:expr, $($t:tt)*) => { $crate::log::event($crate::log::Level::$lvl, $cat, $route, format_args!($($t)*)) } }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filtering() {
        let r = Ring {
            entries: Mutex::new(VecDeque::new()),
            seq: AtomicU64::new(0),
        };
        let mk = |level, category, route: Option<&str>, msg: &str| Entry {
            seq: 0,
            ts: 0,
            level,
            category,
            route: route.map(str::to_string),
            msg: msg.into(),
        };
        r.push(mk(Level::Info, "access", Some("web"), "GET /"));
        r.push(mk(
            Level::Warn,
            "health",
            None,
            "upstream http://127.0.0.1:3000 marked down",
        ));
        r.push(mk(
            Level::Error,
            "cert",
            None,
            "certificate for example.com failed",
        ));
        r.push(mk(Level::Info, "config", None, "route api created"));
        let q = |f: Filter| r.query(&f).into_iter().map(|e| e.msg).collect::<Vec<_>>();
        assert_eq!(
            q(Filter {
                min_level: Some(Level::Warn),
                ..Default::default()
            })
            .len(),
            2
        );
        assert_eq!(
            q(Filter {
                category: Some("cert".into()),
                ..Default::default()
            })
            .len(),
            1
        );
        let web = q(Filter {
            route: Some("web".into()),
            route_terms: vec!["http://127.0.0.1:3000".into(), "example.com".into()],
            ..Default::default()
        });
        assert_eq!(web.len(), 3, "{web:?}");
        assert_eq!(
            q(Filter {
                text: Some("MARKED".into()),
                ..Default::default()
            })
            .len(),
            1
        );
        assert_eq!(
            q(Filter {
                after: 3,
                ..Default::default()
            }),
            vec!["route api created".to_string()]
        );
        assert_eq!(
            q(Filter {
                limit: 1,
                ..Default::default()
            }),
            vec!["route api created".to_string()]
        );
    }
}
