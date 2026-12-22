//! In-memory event log with an optional file sink.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Event {
    pub seconds: u64,
    pub level: Level,
    pub message: String,
}

impl Event {
    pub fn timestamp(&self) -> String {
        format_utc(self.seconds)
    }
}

#[derive(Default)]
struct Inner {
    events: Vec<Event>,
    capacity: usize,
    file: Option<PathBuf>,
}

/// Thread-safe ring buffer of recent events.
#[derive(Clone)]
pub struct Logger {
    inner: Arc<Mutex<Inner>>,
}

impl Logger {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                events: Vec::new(),
                capacity: capacity.max(1),
                file: None,
            })),
        }
    }

    /// Append events to a file as they are recorded.
    pub fn attach_file(&self, path: PathBuf) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.file = Some(path);
        }
    }

    pub fn info(&self, message: impl Into<String>) {
        self.record(Level::Info, message);
    }

    pub fn warn(&self, message: impl Into<String>) {
        self.record(Level::Warn, message);
    }

    pub fn error(&self, message: impl Into<String>) {
        self.record(Level::Error, message);
    }

    pub fn record(&self, level: Level, message: impl Into<String>) {
        let message = message.into();
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let event = Event {
            seconds,
            level,
            message: message.clone(),
        };
        let mut guard = match self.inner.lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        if guard.events.len() >= guard.capacity {
            guard.events.remove(0);
        }
        guard.events.push(event);
        if let Some(path) = guard.file.clone() {
            drop(guard);
            append_line(&path, &format_utc(seconds), level.label(), &message);
        }
    }

    /// Most recent events, oldest first.
    pub fn events(&self) -> Vec<Event> {
        self.inner
            .lock()
            .map(|guard| guard.events.clone())
            .unwrap_or_default()
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.events.clear();
        }
    }
}

fn append_line(path: &Path, stamp: &str, level: &str, message: &str) {
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(file, "{stamp} {level} {message}");
    }
}

/// Format a UNIX timestamp as `YYYY-MM-DD HH:MM:SS` in UTC.
pub fn format_utc(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let secs = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Howard Hinnant's `civil_from_days` algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_timestamps() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00");
        assert_eq!(format_utc(1_700_000_000), "2023-11-14 22:13:20");
        assert_eq!(format_utc(86_399), "1970-01-01 23:59:59");
    }

    #[test]
    fn keeps_the_most_recent_events() {
        let logger = Logger::new(3);
        for i in 0..5 {
            logger.info(format!("event {i}"));
        }
        let events = logger.events();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].message, "event 2");
        assert_eq!(events[2].message, "event 4");
        assert_eq!(events[2].level, Level::Info);
    }

    #[test]
    fn records_levels() {
        let logger = Logger::new(8);
        logger.warn("careful");
        logger.error("broken");
        let events = logger.events();
        assert_eq!(events[0].level, Level::Warn);
        assert_eq!(events[1].level, Level::Error);
        assert_eq!(events[0].timestamp().len(), 19);
    }

    #[test]
    fn clear_empties_the_log() {
        let logger = Logger::new(8);
        logger.info("x");
        logger.clear();
        assert!(logger.events().is_empty());
    }
}