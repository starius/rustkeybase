//! A tiny stderr logger: `2026-12-15T10:11:12.345Z WARN kbcore::conn: message`.
//!
//! The level comes from `RUSTKEYBASE_LOG` (`off`, `error`, `warn`, `info`, `debug`; default
//! `warn`). Privacy rule for every call site: never log message text, attachment names or
//! contents, file paths, passwords, paper keys, secrets or tokens. Usernames and conversation
//! IDs only at debug level. Log errors with [`Error::kind`](crate::Error::kind), at every level:
//! never the text of an error from a server, the OS or D-Bus.

use std::fmt;
use std::io::Write;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Off,
    Error,
    Warn,
    Info,
    Debug,
}

impl Level {
    fn parse(s: &str) -> Option<Level> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "0" => Level::Off,
            "error" => Level::Error,
            "warn" | "warning" => Level::Warn,
            "info" => Level::Info,
            "debug" | "trace" => Level::Debug,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Level::Off => "OFF",
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
        }
    }
}

/// The configured level (read from the environment once).
pub fn max_level() -> Level {
    static MAX: OnceLock<Level> = OnceLock::new();
    *MAX.get_or_init(|| {
        std::env::var("RUSTKEYBASE_LOG")
            .ok()
            .and_then(|s| Level::parse(&s))
            .unwrap_or(Level::Warn)
    })
}

pub fn enabled(l: Level) -> bool {
    l != Level::Off && l <= max_level()
}

/// Write one line (use the `log_*!` macros instead). Write errors are ignored.
pub fn write(l: Level, module: &str, args: fmt::Arguments) {
    let line = format!("{} {:5} {module}: {args}\n", timestamp(SystemTime::now()), l.name());
    let _ = std::io::stderr().lock().write_all(line.as_bytes());
}

/// RFC 3339 UTC with milliseconds.
fn timestamp(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60,
        d.subsec_millis()
    )
}

#[macro_export]
macro_rules! log_at {
    ($l:expr, $($a:tt)*) => {
        if $crate::log::enabled($l) {
            $crate::log::write($l, module_path!(), format_args!($($a)*));
        }
    };
}

#[macro_export]
macro_rules! log_error { ($($a:tt)*) => { $crate::log_at!($crate::log::Level::Error, $($a)*) }; }
#[macro_export]
macro_rules! log_warn { ($($a:tt)*) => { $crate::log_at!($crate::log::Level::Warn, $($a)*) }; }
#[macro_export]
macro_rules! log_info { ($($a:tt)*) => { $crate::log_at!($crate::log::Level::Info, $($a)*) }; }
#[macro_export]
macro_rules! log_debug { ($($a:tt)*) => { $crate::log_at!($crate::log::Level::Debug, $($a)*) }; }

/// Log a failed operation (at warn level) by its kind.
pub fn failed(module: &str, what: &str, e: &crate::Error) {
    if enabled(Level::Warn) {
        write(Level::Warn, module, format_args!("{what} failed: {}", e.kind()));
    }
}

/// Log the outcome of a background operation run under a timeout (nothing on success).
pub fn outcome<T>(
    module: &str,
    what: &str,
    r: &Result<crate::Result<T>, tokio::time::error::Elapsed>,
) {
    if enabled(Level::Warn)
        && let Some(m) = outcome_message(what, r)
    {
        write(Level::Warn, module, format_args!("{m}"));
    }
}

/// The warning for a background operation's outcome, if it did not succeed.
pub fn outcome_message<T>(
    what: &str,
    r: &Result<crate::Result<T>, tokio::time::error::Elapsed>,
) -> Option<String> {
    match r {
        Ok(Ok(_)) => None,
        Ok(Err(e)) => Some(format!("{what} failed: {}", e.kind())),
        Err(_) => Some(format!("{what} timed out")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn timestamps_and_levels() {
        assert_eq!(timestamp(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let t = UNIX_EPOCH + Duration::from_millis(1_797_336_672_345);
        assert_eq!(timestamp(t), "2026-12-15T12:11:12.345Z");
        let t = UNIX_EPOCH + Duration::from_secs(951_782_400); // leap day
        assert_eq!(timestamp(t), "2000-02-29T00:00:00.000Z");
        assert_eq!(Level::parse("DEBUG"), Some(Level::Debug));
        assert_eq!(Level::parse(" warn "), Some(Level::Warn));
        assert_eq!(Level::parse("loud"), None);
        assert!(Level::Error < Level::Warn && Level::Warn < Level::Debug);
    }
}
