//! Non-secret UI preferences: the host keeps the shared theme in the config directory;
//! each account keeps its search and file-browser preferences beside its own vault.
//! Notification privacy, avatar fetching and cache choices stay encrypted in that vault.
//!
//! The file is a tiny subset of TOML (`key = true|false` lines, `#` comments), written
//! atomically (a temporary file in the same folder, synced, then renamed) with mode 0600. It
//! is read defensively: an unknown key or a bad line is ignored, a missing, unreadable, too
//! large or non-UTF-8 file gives the defaults. Nothing here ever stops the app from starting.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::time::Duration;

/// Files larger than this are not ours: defaults.
const MAX_LEN: u64 = 64 * 1024;
const FILE: &str = "settings.toml";
/// A stalled filesystem must not keep an already closed app alive indefinitely.
const QUIT_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UiSettings {
    /// The dark theme.
    pub dark: bool,
    /// The built-in file browser lists hidden files.
    pub show_hidden_files: bool,
    /// The conversation search uses regular expressions instead of literal text.
    pub search_regex: bool,
    /// The global message search has its own independent regular-expression preference.
    pub all_search_regex: bool,
}

impl UiSettings {
    /// An environment override changes presentation for this run, not the saved choice.
    pub fn dark_for(self, override_theme: Option<&str>) -> bool {
        match override_theme {
            Some("dark") => true,
            Some("light") => false,
            _ => self.dark,
        }
    }

    /// Parse the file's text: known keys with a boolean value are taken, everything else is
    /// ignored.
    pub fn parse(text: &str) -> UiSettings {
        let mut s = UiSettings::default();
        let mut all_search_regex = None;
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or_default().trim();
            let Some((key, value)) = line.split_once('=') else { continue };
            let value = match value.trim() {
                "true" => true,
                "false" => false,
                _ => continue,
            };
            match key.trim() {
                "dark" => s.dark = value,
                "show_hidden_files" => s.show_hidden_files = value,
                "search_regex" => s.search_regex = value,
                "all_search_regex" => all_search_regex = Some(value),
                _ => {}
            }
        }
        // The old single preference initially seeds both scopes. Once this version has
        // saved an explicit global key, the choices stay independent, in either key order.
        s.all_search_regex = all_search_regex.unwrap_or(s.search_regex);
        s
    }

    pub fn render(&self) -> String {
        format!(
            "# rustkeybase UI preferences (not secret; everything else is in the encrypted vault)\n\
             dark = {}\n\
             show_hidden_files = {}\n\
             search_regex = {}\n\
             all_search_regex = {}\n",
            self.dark, self.show_hidden_files, self.search_regex, self.all_search_regex
        )
    }

    /// The settings in `dir`; defaults if there are none or they cannot be read.
    pub fn load_from(dir: &Path) -> UiSettings {
        let path = dir.join(FILE);
        // Opening a FIFO can block before the bounded read even begins.
        if !std::fs::metadata(&path).is_ok_and(|m| m.is_file()) {
            return UiSettings::default();
        }
        let Ok(f) = std::fs::File::open(&path) else {
            return UiSettings::default();
        };
        let mut text = String::new();
        match std::io::Read::read_to_string(&mut std::io::Read::take(f, MAX_LEN + 1), &mut text) {
            Ok(n) if (n as u64) <= MAX_LEN => UiSettings::parse(&text),
            Ok(_) => {
                kbcore::log_warn!("UI settings file too large: using the defaults");
                UiSettings::default()
            }
            Err(e) => {
                kbcore::log_warn!("reading the UI settings failed: io: {:?}", e.kind());
                UiSettings::default()
            }
        }
    }

    /// Write the settings to `dir` atomically, mode 0600 (the folder is made 0700 if new).
    pub fn save_to(&self, dir: &Path) -> std::io::Result<()> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        // A new file under an unpredictable name (never an existing file or a symlink planted
        // in its place), mode 0600 from the start.
        let (tmp, mut f) = {
            let mut tries = 0;
            loop {
                let mut r = [0u8; 12];
                getrandom::fill(&mut r).map_err(|_| std::io::Error::other("no randomness"))?;
                let name = r.iter().map(|b| format!("{b:02x}")).collect::<String>();
                let tmp = dir.join(format!(".{FILE}.{name}.tmp"));
                match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp) {
                    Ok(f) => break (tmp, f),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && tries < 8 => tries += 1,
                    Err(e) => return Err(e),
                }
            }
        };
        let r = (|| {
            f.write_all(self.render().as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, dir.join(FILE))?;
            // The rename itself survives a crash once the folder is synced.
            std::fs::File::open(dir)?.sync_all()
        })();
        if r.is_err() {
            // Ours (made above): never someone else's file.
            let _ = std::fs::remove_file(&tmp);
        }
        r
    }
}

/// `$XDG_CONFIG_HOME/rustkeybase` (or `~/.config/rustkeybase`); none in unit tests, which
/// must not read or write the user's file.
fn dir() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    Some(dirs::config_dir()?.join("rustkeybase"))
}

/// The saved settings (defaults if there are none).
pub fn load() -> UiSettings {
    dir().map_or_else(UiSettings::default, |d| UiSettings::load_from(&d))
}

#[derive(Default)]
struct Pending {
    requested: u64,
    completed: u64,
    latest: Option<(u64, UiSettings)>,
    error: Option<std::io::ErrorKind>,
}

/// One writer and one replaceable pending snapshot: rapid changes cannot create an
/// unbounded number of threads or writes, and an older write never follows a newer one.
struct Writer {
    pending: Arc<(Mutex<Pending>, Condvar)>,
    wake: mpsc::SyncSender<()>,
}

impl Writer {
    fn new(mut write: impl FnMut(UiSettings) -> std::io::Result<()> + Send + 'static) -> std::io::Result<Self> {
        let pending = Arc::new((Mutex::new(Pending::default()), Condvar::new()));
        let state = pending.clone();
        let (wake, receive) = mpsc::sync_channel(1);
        std::thread::Builder::new().name("ui-settings".into()).spawn(move || {
            while receive.recv().is_ok() {
                loop {
                    let next = state.0.lock().unwrap().latest.take();
                    let Some((generation, settings)) = next else { break };
                    let error = write(settings).err().map(|e| e.kind());
                    {
                        let mut p = state.0.lock().unwrap();
                        p.completed = generation;
                        p.error = error;
                        state.1.notify_all();
                    }
                    if let Some(kind) = error {
                        kbcore::log_warn!("saving the UI settings failed: io: {kind:?}");
                    }
                }
            }
        })?;
        Ok(Self { pending, wake })
    }

    fn save(&self, settings: UiSettings) {
        let mut p = self.pending.0.lock().unwrap();
        p.requested += 1;
        p.latest = Some((p.requested, settings));
        if let Err(mpsc::TrySendError::Disconnected(())) = self.wake.try_send(()) {
            p.completed = p.requested;
            p.error = Some(std::io::ErrorKind::BrokenPipe);
            self.pending.1.notify_all();
        }
    }

    fn flush(&self, timeout: Duration) -> std::io::Result<()> {
        let p = self.pending.0.lock().unwrap();
        let target = p.requested;
        let (p, _) = self.pending.1.wait_timeout_while(p, timeout, |p| p.completed < target)
            .unwrap();
        if p.completed < target {
            Err(std::io::ErrorKind::TimedOut.into())
        } else if let Some(kind) = p.error {
            Err(kind.into())
        } else {
            Ok(())
        }
    }
}

static WRITERS: OnceLock<Mutex<std::collections::HashMap<PathBuf, Writer>>> = OnceLock::new();

/// Save the shared appearance preferences off the UI thread.
pub fn save(s: UiSettings) {
    if let Some(dir) = dir() { save_in(s, dir); }
}

/// Each account has its own ordered writer and replaceable pending snapshot.
pub fn save_in(s: UiSettings, dir: PathBuf) {
    let writers = WRITERS.get_or_init(Default::default);
    let mut writers = writers.lock().unwrap();
    if !writers.contains_key(&dir) {
        let target = dir.clone();
        match Writer::new(move |s| s.save_to(&target)) {
            Ok(writer) => { writers.insert(dir.clone(), writer); }
            Err(e) => {
                kbcore::log_warn!("starting the UI settings writer failed: io: {:?}", e.kind());
                return;
            }
        }
    }
    writers[&dir].save(s);
}

/// All account writers share one bounded shutdown deadline.
pub fn flush() {
    let deadline = std::time::Instant::now() + QUIT_FLUSH_TIMEOUT;
    if let Some(writers) = WRITERS.get() {
        for writer in writers.lock().unwrap().values() {
            if let Err(e) = writer.flush(deadline.saturating_duration_since(std::time::Instant::now())) {
                kbcore::log_warn!("finishing the UI settings write failed: io: {:?}", e.kind());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_override_does_not_change_the_saved_theme_with_other_preferences() {
        let mut settings = UiSettings { dark: true, show_hidden_files: false, search_regex: false, all_search_regex: false };
        assert!(settings.dark_for(None));
        assert!(!settings.dark_for(Some("light")));
        settings.show_hidden_files = true;
        let restarted = UiSettings::parse(&settings.render());
        assert!(restarted.dark_for(None));
        assert!(restarted.dark_for(Some("unknown")));
        assert!(UiSettings::default().dark_for(Some("dark")));
    }

    #[test]
    fn account_writers_keep_independent_latest_snapshots_on_shutdown() {
        let root = std::env::temp_dir().join(format!("rkb-settings-accounts-{}", std::process::id()));
        let alice = root.join("alice");
        let bob = root.join("bob");
        let first = UiSettings { search_regex: true, ..Default::default() };
        let last = UiSettings { all_search_regex: true, show_hidden_files: true, ..Default::default() };
        save_in(first, alice.clone());
        save_in(last, bob.clone());
        save_in(last, alice.clone());
        save_in(first, bob.clone());
        flush();
        assert_eq!(UiSettings::load_from(&alice), last);
        assert_eq!(UiSettings::load_from(&bob), first);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn closing_flushes_the_latest_change_before_a_restart() {
        let dir = std::env::temp_dir().join(format!("rkb-settings-close-{}", std::process::id()));
        let first = UiSettings { dark: false, show_hidden_files: true, search_regex: false, all_search_regex: false };
        let superseded = UiSettings::default();
        let last = UiSettings { dark: true, show_hidden_files: true, search_regex: true, all_search_regex: false };
        let (started, writing) = mpsc::channel();
        let (release, blocked) = mpsc::channel();
        let wrote = Arc::new(Mutex::new(Vec::new()));
        let records = wrote.clone();
        let target = dir.clone();
        let writer = Writer::new(move |s| {
            if records.lock().unwrap().is_empty() {
                started.send(()).unwrap();
                blocked.recv().unwrap();
            }
            s.save_to(&target)?;
            records.lock().unwrap().push(s);
            Ok(())
        }).unwrap();
        writer.save(first);
        writing.recv_timeout(Duration::from_secs(2)).unwrap();
        writer.save(superseded);
        writer.save(last);
        // The first write is blocked: flush cannot claim that the latest change is safe.
        assert_eq!(writer.flush(Duration::from_millis(10)).unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        release.send(()).unwrap();
        writer.flush(Duration::from_secs(2)).unwrap();
        assert_eq!(*wrote.lock().unwrap(), [first, last]);
        assert_eq!(UiSettings::load_from(&dir), last, "a restarted app reads the last choice");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_writes_finish_flush_and_a_later_save_can_recover() {
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let failing = fail.clone();
        let writer = Writer::new(move |_| {
            if failing.load(std::sync::atomic::Ordering::SeqCst) {
                Err(std::io::ErrorKind::PermissionDenied.into())
            } else {
                Ok(())
            }
        }).unwrap();
        writer.save(UiSettings::default());
        assert_eq!(writer.flush(Duration::from_secs(2)).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
        fail.store(false, std::sync::atomic::Ordering::SeqCst);
        writer.save(UiSettings { dark: true, show_hidden_files: false, search_regex: false, all_search_regex: false });
        writer.flush(Duration::from_secs(2)).unwrap();
    }

    #[test]
    fn regex_search_is_opt_in_and_round_trips_without_saving_search_content() {
        assert!(!UiSettings::default().search_regex);
        assert!(!UiSettings::default().all_search_regex);
        assert!(!UiSettings::parse("dark = true\nshow_hidden_files = true\n").search_regex);
        assert!(!UiSettings::parse("search_regex = yes\n").search_regex);
        let settings = UiSettings::parse("search_regex = true\n");
        assert!(UiSettings::parse(&settings.render()).search_regex);
        assert!(!settings.render().contains("from:"));
        assert_eq!(settings.render().lines().filter(|line| !line.starts_with('#')).count(), 4);
    }

    #[test]
    fn regex_scopes_migrate_legacy_choice_then_persist_independently() {
        let old = UiSettings::parse("search_regex = true\n");
        assert!(old.search_regex && old.all_search_regex);
        for source in ["search_regex = true\nall_search_regex = false\n",
            "all_search_regex = false\nsearch_regex = true\n"] {
            let settings = UiSettings::parse(source);
            assert!(settings.search_regex && !settings.all_search_regex);
            assert_eq!(UiSettings::parse(&settings.render()), settings);
        }
        let inverse = UiSettings::parse("search_regex = false\nall_search_regex = true\n");
        assert!(!inverse.search_regex && inverse.all_search_regex);
        assert_eq!(UiSettings::parse(&inverse.render()), inverse);
    }

    #[test]
    fn parses_defensively() {
        let on = UiSettings { dark: true, show_hidden_files: true, search_regex: false, all_search_regex: false };
        assert_eq!(UiSettings::parse(&on.render()), on);
        assert_eq!(UiSettings::parse(&UiSettings::default().render()), UiSettings::default());
        assert_eq!(UiSettings::parse(""), UiSettings::default());
        // Unknown keys, bad values, junk and comments are ignored.
        let t = "  dark=true # yes\nfuture_thing = 3\nshow_hidden_files = yes\n[table]\n\u{0}\u{7f}=\n=true\n";
        assert_eq!(UiSettings::parse(t), UiSettings { dark: true, show_hidden_files: false, search_regex: false, all_search_regex: false });
        assert_eq!(UiSettings::parse("# dark = true"), UiSettings::default());
        assert_eq!(UiSettings::parse("dark = \"true\""), UiSettings::default());
    }

    #[test]
    fn saves_atomically_and_privately() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("rkb-settings-{}", std::process::id()));
        let dir = base.join("rustkeybase");
        let _ = std::fs::remove_dir_all(&base);
        // Missing: defaults.
        assert_eq!(UiSettings::load_from(&dir), UiSettings::default());
        let s = UiSettings { dark: true, show_hidden_files: false, search_regex: false, all_search_regex: false };
        s.save_to(&dir).unwrap();
        assert_eq!(UiSettings::load_from(&dir), s);
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.join(FILE)), 0o600);
        assert_eq!(mode(&dir), 0o700);
        // No temporary file is left.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        // A symlink planted under a predictable temporary name is never followed.
        let victim = base.join("victim");
        std::fs::write(&victim, "keep me").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join(format!(".{FILE}.{}.tmp", std::process::id()))).unwrap();
        // A symlink in the settings file's place is replaced, not written through.
        std::fs::remove_file(dir.join(FILE)).unwrap();
        std::os::unix::fs::symlink(&victim, dir.join(FILE)).unwrap();
        UiSettings { dark: false, show_hidden_files: true, search_regex: false, all_search_regex: false }.save_to(&dir).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
        assert!(!std::fs::symlink_metadata(dir.join(FILE)).unwrap().file_type().is_symlink());
        assert_eq!(mode(&dir.join(FILE)), 0o600);
        std::fs::remove_file(dir.join(format!(".{FILE}.{}.tmp", std::process::id()))).unwrap();
        s.save_to(&dir).unwrap();
        // Corrupt (not UTF-8), too large, or a folder in its place: defaults, no panic.
        std::fs::write(dir.join(FILE), [0xff, 0xfe, b'd']).unwrap();
        assert_eq!(UiSettings::load_from(&dir), UiSettings::default());
        std::fs::write(dir.join(FILE), "dark = true\n".repeat(10_000)).unwrap();
        assert_eq!(UiSettings::load_from(&dir), UiSettings::default());
        std::fs::remove_file(dir.join(FILE)).unwrap();
        std::fs::create_dir(dir.join(FILE)).unwrap();
        assert_eq!(UiSettings::load_from(&dir), UiSettings::default());
        std::fs::remove_dir_all(&base).unwrap();
    }
}
