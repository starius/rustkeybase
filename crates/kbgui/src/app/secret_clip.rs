//! Copying a secret phrase shown on screen: a paper key (the sign-up paper key page, Devices →
//! Add a device → Create a paper key) or a device-linking (kex2) phrase (logging in with another
//! device, Devices → Add a device). Only on an explicit "Copy" click, or a copy of a selection in
//! the phrase. The clipboard is then cleared after [`CLEAR_AFTER`], and earlier when the phrase
//! leaves the screen (its page closes, the exchange ends however it ends, the app locks) or the
//! app quits; each time only if the clipboard still holds what was copied.
//!
//! For that check the app keeps no copy of the phrase: only a salted SHA-256 of what was copied
//! (for a selection, of the very text the widget put on the clipboard). One task reads the
//! clipboard back, compares it in constant time (the text read is wiped after) and, only if it
//! still holds the copy and no clipboard write of this app came since the check started (a
//! global count, [`note_clipboard_write`]), clears it. Nothing of the phrase is logged
//! (fingerprints print as `Fingerprint(..)`).
//!
//! Counted writes: the app's own copies (secret copies, "Copy text", "Copy link", copying a
//! path) and copies of `selectable` text (Ctrl+C or its menu). Not counted: copy and cut in
//! iced's own text fields (`text_input`, `text_editor`), which the app cannot intercept: such a
//! copy made in the instant between a check's read and its clearing write would be cleared.
//!
//! Limits: iced cannot tell whether the app still owns the clipboard. So a clipboard that cannot
//! be read back as text (another app copied an image, or no access) is left alone, though it may
//! still hold the phrase in a form iced could not read; and text another app copies in the
//! instant between the read and the clearing write would be cleared. Likewise, the write count
//! is checked when the clearing write is queued, not when iced performs it (iced offers no way
//! to make the two one operation): a copy of this app landing in that instant would be erased.
//! Either way only content copied in that instant is lost, never the phrase exposed. The copy handed to the
//! clipboard is a plain `String` owned by iced and the system clipboard from then on (it cannot
//! be wiped here), and a clipboard manager may keep its own history. Clearing on quit needs an
//! orderly close (the window's close button), not a kill; once closing starts, the phrase can
//! no longer be copied.

use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;

use super::*;

/// How long a copied phrase stays on the clipboard.
pub const CLEAR_AFTER: Duration = Duration::from_secs(60);
/// On quit, give the clipboard this long to be checked and cleared before exiting anyway.
const QUIT_GRACE: Duration = Duration::from_secs(2);

/// Clipboard writes of this app, counted: a check from before one clears nothing.
static WRITES: AtomicU64 = AtomicU64::new(0);

/// This app is writing to the clipboard (any copy): checks under way must not clear that.
pub fn note_clipboard_write() {
    WRITES.fetch_add(1, Ordering::SeqCst);
}

/// Shared across account instances and checked again by the host at effect dispatch.
pub fn clipboard_generation() -> u64 { WRITES.load(Ordering::SeqCst) }

/// The clearing step of a check that started when `writes` had counted `start`: clear only if
/// the clipboard (read back as `current`) still holds `fp`'s text and nothing was written
/// since. Counts the clearing write itself.
pub fn clear_now(writes: &AtomicU64, start: u64, fp: &Fingerprint, current: Option<&str>) -> bool {
    fp.still_there(current) && writes.compare_exchange(start, start + 1, Ordering::SeqCst, Ordering::SeqCst).is_ok()
}

/// Copies, numbered: the timer of an older one does nothing.
static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A salted hash of a text: enough to recognize it, not to recover it.
#[derive(Clone)]
pub struct Fingerprint {
    salt: [u8; 32],
    hash: [u8; 32],
}

impl std::fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Fingerprint(..)")
    }
}

impl Fingerprint {
    pub fn of(text: &str) -> Self {
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).expect("OS random number generator failed");
        Fingerprint { salt, hash: hash(&salt, text) }
    }

    /// Whether `text` is what was fingerprinted (constant time).
    pub fn matches(&self, text: &str) -> bool {
        hash(&self.salt, text).ct_eq(&self.hash).into()
    }

    /// Whether the clipboard, read back as `current` (`None`: unreadable, or no text), still
    /// holds what was copied. Unreadable is not a match: it may be someone else's image.
    pub fn still_there(&self, current: Option<&str>) -> bool {
        current.is_some_and(|c| self.matches(c))
    }
}

fn hash(salt: &[u8; 32], text: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(text.as_bytes());
    h.finalize().into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipState {
    /// On the clipboard, to be cleared.
    Copied,
    /// The time ran out: cleared (unless something else had been copied since).
    Expired,
}

/// The phrase (or part of it) copied from the secret now shown.
#[derive(Debug)]
pub struct SecretClip {
    seq: u64,
    /// The phrase on screen it was copied from: once that is gone, so is the copy.
    source: Fingerprint,
    /// What was copied; `None` once there is nothing left to clear.
    fp: Option<Fingerprint>,
    pub state: ClipState,
}

/// The app's side of the clipboard, for clearing copied secrets.
#[derive(Debug, Default)]
pub struct SecretClips {
    /// The copy from the phrase on screen.
    pub shown: Option<SecretClip>,
    /// Checks under way (read back, compare, maybe clear).
    checking: usize,
    /// The window is closing: secret copying is off; exit once no check is under way (or the
    /// grace runs out).
    pub closing: bool,
}

impl SecretClips {
    pub fn state(&self) -> Option<ClipState> {
        self.shown.as_ref().map(|c| c.state)
    }

    /// Once the host admits a full-phrase write, cleanup must follow that write
    /// instead of any earlier selection. The host drains admitted writes before reads.
    pub(crate) fn admitted_write(&mut self, text: &str) {
        if let Some(copy) = &mut self.shown
            && copy.fp.is_some() && copy.source.matches(text) {
            copy.fp = Some(copy.source.clone());
        }
    }
}

#[derive(Debug, Clone)]
pub enum SecretClipMsg {
    /// The "Copy" button.
    Copy,
    /// A selection in the phrase was copied (by the selectable text): its fingerprint.
    SelectionCopied(Fingerprint),
    /// The copy numbered so has been on the clipboard for [`CLEAR_AFTER`].
    Expire(u64),
    /// A check is done.
    Checked,
    /// Closing: exit if no check is under way (any more).
    ExitIfIdle,
    /// Closing: the checks took too long, exit anyway.
    QuitNow,
}

fn next_seq() -> u64 {
    SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
}

impl App {
    /// The secret phrase on screen, if any: a paper key, or a device-linking phrase.
    pub(crate) fn shown_secret(&self) -> Option<&str> {
        if !self.foreground { return None; }
        match &self.screen {
            Screen::Signup(p) if p.step == SignupStep::PaperShown => p.paper_key.as_ref().map(|key| key.phrase.as_str()),
            Screen::DeviceLink(p) => Some(p.login.0.phrase()),
            Screen::Main => match &self.people.devices.add.as_ref()?.stage {
                AddStage::PaperShown { key, .. } => Some(key.phrase.as_str()),
                AddStage::Code { handle, .. } => Some(handle.0.phrase()),
                _ => None,
            },
            _ => None,
        }
    }

    /// Watch a copy (`fp`) from the phrase on screen.
    fn watch_copy(&mut self, fp: Fingerprint) -> Task<Msg> {
        let Some(phrase) = self.shown_secret() else { return Task::none() };
        let source = Fingerprint::of(phrase);
        let seq = next_seq();
        self.secret_clip.shown = Some(SecretClip { seq, source, fp: Some(fp), state: ClipState::Copied });
        Task::batch([self.show_toast("Copied"), expire_after(seq)])
    }

    /// Read the clipboard back and clear it if it still holds `fp`'s text and nothing was
    /// written since now; [`SecretClipMsg::Checked`] when done.
    pub(crate) fn check_clipboard(&mut self, fp: Fingerprint) -> Task<Msg> {
        // A widget's copy report can arrive while the host is waiting for other accounts.
        self.close_ready = false;
        self.secret_clip.checking += 1;
        let start = WRITES.load(Ordering::SeqCst);
        iced::clipboard::read()
            .then(move |current| {
                let current = current.map(Zeroizing::new);
                if clear_now(&WRITES, start, &fp, current.as_ref().map(|c| c.as_str())) {
                    iced::clipboard::write(String::new())
                } else {
                    Task::none()
                }
            })
            .chain(Task::done(Msg::SecretClip(SecretClipMsg::Checked)))
    }

    pub(super) fn secret_clip_update(&mut self, m: SecretClipMsg) -> Task<Msg> {
        match m {
            SecretClipMsg::Copy => {
                if self.secret_clip.closing {
                    return Task::none();
                }
                let Some(phrase) = self.shown_secret() else { return Task::none() };
                // Handed over to the clipboard: not ours to wipe from here on.
                let text = phrase.to_string();
                // A switch or close may reject this effect. Until admission, keep
                // watching the selection that is actually on the clipboard.
                let fp = if self.embedded {
                    self.secret_clip.shown.as_mut().and_then(|c| c.fp.take())
                        .unwrap_or_else(|| Fingerprint::of(&text))
                } else {
                    note_clipboard_write();
                    Fingerprint::of(&text)
                };
                let watch = self.watch_copy(fp);
                Task::batch([iced::clipboard::write(text), watch])
            }
            // The widget already put the selection on the clipboard.
            SecretClipMsg::SelectionCopied(fp) => {
                if self.secret_clip.closing || self.shown_secret().is_none() {
                    // Not from a phrase on screen any more (or copied in the same batch of
                    // events as the close request): nothing to watch it for, clear now.
                    return self.check_clipboard(fp);
                }
                self.watch_copy(fp)
            }
            SecretClipMsg::Expire(seq) => {
                let Some(c) = self.secret_clip.shown.as_mut().filter(|c| c.seq == seq) else { return Task::none() };
                c.state = ClipState::Expired;
                match c.fp.take() {
                    Some(fp) => self.check_clipboard(fp),
                    None => Task::none(),
                }
            }
            SecretClipMsg::Checked => {
                self.secret_clip.checking = self.secret_clip.checking.saturating_sub(1);
                // Not at once: a copy published in the same batch of events starts its check
                // first.
                if self.secret_clip.closing && self.secret_clip.checking == 0 {
                    return Task::done(Msg::SecretClip(SecretClipMsg::ExitIfIdle));
                }
                Task::none()
            }
            SecretClipMsg::ExitIfIdle => {
                if self.secret_clip.checking == 0 {
                    self.close_ready = true;
                    return if self.embedded { Task::none() } else { iced::exit() };
                }
                Task::none()
            }
            SecretClipMsg::QuitNow => {
                self.close_ready = true;
                if self.embedded { Task::none() } else { iced::exit() }
            },
        }
    }

    /// After every update: once the phrase copied from is no longer on screen (its page closed,
    /// the exchange ended, the app locked), clear what was copied from it.
    pub(super) fn secret_clip_check(&mut self) -> Task<Msg> {
        let Some(c) = &self.secret_clip.shown else { return Task::none() };
        if self.shown_secret().is_some_and(|s| c.source.matches(s)) {
            return Task::none();
        }
        match self.secret_clip.shown.take().and_then(|c| c.fp) {
            Some(fp) => self.check_clipboard(fp),
            None => Task::none(),
        }
    }

    /// The window is being closed: first check (and clear) the clipboard if it may hold a secret
    /// phrase, and let checks under way finish; exit then, or after [`QUIT_GRACE`]. Another
    /// close request meanwhile changes nothing.
    pub(super) fn close_requested(&mut self) -> Task<Msg> {
        if self.secret_clip.closing {
            return Task::none();
        }
        let check = match self.secret_clip.shown.take().and_then(|c| c.fp) {
            Some(fp) => self.check_clipboard(fp),
            None => Task::none(),
        };
        // Even with nothing to check: the exit waits for the messages of this batch (a
        // selection copied in it starts its check first).
        self.secret_clip.closing = true;
        Task::batch([
            check,
            Task::done(Msg::SecretClip(SecretClipMsg::ExitIfIdle)),
            Task::perform(tokio::time::sleep(QUIT_GRACE), |_| Msg::SecretClip(SecretClipMsg::QuitNow)),
        ])
    }
}

fn expire_after(seq: u64) -> Task<Msg> {
    Task::perform(tokio::time::sleep(CLEAR_AFTER), move |_| Msg::SecretClip(SecretClipMsg::Expire(seq)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockBackend;

    /// A clipboard to run the checks against: text, or something unreadable (`None`: an
    /// image, or no access), and its own count of writes.
    struct Fake {
        content: Option<String>,
        writes: AtomicU64,
    }

    impl Fake {
        fn new(content: Option<&str>) -> Self {
            Fake { content: content.map(String::from), writes: AtomicU64::new(0) }
        }

        /// A check's start: the count of writes then.
        fn start(&self) -> u64 {
            self.writes.load(Ordering::SeqCst)
        }

        /// A check's end (what [`App::check_clipboard`] does after its read).
        fn finish(&mut self, start: u64, fp: &Fingerprint) -> bool {
            let current = self.content.clone().map(Zeroizing::new);
            let clear = clear_now(&self.writes, start, fp, current.as_ref().map(|c| c.as_str()));
            if clear {
                self.content = Some(String::new());
            }
            clear
        }

        /// Something is copied in this app.
        fn copy(&mut self, text: &str) {
            self.writes.fetch_add(1, Ordering::SeqCst);
            self.content = Some(text.into());
        }
    }

    const PHRASE: &str = "fiber lamp pencil ocean tiger cradle anchor velvet hollow spirit marble orbit lunar";

    #[test]
    fn clears_only_what_is_still_there() {
        let fp = Fingerprint::of(PHRASE);
        let run = |content: Option<&str>| {
            let mut c = Fake::new(content);
            let start = c.start();
            c.finish(start, &fp);
            c.content
        };
        // Still the phrase: cleared.
        assert_eq!(run(Some(PHRASE)).as_deref(), Some(""));
        // Something else copied since: left alone.
        assert_eq!(run(Some("my grocery list")).as_deref(), Some("my grocery list"));
        // Nearly the phrase is not the phrase.
        assert_eq!(run(Some(&format!("{PHRASE} "))), Some(format!("{PHRASE} ")));
        // Unreadable (say, an image copied since): not proven ours, left alone.
        assert_eq!(run(None), None);
        // Salted: two fingerprints of the same text differ, both match it.
        let other = Fingerprint::of(PHRASE);
        assert_ne!(other.hash, fp.hash);
        assert!(other.matches(PHRASE) && fp.matches(PHRASE));
        assert_eq!(format!("{fp:?}"), "Fingerprint(..)");
    }

    #[test]
    fn a_check_never_clears_a_later_write() {
        let fp = Fingerprint::of(PHRASE);
        let mut c = Fake::new(Some(PHRASE));
        // A check starts; before it clears, the phrase is copied afresh in this app (button,
        // selection, any copy): the stale check clears nothing, the new copy stays.
        let start = c.start();
        c.copy(PHRASE);
        assert!(!c.finish(start, &fp));
        assert_eq!(c.content.as_deref(), Some(PHRASE));
        // Two checks under way: the first one's clearing counts as a write, so the second
        // one, finding the phrase copied again after it, leaves it.
        let (s1, s2) = (c.start(), c.start());
        assert!(c.finish(s1, &fp));
        c.content = Some(PHRASE.into());
        assert!(!c.finish(s2, &fp));
    }

    fn app() -> App {
        App::new(Handle(std::sync::Arc::new(MockBackend::new()))).0
    }

    fn page(phrase: &str) -> Screen {
        let mut p = SignupPage::new();
        p.step = SignupStep::PaperShown;
        p.paper_key = Some(CreatedPaperKey { id: "paper".into(), phrase: Zeroizing::new(phrase.into()) });
        Screen::Signup(Box::new(p))
    }

    fn runtime() -> tokio::runtime::Runtime {
        // The timers (toast, clearing) are made in a runtime.
        tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap()
    }

    #[test]
    fn copy_follows_the_phrase_on_screen() {
        let rt = runtime();
        let _rt = rt.enter();
        let mut a = app();
        // Nothing shown: nothing copied.
        let _ = a.secret_clip_update(SecretClipMsg::Copy);
        assert!(a.secret_clip.shown.is_none());
        a.screen = page(PHRASE);
        let _ = a.secret_clip_update(SecretClipMsg::Copy);
        let seq = a.secret_clip.shown.as_ref().map(|c| c.seq).unwrap();
        assert_eq!(a.secret_clip.state(), Some(ClipState::Copied));
        // Still shown: kept.
        let _ = a.secret_clip_check();
        assert!(a.secret_clip.shown.is_some());
        // An older copy's timer does nothing; this one's expires it, and checks the clipboard.
        let _ = a.secret_clip_update(SecretClipMsg::Expire(seq - 1));
        assert_eq!(a.secret_clip.state(), Some(ClipState::Copied));
        let _ = a.secret_clip_update(SecretClipMsg::Expire(seq));
        assert!(a.secret_clip.state() == Some(ClipState::Expired) && a.secret_clip.checking == 1);
        let _ = a.secret_clip_update(SecretClipMsg::Checked);
        assert_eq!(a.secret_clip.checking, 0);
        // A copied selection is watched from the start, with the fingerprint of what was copied.
        let _ = a.secret_clip_update(SecretClipMsg::SelectionCopied(Fingerprint::of("lamp pencil")));
        let c = a.secret_clip.shown.as_ref().unwrap();
        assert!(c.state == ClipState::Copied && c.fp.as_ref().is_some_and(|f| f.matches("lamp pencil")));
        // Another phrase in its place (a new exchange): the old copy is checked at once.
        a.screen = page("another phrase");
        let _ = a.secret_clip_check();
        assert!(a.secret_clip.shown.is_none() && a.secret_clip.checking == 1);
        let _ = a.secret_clip_update(SecretClipMsg::Checked);
        // The page goes (Done, lock…): the watch ends with it.
        let _ = a.secret_clip_update(SecretClipMsg::Copy);
        a.screen = Screen::Loading;
        let _ = a.secret_clip_check();
        assert!(a.secret_clip.shown.is_none() && a.secret_clip.checking == 1);
    }

    #[test]
    fn switching_accounts_hides_the_phrase_and_starts_its_clipboard_cleanup() {
        let rt = runtime();
        let _rt = rt.enter();
        let mut a = app();
        a.screen = page(PHRASE);
        drop(a.secret_clip_update(SecretClipMsg::Copy));
        assert!(a.shown_secret().is_some());
        drop(a.set_foreground(false, true));
        assert!(a.shown_secret().is_none());
        assert!(a.secret_clip.shown.is_none());
        assert_eq!(a.secret_clip.checking, 1);
        assert_eq!(a.secret_clip_update(SecretClipMsg::Copy).units(), 0);
        drop(a.set_foreground(true, true));
        assert_eq!(a.shown_secret(), Some(PHRASE));
    }

    #[test]
    fn embedded_clipboard_completion_only_releases_its_own_exit_guard() {
        let mut a = app();
        a.embedded = true;
        assert!(!a.close_ready);
        let task = a.secret_clip_update(SecretClipMsg::ExitIfIdle);
        assert!(a.close_ready);
        assert_eq!(task.units(), 0, "only the host may exit the shared process");
    }

    #[test]
    fn closing_waits_for_the_clipboard() {
        let rt = runtime();
        let _rt = rt.enter();
        let mut a = app();
        // Nothing copied: closing all the same, the exit waits for this batch of messages, and
        // a selection copied in it is checked before the exit.
        a.screen = page(PHRASE);
        let _ = a.close_requested();
        assert!(a.secret_clip.closing && a.secret_clip.checking == 0);
        let _ = a.secret_clip_update(SecretClipMsg::SelectionCopied(Fingerprint::of("lamp")));
        assert_eq!(a.secret_clip.checking, 1);
        let _ = a.secret_clip_update(SecretClipMsg::ExitIfIdle);
        let _ = a.secret_clip_update(SecretClipMsg::Checked);
        assert_eq!(a.secret_clip.checking, 0);
        // A copy on the clipboard: checked first; closing until then.
        let mut a = app();
        a.screen = page(PHRASE);
        let _ = a.secret_clip_update(SecretClipMsg::Copy);
        let _ = a.close_requested();
        assert!(a.secret_clip.closing && a.secret_clip.checking == 1 && a.secret_clip.shown.is_none());
        // Asking again does not skip the check; the Copy button does nothing any more.
        let _ = a.close_requested();
        let _ = a.secret_clip_update(SecretClipMsg::Copy);
        assert!(a.secret_clip.closing && a.secret_clip.checking == 1 && a.secret_clip.shown.is_none());
        // The check ends; a selection copied in the same batch of events is checked before
        // the exit, which waits for that check too.
        let _ = a.secret_clip_update(SecretClipMsg::Checked);
        let _ = a.secret_clip_update(SecretClipMsg::SelectionCopied(Fingerprint::of("lamp")));
        assert_eq!(a.secret_clip.checking, 1);
        let _ = a.secret_clip_update(SecretClipMsg::ExitIfIdle);
        assert_eq!(a.secret_clip.checking, 1);
        let _ = a.secret_clip_update(SecretClipMsg::Checked);
        assert_eq!(a.secret_clip.checking, 0);
    }

    #[test]
    fn daemon_main_window_exit_routes_keep_the_clipboard_guard() {
        let rt = runtime();
        let _rt = rt.enter();
        for already_closed in [false, true] {
            let mut a = app();
            a.screen = page(PHRASE);
            let _ = a.secret_clip_update(SecretClipMsg::Copy);
            let main = a.main_window;
            let message = if already_closed { Msg::WindowClosed(main) } else { Msg::CloseRequestedOf(main) };
            let _ = a.update(message);
            assert!(a.secret_clip.closing && a.secret_clip.shown.is_none());
            assert_eq!(a.secret_clip.checking, 1, "main-window exit must first check the copied secret");
            let _ = a.secret_clip_update(SecretClipMsg::SelectionCopied(Fingerprint::of("late copy")));
            assert_eq!(a.secret_clip.checking, 2, "a same-batch copy must also be checked before exit");
        }
    }
}
