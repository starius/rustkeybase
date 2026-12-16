//! Copying a secret phrase shown on screen: a paper key (the sign-up paper key page, Devices →
//! Add a device → Create a paper key) or a device-linking (kex2) phrase (logging in with another
//! device, Devices → Add a device). Only on an explicit "Copy" click, or a copy of a selection in
//! the phrase. The clipboard is then cleared after [`CLEAR_AFTER`], and earlier when the phrase
//! leaves the screen (its page closes, the exchange ends however it ends, the app locks) or the
//! app quits; each time only if the clipboard still holds what was copied.
//!
//! For that check the app keeps no copy of the phrase: only a salted SHA-256 of what was copied
//! (for a selection, of the very text the widget put on the clipboard), compared in constant time
//! with the clipboard read back (wiped after). The comparison's verdict comes back to `update`,
//! which clears only if no clipboard write of this app came in between (a generation number):
//! checks and the clearing write are thus serialized with the app's own copies. Nothing of the
//! phrase is logged (fingerprints print as `Fingerprint(..)`).
//!
//! Limits: iced cannot tell whether the app still owns the clipboard. So a clipboard that cannot
//! be read back as text (another app copied an image, or no access) is left alone, though it may
//! still hold the phrase in a form iced could not read; and text another app copies in the
//! instant between the read and the clearing write would be cleared. The copy handed to the
//! clipboard is a plain `String` owned by iced and the system clipboard from then on (it cannot
//! be wiped here), and a clipboard manager may keep its own history. Clearing on quit needs an
//! orderly close (the window's close button), not a kill.

use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;

use super::*;

/// How long a copied phrase stays on the clipboard.
pub const CLEAR_AFTER: Duration = Duration::from_secs(60);
/// On quit, give the clipboard this long to be checked and cleared before exiting anyway.
const QUIT_GRACE: Duration = Duration::from_secs(2);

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
    /// Bumped by every clipboard write of this app: a check from before one clears nothing.
    generation: u64,
    /// Checks under way (clipboard read back, verdict not handled yet).
    checking: usize,
    /// The window is closing: exit once no check is under way (or the grace runs out).
    closing: bool,
}

/// What to do with a check's verdict.
#[derive(Debug, PartialEq, Eq)]
pub struct Verdict {
    pub clear: bool,
    pub exit: bool,
}

impl SecretClips {
    pub fn state(&self) -> Option<ClipState> {
        self.shown.as_ref().map(|c| c.state)
    }

    /// The app wrote to the clipboard (any copy): earlier checks must not clear that.
    pub fn wrote(&mut self) {
        self.generation += 1;
    }

    /// A check starts: its generation, to hand back with its verdict.
    fn start(&mut self) -> u64 {
        self.checking += 1;
        self.generation
    }

    /// The verdict of the check started at `generation`: whether the clipboard still held the
    /// copy (`ours`). Clear only if nothing was written since; exit if closing and it was the
    /// last check.
    pub fn checked(&mut self, generation: u64, ours: bool) -> Verdict {
        self.checking = self.checking.saturating_sub(1);
        let clear = ours && generation == self.generation;
        if clear {
            // The clearing write: any other check under way is about older content.
            self.wrote();
        }
        Verdict { clear, exit: self.closing && self.checking == 0 }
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
    /// A check's verdict: its generation, and whether the clipboard still held the copy.
    Checked(u64, bool),
    /// Closing: the checks took too long, exit anyway.
    QuitNow,
}

fn next_seq() -> u64 {
    SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
}

impl App {
    /// The secret phrase on screen, if any: a paper key, or a device-linking phrase.
    pub(crate) fn shown_secret(&self) -> Option<&str> {
        match &self.screen {
            Screen::Signup(p) if p.step == SignupStep::PaperShown => p.phrase.as_ref().map(|s| s.as_str()),
            Screen::DeviceLink(p) => Some(p.login.0.phrase()),
            Screen::Main => match &self.people.devices.add.as_ref()?.stage {
                AddStage::PaperShown { phrase, .. } => Some(phrase.as_str()),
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
        self.secret_clip.wrote();
        self.secret_clip.shown = Some(SecretClip { seq, source, fp: Some(fp), state: ClipState::Copied });
        Task::batch([self.show_toast("Copied"), expire_after(seq)])
    }

    /// Read the clipboard back; its verdict comes back as [`SecretClipMsg::Checked`].
    fn check_clipboard(&mut self, fp: Fingerprint) -> Task<Msg> {
        let generation = self.secret_clip.start();
        iced::clipboard::read().map(move |current| {
            let current = current.map(Zeroizing::new);
            let ours = fp.still_there(current.as_ref().map(|c| c.as_str()));
            Msg::SecretClip(SecretClipMsg::Checked(generation, ours))
        })
    }

    pub(super) fn secret_clip_update(&mut self, m: SecretClipMsg) -> Task<Msg> {
        match m {
            SecretClipMsg::Copy => {
                if self.secret_clip.closing {
                    return Task::none();
                }
                let Some(phrase) = self.shown_secret() else { return Task::none() };
                let fp = Fingerprint::of(phrase);
                // Handed over to the clipboard: not ours to wipe from here on.
                let text = phrase.to_string();
                let watch = self.watch_copy(fp);
                Task::batch([iced::clipboard::write(text), watch])
            }
            // The widget already put the selection on the clipboard.
            SecretClipMsg::SelectionCopied(fp) => {
                if self.secret_clip.closing || self.shown_secret().is_none() {
                    // Not from a phrase on screen any more: nothing to watch it for, clear now.
                    self.secret_clip.wrote();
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
            SecretClipMsg::Checked(generation, ours) => {
                let v = self.secret_clip.checked(generation, ours);
                let clear = if v.clear { iced::clipboard::write(String::new()) } else { Task::none() };
                if v.exit { clear.chain(iced::exit()) } else { clear }
            }
            SecretClipMsg::QuitNow => iced::exit(),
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
        if self.secret_clip.checking == 0 {
            return iced::exit();
        }
        self.secret_clip.closing = true;
        Task::batch([check, Task::perform(tokio::time::sleep(QUIT_GRACE), |_| Msg::SecretClip(SecretClipMsg::QuitNow))])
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
    /// image, or no access).
    struct Fake(Option<String>);

    impl Fake {
        fn read(&self) -> Option<Zeroizing<String>> {
            self.0.clone().map(Zeroizing::new)
        }
    }

    /// Read `c` back for `fp` (what [`App::check_clipboard`] does): the verdict to hand back.
    fn read_back(clips: &mut SecretClips, fp: &Fingerprint, c: &Fake) -> (u64, bool) {
        let g = clips.start();
        (g, fp.still_there(c.read().as_ref().map(|s| s.as_str())))
    }

    /// Hand the verdict back (what `Checked` does), clearing `c` if so.
    fn settle(clips: &mut SecretClips, (g, ours): (u64, bool), c: &mut Fake) -> Verdict {
        let v = clips.checked(g, ours);
        if v.clear {
            c.0 = Some(String::new());
        }
        v
    }

    const PHRASE: &str = "fiber lamp pencil ocean tiger cradle anchor velvet hollow spirit marble orbit lunar";

    #[test]
    fn clears_only_what_is_still_there() {
        let fp = Fingerprint::of(PHRASE);
        let mut clips = SecretClips::default();
        let mut run = |c: &mut Fake| {
            let r = read_back(&mut clips, &fp, c);
            settle(&mut clips, r, c)
        };
        // Still the phrase: cleared.
        let mut c = Fake(Some(PHRASE.into()));
        assert!(run(&mut c).clear);
        assert_eq!(c.0.as_deref(), Some(""));
        // Something else copied since: left alone.
        let mut c = Fake(Some("my grocery list".into()));
        assert!(!run(&mut c).clear);
        assert_eq!(c.0.as_deref(), Some("my grocery list"));
        // Nearly the phrase is not the phrase.
        let mut c = Fake(Some(format!("{PHRASE} ")));
        run(&mut c);
        assert_eq!(c.0, Some(format!("{PHRASE} ")));
        // Unreadable (say, an image copied since): not proven ours, left alone.
        let mut c = Fake(None);
        assert!(!run(&mut c).clear);
        assert_eq!(c.0, None);
        // Salted: two fingerprints of the same text differ, both match it.
        let other = Fingerprint::of(PHRASE);
        assert_ne!(other.hash, fp.hash);
        assert!(other.matches(PHRASE) && fp.matches(PHRASE));
        assert_eq!(format!("{fp:?}"), "Fingerprint(..)");
    }

    #[test]
    fn a_check_never_clears_a_later_write() {
        let old = Fingerprint::of(PHRASE);
        let mut clips = SecretClips::default();
        let mut c = Fake(Some(PHRASE.into()));
        // The old copy's check reads the phrase back...
        let r = read_back(&mut clips, &old, &c);
        assert!(r.1);
        // ...then, before its verdict is handled, the phrase is copied afresh (or anything else
        // is copied in this app): the stale check clears nothing.
        clips.wrote();
        assert!(!settle(&mut clips, r, &mut c).clear);
        assert_eq!(c.0.as_deref(), Some(PHRASE));
        // Two checks under way: the first one's clearing makes the second one stale.
        let (r1, r2) = (read_back(&mut clips, &old, &c), read_back(&mut clips, &old, &c));
        assert!(settle(&mut clips, r1, &mut c).clear);
        c.0 = Some(PHRASE.into());
        assert!(!settle(&mut clips, r2, &mut c).clear);
    }

    fn app() -> App {
        App::new(Handle(std::sync::Arc::new(MockBackend::new()))).0
    }

    fn page(phrase: &str) -> Screen {
        let mut p = SignupPage::new();
        p.step = SignupStep::PaperShown;
        p.phrase = Some(Zeroizing::new(phrase.into()));
        Screen::Signup(Box::new(p))
    }

    #[test]
    fn copy_follows_the_phrase_on_screen() {
        // The timers (toast, clearing) are made in a runtime.
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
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
        let _ = a.secret_clip_update(SecretClipMsg::Checked(a.secret_clip.generation, true));
        assert_eq!(a.secret_clip.checking, 0);
        // A copied selection is watched from the start, with the fingerprint of what was copied.
        let _ = a.secret_clip_update(SecretClipMsg::SelectionCopied(Fingerprint::of("lamp pencil")));
        let c = a.secret_clip.shown.as_ref().unwrap();
        assert!(c.state == ClipState::Copied && c.fp.as_ref().is_some_and(|f| f.matches("lamp pencil")));
        // Another phrase in its place (a new exchange): the old copy is checked at once.
        a.screen = page("another phrase");
        let _ = a.secret_clip_check();
        assert!(a.secret_clip.shown.is_none() && a.secret_clip.checking == 1);
        let _ = a.secret_clip_update(SecretClipMsg::Checked(a.secret_clip.generation, false));
        // The page goes (Done, lock…): the watch ends with it.
        let _ = a.secret_clip_update(SecretClipMsg::Copy);
        a.screen = Screen::Loading;
        let _ = a.secret_clip_check();
        assert!(a.secret_clip.shown.is_none() && a.secret_clip.checking == 1);
    }

    #[test]
    fn closing_waits_for_the_clipboard() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let _rt = rt.enter();
        let mut a = app();
        // Nothing copied: exits at once (not closing: no grace timer).
        let _ = a.close_requested();
        assert!(!a.secret_clip.closing);
        // A copy on the clipboard: checked first; closing until then.
        a.screen = page(PHRASE);
        let _ = a.secret_clip_update(SecretClipMsg::Copy);
        let _ = a.close_requested();
        assert!(a.secret_clip.closing && a.secret_clip.checking == 1 && a.secret_clip.shown.is_none());
        // Asking again does not skip the check.
        let _ = a.close_requested();
        assert!(a.secret_clip.closing && a.secret_clip.checking == 1);
        // A copy made meanwhile is checked as well, and the exit waits for both.
        let _ = a.secret_clip_update(SecretClipMsg::SelectionCopied(Fingerprint::of("lamp")));
        assert_eq!(a.secret_clip.checking, 2);
        let g = a.secret_clip.generation;
        assert_eq!(a.secret_clip.checked(g - 1, true), Verdict { clear: false, exit: false });
        assert_eq!(a.secret_clip.checked(g, true), Verdict { clear: true, exit: true });
    }
}
