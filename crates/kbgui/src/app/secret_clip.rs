//! Copying a secret phrase shown on screen: a paper key (the sign-up paper key page, Devices →
//! Add a device → Create a paper key) or a device-linking (kex2) phrase (logging in with another
//! device, Devices → Add a device). Only on an explicit "Copy" click, or a copy of a selection in
//! the phrase. The clipboard is then cleared after [`CLEAR_AFTER`], and earlier when the phrase
//! leaves the screen (its page closes, the exchange ends however it ends, the app locks) or the
//! app quits; each time only if the clipboard still holds what was copied.
//!
//! For that check the app keeps no copy of the phrase: only a salted SHA-256 of what was copied,
//! compared in constant time with that of the clipboard read back (wiped after). If the clipboard
//! cannot be read back, or holds no text, it is cleared anyway: the secret going matters more.
//! Nothing of it is logged (fingerprints print as `Fingerprint(..)`).
//!
//! Limits: the copy handed to the clipboard is a plain `String` owned by iced and the system
//! clipboard from then on (it cannot be wiped here), and a clipboard manager may keep its own
//! history. Clearing on quit needs an orderly close (the window's close button), not a kill.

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

    /// Whether a clipboard holding `current` (`None`: unreadable, or no text) is to be cleared:
    /// only if it still holds what was copied, or if that cannot be told.
    pub fn should_clear(&self, current: Option<&str>) -> bool {
        current.is_none_or(|c| self.matches(c))
    }
}

fn hash(salt: &[u8; 32], text: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(text.as_bytes());
    h.finalize().into()
}

/// Read the clipboard back and clear it if it still holds the fingerprinted text.
pub fn clear_if_unchanged(fp: Fingerprint) -> Task<Msg> {
    iced::clipboard::read().then(move |current| {
        let current = current.map(Zeroizing::new);
        if fp.should_clear(current.as_ref().map(|c| c.as_str())) {
            iced::clipboard::write(String::new())
        } else {
            Task::none()
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipState {
    /// A selection was copied: reading it back to see if it is part of the phrase.
    Pending,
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

#[derive(Debug, Clone)]
pub enum SecretClipMsg {
    /// The "Copy" button.
    Copy,
    /// A selection in the phrase was copied (by the selectable text).
    SelectionCopied,
    /// That selection read back: its fingerprint if it is part of the phrase.
    Selected(u64, Option<Fingerprint>),
    /// The copy numbered so has been on the clipboard for [`CLEAR_AFTER`].
    Expire(u64),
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

    pub(super) fn secret_clip_update(&mut self, m: SecretClipMsg) -> Task<Msg> {
        match m {
            SecretClipMsg::Copy => {
                let Some(phrase) = self.shown_secret() else { return Task::none() };
                let source = Fingerprint::of(phrase);
                let fp = Fingerprint::of(phrase);
                // Handed over to the clipboard: not ours to wipe from here on.
                let text = phrase.to_string();
                let seq = next_seq();
                self.secret_clip = Some(SecretClip { seq, source, fp: Some(fp), state: ClipState::Copied });
                Task::batch([iced::clipboard::write(text), self.show_toast("Copied"), expire_after(seq)])
            }
            SecretClipMsg::SelectionCopied => {
                let Some(phrase) = self.shown_secret() else { return Task::none() };
                let source = Fingerprint::of(phrase);
                // Wiped once the read below is done.
                let phrase = Zeroizing::new(phrase.to_string());
                let seq = next_seq();
                // Until known, what an earlier copy put there was replaced by the selection.
                self.secret_clip = Some(SecretClip { seq, source, fp: None, state: ClipState::Pending });
                let read = iced::clipboard::read().map(move |current| {
                    let current = current.map(Zeroizing::new);
                    let fp = current.filter(|c| !c.is_empty() && phrase.contains(c.as_str())).map(|c| Fingerprint::of(&c));
                    Msg::SecretClip(SecretClipMsg::Selected(seq, fp))
                });
                Task::batch([read, self.show_toast("Copied")])
            }
            SecretClipMsg::Selected(seq, fp) => {
                let Some(c) = self.secret_clip.as_mut().filter(|c| c.seq == seq) else {
                    // The page went meanwhile: clear what was copied from it right away.
                    return fp.map_or_else(Task::none, clear_if_unchanged);
                };
                match fp {
                    Some(fp) => {
                        c.fp = Some(fp);
                        c.state = ClipState::Copied;
                        expire_after(seq)
                    }
                    None => {
                        self.secret_clip = None;
                        Task::none()
                    }
                }
            }
            SecretClipMsg::Expire(seq) => {
                let Some(c) = self.secret_clip.as_mut().filter(|c| c.seq == seq) else { return Task::none() };
                c.state = ClipState::Expired;
                c.fp.take().map_or_else(Task::none, clear_if_unchanged)
            }
        }
    }

    /// After every update: once the phrase copied from is no longer on screen (its page closed,
    /// the exchange ended, the app locked), clear what was copied from it.
    pub(super) fn secret_clip_check(&mut self) -> Task<Msg> {
        let Some(c) = &self.secret_clip else { return Task::none() };
        if self.shown_secret().is_some_and(|s| c.source.matches(s)) {
            return Task::none();
        }
        self.secret_clip.take().and_then(|c| c.fp).map_or_else(Task::none, clear_if_unchanged)
    }

    /// The window is being closed: clear the clipboard first if it may hold a secret phrase.
    pub(super) fn close_requested(&mut self) -> Task<Msg> {
        match self.secret_clip.take().and_then(|c| c.fp) {
            Some(fp) => Task::batch([
                clear_if_unchanged(fp).chain(iced::exit()),
                Task::perform(tokio::time::sleep(QUIT_GRACE), |_| ()).then(|_| iced::exit()),
            ]),
            None => iced::exit(),
        }
    }
}

fn expire_after(seq: u64) -> Task<Msg> {
    Task::perform(tokio::time::sleep(CLEAR_AFTER), move |_| Msg::SecretClip(SecretClipMsg::Expire(seq)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockBackend;

    /// A clipboard to run the check against.
    trait Clip {
        fn read(&self) -> Option<String>;
        fn write(&mut self, s: String);
    }

    /// Text, or something unreadable (`None`: an image, or no access).
    struct Fake(Option<String>);

    impl Clip for Fake {
        fn read(&self) -> Option<String> {
            self.0.clone()
        }
        fn write(&mut self, s: String) {
            self.0 = Some(s);
        }
    }

    /// What [`clear_if_unchanged`] does, on `c`.
    fn run(fp: &Fingerprint, c: &mut impl Clip) {
        let current = c.read().map(Zeroizing::new);
        if fp.should_clear(current.as_ref().map(|s| s.as_str())) {
            c.write(String::new());
        }
    }

    const PHRASE: &str = "fiber lamp pencil ocean tiger cradle anchor velvet hollow spirit marble orbit lunar";

    #[test]
    fn clears_only_what_is_still_there() {
        let fp = Fingerprint::of(PHRASE);
        // Still the phrase: cleared.
        let mut c = Fake(Some(PHRASE.into()));
        run(&fp, &mut c);
        assert_eq!(c.0.as_deref(), Some(""));
        // Something else copied since: left alone.
        let mut c = Fake(Some("my grocery list".into()));
        run(&fp, &mut c);
        assert_eq!(c.0.as_deref(), Some("my grocery list"));
        // Nearly the phrase is not the phrase.
        let mut c = Fake(Some(format!("{PHRASE} ")));
        run(&fp, &mut c);
        assert_eq!(c.0, Some(format!("{PHRASE} ")));
        // Cannot be read back: cleared anyway.
        let mut c = Fake(None);
        run(&fp, &mut c);
        assert_eq!(c.0.as_deref(), Some(""));
        // Salted: two fingerprints of the same text differ, both match it.
        let other = Fingerprint::of(PHRASE);
        assert_ne!(other.hash, fp.hash);
        assert!(other.matches(PHRASE) && fp.matches(PHRASE));
        assert_eq!(format!("{fp:?}"), "Fingerprint(..)");
    }

    #[test]
    fn copy_follows_the_phrase_on_screen() {
        // The timers (toast, clearing) are made in a runtime.
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let _rt = rt.enter();
        let mut a = App::new(Handle(std::sync::Arc::new(MockBackend::new()))).0;
        // Nothing shown: nothing copied.
        let _ = a.secret_clip_update(SecretClipMsg::Copy);
        assert!(a.secret_clip.is_none());
        let page = |phrase: &str| {
            let mut p = SignupPage::new();
            p.step = SignupStep::PaperShown;
            p.phrase = Some(Zeroizing::new(phrase.into()));
            Screen::Signup(Box::new(p))
        };
        a.screen = page(PHRASE);
        let _ = a.secret_clip_update(SecretClipMsg::Copy);
        let seq = a.secret_clip.as_ref().map(|c| c.seq).unwrap();
        assert_eq!(a.secret_clip.as_ref().map(|c| c.state), Some(ClipState::Copied));
        // Still shown: kept.
        let _ = a.secret_clip_check();
        assert!(a.secret_clip.is_some());
        // An older copy's timer does nothing; this one's expires it (nothing left to clear).
        let _ = a.secret_clip_update(SecretClipMsg::Expire(seq - 1));
        assert_eq!(a.secret_clip.as_ref().map(|c| c.state), Some(ClipState::Copied));
        let _ = a.secret_clip_update(SecretClipMsg::Expire(seq));
        let c = a.secret_clip.as_ref().unwrap();
        assert!(c.state == ClipState::Expired && c.fp.is_none());
        // A selection that is part of the phrase is watched as well; one that is not, not.
        let _ = a.secret_clip_update(SecretClipMsg::SelectionCopied);
        let seq = a.secret_clip.as_ref().map(|c| c.seq).unwrap();
        let _ = a.secret_clip_update(SecretClipMsg::Selected(seq, Some(Fingerprint::of("lamp pencil"))));
        assert!(a.secret_clip.as_ref().is_some_and(|c| c.state == ClipState::Copied && c.fp.is_some()));
        let _ = a.secret_clip_update(SecretClipMsg::SelectionCopied);
        let seq = a.secret_clip.as_ref().map(|c| c.seq).unwrap();
        let _ = a.secret_clip_update(SecretClipMsg::Selected(seq, None));
        assert!(a.secret_clip.is_none());
        // Another phrase in its place (a new exchange): the copy of the old one goes.
        let _ = a.secret_clip_update(SecretClipMsg::Copy);
        a.screen = page("another phrase");
        let _ = a.secret_clip_check();
        assert!(a.secret_clip.is_none());
        // The page goes (Done, lock…): the watch ends with it.
        let _ = a.secret_clip_update(SecretClipMsg::Copy);
        assert!(a.secret_clip.is_some());
        a.screen = Screen::Loading;
        let _ = a.secret_clip_check();
        assert!(a.secret_clip.is_none());
    }
}
