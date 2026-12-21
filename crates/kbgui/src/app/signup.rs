//! Creating an account, after the official desktop sign-up (`shared/signup`): username (with
//! the Acceptable Use Policy and an availability check), the computer's name, then the account
//! is made with a random password; then, as the official CLI recommends at sign-up, a paper key
//! (`shared/devices/paper-key.tsx`): shown once, "Yes, I wrote this down." before going on.
//! Skipping it is allowed (the official GUI makes none at sign-up) after a strong warning.

use super::*;

/// The username field.
pub const SIGNUP_USERNAME_ID: &str = "signup-username";
/// The device name field.
pub const SIGNUP_DEVICE_ID: &str = "signup-device";
/// Wait this long after the last keystroke before checking the name with Keybase.
const CHECK_DEBOUNCE: Duration = Duration::from_millis(250);
/// Availability checks, numbered across pages: a late answer never matches a newer page.
static CHECKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignupStep {
    Username,
    Device,
    /// The account exists: back it up with a paper key?
    PaperIntro,
    /// "Skip the paper key?" warning.
    PaperSkip,
    /// The phrase is shown.
    PaperShown,
}

/// What is known about the typed username.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum NameCheck {
    #[default]
    None,
    Checking,
    Available,
    /// Taken by an account (offer to log in as it).
    Taken,
    /// Invalid, reserved, deleted, a team's…: the official explanation.
    Unavailable(String),
    /// The check could not be made (network).
    Failed(String),
}

/// The sign-up pages. The paper phrase is wiped on drop.
#[derive(Debug)]
pub struct SignupPage {
    pub step: SignupStep,
    pub username: String,
    /// The username `check` is about (trimmed).
    pub checked: String,
    pub check: NameCheck,
    /// Preliminary check for this keystroke. Zero means no preliminary result is accepted.
    pub check_seq: u64,
    /// "I accept the Keybase Acceptable Use Policy".
    pub aup: bool,
    pub device: String,
    pub busy: bool,
    pub error: Option<String>,
    /// Set once the account exists (the session is running).
    pub account: Option<Account>,
    pub paper_key: Option<CreatedPaperKey>,
    /// "Yes, I wrote this down."
    pub wrote: bool,
}

impl SignupPage {
    pub fn new() -> Self {
        SignupPage {
            step: SignupStep::Username,
            username: String::new(),
            checked: String::new(),
            check: NameCheck::None,
            check_seq: 0,
            aup: false,
            device: kbcore::provision::default_device_name().into(),
            busy: false,
            error: None,
            account: None,
            paper_key: None,
            wrote: false,
        }
    }

    /// Continue on the username page: a name, the policy accepted, and not known to be unavailable.
    pub fn can_continue(&self) -> bool {
        let name = self.username.trim();
        !self.busy
            && self.aup
            && !name.is_empty()
            && !(self.checked == name && matches!(self.check, NameCheck::Taken | NameCheck::Unavailable(_)))
    }
}

impl Default for SignupPage {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub enum SignupMsg {
    /// From the login screen.
    Open,
    /// Back (to the login screen, or the previous page).
    Back,
    Username(String),
    /// The debounce for check `seq` ran out.
    CheckNow(u64),
    Checked(u64, String, Res<Availability>),
    Aup(bool),
    /// Log in as the taken name instead.
    LogInAs(String),
    Device(String),
    Continue,
    /// The final availability check before the device page.
    Confirmed(String, Res<Availability>),
    Created(Res<Account>),
    /// After a failed sign-up: the account retained in the vault, if any.
    AfterFailure(String, Res<Option<Account>>),
    MakePaperKey,
    PaperKey(Res<CreatedPaperKey>),
    AskSkip(bool),
    Wrote(bool),
    /// Into the app (after the paper key, or skipping it).
    Done,
    /// The vault recorded that the paper key step is done.
    PromptDone(Res<()>),
    /// After unlocking (on the finishing screen): is this account's paper key step still to do?
    Prompt(Account, Res<bool>),
}

fn clean(e: BackendError) -> String {
    ["login: ", "device: ", "client: "].iter().fold(e.0, |s, p| s.trim_start_matches(p).to_string())
}

fn availability_error(a: &Availability, name: &str) -> Option<String> {
    match a {
        Availability::Available => None,
        Availability::Taken => Some(format!("{} Did you mean to log in as {name}?", kbcore::signup::USERNAME_TAKEN)),
        Availability::Unavailable(m) => Some(m.clone()),
    }
}

impl App {
    fn signup_page(&mut self) -> Option<&mut SignupPage> {
        match &mut self.screen {
            Screen::Signup(p) => Some(p),
            _ => None,
        }
    }

    pub(super) fn signup_update(&mut self, m: SignupMsg) -> Task<Msg> {
        let b = self.backend.clone();
        match m {
            SignupMsg::Open => {
                if matches!(&self.screen, Screen::Login(f) if !f.busy) {
                    self.screen = Screen::Signup(Box::default());
                    return operation::focus(SIGNUP_USERNAME_ID);
                }
            }
            SignupMsg::Back => {
                let Some(p) = self.signup_page() else { return Task::none() };
                if p.busy {
                    return Task::none();
                }
                match p.step {
                    SignupStep::Username => {
                        self.screen = Screen::Login(Form::login());
                        return operation::focus(FIRST_FIELD);
                    }
                    SignupStep::Device => {
                        p.step = SignupStep::Username;
                        p.error = None;
                        return operation::focus(SIGNUP_USERNAME_ID);
                    }
                    SignupStep::PaperSkip => p.step = SignupStep::PaperIntro,
                    SignupStep::PaperIntro | SignupStep::PaperShown => {}
                }
            }
            SignupMsg::Username(s) => {
                let Some(p) = self.signup_page() else { return Task::none() };
                if p.busy || p.step != SignupStep::Username {
                    return Task::none();
                }
                // As the official field: at most 16 characters.
                p.username = s.chars().take(16).collect();
                p.error = None;
                p.check_seq = CHECKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                p.check = NameCheck::None;
                let seq = p.check_seq;
                return self.credential(async { tokio::time::sleep(CHECK_DEBOUNCE).await }, move |_| Msg::Signup(SignupMsg::CheckNow(seq)));
            }
            SignupMsg::CheckNow(seq) => {
                let Some(p) = self.signup_page() else { return Task::none() };
                if p.check_seq != seq {
                    return Task::none();
                }
                let name = p.username.trim().to_string();
                if name.is_empty() {
                    return Task::none();
                }
                p.checked = name.clone();
                if let Err(e) = kbcore::signup::check_username(&name) {
                    p.check = NameCheck::Unavailable(e.to_string().trim_start_matches("login: ").to_string());
                    return Task::none();
                }
                p.check = NameCheck::Checking;
                let fut = b.username_availability(name.clone());
                return self.credential(fut, move |r| Msg::Signup(SignupMsg::Checked(seq, name.clone(), r)));
            }
            SignupMsg::Checked(seq, name, r) => {
                let Some(p) = self.signup_page() else { return Task::none() };
                if p.check_seq != seq || p.checked != name {
                    return Task::none();
                }
                p.check = match r {
                    Ok(Availability::Available) => NameCheck::Available,
                    Ok(Availability::Taken) => NameCheck::Taken,
                    Ok(Availability::Unavailable(m)) => NameCheck::Unavailable(m),
                    Err(e) => NameCheck::Failed(clean(e)),
                };
            }
            SignupMsg::Aup(on) => {
                if let Some(p) = self.signup_page()
                    && !p.busy
                {
                    p.aup = on;
                }
            }
            SignupMsg::LogInAs(name) => {
                if self.signup_page().is_some_and(|p| !p.busy) {
                    let mut f = Form::login();
                    f.a = name;
                    self.screen = Screen::Login(f);
                    return operation::focus(FIRST_FIELD);
                }
            }
            SignupMsg::Device(s) => {
                if let Some(p) = self.signup_page()
                    && !p.busy
                {
                    p.device = s;
                    p.error = None;
                }
            }
            SignupMsg::Continue => {
                let Some(p) = self.signup_page() else { return Task::none() };
                match p.step {
                    SignupStep::Username if p.can_continue() => {
                        let name = p.username.trim().to_string();
                        if let Err(e) = kbcore::signup::check_username(&name) {
                            p.error = Some(e.to_string().trim_start_matches("login: ").to_string());
                            return Task::none();
                        }
                        // Continue supersedes both the pending debounce and any earlier
                        // availability request for this same name.
                        p.check_seq = 0;
                        p.check = NameCheck::None;
                        p.busy = true;
                        p.error = None;
                        let fut = b.username_availability(name.clone());
                        return self.credential(fut, move |r| Msg::Signup(SignupMsg::Confirmed(name.clone(), r)));
                    }
                    SignupStep::Device if !p.busy => {
                        let name = match kbcore::provision::check_device_name(p.device.trim()) {
                            Ok(n) => n,
                            Err(e) => {
                                p.error = Some(e.to_string().trim_start_matches("login: ").to_string());
                                return Task::none();
                            }
                        };
                        p.busy = true;
                        p.error = None;
                        let fut = b.signup(p.username.trim().to_string(), name);
                        return self.credential(fut, |r| Msg::Signup(SignupMsg::Created(r)));
                    }
                    _ => {}
                }
            }
            SignupMsg::Confirmed(name, r) => {
                let Some(p) = self.signup_page() else { return Task::none() };
                if p.step != SignupStep::Username || !p.busy {
                    return Task::none();
                }
                p.busy = false;
                p.checked = name.clone();
                match r {
                    Ok(a) => {
                        p.check = match &a {
                            Availability::Available => NameCheck::Available,
                            Availability::Taken => NameCheck::Taken,
                            Availability::Unavailable(m) => NameCheck::Unavailable(m.clone()),
                        };
                        if availability_error(&a, &name).is_none() && p.username.trim() == name {
                            p.step = SignupStep::Device;
                            return operation::focus(SIGNUP_DEVICE_ID);
                        }
                    }
                    Err(e) => p.error = Some(clean(e)),
                }
            }
            SignupMsg::Created(r) => {
                let Some(p) = self.signup_page() else {
                    // The account exists even if the page went away (lock): it opens on unlock.
                    return Task::none();
                };
                match r {
                    Ok(acct) => {
                        p.busy = false;
                        p.account = Some(acct);
                        p.step = SignupStep::PaperIntro;
                    }
                    Err(e) => {
                        // Was the account (possibly) made? Then it is finished from the vault.
                        let e = clean(e);
                        let fut = b.pending_login();
                        return self.credential(fut, move |r| Msg::Signup(SignupMsg::AfterFailure(e.clone(), r)));
                    }
                }
            }
            SignupMsg::AfterFailure(e, r) => {
                let Some(p) = self.signup_page() else { return Task::none() };
                if let Ok(Some(account)) = r {
                    self.account_label = Some(account.username);
                    self.screen = Screen::Finishing { busy: false, error: Some(e) };
                } else {
                    p.busy = false;
                    p.error = Some(e);
                }
            }
            SignupMsg::MakePaperKey => {
                let Some(p) = self.signup_page() else { return Task::none() };
                if p.busy || !matches!(p.step, SignupStep::PaperIntro | SignupStep::PaperSkip) {
                    return Task::none();
                }
                p.busy = true;
                p.error = None;
                return self.credential(b.create_paper_key(), |r| Msg::Signup(SignupMsg::PaperKey(r)));
            }
            SignupMsg::PaperKey(r) => {
                let Some(p) = self.signup_page() else { return Task::none() };
                p.busy = false;
                match r {
                    Ok(key) => {
                        p.paper_key = Some(key);
                        p.wrote = false;
                        p.step = SignupStep::PaperShown;
                    }
                    Err(e) => {
                        p.step = SignupStep::PaperIntro;
                        p.error = Some(clean(e));
                    }
                }
            }
            SignupMsg::AskSkip(ask) => {
                if let Some(p) = self.signup_page()
                    && !p.busy
                    && matches!(p.step, SignupStep::PaperIntro | SignupStep::PaperSkip)
                {
                    p.step = if ask { SignupStep::PaperSkip } else { SignupStep::PaperIntro };
                }
            }
            SignupMsg::Wrote(on) => {
                if let Some(p) = self.signup_page()
                    && p.step == SignupStep::PaperShown
                    && !p.busy
                {
                    p.wrote = on;
                }
            }
            SignupMsg::Done => {
                let Some(p) = self.signup_page() else { return Task::none() };
                let saved = match (&p.step, &p.paper_key) {
                    (SignupStep::PaperShown, Some(key)) if p.wrote => Some(key.id.clone()),
                    (SignupStep::PaperSkip, _) => None,
                    _ => return Task::none(),
                };
                if p.busy || p.account.is_none() {
                    return Task::none();
                }
                // Recorded in the vault first, so a restart before this does not skip the step.
                p.busy = true;
                p.error = None;
                return self.credential(b.paper_key_prompt_done(saved), |r| Msg::Signup(SignupMsg::PromptDone(r)));
            }
            SignupMsg::PromptDone(r) => {
                let Some(p) = self.signup_page() else { return Task::none() };
                p.busy = false;
                match r {
                    Ok(()) => {
                        let Some(acct) = p.account.clone() else { return Task::none() };
                        // The phrase is wiped as the page is dropped.
                        return self.enter_main(acct);
                    }
                    Err(e) => p.error = Some(clean(e)),
                }
            }
            SignupMsg::Prompt(acct, r) => {
                if !matches!(self.screen, Screen::Finishing { busy: true, .. }) {
                    return Task::none();
                }
                match r {
                    Ok(true) => {
                        let mut p = SignupPage::new();
                        p.account = Some(acct);
                        p.step = SignupStep::PaperIntro;
                        self.screen = Screen::Signup(Box::new(p));
                    }
                    Ok(false) => return self.enter_main(acct),
                    // Not into the app without knowing (Retry checks again).
                    Err(e) => self.screen = Screen::Finishing { busy: false, error: Some(clean(e)) },
                }
            }
        }
        Task::none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Handle;
    use crate::mock::MockBackend;

    fn app() -> App {
        App::new(Handle(std::sync::Arc::new(MockBackend::new()))).0
    }

    #[test]
    fn username_page_needs_the_policy_and_an_available_name() {
        let mut a = app();
        a.screen = Screen::Login(Form::login());
        let _ = a.signup_update(SignupMsg::Open);
        let _ = a.signup_update(SignupMsg::Username("alice".into()));
        let Screen::Signup(p) = &mut a.screen else { panic!("not on the sign-up page") };
        assert!(!p.can_continue(), "the policy is not accepted yet");
        p.aup = true;
        assert!(p.can_continue());
        let seq = p.check_seq;
        let _ = a.signup_update(SignupMsg::Checked(seq, "alice".into(), Ok(Availability::Taken)));
        // `checked` is set by CheckNow; a result for another value is ignored.
        let Screen::Signup(p) = &mut a.screen else { panic!() };
        assert_eq!(p.check, NameCheck::None);
        p.checked = "alice".into();
        let _ = a.signup_update(SignupMsg::Checked(seq, "alice".into(), Ok(Availability::Taken)));
        let Screen::Signup(p) = &a.screen else { panic!() };
        assert_eq!(p.check, NameCheck::Taken);
        assert!(!p.can_continue());
        // A stale check (older keystroke) is ignored.
        let _ = a.signup_update(SignupMsg::Username("alice2".into()));
        let _ = a.signup_update(SignupMsg::Checked(seq, "alice".into(), Ok(Availability::Taken)));
        let Screen::Signup(p) = &a.screen else { panic!() };
        assert_eq!(p.check, NameCheck::None);
        assert!(p.can_continue());
        // Log in as the taken name instead.
        let _ = a.signup_update(SignupMsg::LogInAs("alice".into()));
        assert!(matches!(&a.screen, Screen::Login(f) if f.a == "alice"));
    }

    #[test]
    fn the_final_username_check_supersedes_a_pending_or_in_flight_preliminary_check() {
        for started in [false, true] {
            let mut a = app();
            a.screen = Screen::Login(Form::login());
            drop(a.signup_update(SignupMsg::Open));
            drop(a.signup_update(SignupMsg::Username("alice".into())));
            drop(a.signup_update(SignupMsg::Aup(true)));
            let seq = a.signup_page().unwrap().check_seq;
            if started {
                drop(a.signup_update(SignupMsg::CheckNow(seq)));
                assert_eq!(a.signup_page().unwrap().check, NameCheck::Checking);
            }
            drop(a.signup_update(SignupMsg::Continue));
            assert!(a.signup_page().unwrap().busy);
            drop(a.signup_update(SignupMsg::Confirmed("alice".into(), Ok(Availability::Taken))));
            if started {
                drop(a.signup_update(SignupMsg::Checked(seq, "alice".into(), Err(BackendError("offline".into())))));
            } else {
                assert_eq!(a.signup_update(SignupMsg::CheckNow(seq)).units(), 0);
            }
            let page = a.signup_page().unwrap();
            assert_eq!(page.check, NameCheck::Taken);
            assert!(!page.can_continue());

            drop(a.signup_update(SignupMsg::Username("alice2".into())));
            let next = a.signup_page().unwrap().check_seq;
            drop(a.signup_update(SignupMsg::CheckNow(next)));
            drop(a.signup_update(SignupMsg::Checked(next, "alice2".into(), Ok(Availability::Available))));
            let page = a.signup_page().unwrap();
            assert_eq!(page.check, NameCheck::Available);
            assert!(page.can_continue());
        }
    }

    #[test]
    fn the_paper_key_must_be_written_down_or_skipped_after_a_warning() {
        let mut a = app();
        let mut p = SignupPage::new();
        p.account = Some(Account { username: "newbie".into() });
        p.step = SignupStep::PaperIntro;
        a.screen = Screen::Signup(Box::new(p));
        // Done does nothing before the phrase was written down or skipping was confirmed.
        let _ = a.signup_update(SignupMsg::Done);
        assert!(matches!(a.screen, Screen::Signup(_)));
        let _ = a.signup_update(SignupMsg::PaperKey(Ok(CreatedPaperKey { id: "p".into(), phrase: Secret::new("a b c".into()) })));
        let _ = a.signup_update(SignupMsg::Done);
        assert!(matches!(a.screen, Screen::Signup(_)), "not confirmed yet");
        let _ = a.signup_update(SignupMsg::Wrote(true));
        let _ = a.signup_update(SignupMsg::Done);
        assert!(matches!(&a.screen, Screen::Signup(p) if p.busy), "the vault records it first");
        let _ = a.signup_update(SignupMsg::PromptDone(Ok(())));
        assert!(matches!(a.screen, Screen::Main));
        // Only on the finishing screen (after unlock): a late answer does nothing.
        let newbie = || Account { username: "newbie".into() };
        let _ = a.signup_update(SignupMsg::Prompt(newbie(), Ok(true)));
        assert!(matches!(a.screen, Screen::Main));
        a.screen = Screen::Finishing { busy: true, error: None };
        let _ = a.signup_update(SignupMsg::Prompt(newbie(), Err(BackendError("vault".into()))));
        assert!(matches!(a.screen, Screen::Finishing { busy: false, error: Some(_) }), "not into the app");
        a.screen = Screen::Finishing { busy: true, error: None };
        let _ = a.signup_update(SignupMsg::Prompt(newbie(), Ok(true)));
        assert!(matches!(&a.screen, Screen::Signup(p) if p.step == SignupStep::PaperIntro && p.paper_key.is_none()));
        a.screen = Screen::Finishing { busy: true, error: None };
        let _ = a.signup_update(SignupMsg::Prompt(newbie(), Ok(false)));
        assert!(matches!(a.screen, Screen::Main));

        let mut a = app();
        let mut p = SignupPage::new();
        p.account = Some(Account { username: "newbie".into() });
        p.step = SignupStep::PaperIntro;
        a.screen = Screen::Signup(Box::new(p));
        let _ = a.signup_update(SignupMsg::AskSkip(true));
        let _ = a.signup_update(SignupMsg::Done);
        let _ = a.signup_update(SignupMsg::PromptDone(Ok(())));
        assert!(matches!(a.screen, Screen::Main));
    }
}
