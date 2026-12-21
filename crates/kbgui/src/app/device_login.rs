//! Logging in with another device (kex2), as the official "Authorize this computer" flow: the
//! login form's device mode (username, this computer's name, the other device's type), then the
//! code page: this computer's secret phrase and its QR code for the other device, and a field for
//! the phrase the other device shows (either works).

use iced::widget::image;
use kbcore::qr::{Ecc, QrCode};

use super::*;

/// The phrase typed here: one field on the code page.
pub const PHRASE_ID: &str = "kex2-phrase";
/// QR module size in pixels, and the quiet zone in modules.
const QR_SCALE: usize = 6;
const QR_QUIET: usize = 4;

/// Results carry the attempt they belong to: one of a cancelled or replaced attempt is
/// ignored (a late success still logs in, as the account now exists).
#[derive(Debug, Clone)]
pub enum LinkMsg {
    /// Login form: use another device instead of a paper key (or back).
    Toggle,
    /// Login form: the other device is a phone (or a computer).
    Phone(bool),
    Started(u64, Res<DeviceLogin>),
    /// Code page: the other device's phrase being typed.
    Input(String),
    Submit,
    Entered(u64, Res<()>),
    Cancel,
    Done(u64, Res<Account>),
    /// After unlocking (or Retry): settle an interrupted login, then show the account.
    Finish,
    Finished(Res<Option<Account>>),
}

/// Device login attempts, numbered from 1.
static ATTEMPTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn next_attempt() -> u64 {
    ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
}

/// The code page.
#[derive(Debug)]
pub struct LinkPage {
    pub attempt: u64,
    pub login: DeviceLogin,
    /// The login form, kept to go back to.
    pub form: Form,
    pub qr: Option<image::Handle>,
    /// The other device's phrase, as typed here.
    pub input: String,
    pub error: Option<String>,
    pub busy: bool,
    /// A phrase typed here was accepted: connecting to the other device.
    pub entered: bool,
}

impl Drop for LinkPage {
    fn drop(&mut self) {
        // Leaving the page any way (cancel, lock, quit) stops the exchange.
        self.login.0.cancel();
        self.input.zeroize();
    }
}

/// The phrase as a QR code image (dark on white, whatever the theme), as the official app
/// draws it: version 4, error correction L.
pub fn qr_image(phrase: &str) -> Option<image::Handle> {
    let q = QrCode::encode_with(phrase.as_bytes(), Ecc::Low, 4, None)?;
    let n = (q.size + 2 * QR_QUIET) * QR_SCALE;
    let mut px = Zeroizing::new(Vec::with_capacity(n * n * 4));
    for y in 0..n {
        for x in 0..n {
            let (mx, my) = (x / QR_SCALE, y / QR_SCALE);
            let dark = mx >= QR_QUIET && my >= QR_QUIET && q.get(mx - QR_QUIET, my - QR_QUIET);
            let v = if dark { 0 } else { 255 };
            px.extend([v, v, v, 255]);
        }
    }
    Some(image::Handle::from_rgba(n as u32, n as u32, px.to_vec()))
}

fn clean(e: BackendError) -> String {
    e.0.trim_start_matches("login: ").to_string()
}

impl App {
    pub(super) fn link_update(&mut self, m: LinkMsg) -> Task<Msg> {
        match m {
            LinkMsg::Toggle => {
                if let Screen::Login(f) = &mut self.screen
                    && !f.busy
                {
                    f.device = !f.device;
                    f.error = None;
                }
            }
            LinkMsg::Phone(p) => {
                if let Screen::Login(f) = &mut self.screen
                    && !f.busy
                {
                    f.phone = p;
                }
            }
            LinkMsg::Started(n, Ok(login)) => {
                if let Screen::Login(f) = &mut self.screen
                    && f.busy
                    && f.link_attempt == n
                {
                    let mut form = std::mem::take(f);
                    form.busy = false;
                    let qr = qr_image(login.0.phrase());
                    let finish = login.0.finish();
                    self.screen = Screen::DeviceLink(LinkPage {
                        attempt: n,
                        login,
                        form,
                        qr,
                        input: String::new(),
                        error: None,
                        busy: false,
                        entered: false,
                    });
                    return self.credential(finish, move |r| Msg::Link(LinkMsg::Done(n, r)));
                }
                login.0.cancel();
            }
            LinkMsg::Started(n, Err(e)) => {
                if let Screen::Login(f) = &mut self.screen
                    && f.busy
                    && f.link_attempt == n
                {
                    f.busy = false;
                    f.error = Some(clean(e));
                }
            }
            LinkMsg::Input(s) => {
                if let Screen::DeviceLink(p) = &mut self.screen
                    && !p.busy
                    && !p.entered
                {
                    set_secret(&mut p.input, s);
                    p.error = None;
                }
            }
            LinkMsg::Submit => {
                if let Screen::DeviceLink(p) = &mut self.screen
                    && !p.busy
                    && !p.entered
                    && !p.input.trim().is_empty()
                {
                    p.busy = true;
                    let n = p.attempt;
                    let fut = p.login.0.enter_phrase(Zeroizing::new(p.input.clone()));
                    return self.credential(fut, move |r| Msg::Link(LinkMsg::Entered(n, r)));
                }
            }
            LinkMsg::Entered(n, r) => {
                if let Screen::DeviceLink(p) = &mut self.screen
                    && p.attempt == n
                {
                    p.busy = false;
                    match r {
                        Ok(()) => {
                            p.entered = true;
                            p.input.zeroize();
                            p.input.clear();
                        }
                        Err(e) => p.error = Some(clean(e)),
                    }
                }
            }
            LinkMsg::Cancel => {
                if let Screen::DeviceLink(p) = &mut self.screen {
                    self.screen = Screen::Login(std::mem::take(&mut p.form));
                    return operation::focus(FIRST_FIELD);
                }
            }
            LinkMsg::Finish => {
                if !matches!(self.screen, Screen::Finishing { busy: true, .. }) {
                    self.screen = Screen::Finishing { busy: true, error: None };
                    let fut = self.backend.finish_login();
                    return self.credential(fut, |r| Msg::Link(LinkMsg::Finished(r)));
                }
            }
            LinkMsg::Finished(r) => return self.finished(r),
            LinkMsg::Done(n, r) => {
                let current = matches!(&self.screen, Screen::DeviceLink(p) if p.attempt == n);
                let at_login = matches!(self.screen, Screen::Login(_) | Screen::DeviceLink(_));
                match r {
                    // This computer is now a device of the account, whichever attempt added it.
                    Ok(acct) if at_login => return self.enter_main(acct),
                    Ok(_) => {}
                    Err(_) if !current => {}
                    Err(e) => {
                        if let Screen::DeviceLink(p) = &mut self.screen {
                            let mut form = std::mem::take(&mut p.form);
                            form.error = Some(clean(e));
                            self.screen = Screen::Login(form);
                        }
                    }
                }
            }
        }
        Task::none()
    }

    fn finished(&mut self, r: Res<Option<Account>>) -> Task<Msg> {
        if !matches!(self.screen, Screen::Finishing { busy: true, .. }) {
            return Task::none();
        }
        match r {
            // An account created here whose paper key step was left unfinished (restart, crash,
            // or an interrupted sign-up finished now) opens on that step: checked before the
            // app opens.
            Ok(Some(acct)) => {
                let fut = self.backend.paper_key_prompt();
                self.credential(fut, move |r| Msg::Signup(SignupMsg::Prompt(acct.clone(), r)))
            }
            Ok(None) => {
                let mut f = Form::login();
                f.error = Some(
                    "The earlier login was interrupted before this computer was added to your account. Please log in again."
                        .into(),
                );
                self.screen = Screen::Login(f);
                operation::focus(FIRST_FIELD)
            }
            Err(e) => {
                self.screen = Screen::Finishing { busy: false, error: Some(clean(e)) };
                Task::none()
            }
        }
    }

    /// Login form in device mode: start the exchange.
    pub(super) fn submit_device_login(&mut self) -> Task<Msg> {
        let b = self.backend.clone();
        let Screen::Login(f) = &mut self.screen else {
            return Task::none();
        };
        if f.busy {
            return Task::none();
        }
        if f.a.trim().is_empty() {
            f.error = Some("Please enter a username.".into());
            return Task::none();
        }
        if let Err(e) = kbcore::provision::check_device_name(&f.c) {
            f.error = Some(e.to_string().trim_start_matches("login: ").to_string());
            return Task::none();
        }
        f.busy = true;
        f.error = None;
        let n = next_attempt();
        f.link_attempt = n;
        let fut = b.device_login(f.a.trim().to_string(), f.c.trim().to_string(), f.phone);
        self.credential(fut, move |r| Msg::Link(LinkMsg::Started(n, r)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        cancelled: std::sync::atomic::AtomicBool,
    }

    impl DeviceLoginOps for Fake {
        fn phrase(&self) -> &str {
            "abandon ability able about above absent absorb abstract"
        }
        fn enter_phrase(&self, _: Secret) -> BoxFuture<()> {
            Box::pin(async { Ok(()) })
        }
        fn finish(&self) -> BoxFuture<Account> {
            Box::pin(std::future::pending())
        }
        fn cancel(&self) {
            self.cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn app() -> App {
        App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new()))).0
    }

    #[test]
    fn interrupted_paper_login_leaves_the_editable_form_for_the_staged_account() {
        let mut a = app();
        let mut form = Form::login();
        form.a = "bob".into();
        form.b = "a different synthetic paper phrase".into();
        form.busy = true;
        a.screen = Screen::Login(form);
        drop(a.update(Msg::LoginFailed(BackendError("connection interrupted".into()), Ok(Some(Account { username: "alice".into() })))));
        assert!(matches!(&a.screen, Screen::Finishing { busy: false, error: Some(error) } if error == "connection interrupted"));
        assert_eq!(a.account_label.as_deref(), Some("alice"));
        drop(a.update(Msg::FieldA("charlie".into())));
        assert!(matches!(a.screen, Screen::Finishing { .. }));
    }

    #[test]
    fn code_page_round_trip() {
        let mut a = app();
        a.screen = Screen::Login(Form::login());
        let _ = a.link_update(LinkMsg::Toggle);
        let _ = a.update(Msg::FieldA("alice".into()));
        let _ = a.link_update(LinkMsg::Phone(true));
        let _ = a.submit();
        assert!(matches!(&a.screen, Screen::Login(f) if f.busy && f.device && f.phone));
        let n = match &a.screen {
            Screen::Login(f) => f.link_attempt,
            _ => unreachable!(),
        };
        let fake = std::sync::Arc::new(Fake { cancelled: false.into() });
        let _ = a.link_update(LinkMsg::Started(n, Ok(DeviceLogin(fake.clone()))));
        let Screen::DeviceLink(pg) = &a.screen else { panic!("no code page") };
        assert!(pg.qr.is_some() && !pg.form.busy);
        let _ = a.link_update(LinkMsg::Input("zoo zoo".into()));
        let _ = a.link_update(LinkMsg::Submit);
        let _ = a.link_update(LinkMsg::Entered(n, Err(BackendError("login: Wrong secret phrase. Please try again.".into()))));
        let Screen::DeviceLink(pg) = &a.screen else { panic!("no code page") };
        assert_eq!(pg.error.as_deref(), Some("Wrong secret phrase. Please try again."));
        // A failed exchange goes back to the form with the error; leaving the page cancels.
        let _ = a.link_update(LinkMsg::Done(n, Err(BackendError("login: the other device is not an active device of this account".into()))));
        let Screen::Login(f) = &a.screen else { panic!("not back at the form") };
        assert!(f.device && f.a == "alice" && f.error.as_deref().unwrap().starts_with("the other device"));
        assert!(fake.cancelled.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn an_interrupted_login_is_finished_or_explained() {
        let mut a = app();
        let acct = || Account { username: "alice".into() };
        let _ = a.update(Msg::Unlocked(Ok(Some(acct()))));
        assert!(matches!(a.screen, Screen::Finishing { busy: true, error: None }));
        // Not confirmed yet: explained, with Retry.
        let _ = a.link_update(LinkMsg::Finished(Err(BackendError("login: not on the account yet".into()))));
        assert!(matches!(&a.screen, Screen::Finishing { busy: false, error: Some(e) } if e == "not on the account yet"));
        let _ = a.link_update(LinkMsg::Finish);
        assert!(matches!(a.screen, Screen::Finishing { busy: true, error: None }));
        // It can no longer be added: back to the login form, saying why.
        let _ = a.link_update(LinkMsg::Finished(Ok(None)));
        assert!(matches!(&a.screen, Screen::Login(f) if f.error.as_deref().is_some_and(|e| e.contains("log in again"))));
        // A stale result does not leave the form.
        let _ = a.link_update(LinkMsg::Finished(Ok(Some(acct()))));
        assert!(matches!(a.screen, Screen::Login(_)));
        // Confirmed: the app opens.
        let _ = a.link_update(LinkMsg::Finish);
        let _ = a.link_update(LinkMsg::Finished(Ok(Some(acct()))));
        // After asking whether a sign-up's paper key step is still to do.
        assert!(matches!(a.screen, Screen::Finishing { busy: true, .. }));
        let _ = a.signup_update(SignupMsg::Prompt(acct(), Ok(false)));
        assert!(matches!(a.screen, Screen::Main));
    }

    #[test]
    fn late_results_of_a_cancelled_attempt_are_ignored() {
        let mut a = app();
        a.screen = Screen::Login(Form::login());
        let _ = a.link_update(LinkMsg::Toggle);
        let _ = a.update(Msg::FieldA("alice".into()));
        let attempt = |a: &mut App| {
            let _ = a.submit();
            let n = match &a.screen {
                Screen::Login(f) => f.link_attempt,
                _ => unreachable!(),
            };
            let fake = std::sync::Arc::new(Fake { cancelled: false.into() });
            let _ = a.link_update(LinkMsg::Started(n, Ok(DeviceLogin(fake))));
            n
        };
        let first = attempt(&mut a);
        let _ = a.link_update(LinkMsg::Cancel);
        // A late start of the cancelled attempt does not open a page.
        let _ = a.link_update(LinkMsg::Started(first, Err(BackendError("late".into()))));
        assert!(matches!(&a.screen, Screen::Login(f) if f.error.is_none()));
        let second = attempt(&mut a);
        assert_ne!(first, second);
        // The first attempt's failure and phrase result leave the second alone.
        let _ = a.link_update(LinkMsg::Done(first, Err(BackendError("login: cancelled".into()))));
        let _ = a.link_update(LinkMsg::Entered(first, Ok(())));
        let Screen::DeviceLink(p) = &a.screen else { panic!("the second page was closed") };
        assert!(p.attempt == second && !p.entered && p.error.is_none());
        let _ = a.link_update(LinkMsg::Done(second, Err(BackendError("login: timed out".into()))));
        assert!(matches!(&a.screen, Screen::Login(f) if f.error.as_deref() == Some("timed out")));
    }
}
