//! Devices → "Add a device" (this device approves a new one, kex2), after the official
//! `devices/add-device` and the code page on an existing device: computer or phone, then our
//! secret phrase (and QR code) for the new device or a field for the one it shows, then "Add
//! <name>?" before anything is signed. The Keybase password is asked once if the vault has no
//! current key-storage secret (only that secret is kept). "Create a paper key" makes one and
//! shows its phrase once (`devices/paper-key.tsx`): "Yes, I wrote this down." closes it.

use iced::widget::image;

use super::*;

/// The new device's phrase, typed here.
pub const ADD_PHRASE_ID: &str = "add-device-phrase";
/// The Keybase password field.
pub const ADD_PASSWORD_ID: &str = "add-device-password";

#[derive(Debug)]
pub enum AddStage {
    /// Computer or phone?
    Choose,
    /// Checking whether we can approve one, or starting.
    Starting { phone: bool },
    /// The Keybase password is needed (again, if `changed`). Wiped whenever the stage is
    /// replaced or dropped.
    Password { phone: bool, input: Zeroizing<String>, changed: bool, busy: bool },
    /// The account has no password: why, and what to do instead.
    NoPassword(String),
    /// Our phrase is shown; waiting for the new device. `input` (the new device's phrase) is
    /// wiped whenever the stage is replaced or dropped.
    Code { handle: AddDevice, phone: bool, qr: Option<image::Handle>, input: Zeroizing<String>, busy: bool, entered: bool },
    /// The new device connected: add it?
    Confirm { handle: AddDevice, dev: NewDevice, busy: bool },
    /// A new paper key's phrase, shown once (wiped as the stage is dropped).
    PaperShown { phrase: Secret, wrote: bool },
}

/// The "Add a device" dialog. Leaving it (close, lock) stops the exchange.
#[derive(Debug)]
pub struct AddFlow {
    /// Results of an earlier (closed) flow are ignored.
    pub attempt: u64,
    pub stage: AddStage,
    pub error: Option<String>,
    /// "Create a paper key" was chosen (rather than a computer or phone).
    pub paper: bool,
}

impl Drop for AddFlow {
    fn drop(&mut self) {
        // The secret fields wipe themselves (`Zeroizing`).
        match &self.stage {
            AddStage::Code { handle, .. } | AddStage::Confirm { handle, .. } => handle.0.cancel(),
            _ => {}
        }
    }
}

#[derive(Debug, Clone)]
pub enum AddMsg {
    Open,
    Close,
    /// Computer (false) or phone (true).
    Choose(bool),
    Readiness(u64, bool, Res<AddReadiness>),
    PwInput(String),
    PwSubmit,
    PwDone(u64, bool, Res<()>),
    Started(u64, Res<AddDevice>),
    Input(String),
    Submit,
    Entered(u64, Res<()>),
    Hello(u64, Res<NewDevice>),
    /// "Yes, add it" (true) or turn it down.
    Confirm(bool),
    Finished(u64, Res<NewDevice>),
    /// "Create a paper key".
    Paper,
    PaperMade(u64, Res<Secret>),
    Wrote(bool),
}

/// Add-device attempts, numbered from 1.
static ATTEMPTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn clean(e: BackendError) -> String {
    let s = e.0;
    ["device: ", "login: ", "client: "].iter().fold(s, |s, p| s.trim_start_matches(p).to_string())
}

/// What the dialog calls the new device.
pub fn kind(typ: &str) -> &'static str {
    if typ == "mobile" { "phone" } else { "computer" }
}

impl App {
    fn add_flow(&mut self, attempt: u64) -> Option<&mut AddFlow> {
        self.people.devices.add.as_mut().filter(|f| f.attempt == attempt)
    }

    fn add_start(&mut self, n: u64, phone: bool) -> Task<Msg> {
        if self.add_flow(n).is_some_and(|f| f.paper) {
            let fut = self.backend.create_paper_key();
            return self.spawn(fut, move |r| Data::Add(AddMsg::PaperMade(n, r)));
        }
        let fut = self.backend.add_device(phone);
        self.spawn(fut, move |r| Data::Add(AddMsg::Started(n, r)))
    }

    pub(super) fn add_update(&mut self, m: AddMsg) -> Task<Msg> {
        match m {
            AddMsg::Open => {
                if self.people.devices.add.is_none() {
                    let attempt = ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                    self.people.devices.add = Some(AddFlow { attempt, stage: AddStage::Choose, error: None, paper: false });
                    self.people.devices.added = None;
                }
            }
            AddMsg::Close => {
                let busy = matches!(
                    self.people.devices.add.as_ref().map(|f| (&f.stage, f.paper)),
                    Some((AddStage::Confirm { busy: true, .. } | AddStage::Password { busy: true, .. }, _))
                        | Some((AddStage::Starting { .. }, true))
                        | Some((AddStage::PaperShown { wrote: false, .. }, _))
                );
                if busy {
                    return Task::none();
                }
                if let Some(AddFlow { stage: AddStage::Confirm { handle, .. }, .. }) = &self.people.devices.add {
                    // Tell the new device no.
                    let fut = handle.0.finish(false);
                    self.people.devices.add = None;
                    return self.spawn(fut, |_| Data::Done);
                }
                self.people.devices.add = None;
            }
            AddMsg::Choose(phone) => {
                let Some(f) = self.people.devices.add.as_mut() else { return Task::none() };
                if !matches!(f.stage, AddStage::Choose) {
                    return Task::none();
                }
                f.stage = AddStage::Starting { phone };
                f.error = None;
                f.paper = false;
                let n = f.attempt;
                let fut = self.backend.add_device_readiness();
                return self.spawn(fut, move |r| Data::Add(AddMsg::Readiness(n, phone, r)));
            }
            AddMsg::Readiness(n, phone, r) => {
                let Some(f) = self.add_flow(n) else { return Task::none() };
                match r {
                    Ok(AddReadiness::Ready) => return self.add_start(n, phone),
                    Ok(AddReadiness::NeedPassword) | Ok(AddReadiness::PasswordChanged) => {
                        let changed = matches!(r, Ok(AddReadiness::PasswordChanged));
                        f.stage = AddStage::Password { phone, input: Zeroizing::default(), changed, busy: false };
                        return operation::focus(ADD_PASSWORD_ID);
                    }
                    Ok(AddReadiness::NoPassword(why)) => f.stage = AddStage::NoPassword(why),
                    Err(e) => {
                        f.stage = AddStage::Choose;
                        f.error = Some(clean(e));
                    }
                }
            }
            AddMsg::PwInput(s) => {
                if let Some(AddFlow { stage: AddStage::Password { input, busy: false, .. }, error, .. }) =
                    &mut self.people.devices.add
                {
                    set_secret(&mut *input, s);
                    *error = None;
                }
            }
            AddMsg::PwSubmit => {
                let Some(f) = self.people.devices.add.as_mut() else { return Task::none() };
                let n = f.attempt;
                if let AddStage::Password { phone, input, busy, .. } = &mut f.stage
                    && !*busy
                    && !input.is_empty()
                {
                    *busy = true;
                    f.error = None;
                    let phone = *phone;
                    let fut = self.backend.enter_keybase_password(input.clone());
                    return self.spawn(fut, move |r| Data::Add(AddMsg::PwDone(n, phone, r)));
                }
            }
            AddMsg::PwDone(n, phone, r) => {
                let Some(f) = self.add_flow(n) else { return Task::none() };
                match r {
                    Ok(()) => {
                        // Wiped by the stage's drop.
                        f.stage = AddStage::Starting { phone };
                        return self.add_start(n, phone);
                    }
                    Err(e) => {
                        if let AddStage::Password { busy, input, .. } = &mut f.stage {
                            *busy = false;
                            input.zeroize();
                            input.clear();
                        }
                        f.error = Some(clean(e));
                        return operation::focus(ADD_PASSWORD_ID);
                    }
                }
            }
            AddMsg::Started(n, r) => {
                let Some(f) = self.add_flow(n) else {
                    if let Ok(h) = r {
                        h.0.cancel();
                    }
                    return Task::none();
                };
                let AddStage::Starting { phone } = f.stage else { return Task::none() };
                match r {
                    Ok(handle) => {
                        let qr = super::device_login::qr_image(handle.0.phrase());
                        let hello = handle.0.hello();
                        f.stage = AddStage::Code { handle, phone, qr, input: Zeroizing::default(), busy: false, entered: false };
                        return Task::batch([
                            self.spawn(hello, move |r| Data::Add(AddMsg::Hello(n, r))),
                            operation::focus(ADD_PHRASE_ID),
                        ]);
                    }
                    Err(e) => {
                        f.stage = AddStage::Choose;
                        f.error = Some(clean(e));
                    }
                }
            }
            AddMsg::Input(s) => {
                if let Some(AddFlow { stage: AddStage::Code { input, busy: false, entered: false, .. }, error, .. }) =
                    &mut self.people.devices.add
                {
                    set_secret(&mut *input, s);
                    *error = None;
                }
            }
            AddMsg::Submit => {
                let Some(f) = self.people.devices.add.as_mut() else { return Task::none() };
                let n = f.attempt;
                if let AddStage::Code { handle, input, busy, entered, .. } = &mut f.stage
                    && !*busy
                    && !*entered
                    && !input.trim().is_empty()
                {
                    *busy = true;
                    let fut = handle.0.enter_phrase(input.clone());
                    return self.spawn(fut, move |r| Data::Add(AddMsg::Entered(n, r)));
                }
            }
            AddMsg::Entered(n, r) => {
                let Some(f) = self.add_flow(n) else { return Task::none() };
                if let AddStage::Code { busy, entered, input, .. } = &mut f.stage {
                    *busy = false;
                    match r {
                        Ok(()) => {
                            *entered = true;
                            input.zeroize();
                            input.clear();
                        }
                        Err(e) => f.error = Some(clean(e)),
                    }
                }
            }
            AddMsg::Hello(n, r) => {
                let Some(f) = self.add_flow(n) else { return Task::none() };
                let AddStage::Code { handle, .. } = &f.stage else { return Task::none() };
                match r {
                    Ok(dev) => {
                        let handle = handle.clone();
                        // The code stage's typed phrase is wiped as it is dropped.
                        f.stage = AddStage::Confirm { handle, dev, busy: false };
                    }
                    Err(e) => {
                        handle.0.cancel();
                        f.stage = AddStage::Choose;
                        f.error = Some(clean(e));
                    }
                }
            }
            AddMsg::Confirm(yes) => {
                let Some(f) = self.people.devices.add.as_mut() else { return Task::none() };
                let n = f.attempt;
                let AddStage::Confirm { handle, busy, .. } = &mut f.stage else { return Task::none() };
                if *busy {
                    return Task::none();
                }
                if !yes {
                    return self.add_update(AddMsg::Close);
                }
                *busy = true;
                f.error = None;
                let fut = handle.0.finish(true);
                return self.spawn(fut, move |r| Data::Add(AddMsg::Finished(n, r)));
            }
            AddMsg::Paper => {
                let Some(f) = self.people.devices.add.as_mut() else { return Task::none() };
                if !matches!(f.stage, AddStage::Choose) {
                    return Task::none();
                }
                f.stage = AddStage::Starting { phone: false };
                f.error = None;
                f.paper = true;
                let n = f.attempt;
                let fut = self.backend.add_device_readiness();
                return self.spawn(fut, move |r| Data::Add(AddMsg::Readiness(n, false, r)));
            }
            AddMsg::PaperMade(n, r) => {
                let Some(f) = self.add_flow(n) else { return Task::none() };
                match r {
                    Ok(phrase) => f.stage = AddStage::PaperShown { phrase, wrote: false },
                    Err(e) => {
                        f.stage = AddStage::Choose;
                        f.error = Some(clean(e));
                    }
                }
                // The new paper key is in the device list either way (or it will show up).
                return self.update(Msg::People(PeopleMsg::ReloadDevices));
            }
            AddMsg::Wrote(on) => {
                if let Some(AddFlow { stage: AddStage::PaperShown { wrote, .. }, .. }) = &mut self.people.devices.add {
                    *wrote = on;
                }
            }
            AddMsg::Finished(n, r) => {
                let Some(f) = self.add_flow(n) else { return Task::none() };
                match r {
                    Ok(dev) => {
                        self.people.devices.add = None;
                        self.people.devices.added = Some(dev);
                        self.people.devices.revoked = None;
                        return self.update(Msg::People(PeopleMsg::ReloadDevices));
                    }
                    Err(e) => {
                        if let AddStage::Confirm { busy, .. } = &mut f.stage {
                            *busy = false;
                        }
                        f.error = Some(clean(e));
                    }
                }
            }
        }
        Task::none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

    struct Fake {
        cancelled: AtomicBool,
    }

    impl AddDeviceOps for Fake {
        fn phrase(&self) -> &str {
            "abandon ability able about above absent absorb abstract"
        }
        fn enter_phrase(&self, _: Secret) -> BoxFuture<()> {
            Box::pin(async { Ok(()) })
        }
        fn hello(&self) -> BoxFuture<NewDevice> {
            Box::pin(std::future::pending())
        }
        fn finish(&self, _: bool) -> BoxFuture<NewDevice> {
            Box::pin(std::future::pending())
        }
        fn cancel(&self) {
            self.cancelled.store(true, SeqCst);
        }
    }

    fn app() -> App {
        App::new(Handle(Arc::new(crate::mock::MockBackend::new()))).0
    }

    fn stage(a: &App) -> &AddStage {
        &a.people.devices.add.as_ref().expect("dialog open").stage
    }

    fn attempt(a: &App) -> u64 {
        a.people.devices.add.as_ref().unwrap().attempt
    }

    #[test]
    fn password_then_code_then_confirm() {
        let mut a = app();
        let _ = a.add_update(AddMsg::Open);
        let _ = a.add_update(AddMsg::Choose(true));
        assert!(matches!(stage(&a), AddStage::Starting { phone: true }));
        let n = attempt(&a);
        let _ = a.add_update(AddMsg::Readiness(n, true, Ok(AddReadiness::PasswordChanged)));
        assert!(matches!(stage(&a), AddStage::Password { changed: true, .. }));
        let _ = a.add_update(AddMsg::PwInput("secret".into()));
        let _ = a.add_update(AddMsg::PwSubmit);
        assert!(matches!(stage(&a), AddStage::Password { busy: true, .. }));
        // A wrong password: asked again, field wiped.
        let _ = a.add_update(AddMsg::PwDone(n, true, Err(BackendError("device: Invalid password. Server rejected login attempt.".into()))));
        assert!(matches!(stage(&a), AddStage::Password { busy: false, input, .. } if input.is_empty()));
        assert_eq!(a.people.devices.add.as_ref().unwrap().error.as_deref(), Some("Invalid password. Server rejected login attempt."));
        let _ = a.add_update(AddMsg::PwInput("secret".into()));
        let _ = a.add_update(AddMsg::PwSubmit);
        let _ = a.add_update(AddMsg::PwDone(n, true, Ok(())));
        assert!(matches!(stage(&a), AddStage::Starting { phone: true }));
        let fake = Arc::new(Fake { cancelled: false.into() });
        let _ = a.add_update(AddMsg::Started(n, Ok(AddDevice(fake.clone()))));
        assert!(matches!(stage(&a), AddStage::Code { phone: true, qr: Some(_), .. }));
        let _ = a.add_update(AddMsg::Input("zoo zoo".into()));
        let _ = a.add_update(AddMsg::Submit);
        let _ = a.add_update(AddMsg::Entered(n, Ok(())));
        assert!(matches!(stage(&a), AddStage::Code { entered: true, input, .. } if input.is_empty()));
        let dev = NewDevice { name: "Pixel 9".into(), typ: "mobile".into() };
        let _ = a.add_update(AddMsg::Hello(n, Ok(dev.clone())));
        assert!(matches!(stage(&a), AddStage::Confirm { busy: false, .. }));
        assert!(!fake.cancelled.load(SeqCst), "moving to the confirmation keeps the exchange");
        let _ = a.add_update(AddMsg::Confirm(true));
        assert!(matches!(stage(&a), AddStage::Confirm { busy: true, .. }));
        // Busy: the dialog stays.
        let _ = a.add_update(AddMsg::Close);
        assert!(a.people.devices.add.is_some());
        let _ = a.add_update(AddMsg::Finished(n, Ok(dev.clone())));
        assert!(a.people.devices.add.is_none());
        assert_eq!(a.people.devices.added, Some(dev));
    }

    #[test]
    fn no_password_and_stale_results() {
        let mut a = app();
        let _ = a.add_update(AddMsg::Open);
        let _ = a.add_update(AddMsg::Choose(false));
        let n = attempt(&a);
        let _ = a.add_update(AddMsg::Readiness(n, false, Ok(AddReadiness::NoPassword("no password".into()))));
        assert!(matches!(stage(&a), AddStage::NoPassword(w) if w == "no password"));
        let _ = a.add_update(AddMsg::Close);
        // A new dialog ignores the old one's results, and closing it cancels the exchange.
        let _ = a.add_update(AddMsg::Open);
        let _ = a.add_update(AddMsg::Choose(false));
        let m = attempt(&a);
        assert_ne!(n, m);
        let stale = Arc::new(Fake { cancelled: false.into() });
        let _ = a.add_update(AddMsg::Started(n, Ok(AddDevice(stale.clone()))));
        assert!(stale.cancelled.load(SeqCst));
        assert!(matches!(stage(&a), AddStage::Starting { .. }));
        let fake = Arc::new(Fake { cancelled: false.into() });
        let _ = a.add_update(AddMsg::Started(m, Ok(AddDevice(fake.clone()))));
        let _ = a.add_update(AddMsg::Hello(n, Err(BackendError("late".into()))));
        assert!(matches!(stage(&a), AddStage::Code { .. }));
        // The new device failed: back to the choice, with why.
        let _ = a.add_update(AddMsg::Hello(m, Err(BackendError("device: the new device sent a bad link".into()))));
        assert!(matches!(stage(&a), AddStage::Choose));
        assert!(fake.cancelled.load(SeqCst));
        let _ = a.add_update(AddMsg::Close);
        assert!(a.people.devices.add.is_none());
    }
}
