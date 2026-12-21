//! Devices → "Add a device" (this device approves a new one, kex2), after the official
//! `devices/add-device` and the code page on an existing device: computer or phone, then our
//! secret phrase (and QR code) for the new device or a field for the one it shows, then "Add
//! <name>?" before anything is signed. Whether this device can add one is checked first: if
//! the vault has no current key-storage secret, the Keybase password is asked once (only that
//! secret is kept), or, for accounts without a password, the dialog only explains that this
//! device (signed in by an older version) cannot add devices. "Create a paper key" makes one
//! and shows its phrase once (`devices/paper-key.tsx`): "Yes, I wrote this down." closes it.

use iced::widget::image;

use super::*;

/// The new device's phrase, typed here.
pub const ADD_PHRASE_ID: &str = "add-device-phrase";
/// The Keybase password field.
pub const ADD_PASSWORD_ID: &str = "add-device-password";

#[derive(Debug)]
pub enum AddStage {
    /// Checking whether this device can add devices (before anything is offered).
    Checking,
    /// Computer or phone?
    Choose,
    /// Checking whether we can approve one, or starting.
    Starting { phone: bool },
    /// The Keybase password is needed (again, if `changed`). Wiped whenever the stage is
    /// replaced or dropped.
    Password { input: Zeroizing<String>, changed: bool, busy: bool },
    /// This device lacks the key-storage secret and the account has no password: it was
    /// signed in by an older version and cannot add devices (only the explanation is shown).
    /// `fetch_failed`: its login could not get the secret (rather than an older version never
    /// fetching it).
    OldDevice { fetch_failed: bool },
    /// Our phrase is shown; waiting for the new device. `input` (the new device's phrase) is
    /// wiped whenever the stage is replaced or dropped.
    Code { handle: AddDevice, phone: bool, qr: Option<image::Handle>, input: Zeroizing<String>, busy: bool, entered: bool },
    /// The new device connected: add it?
    Confirm { handle: AddDevice, dev: NewDevice, busy: bool },
    /// Approval consumed this exchange, but the device may already have been added.
    ApprovalFailed { name: String },
    /// A new paper key's phrase, shown once (wiped as the stage is dropped).
    PaperShown { key: CreatedPaperKey, wrote: bool, busy: bool },
}

/// The "Add a device" dialog. Leaving it (close, lock) stops the exchange.
#[derive(Debug)]
pub struct AddFlow {
    /// Results of a closed dialog or a failed exchange within it are ignored.
    pub attempt: u64,
    pub stage: AddStage,
    pub error: Option<String>,
    /// "Create a paper key" was chosen (rather than a computer or phone), or the dialog was
    /// opened for it (it is made right after the check).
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
    /// Open the dialog to create a paper key.
    OpenPaper,
    Close,
    /// Computer (false) or phone (true).
    Choose(bool),
    Readiness(u64, Res<AddReadiness>),
    PwInput(String),
    PwSubmit,
    PwDone(u64, Res<()>),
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
    PaperMade(u64, Res<CreatedPaperKey>),
    Wrote(bool),
    PaperSaved(u64, Res<()>),
}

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

    /// Even a failed creation might have published a paper key. Refresh the device
    /// list and any sign-out check after failure or after a saved acknowledgment.
    fn refresh_after_paper_key(&mut self) -> Task<Msg> {
        let mut tasks = vec![self.on_people(PeopleMsg::ReloadDevices)];
        if self.confirm_logout {
            tasks.push(self.check_logout());
        }
        Task::batch(tasks)
    }

    fn add_start(&mut self, n: u64, phone: bool) -> Task<Msg> {
        if self.add_flow(n).is_some_and(|f| f.paper) {
            let fut = self.backend.create_paper_key();
            return self.spawn(fut, move |r| Data::Add(AddMsg::PaperMade(n, r)));
        }
        let fut = self.backend.add_device(phone);
        self.spawn(fut, move |r| Data::Add(AddMsg::Started(n, r)))
    }

    /// This device can add devices: offer the choice, or make the paper key it was opened for.
    fn add_ready(&mut self, n: u64) -> Task<Msg> {
        let Some(f) = self.add_flow(n) else { return Task::none() };
        if f.paper {
            f.stage = AddStage::Starting { phone: false };
            return self.add_start(n, false);
        }
        f.stage = AddStage::Choose;
        Task::none()
    }

    pub(super) fn add_update(&mut self, m: AddMsg) -> Task<Msg> {
        match m {
            AddMsg::Open | AddMsg::OpenPaper => {
                if self.people.devices.add.is_none() {
                    let attempt = self.req();
                    let paper = matches!(m, AddMsg::OpenPaper);
                    self.people.devices.add = Some(AddFlow { attempt, stage: AddStage::Checking, error: None, paper });
                    self.people.devices.added = None;
                    let fut = self.backend.add_device_readiness();
                    return self.spawn(fut, move |r| Data::Add(AddMsg::Readiness(attempt, r)));
                }
            }
            AddMsg::Close => {
                if let Some(AddFlow { attempt, stage: AddStage::PaperShown { key, wrote, busy }, error, .. }) =
                    &mut self.people.devices.add
                {
                    if !*wrote || *busy {
                        return Task::none();
                    }
                    *busy = true;
                    *error = None;
                    let n = *attempt;
                    let fut = self.backend.paper_key_prompt_done(Some(key.id.clone()));
                    return self.spawn(fut, move |r| Data::Add(AddMsg::PaperSaved(n, r)));
                }
                let busy = matches!(
                    self.people.devices.add.as_ref().map(|f| (&f.stage, f.paper)),
                    Some((AddStage::Confirm { busy: true, .. } | AddStage::Password { busy: true, .. }, _))
                        | Some((AddStage::Starting { .. }, true))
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
                return self.add_start(n, phone);
            }
            AddMsg::Readiness(n, r) => {
                let devices = &mut self.people.devices;
                let Some(f) = devices.add.as_mut().filter(|f| f.attempt == n) else { return Task::none() };
                if !matches!(f.stage, AddStage::Checking) {
                    return Task::none();
                }
                if n > devices.readiness_req && let Ok(r) = &r {
                    devices.readiness_req = n;
                    devices.readiness = Some(r.clone());
                }
                match r {
                    Ok(AddReadiness::Ready) => return self.add_ready(n),
                    Ok(AddReadiness::NeedSecret { random_password: true, fetch_failed, .. }) => {
                        f.stage = AddStage::OldDevice { fetch_failed }
                    }
                    Ok(AddReadiness::NeedSecret { changed, random_password: false, .. }) => {
                        f.stage = AddStage::Password { input: Zeroizing::default(), changed, busy: false };
                        return operation::focus(ADD_PASSWORD_ID);
                    }
                    Err(e) => {
                        // Offered anyway: starting checks again and says why it fails.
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
                if let AddStage::Password { input, busy, .. } = &mut f.stage
                    && !*busy
                    && !input.is_empty()
                {
                    *busy = true;
                    f.error = None;
                    let fut = self.backend.enter_keybase_password(input.clone());
                    return self.spawn(fut, move |r| Data::Add(AddMsg::PwDone(n, r)));
                }
            }
            AddMsg::PwDone(n, r) => {
                let Some(f) = self.add_flow(n) else { return Task::none() };
                match r {
                    Ok(()) => {
                        // The password is wiped by the stage's drop.
                        self.people.devices.readiness_req = self.req();
                        self.people.devices.readiness = Some(AddReadiness::Ready);
                        return self.add_ready(n);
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
                        f.error = None;
                    }
                    Err(e) => {
                        // Dropping the old flow cancels it. Its phrase submission can
                        // still finish after a retry has reached the next code page.
                        self.people.devices.add = Some(AddFlow {
                            attempt: self.req(),
                            stage: AddStage::Choose,
                            error: Some(clean(e)),
                            paper: false,
                        });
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
                return self.add_start(n, false);
            }
            AddMsg::PaperMade(n, r) => {
                let Some(f) = self.add_flow(n) else { return Task::none() };
                match r {
                    Ok(key) => f.stage = AddStage::PaperShown { key, wrote: false, busy: false },
                    Err(e) => {
                        f.stage = AddStage::Choose;
                        f.error = Some(clean(e));
                        return self.refresh_after_paper_key();
                    }
                }
            }
            AddMsg::Wrote(on) => {
                if let Some(AddFlow { stage: AddStage::PaperShown { wrote, busy: false, .. }, .. }) = &mut self.people.devices.add {
                    *wrote = on;
                }
            }
            AddMsg::PaperSaved(n, r) => {
                let Some(f) = self.add_flow(n) else { return Task::none() };
                let AddStage::PaperShown { busy, .. } = &mut f.stage else { return Task::none() };
                if !*busy {
                    return Task::none();
                }
                if let Err(e) = r {
                    *busy = false;
                    f.error = Some(clean(e));
                } else {
                    self.people.devices.add = None;
                    return self.refresh_after_paper_key();
                }
            }
            AddMsg::Finished(n, r) => {
                let Some(f) = self.add_flow(n) else { return Task::none() };
                let AddStage::Confirm { handle, dev, busy: true } = &f.stage else { return Task::none() };
                match r {
                    Ok(dev) => {
                        self.people.devices.add = None;
                        self.people.devices.added = Some(dev);
                        self.people.devices.revoked = None;
                    }
                    Err(e) => {
                        // The backend takes the connected device before attempting approval.
                        // A retry needs a fresh pairing, even when the outcome is uncertain.
                        handle.0.cancel();
                        f.stage = AddStage::ApprovalFailed { name: dev.name.clone() };
                        f.error = Some(clean(e));
                    }
                }
                return self.update(Msg::People(PeopleMsg::ReloadDevices));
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
        assert!(matches!(stage(&a), AddStage::Checking));
        let n = attempt(&a);
        // Checked before anything is offered: the password first.
        let need = AddReadiness::NeedSecret { changed: true, random_password: false, fetch_failed: false };
        let _ = a.add_update(AddMsg::Readiness(n, Ok(need)));
        assert!(matches!(stage(&a), AddStage::Password { changed: true, .. }));
        let _ = a.add_update(AddMsg::PwInput("secret".into()));
        let _ = a.add_update(AddMsg::PwSubmit);
        assert!(matches!(stage(&a), AddStage::Password { busy: true, .. }));
        // A wrong password: asked again, field wiped.
        let _ = a.add_update(AddMsg::PwDone(n, Err(BackendError("device: Invalid password. Server rejected login attempt.".into()))));
        assert!(matches!(stage(&a), AddStage::Password { busy: false, input, .. } if input.is_empty()));
        assert_eq!(a.people.devices.add.as_ref().unwrap().error.as_deref(), Some("Invalid password. Server rejected login attempt."));
        let _ = a.add_update(AddMsg::PwInput("secret".into()));
        let _ = a.add_update(AddMsg::PwSubmit);
        let _ = a.add_update(AddMsg::PwDone(n, Ok(())));
        assert!(matches!(stage(&a), AddStage::Choose));
        assert_eq!(a.people.devices.readiness, Some(AddReadiness::Ready));
        let _ = a.add_update(AddMsg::Choose(true));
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
    fn a_failed_approval_retires_the_exchange_and_refreshes_devices_before_a_retry() {
        let mut a = app();
        let fake = Arc::new(Fake { cancelled: false.into() });
        let dev = NewDevice { name: "Laptop".into(), typ: "desktop".into() };
        let n = a.req();
        a.people.devices.add = Some(AddFlow {
            attempt: n,
            stage: AddStage::Confirm { handle: AddDevice(fake.clone()), dev, busy: false },
            error: None,
            paper: false,
        });
        drop(a.add_update(AddMsg::Confirm(true)));
        assert!(matches!(stage(&a), AddStage::Confirm { busy: true, .. }));
        drop(a.add_update(AddMsg::Finished(n, Err(BackendError("device: connection lost".into())))));
        assert!(fake.cancelled.load(SeqCst));
        assert!(a.people.devices.loading && a.people.devices.added.is_none());
        assert!(matches!(stage(&a), AddStage::ApprovalFailed { name } if name == "Laptop"));
        // A queued click cannot reapprove the consumed exchange or replace its error.
        drop(a.add_update(AddMsg::Confirm(true)));
        drop(a.add_update(AddMsg::Choose(false)));
        assert!(matches!(stage(&a), AddStage::ApprovalFailed { .. }));
        assert_eq!(a.people.devices.add.as_ref().unwrap().error.as_deref(), Some("connection lost"));
        drop(a.add_update(AddMsg::Close));
        assert!(a.people.devices.add.is_none());
        drop(a.add_update(AddMsg::Open));
        assert_ne!(attempt(&a), n);
        assert!(matches!(stage(&a), AddStage::Checking));
    }

    #[test]
    fn old_device_and_stale_results() {
        let mut a = app();
        let _ = a.add_update(AddMsg::Open);
        let n = attempt(&a);
        // No password and no key-storage secret: only the explanation, no choice.
        let need = AddReadiness::NeedSecret { changed: false, random_password: true, fetch_failed: true };
        let _ = a.add_update(AddMsg::Readiness(n, Ok(need)));
        assert!(matches!(stage(&a), AddStage::OldDevice { fetch_failed: true }));
        let _ = a.add_update(AddMsg::Choose(false));
        assert!(matches!(stage(&a), AddStage::OldDevice { .. }));
        let _ = a.add_update(AddMsg::Close);
        // A new dialog ignores the old one's results, and closing it cancels the exchange.
        let _ = a.add_update(AddMsg::Open);
        let m = attempt(&a);
        assert_ne!(n, m);
        let _ = a.add_update(AddMsg::Readiness(n, Ok(AddReadiness::Ready)));
        assert!(matches!(stage(&a), AddStage::Checking));
        assert!(matches!(a.people.devices.readiness, Some(AddReadiness::NeedSecret { .. })));
        let _ = a.add_update(AddMsg::Readiness(m, Ok(AddReadiness::Ready)));
        assert!(matches!(stage(&a), AddStage::Choose));
        let _ = a.add_update(AddMsg::Choose(false));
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

    #[test]
    fn a_retried_exchange_ignores_the_previous_phrase_completion() {
        let mut a = app();
        drop(a.add_update(AddMsg::Open));
        let first = attempt(&a);
        drop(a.add_update(AddMsg::Readiness(first, Ok(AddReadiness::Ready))));
        drop(a.add_update(AddMsg::Choose(false)));
        let old = Arc::new(Fake { cancelled: false.into() });
        drop(a.add_update(AddMsg::Started(first, Ok(AddDevice(old.clone())))));
        drop(a.add_update(AddMsg::Input("first phrase".into())));
        drop(a.add_update(AddMsg::Submit));
        assert!(matches!(stage(&a), AddStage::Code { busy: true, .. }));
        drop(a.add_update(AddMsg::Hello(first, Err(BackendError("connection lost".into())))));
        assert!(old.cancelled.load(SeqCst));
        assert_eq!(a.people.devices.add.as_ref().unwrap().error.as_deref(), Some("connection lost"));

        drop(a.add_update(AddMsg::Choose(true)));
        let next = attempt(&a);
        let fresh = Arc::new(Fake { cancelled: false.into() });
        drop(a.add_update(AddMsg::Started(next, Ok(AddDevice(fresh.clone())))));
        drop(a.add_update(AddMsg::Input("second phrase".into())));
        drop(a.add_update(AddMsg::Submit));
        drop(a.add_update(AddMsg::Entered(first, Err(BackendError("stale error".into())))));
        assert!(matches!(stage(&a), AddStage::Code { busy: true, entered: false, input, .. }
            if input.as_str() == "second phrase"));
        assert!(a.people.devices.add.as_ref().unwrap().error.is_none());
        assert_ne!(first, next);

        // The new device can connect independently of a typo in the local field.
        drop(a.add_update(AddMsg::Entered(next, Err(BackendError("invalid input".into())))));
        assert!(a.people.devices.add.as_ref().unwrap().error.is_some());
        let dev = NewDevice { name: "Phone".into(), typ: "mobile".into() };
        drop(a.add_update(AddMsg::Hello(next, Ok(dev))));
        assert!(matches!(stage(&a), AddStage::Confirm { busy: false, .. }));
        assert!(a.people.devices.add.as_ref().unwrap().error.is_none());
        assert!(!fresh.cancelled.load(SeqCst));
    }

    #[test]
    fn opened_for_a_paper_key() {
        let mut a = app();
        let _ = a.add_update(AddMsg::OpenPaper);
        let n = attempt(&a);
        let _ = a.add_update(AddMsg::Readiness(n, Ok(AddReadiness::Ready)));
        assert!(matches!(stage(&a), AddStage::Starting { phone: false }));
        assert!(a.people.devices.add.as_ref().unwrap().paper);
        let key = CreatedPaperKey { id: "p".into(), phrase: Secret::new("visit clever x".into()) };
        let _ = a.add_update(AddMsg::PaperMade(n, Ok(key)));
        assert!(matches!(stage(&a), AddStage::PaperShown { wrote: false, .. }));
        a.confirm_logout = true;
        drop(a.add_update(AddMsg::Close));
        assert!(matches!(stage(&a), AddStage::PaperShown { busy: false, .. }));
        drop(a.add_update(AddMsg::Wrote(true)));
        drop(a.add_update(AddMsg::Close));
        assert!(matches!(stage(&a), AddStage::PaperShown { busy: true, .. }));
        drop(a.add_update(AddMsg::PaperSaved(n, Err(BackendError("disk full".into())))));
        assert!(matches!(stage(&a), AddStage::PaperShown { key, busy: false, .. } if key.id == "p"));
        assert_eq!(a.people.devices.add.as_ref().unwrap().error.as_deref(), Some("disk full"));
        let check = a.logout_req;
        drop(a.add_update(AddMsg::Close));
        drop(a.add_update(AddMsg::PaperSaved(n + 1, Ok(()))));
        assert_eq!(a.logout_req, check);
        assert!(a.people.devices.add.is_some());
        drop(a.add_update(AddMsg::PaperSaved(n, Ok(()))));
        assert!(a.people.devices.add.is_none());
        assert!(a.logout_req > check);
    }

    #[test]
    fn sign_out_needs_a_fresh_safe_check() {
        let mut a = app();
        let _ = a.update(Msg::AskLogout(true));
        let first = a.logout_req;
        // Not checked yet: nothing happens.
        let _ = a.update(Msg::Logout);
        assert!(!a.logout_busy);
        // A newer check started: the older answer is dropped.
        let _ = a.update(Msg::AskLogout(true));
        let safe = LogoutSafety::Confirm { methods: vec![LogoutRecovery { id: "phone".into(), name: "Phone".into(), paper_key: false }] };
        let _ = a.on_data(Data::LogoutCheck(first, Ok(safe.clone())));
        assert!(a.logout_check.is_none());
        let _ = a.on_data(Data::LogoutCheck(a.logout_req, Ok(LogoutSafety::Blocked)));
        let _ = a.update(Msg::Logout);
        assert!(!a.logout_busy, "blocked: no sign-out");
        // The vault's own paper key: only once confirmed written down.
        let n = { let _ = a.check_logout(); a.logout_req };
        let vp = LogoutSafety::Confirm { methods: vec![LogoutRecovery { id: "paper".into(), name: "visit clever".into(), paper_key: true }] };
        let _ = a.on_data(Data::LogoutCheck(n, Ok(vp)));
        let _ = a.update(Msg::Logout);
        assert!(!a.logout_busy);
        let _ = a.update(Msg::LogoutRecovery("paper".into()));
        let _ = a.update(Msg::Logout);
        assert!(a.logout_busy);
        // The backend's recheck refused: nothing deleted, stays signed in, checked again.
        let _ = a.update(Msg::LoggedOut(a.generation, a.logout_req, Err(BackendError("client: Couldn't check that you can sign in again, so nothing was deleted (offline)".into()))));
        assert!(!a.logout_busy);
        assert!(a.logout_check.is_none() && a.logout_req > n);
        assert!(a.logout_error.as_deref().is_some_and(|e| e.starts_with("Couldn't check")));
        assert!(!matches!(a.screen, Screen::Setup(_)));
    }

    #[test]
    fn logout_never_selects_an_active_candidate_automatically() {
        let check = Ok(LogoutSafety::Confirm { methods: vec![LogoutRecovery { id: "paper".into(), name: "a b".into(), paper_key: true }] });
        assert!(!crate::app::logout_allowed(Some(&check), None));
        assert!(crate::app::logout_allowed(Some(&check), Some("paper")));
        assert!(!crate::app::logout_allowed(Some(&check), Some("another-key")));
        assert!(!crate::app::logout_allowed(Some(&Ok(LogoutSafety::Blocked)), Some("paper")));
        assert!(!crate::app::logout_allowed(Some(&Err(BackendError("offline".into()))), Some("paper")));
        assert!(!crate::app::logout_allowed(None, Some("paper")));
    }
}
