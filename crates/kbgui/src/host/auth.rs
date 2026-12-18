//! One human password protects a master vault of independent account keys.
use super::*;
use crate::backend::{BackendError, BoxFuture, Secret, VaultState};
use crate::global_vault::{GlobalVault, MockGlobalVault, PasswordChange};
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Loading,
    Setup,
    Locked,
    Opening,
    Ready,
    Locking,
    Failed,
}

#[derive(Default)]
pub(super) struct Form {
    pub current: String,
    pub new: String,
    pub confirm: String,
    pub error: Option<String>,
    pub busy: bool,
    pub done: bool,
}
impl Drop for Form {
    fn drop(&mut self) {
        self.current.zeroize();
        self.new.zeroize();
        self.confirm.zeroize();
    }
}

pub(super) struct State {
    pub phase: Phase,
    pub session: Option<GlobalVault>,
    pub mock: MockGlobalVault,
    pub form: Form,
    pub password: Option<Form>,
    pub modal_nonce: u64,
    serial: u64,
    opening: Option<u64>,
    closing: usize,
    locks: HashSet<AccountId>,
    pub lock_failed: bool,
    pub deferred_lock: bool,
    pub deferred_quit: bool,
    pub queue: VecDeque<AccountId>,
    pub preparing: Option<(AccountId, u64)>,
}
impl Default for State {
    fn default() -> Self {
        Self {
            phase: Phase::Loading,
            session: None,
            mock: MockGlobalVault::default(),
            form: Form::default(),
            password: None,
            modal_nonce: 0,
            serial: 0,
            opening: None,
            closing: 0,
            locks: HashSet::new(),
            lock_failed: false,
            deferred_lock: false,
            deferred_quit: false,
            queue: VecDeque::new(),
            preparing: None,
        }
    }
}
impl State {
    pub fn changing_password(&self) -> bool {
        self.password.as_ref().is_some_and(|form| form.busy)
    }
    pub fn has_pending_work(&self) -> bool {
        self.opening.is_some() || self.closing > 0 || !self.locks.is_empty()
    }
    pub fn ready(&self) -> bool {
        self.phase == Phase::Ready && self.session.as_ref().is_some_and(GlobalVault::is_open)
    }
    fn next(&mut self) -> u64 {
        self.serial = self.serial.wrapping_add(1);
        self.serial
    }
    #[cfg(test)]
    pub fn testing_ready() -> Self {
        let mut state = Self::default();
        state.session = Some(
            state
                .mock
                .create(Secret::new("password123".into()))
                .unwrap(),
        );
        state.phase = Phase::Ready;
        state
    }
}

#[derive(Clone)]
pub enum AuthMsg {
    Tab(u64, window::Id, bool),
    Escape(u64, window::Id),
    Current(u64, String),
    New(u64, String),
    Confirm(u64, String),
    Submit(u64),
    Opened(u64, Result<GlobalVault, String>),
    Closed,
    AccountLocked(AccountId, Result<(), String>),
    KeyRemoved(Result<(), String>),
    Lock,
    Change(u64),
    CancelChange(u64),
    Changed(u64, Result<PasswordChange, String>),
}
impl std::fmt::Debug for AuthMsg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GlobalAuthentication([redacted])")
    }
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| "The local vault operation could not finish.".to_string())?
}

impl Host {
    pub(super) fn load_global_password(&mut self) -> Task<Msg> {
        self.auth.form = Form::default();
        let presence = if self.mock {
            if !cfg!(test)
                && std::env::var("RUSTKEYBASE_MOCK").as_deref() == Ok("locked")
                && self.auth.mock.presence() == Ok(false)
            {
                match self.auth.mock.create(Secret::new("password123".into())) {
                    Ok(session) => session.close(),
                    Err(error) => {
                        self.auth.phase = Phase::Failed;
                        self.auth.form.error = Some(error);
                        return Task::none();
                    }
                }
            }
            self.auth.mock.presence()
        } else {
            self.global_path()
                .and_then(|path| GlobalVault::presence(&path))
        };
        match presence {
            Ok(true) => self.auth.phase = Phase::Locked,
            Ok(false) => self.auth.phase = Phase::Setup,
            Err(error) => {
                self.auth.phase = Phase::Failed;
                self.auth.form.error = Some(error);
            }
        }
        self.auth.modal_nonce = self.auth.modal_nonce.wrapping_add(1);
        iced::widget::operation::focus("global-password")
    }

    fn global_path(&self) -> Result<PathBuf, String> {
        self.store
            .as_ref()
            .ok_or_else(|| "The account list is unavailable.".to_string())?
            .global_vault_path()
            .map_err(|e| format!("Could not open app security storage: {e}"))
    }

    pub(super) fn global_auth(&mut self, message: AuthMsg) -> Task<Msg> {
        let modal = self.auth.ready() && self.auth.password.as_ref().is_some_and(|form| !form.done);
        let accepts_field = match &message {
            AuthMsg::Current(nonce, _) => {
                *nonce == self.auth.modal_nonce
                    && !self.closing
                    && (modal || self.auth.phase == Phase::Locked)
            }
            AuthMsg::New(nonce, _) | AuthMsg::Confirm(nonce, _) => {
                *nonce == self.auth.modal_nonce
                    && !self.closing
                    && (modal || self.auth.phase == Phase::Setup)
            }
            _ => true,
        };
        if !accepts_field {
            if let AuthMsg::Current(_, mut value)
            | AuthMsg::New(_, mut value)
            | AuthMsg::Confirm(_, mut value) = message
            {
                value.zeroize();
            }
            return Task::none();
        }
        match message {
            AuthMsg::Tab(nonce, window, back)
                if nonce == self.auth.modal_nonce
                    && window == self.main_window
                    && !self.closing
                    && (self.auth.ready()
                        && self.auth.password.as_ref().is_some_and(|form| !form.busy)
                        || matches!(self.auth.phase, Phase::Setup | Phase::Locked)
                            && !self.auth.form.busy) =>
            {
                return if back {
                    iced::widget::operation::focus_previous()
                } else {
                    iced::widget::operation::focus_next()
                };
            }
            AuthMsg::Escape(nonce, window)
                if nonce == self.auth.modal_nonce
                    && window == self.main_window
                    && !self.closing =>
            {
                return self.global_auth(AuthMsg::CancelChange(nonce));
            }
            AuthMsg::Current(_, value) => {
                let form = self.auth.password.as_mut().unwrap_or(&mut self.auth.form);
                if !form.busy {
                    form.current.zeroize();
                    form.current = value;
                    form.error = None;
                    form.done = false;
                } else {
                    let mut value = value;
                    value.zeroize();
                }
            }
            AuthMsg::New(_, value) => {
                let form = self.auth.password.as_mut().unwrap_or(&mut self.auth.form);
                if !form.busy {
                    form.new.zeroize();
                    form.new = value;
                    form.error = None;
                    form.done = false;
                } else {
                    let mut value = value;
                    value.zeroize();
                }
            }
            AuthMsg::Confirm(_, value) => {
                let form = self.auth.password.as_mut().unwrap_or(&mut self.auth.form);
                if !form.busy {
                    form.confirm.zeroize();
                    form.confirm = value;
                    form.error = None;
                    form.done = false;
                } else {
                    let mut value = value;
                    value.zeroize();
                }
            }
            AuthMsg::Submit(nonce)
                if nonce == self.auth.modal_nonce
                    && !self.closing
                    && !self.auth.has_pending_work()
                    && matches!(self.auth.phase, Phase::Setup | Phase::Locked)
                    && !self.auth.form.busy =>
            {
                let create = self.auth.phase == Phase::Setup;
                let form = &mut self.auth.form;
                if create
                    && (form.new.chars().count() < app::MIN_PASSWORD || form.new != form.confirm)
                {
                    form.error = Some(if form.new != form.confirm {
                        "The passwords do not match.".into()
                    } else {
                        format!("Use at least {} characters.", app::MIN_PASSWORD)
                    });
                    return Task::none();
                }
                let password = Secret::new(if create {
                    std::mem::take(&mut form.new)
                } else {
                    std::mem::take(&mut form.current)
                });
                form.confirm.zeroize();
                form.busy = true;
                form.error = None;
                self.auth.phase = Phase::Opening;
                let request = self.auth.next();
                self.auth.opening = Some(request);
                let mock = self.auth.mock.clone();
                let path = if self.mock {
                    Ok(None)
                } else {
                    self.global_path().map(Some)
                };
                return Task::perform(
                    blocking(move || match path? {
                        Some(path) if create => GlobalVault::create(&path, password),
                        Some(path) => GlobalVault::open(&path, password),
                        None if create => mock.create(password),
                        None => mock.open(password),
                    }),
                    move |result| Msg::Global(AuthMsg::Opened(request, result)),
                );
            }
            AuthMsg::Opened(request, result) => {
                if self.auth.opening != Some(request) {
                    if let Ok(session) = result {
                        return self.close_global_session(session);
                    }
                    return Task::none();
                }
                self.auth.opening = None;
                if self.closing || self.auth.phase != Phase::Opening {
                    if let Ok(session) = result {
                        return self.close_global_session(session);
                    }
                    return self.finish_global_lock();
                }
                self.auth.form.busy = false;
                match result {
                    Ok(session) => {
                        self.auth.session = Some(session);
                        self.auth.phase = Phase::Ready;
                        self.auth.form = Form::default();
                        self.epoch = self.epoch.wrapping_add(1);
                        self.auth.queue = self
                            .entries
                            .iter()
                            .filter(|e| !e.retired && Some(e.id) == self.active)
                            .chain(
                                self.entries
                                    .iter()
                                    .filter(|e| !e.retired && Some(e.id) != self.active),
                            )
                            .map(|e| e.id)
                            .collect();
                        return self.prepare_next_account();
                    }
                    Err(error) => {
                        self.auth.form.error = Some(error);
                        self.auth.phase = if self.mock {
                            if self.auth.mock.presence().unwrap_or(true) {
                                Phase::Locked
                            } else {
                                Phase::Setup
                            }
                        } else {
                            self.global_path()
                                .and_then(|p| GlobalVault::presence(&p))
                                .map_or(Phase::Locked, |exists| {
                                    if exists { Phase::Locked } else { Phase::Setup }
                                })
                        };
                        return iced::widget::operation::focus("global-password");
                    }
                }
            }
            AuthMsg::Lock => return self.lock_every_account(),
            AuthMsg::AccountLocked(id, result) => {
                self.auth.locks.remove(&id);
                if let Err(error) = result {
                    self.auth.form.error = Some(error);
                    self.auth.phase = Phase::Failed;
                    self.auth.lock_failed = true;
                }
                return self.finish_global_lock();
            }
            AuthMsg::KeyRemoved(Err(error)) if self.auth.ready() => {
                self.error = Some(format!(
                    "The account was removed, but its unused encryption key could not be pruned: {error}"
                ))
            }
            AuthMsg::Closed => {
                self.auth.closing = self.auth.closing.saturating_sub(1);
                return self.finish_global_lock();
            }
            AuthMsg::Change(nonce) if nonce == self.auth.modal_nonce && self.auth.ready() => {
                let Some(form) = &mut self.auth.password else {
                    return Task::none();
                };
                if form.busy || form.done {
                    return Task::none();
                }
                if form.new.chars().count() < app::MIN_PASSWORD || form.new != form.confirm {
                    form.error = Some(if form.new != form.confirm {
                        "The new passwords do not match.".into()
                    } else {
                        format!("Use at least {} characters.", app::MIN_PASSWORD)
                    });
                    return Task::none();
                }
                let session = self.auth.session.as_ref().unwrap().clone();
                let current = Secret::new(std::mem::take(&mut form.current));
                let new = Secret::new(std::mem::take(&mut form.new));
                form.confirm.zeroize();
                form.busy = true;
                form.error = None;
                return Task::perform(
                    blocking(move || session.change_password(current, new)),
                    move |result| Msg::Global(AuthMsg::Changed(nonce, result)),
                );
            }
            AuthMsg::Changed(nonce, result) if nonce == self.auth.modal_nonce => {
                if let Some(form) = &mut self.auth.password {
                    form.busy = false;
                    match result {
                        Ok(PasswordChange::Changed) => form.done = true,
                        Ok(PasswordChange::ChangedDurabilityWarning) => {
                            form.done = true;
                            form.error = Some("The new password is active, but the filesystem could not confirm durability. Keep the new password and retry saving after storage recovers.".into());
                        }
                        Err(error) => form.error = Some(error),
                    }
                }
                if std::mem::take(&mut self.auth.deferred_quit) {
                    self.auth.deferred_lock = false;
                    return self.quit();
                }
                if std::mem::take(&mut self.auth.deferred_lock) {
                    return self.lock_every_account();
                }
            }
            AuthMsg::CancelChange(nonce)
                if nonce == self.auth.modal_nonce
                    && self.auth.password.as_ref().is_some_and(|f| !f.busy) =>
            {
                self.auth.password = None;
                self.auth.modal_nonce = self.auth.modal_nonce.wrapping_add(1);
                self.epoch = self.epoch.wrapping_add(1);
                let active = self.active;
                return Task::batch(self.entries.iter_mut().map(|entry| {
                    scoped(
                        entry.id,
                        self.epoch,
                        entry
                            .app
                            .set_foreground(Some(entry.id) == active, self.focused),
                    )
                }));
            }
            _ => {}
        }
        Task::none()
    }

    pub(super) fn open_global_password(&mut self) -> Task<Msg> {
        if !self.auth.ready() {
            return Task::none();
        }
        self.menu = false;
        self.epoch = self.epoch.wrapping_add(1);
        self.auth.modal_nonce = self.auth.modal_nonce.wrapping_add(1);
        self.auth.password = Some(Form::default());
        let mut tasks: Vec<_> = self
            .entries
            .iter_mut()
            .map(|entry| {
                scoped(
                    entry.id,
                    self.epoch,
                    entry.app.set_foreground(false, self.focused),
                )
            })
            .collect();
        tasks.push(iced::widget::operation::focus("global-password"));
        Task::batch(tasks)
    }

    fn close_global_session(&mut self, session: GlobalVault) -> Task<Msg> {
        session.begin_close();
        self.auth.closing += 1;
        Task::perform(
            async move {
                let _ = tokio::task::spawn_blocking(move || session.close()).await;
            },
            |_| Msg::Global(AuthMsg::Closed),
        )
    }

    pub(super) fn lock_every_account(&mut self) -> Task<Msg> {
        if self.auth.changing_password() {
            self.auth.deferred_lock = true;
            return Task::none();
        }
        if self.auth.phase == Phase::Locking {
            return Task::none();
        }
        self.auth.lock_failed = false;
        self.auth.phase = Phase::Locking;
        self.auth.form = Form::default();
        if self.vault_write_failed() {
            let unlock = if self.auth.password.as_ref().is_some_and(|form| form.done) {
                "unlock with your new app password"
            } else { "unlock again" };
            self.auth.form.error = Some(format!("Storage could not confirm a recent local change. Check your disk, {unlock}, and review scheduled messages before retrying."));
        }
        self.auth.password = None;
        self.auth.modal_nonce = self.auth.modal_nonce.wrapping_add(1);
        self.auth.queue.clear();
        self.auth.preparing = None;
        self.epoch = self.epoch.wrapping_add(1);
        self.menu = false;
        let mut tasks = Vec::new();
        if let Some(session) = self.auth.session.take() {
            tasks.push(self.close_global_session(session));
        }
        for entry in &mut self.entries {
            let effects = entry.app.begin_global_lock();
            tasks.push(scoped(entry.id, self.epoch, effects));
            if self.auth.locks.insert(entry.id) {
                let backend = entry.app.backend.clone();
                let notifications = entry.app.global_notification_fence();
                let id = entry.id;
                tasks.push(Task::perform(
                    async move {
                        let (_, result) = tokio::join!(notifications, backend.lock());
                        result.map_err(|e| e.0)
                    },
                    move |r| Msg::Global(AuthMsg::AccountLocked(id, r)),
                ));
            }
        }
        tasks.push(self.sync_popups());
        tasks.push(self.finish_global_lock());
        Task::batch(tasks)
    }

    fn finish_global_lock(&mut self) -> Task<Msg> {
        if self.auth.phase == Phase::Locking
            && self.auth.locks.is_empty()
            && self.auth.closing == 0
            && self.auth.opening.is_none()
        {
            self.auth.phase = Phase::Locked;
            self.auth.form.busy = false;
            return iced::widget::operation::focus("global-password");
        }
        Task::none()
    }

    pub(super) fn discard_account_key(&self, id: AccountId) -> Task<Msg> {
        let Some(session) = self.auth.session.clone() else {
            return Task::none();
        };
        Task::perform(blocking(move || session.remove_account(id)), |result| {
            Msg::Global(AuthMsg::KeyRemoved(result))
        })
    }

    pub(super) fn enqueue_account(&mut self, id: AccountId) -> Task<Msg> {
        if !self.auth.ready()
            || self
                .auth
                .preparing
                .is_some_and(|(current, _)| current == id)
        {
            return Task::none();
        }
        if !self.auth.queue.contains(&id) {
            self.auth.queue.push_back(id);
        }
        self.prepare_next_account()
    }

    pub(super) fn managed_account_finished(&mut self, id: AccountId) -> Task<Msg> {
        if let Some((current, request)) = self.auth.preparing
            && current == id
            && self.index(id).is_none_or(|i| {
                self.entries[i].retired
                    || !self.entries[i].app.managed_vault_pending(request)
                    || matches!(self.entries[i].app.screen, Screen::Revoked(_))
            })
        {
            self.auth.preparing = None;
            return self.prepare_next_account();
        }
        Task::none()
    }

    fn prepare_next_account(&mut self) -> Task<Msg> {
        if !self.auth.ready() || self.auth.preparing.is_some() {
            return Task::none();
        }
        let Some(id) = self.auth.queue.pop_front() else {
            return Task::none();
        };
        let Some(index) = self.index(id).filter(|i| !self.entries[*i].retired) else {
            return self.prepare_next_account();
        };
        if self.entries[index].app.is_signed_in() {
            return self.prepare_next_account();
        }
        let session = self.auth.session.as_ref().unwrap().clone();
        let retired = self
            .store
            .as_ref()
            .unwrap()
            .retired_accounts();
        let backend = self.entries[index].app.backend.clone();
        let named = self.store.as_ref().unwrap().entries().iter()
            .find(|entry| entry.id == id).is_some_and(|entry| entry.username.is_some());
        // A confirmed removal can finish in the core while its UI completion is lost.
        // Preserve the retirement marker's guarantee: never create new credentials in
        // that slot, and only let an accepted managed callback retire the registry ID.
        let retiring = self.store.as_ref().unwrap().is_retiring(id).map_err(|_| {
            BackendError(
                "The account removal state could not be checked. Its files were preserved.".into(),
            )
        });
        let request = self.auth.next();
        self.auth.preparing = Some((id, request));
        let future: BoxFuture<app::ManagedVaultResult> = Box::pin(async move {
            let retiring = retiring?;
            backend.lock().await?;
            let state = backend.vault_state().await?;
            if matches!(state, VaultState::Missing) && retiring {
                return Ok(app::ManagedVaultResult::MissingRetiring);
            }
            if matches!(state, VaultState::Missing) && named {
                return Err(BackendError("This account's vault is missing. Restore its vault before unlocking; its encryption key has been preserved.".into()));
            }
            let key = blocking(move|| {
                session.prune_accounts(&retired)?;
                match state {
                    VaultState::Missing => session.account_key(id),
                    VaultState::Locked => session.get_account_key(id)?.ok_or_else(||"The account's encryption key is missing from the app vault. Its files were kept.".into()),
                }
            }).await.map_err(BackendError)?;
            let account = match state {
                VaultState::Missing => {
                    backend.create_vault(key).await?;
                    backend.finish_login().await?
                }
                VaultState::Locked => backend.unlock(key).await?,
            };
            Ok(app::ManagedVaultResult::Ready(account))
        });
        let task = self.entries[index].app.begin_managed_vault(request, future);
        scoped(id, self.epoch, task)
    }
}
