//! One main window, several isolated account sessions. Service subscriptions remain live
//! when an account is hidden; rendered callbacks and runtime effects carry a display epoch.

use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iced::futures::StreamExt;
use iced::widget::{button, column, container, mouse_area, row, scrollable, space, stack, text};
use iced::{Alignment, Color, Element, Fill, Subscription, Task, window};
use iced_runtime::{Action, clipboard, system};
use zeroize::Zeroize;

use crate::accounts::{AccountId, AccountRecord, AccountStore, MAX_ACCOUNTS};
use crate::app::{self, App, Msg as AppMsg, PopupMsg, Screen};
use crate::backend::Handle;
use crate::settings::UiSettings;
use crate::style::{self, Pal};

mod auth;
mod auth_view;
mod roster;
#[cfg(test)]
mod roster_tests;
#[cfg(test)]
mod auth_tests;
#[cfg(test)]
mod focus_tests;
use auth::AuthMsg;

const MAX_POPUPS: usize = 3;

struct Entry {
    id: AccountId,
    app: App,
    /// Derived attention, independently of the count of all unread messages.
    activity: bool,
    revocation_seen: bool,
    /// An explicitly forgotten slot drains clipboard cleanup without retaining a selector
    /// entry, an authenticated event subscription, or a usable credential form.
    retired: bool,
    pending_username: Option<String>,
    collision: Option<Collision>,
}

struct Collision {
    existing: AccountId,
    /// Explicitly allow unlocking only to use the normal, checked sign-out flow.
    cleanup: bool,
    checking: bool,
}

/// Runtime actions are not Clone. Iced messages are, so share a single-consumption cell.
/// Debug output never includes clipboard content, widget operations or account messages.
#[derive(Clone)]
pub struct Effect {
    action: Arc<Mutex<Option<Action<AppMsg>>>>,
    clipboard_generation: u64,
}

impl Effect {
    fn new(action: Action<AppMsg>) -> Self {
        Self { action: Arc::new(Mutex::new(Some(action))), clipboard_generation: app::clipboard_generation() }
    }
    fn take(&self) -> Option<Action<AppMsg>> { self.action.lock().ok()?.take() }
}

impl std::fmt::Debug for Effect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Effect([redacted])") }
}

#[derive(Clone)]
pub enum Msg {
    Global(AuthMsg),
    ToggleTheme,
    Ui(AccountId, u64, AppMsg),
    Background(AccountId, AppMsg),
    Effect(AccountId, u64, Effect),
    Popup(AccountId, window::Id, AppMsg),
    Switch(u64, AccountId),
    OwnProfile(u64, AccountId),
    AddAccount(u64),
    DismissMenu(u64),
    DismissError,
    Retry,
    Window(window::Id, window::Event),
    Opened,
    Quit,
    ForceQuit,
    DismissRecoveryWarning,
    ConfirmFailedQuit,
    ClipboardDone,
    ResolveExisting(u64, AccountId),
    ResolveDuplicate(u64, AccountId),
    RevocationShown(AccountId, u64, u64, window::Id),
}

impl Msg {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Global(_) => "global authentication",
            Self::Ui(_, _, msg) | Self::Background(_, msg) | Self::Popup(_, _, msg) => msg.kind(),
            Self::Effect(..) => "effect",
            Self::Switch(..) | Self::OwnProfile(..) | Self::AddAccount(_) | Self::DismissMenu(_) => "account menu",
            Self::Window(..) | Self::Opened => "window",
            Self::Quit | Self::ForceQuit => "quit",
            _ => "host",
        }
    }
}

impl std::fmt::Debug for Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.kind()) }
}

pub struct Host {
    pub main_window: window::Id,
    pub dark: bool,
    auth: auth::State,
    store: Option<AccountStore>,
    entries: Vec<Entry>,
    active: Option<AccountId>,
    epoch: u64,
    focused: bool,
    menu: bool,
    error: Option<String>,
    mock: bool,
    closing: bool,
    /// Bounds clipboard cleanup only; account lock/checkpoint fences always finish.
    quit_grace_elapsed: bool,
    clipboard_writes: usize,
    clipboard_reads: Vec<(AccountId, u64, Effect)>,
    retire_pending: HashMap<AccountId, (u64, u64)>,
    cancel_pending: HashSet<AccountId>,
    popup_order: VecDeque<(AccountId, window::Id)>,
    /// Retained until Window::Closed, including after an App has wiped popup state.
    window_owners: HashMap<window::Id, AccountId>,
    admitted_windows: HashSet<window::Id>,
}

impl Host {
    pub fn new() -> (Self, Task<Msg>) {
        let (main_window, open) = window::open(window::Settings {
            size: iced::Size::new(1100.0, 720.0),
            exit_on_close_request: false,
            platform_specific: window::settings::PlatformSpecific {
                application_id: "rustkeybase".into(),
                ..Default::default()
            },
            ..Default::default()
        });
        let mut host = Self::empty(main_window, std::env::var_os("RUSTKEYBASE_MOCK").is_some());
        let start = host.load();
        (host, Task::batch([open.map(|_| Msg::Opened), start]))
    }

    fn empty(main_window: window::Id, mock: bool) -> Self {
        Self {
            main_window,
            dark: if cfg!(test) { false } else { crate::settings::load().dark_for(std::env::var("RUSTKEYBASE_THEME").ok().as_deref()) },
            auth: auth::State::default(),
            store: None,
            entries: Vec::new(),
            active: None,
            epoch: 1,
            focused: false,
            menu: false,
            error: None,
            mock,
            closing: false,
            quit_grace_elapsed: false,
            clipboard_writes: 0,
            clipboard_reads: Vec::new(),
            retire_pending: HashMap::new(),
            cancel_pending: HashSet::new(),
            popup_order: VecDeque::new(),
            window_owners: HashMap::new(),
            admitted_windows: HashSet::new(),
        }
    }

    fn load(&mut self) -> Task<Msg> {
        let result = if self.mock { Ok(AccountStore::in_memory()) } else { AccountStore::open_default() };
        let store = match result {
            Ok(store) => store,
            Err(error) => {
                self.error = Some(format!("Could not open the account list: {error}"));
                return Task::none();
            }
        };
        self.load_store(store)
    }

    fn load_store(&mut self, mut store: AccountStore) -> Task<Msg> {
        // A removal marker was synced before backend work was admitted. Reconcile
        // actual files under the vault lock; intent alone must never discard its key.
        for record in store.entries().to_vec() {
            if let Err(error) = store.reconcile_retirement(record.id) {
                self.error = Some(format!("Could not recover an interrupted account removal: {error}"));
                return Task::none();
            }
        }
        if !store.entries().iter().any(|entry| !entry.dismissed) && let Err(error) = store.create_account() {
            self.error = Some(format!("Could not create an account: {error}"));
            return Task::none();
        }
        if store.active().is_none_or(|id| store.entries().iter().any(|entry| entry.id == id && entry.dismissed))
            && let Some(next) = store.entries().iter().find(|entry| !entry.dismissed).map(|entry| entry.id)
            && let Err(error) = store.set_active(next) {
            self.error = Some(format!("Could not select an active account: {error}"));
            return Task::none();
        }
        self.active = store.active();
        let records: Vec<_> = store.entries().iter().filter(|entry| !entry.dismissed).cloned().collect();
        self.store = Some(store);
        let mut tasks = Vec::new();
        for (index, record) in records.iter().enumerate() {
            match self.make_entry(record, index == 0) {
                Ok((entry, task)) => {
                    self.entries.push(entry);
                    tasks.push(scoped(record.id, self.epoch, task));
                }
                Err(error) => {
                    // Fail the whole startup. Never show an empty substitute account when
                    // a registered account directory is unreadable or has been replaced.
                    self.entries.clear();
                    self.active = None;
                    self.store = None;
                    self.error = Some(format!("Could not open an account: {error}"));
                    return Task::none();
                }
            }
        }
        self.error = None;
        let active = self.active;
        for entry in &mut self.entries {
            tasks.push(scoped(entry.id, self.epoch, entry.app.set_foreground(Some(entry.id) == active, self.focused)));
        }
        self.refresh_activity();
        tasks.push(self.load_global_password());
        Task::batch(tasks)
    }

    fn make_entry(&self, record: &AccountRecord, initial_mock: bool) -> std::io::Result<(Entry, Task<AppMsg>)> {
        let (backend, ui_dir) = if self.mock {
            let backend = crate::mock::MockBackend::for_global_app(initial_mock);
            (Handle(Arc::new(backend)), None)
        } else {
            let paths = self.store.as_ref().expect("store exists while creating entries").paths(record.id)?;
            (Handle(Arc::new(crate::real::RealBackend::for_vault(paths.vault))), Some(paths.directory))
        };
        let (mut app, initial_task) = App::new_embedded(backend, self.main_window, ui_dir);
        drop(initial_task);
        app.dark = self.dark;
        app.ui.dark = self.dark;
        app.account_label = record.username.clone();
        app.foreground = Some(record.id) == self.active;
        Ok((Entry { id: record.id, app, activity: false, revocation_seen: false, retired: false, pending_username: None, collision: None }, Task::none()))
    }

    fn index(&self, id: AccountId) -> Option<usize> { self.entries.iter().position(|entry| entry.id == id) }
    fn current(&self, id: AccountId, epoch: u64) -> bool {
        !self.closing && self.auth.ready() && self.auth.password.is_none() && self.active == Some(id) && self.epoch == epoch
            && self.index(id).is_some_and(|i| !self.entries[i].retired)
    }

    fn vault_write_failed(&self) -> bool {
        self.entries.iter().any(|entry| !entry.retired && entry.app.backend.vault_write_failed())
    }

    fn recovery_write_failed(&self) -> bool {
        self.entries.iter().any(|entry| !entry.retired && entry.app.backend.recovery_write_failed())
    }

    fn acknowledge_recovery_failure(&self) {
        for entry in &self.entries {
            if !entry.retired { entry.app.backend.acknowledge_recovery_failure(); }
        }
    }

    fn clipboard_close_ready(&self) -> bool {
        self.quit_grace_elapsed || self.clipboard_writes == 0 && self.entries.iter().all(|entry| entry.app.close_ready)
    }

    pub fn update(&mut self, msg: Msg) -> Task<Msg> {
        // A background account may have stopped its store after a failed directory sync.
        // Retire all account views before any more actions. A password rewrite must first
        // finish, and pending clipboard/window completions must still reach their handlers.
        if !self.closing && self.auth.ready() && self.vault_write_failed() {
            if self.auth.changing_password() {
                self.auth.deferred_lock = true;
            } else {
                return Task::batch([self.lock_every_account(), Task::done(msg)]);
            }
        }
        let task = match msg {
            Msg::Global(message) => self.global_auth(message),
            Msg::RevocationShown(id, epoch, token, window) => { self.observe_revocation(id, epoch, token, window); Task::none() }
            Msg::ToggleTheme if !self.closing => {
                self.dark = !self.dark;
                for entry in &mut self.entries { entry.app.dark = self.dark; entry.app.ui.dark = self.dark; }
                crate::settings::save(UiSettings { dark: self.dark, ..UiSettings::default() });
                Task::none()
            }
            // Selectable wrote the selection before publishing this callback. If the
            // original view is gone, check that fingerprint immediately, without
            // associating it with a replacement phrase or accepting a stale Copy click.
            Msg::Ui(id, epoch, AppMsg::SecretClip(app::SecretClipMsg::SelectionCopied(fp)))
                if self.menu || !self.current(id, epoch) || self.cancel_pending.contains(&id) => {
                if let Some(index) = self.index(id) {
                    scoped(id, epoch, self.entries[index].app.check_clipboard(fp))
                } else { Task::none() }
            }
            // The account menu owns input. Its backdrop catches pointer events, but a
            // focused editor underneath can still emit actions such as Send on Enter.
            // Let the page keep its one-shot row measurements and viewport geometry.
            Msg::Ui(id, epoch, msg) if self.menu && self.current(id, epoch)
                && !matches!(unwrapped(&msg), AppMsg::Measured(..) | AppMsg::Scrolled(..) | AppMsg::InboxScrolled(..)) => {
                if matches!(msg, AppMsg::AccountMenu)
                    || matches!(&msg, AppMsg::OnWindow(window, inner)
                        if *window == self.main_window && matches!(inner.as_ref(), AppMsg::CancelCompose)) {
                    self.menu = false;
                }
                Task::none()
            }
            Msg::Ui(id, epoch, msg) if self.current(id, epoch) => {
                if self.cancel_pending.contains(&id) && !matches!(unwrapped(&msg), AppMsg::AccountMenu) { return Task::none() }
                if self.index(id).is_some_and(|i| self.entries[i].collision.is_some()) && !collision_control(&msg) {
                    return Task::none();
                }
                match unwrapped(&msg) {
                    AppMsg::GlobalPassword => self.open_global_password(),
                    AppMsg::Lock => self.global_auth(AuthMsg::Lock),
                    AppMsg::RetryVault => self.enqueue_account(id),
                    AppMsg::Submit if self.index(id).is_some_and(|i|matches!(self.entries[i].app.screen, Screen::Setup(_) | Screen::Unlock(_))) => self.enqueue_account(id),
                    AppMsg::AccountMenu => { self.menu = true; Task::none() }
                    AppMsg::Submit => {
                        if let Some(other) = self.duplicate_login(id) {
                            self.error = Some("This account is already added. Switched to its existing session.".into());
                            self.switch(other)
                        } else { self.apply(id, msg) }
                    }
                    _ => self.apply(id, msg),
                }
            }
            Msg::Ui(..) => Task::none(),
            Msg::Background(id, msg) => self.apply(id, msg),
            Msg::Popup(id, window, msg) => {
                // A popup can be clicked while another account is selected. Its body and
                // controls remain bound to the owner, and opening it selects that owner.
                if self.closing || self.window_owners.get(&window) != Some(&id)
                    || self.auth.password.is_some() && matches!(unwrapped(&msg), AppMsg::Popup(PopupMsg::Open(_)))
                    || self.index(id).is_none_or(|i| self.entries[i].app.popup_of(window).is_none()) {
                    Task::none()
                } else if matches!(unwrapped(&msg), AppMsg::Popup(PopupMsg::Open(w)) if *w == window) {
                    self.switch_with_popup(id, Some(msg))
                } else { self.apply(id, msg) }
            }
            Msg::Effect(id, epoch, effect) => self.effect(id, epoch, effect),
            Msg::Switch(epoch, id) if !self.closing && self.auth.ready() && self.auth.password.is_none() && self.menu && epoch == self.epoch => self.switch(id),
            Msg::OwnProfile(epoch, id) if self.menu && self.current(id, epoch) => {
                let index = self.index(id).expect("current account exists");
                if !self.entries[index].app.is_signed_in() || self.entries[index].app.suspended
                    || self.entries[index].collision.is_some() || self.cancel_pending.contains(&id) {
                    return Task::none();
                }
                let username = self.entries[index].app.me.clone();
                self.menu = false;
                self.apply(id, AppMsg::People(app::PeopleMsg::OpenProfile(username)))
            }
            Msg::AddAccount(epoch) if !self.closing && self.auth.ready() && self.auth.password.is_none() && self.menu && epoch == self.epoch => self.add_account(),
            Msg::DismissMenu(epoch) if epoch == self.epoch => { self.menu = false; Task::none() }
            Msg::DismissError if self.retire_pending.is_empty() && self.cancel_pending.is_empty() => { self.error = None; Task::none() }
            Msg::Retry if !self.closing => {
                if let Some(id) = self.cancel_pending.iter().next().copied() { self.cancel_retirement(id) }
                else if let Some(id) = self.retire_pending.keys().next().copied() { self.retire(id) }
                else if self.store.is_none() { self.load() }
                else if self.auth.phase == auth::Phase::Failed && self.auth.lock_failed { self.lock_every_account() }
                else if !self.auth.ready() && !self.auth.has_pending_work() { self.load_global_password() }
                else if self.live_count() == 0 { self.add_account() }
                else { Task::none() }
            }
            Msg::ClipboardDone => {
                self.clipboard_writes = self.clipboard_writes.saturating_sub(1);
                if self.clipboard_writes == 0 {
                    let reads = std::mem::take(&mut self.clipboard_reads);
                    Task::batch(reads.into_iter().map(|(id, epoch, effect)| self.effect(id, epoch, effect)).collect::<Vec<_>>())
                } else { Task::none() }
            }
            Msg::ResolveExisting(epoch, id) if !self.closing && epoch == self.epoch => self.switch(id),
            Msg::ResolveDuplicate(epoch, id) if self.current(id, epoch) => {
                if let Some(index) = self.index(id) && let Some(collision) = &mut self.entries[index].collision {
                    collision.cleanup = true;
                }
                self.enqueue_account(id)
            }
            Msg::Window(id, event) => self.window_event(id, event),
            Msg::Quit => self.quit(),
            Msg::ForceQuit if self.closing => { self.quit_grace_elapsed = true; Task::none() }
            Msg::DismissRecoveryWarning if !self.closing => {
                self.acknowledge_recovery_failure();
                Task::none()
            }
            Msg::ConfirmFailedQuit if self.closing && !self.auth.has_pending_work()
                && self.clipboard_close_ready() && (self.recovery_write_failed() || self.auth.lock_failed) => {
                self.acknowledge_recovery_failure();
                iced::exit()
            }
            _ => Task::none(),
        };
        if self.clipboard_writes == 0 { self.entries.retain(|entry| !entry.retired || !entry.app.close_ready); }
        if self.closing && !self.auth.has_pending_work() && !self.recovery_write_failed() && !self.auth.lock_failed
            && self.clipboard_close_ready() {
            return iced::exit();
        }
        task
    }

    fn duplicate_login(&self, id: AccountId) -> Option<AccountId> {
        let entry = &self.entries[self.index(id)?];
        let Screen::Login(form) = &entry.app.screen else { return None };
        let name = form.a.trim();
        if name.is_empty() { return None }
        self.entries.iter().find(|entry| entry.id != id && !entry.retired
            && self.entry_username(entry).is_some_and(|other| other.eq_ignore_ascii_case(name))).map(|entry| entry.id)
    }

    fn entry_username<'a>(&'a self, entry: &'a Entry) -> Option<&'a str> {
        match &entry.app.screen {
            Screen::Login(form) if form.busy => Some(form.a.trim()),
            Screen::DeviceLink(page) => Some(page.form.a.trim()),
            Screen::Finishing { .. } => entry.pending_username.as_deref(),
            Screen::Signup(page) if page.account.is_some() => page.account.as_ref().map(|account| account.username.as_str()),
            Screen::Signup(page) if page.busy => Some(page.username.trim()),
            _ if entry.app.is_signed_in() => Some(&entry.app.me),
            _ => self.store.as_ref().and_then(|store| store.entries().iter()
                .find(|record| record.id == entry.id)).and_then(|record| record.username.as_deref()),
        }
    }

    fn apply(&mut self, id: AccountId, msg: AppMsg) -> Task<Msg> {
        let Some(index) = self.index(id) else {
            // A close issued before runtime created the window may have been a no-op.
            // Its late Opened acknowledgement still needs the owner's final close,
            // even after clipboard cleanup allowed that App to be dropped.
            if let AppMsg::Popup(PopupMsg::Opened(window)) = unwrapped(&msg)
                && *window != self.main_window && self.window_owners.get(window) == Some(&id) {
                return window::close(*window);
            }
            return Task::none();
        };
        if self.entries[index].retired && !matches!(unwrapped(&msg), AppMsg::SecretClip(_) | AppMsg::Popup(_) | AppMsg::WindowClosed(_)) {
            return Task::none();
        }
        let app = &self.entries[index].app;
        let removing = match unwrapped(&msg) {
            AppMsg::Revoked(app::RevokedMsg::Forget(token, nonce)) if matches!(&app.screen, Screen::Revoked(page)
                if page.token == *token && page.nonce == *nonce && page.confirm && !page.busy
                && app.backend.device_revocation() == Some(*token)) => Some(false),
            AppMsg::Logout if !app.logout_busy && app::logout_allowed(app.logout_check.as_ref(), app.logout_recovery.as_deref()) => Some(true),
            _ => None,
        };
        let recovery = if let Screen::Revoked(page) = &self.entries[index].app.screen {
            Some((page.token, page.nonce))
        } else { None };
        let previous_screen = std::mem::discriminant(&self.entries[index].app.screen);
        let previous_secret = self.entries[index].app.shown_secret().map(app::Fingerprint::of);
        let refusing_logout = self.entries[index].app.logout_busy
            && matches!(unwrapped(&msg), AppMsg::LoggedOut(_, _, Err(_)));
        let opened = match unwrapped(&msg) { AppMsg::Popup(PopupMsg::Opened(window)) => Some(*window), _ => None };
        let completing_logout = matches!(unwrapped(&msg), AppMsg::LoggedOut(_, _, Ok(())));
        let unlocked_username = match unwrapped(&msg) {
            AppMsg::Unlocked(Ok(Some(account))) | AppMsg::ManagedVault(_, Ok(app::ManagedVaultResult::Ready(Some(account))))
            | AppMsg::LoginFailed(_, Ok(Some(account))) | AppMsg::Signup(app::SignupMsg::AfterFailure(_, Ok(Some(account)))) => Some(account.username.clone()),
            _ => None,
        };
        let task = self.entries[index].app.update(msg);
        if let Some(username) = unlocked_username && previous_screen != std::mem::discriminant(&self.entries[index].app.screen)
            && matches!(self.entries[index].app.screen, Screen::Finishing { .. } | Screen::Main) {
            self.entries[index].pending_username = Some(username);
        }
        let refused = refusing_logout && !self.entries[index].app.logout_busy && self.entries[index].app.is_signed_in()
            && self.entries[index].app.logout_error.is_some();
        let cancellation = if refused { self.cancel_retirement(id) } else { Task::none() };
        let admitted = match removing {
            Some(false) => matches!(&self.entries[index].app.screen, Screen::Revoked(page) if page.busy
                && recovery.is_some_and(|(token, nonce)| token == page.token && nonce + 1 == page.nonce)),
            Some(true) => self.entries[index].app.logout_busy,
            None => false,
        };
        if admitted {
            // App has applied its own wrapper/session/token/nonce guards, but the
            // returned task has not been polled. Sync the marker before admitting any
            // destructive backend future. On failure, dropping that task keeps the vault.
            let (new_marker, result) = match &mut self.store {
                Some(store) => match store.is_retiring(id) {
                    Ok(previous) => (!previous, store.begin_retirement(id)),
                    Err(error) => (false, Err(error)),
                },
                None => (false, Err(std::io::Error::other("The account registry is unavailable."))),
            };
            if let Err(error) = result {
                let app = &mut self.entries[index].app;
                app.logout_busy = false;
                if let Screen::Revoked(page) = &mut app.screen {
                    page.busy = false;
                    page.error = Some("Storage could not be prepared; this removal attempt was not started. Retry removal.".into());
                }
                let rollback = if new_marker { self.cancel_retirement(id) } else { Task::none() };
                if !self.cancel_pending.contains(&id) {
                    self.error = Some(format!("Could not prepare account removal; this attempt was not started. Retry removal after fixing storage: {error}"));
                }
                return rollback;
            }
        }
        // Detect the transition accepted by App's token/nonce/busy guards, including
        // wrapped callbacks. Stale or failed Forgotten messages cannot retire a slot.
        if let Some(context) = recovery && matches!(self.entries[index].app.screen, Screen::Setup(_)) {
            self.retire_pending.insert(id, context);
            return Task::batch([scoped(id, self.epoch, task), self.retire(id)]);
        }
        if completing_logout && matches!(self.entries[index].app.screen, Screen::Setup(_)) {
            self.retire_pending.insert(id, (0, 0));
            return Task::batch([scoped(id, self.epoch, task), self.retire(id)]);
        }
        if previous_screen != std::mem::discriminant(&self.entries[index].app.screen)
            && matches!(self.entries[index].app.screen, Screen::Setup(_)) {
            match self.store.as_ref().map(|store| store.is_retiring(id)) {
                Some(Ok(true)) => {
                    self.retire_pending.insert(id, (0, 0));
                    return Task::batch([scoped(id, self.epoch, task), self.retire(id)]);
                }
                Some(Err(error)) => {
                    self.entries[index].app.screen = Screen::VaultError("Account retirement state could not be checked. Retry before creating a vault.".into());
                    self.error = Some(format!("Could not check account retirement: {error}"));
                    return Task::none();
                }
                _ => {}
            }
        }
        if let Screen::Login(form) = &self.entries[index].app.screen {
            self.entries[index].pending_username = form.busy.then(|| form.a.trim().to_ascii_lowercase());
        }
        // The account's App is authoritative: a stale wrapped ToggleTheme may have been
        // rejected by its own session guard. Only synchronize a change it accepted.
        let dark = self.entries[index].app.dark;
        if dark != self.dark {
            self.dark = dark;
            for entry in &mut self.entries {
                entry.app.dark = dark;
                entry.app.ui.dark = dark;
            }
            crate::settings::save(UiSettings { dark, ..UiSettings::default() });
        }
        let identity = self.remember_identity(index);
        // Lock, revocation and other credential-page transitions retire actual UI
        // effects too. A previously queued copy/focus must not land on the new page.
        let secret_changed = match (&previous_secret, self.entries[index].app.shown_secret()) {
            (None, None) => false,
            (Some(fingerprint), Some(secret)) => !fingerprint.matches(secret),
            _ => true,
        };
        if self.active == Some(id) && (secret_changed || previous_screen != std::mem::discriminant(&self.entries[index].app.screen)) {
            self.epoch = self.epoch.wrapping_add(1);
        }
        let broker = self.sync_popups_opened(opened);
        self.refresh_activity();
        let prepared = self.managed_account_finished(id);
        let dismissed = self.dismiss_seen_revocation(id, false);
        Task::batch([scoped(id, self.epoch, task), scoped(id, self.epoch, identity), broker, cancellation, prepared, dismissed])
    }

    fn remember_identity(&mut self, index: usize) -> Task<AppMsg> {
        if self.cancel_pending.contains(&self.entries[index].id) {
            self.entries[index].app.suspended = true;
            return Task::none();
        }
        if let Some(collision) = &self.entries[index].collision
            && self.index(collision.existing).is_none_or(|i| self.entries[i].retired) {
            self.entries[index].collision = None;
            self.entries[index].app.suspended = false;
        }
        if !self.entries[index].app.is_signed_in() || self.entries[index].app.me.is_empty() { return Task::none() }
        if let Some(collision) = &self.entries[index].collision {
            let cleanup = collision.cleanup;
            self.entries[index].app.suspended = true;
            if !cleanup { return self.entries[index].app.update(AppMsg::Lock) }
            // While cleaning up, no chat is foreground and no notification can be
            // delivered from this duplicate. All UI actions except sign-out are fenced.
            self.entries[index].app.notify = Some(crate::backend::NotifyLevel::Off);
            self.entries[index].app.people.tab = app::Tab::Settings;
            self.entries[index].app.people.section = app::Section::SignOut;
            let collision = self.entries[index].collision.as_mut().expect("collision remains present");
            if !collision.checking {
                collision.checking = true;
                return self.entries[index].app.update(AppMsg::AskLogout(true));
            }
            return Task::none();
        }
        let id = self.entries[index].id;
        let name = &self.entries[index].app.me;
        let duplicate = self.entries.iter().find(|entry| entry.id != id && !entry.retired
            && (entry.app.is_signed_in() && entry.app.me.eq_ignore_ascii_case(name)
                || self.store.as_ref().is_some_and(|store| store.entries().iter().any(|record|
                    record.id == entry.id && record.username.as_deref().is_some_and(|other| other.eq_ignore_ascii_case(name))))))
            .map(|entry| entry.id);
        if let Some(existing) = duplicate {
            let entry = &mut self.entries[index];
            entry.app.account_label = Some(entry.app.me.clone());
            entry.pending_username = Some(entry.app.me.clone());
            entry.activity = true;
            entry.collision = Some(Collision { existing, cleanup: false, checking: false });
            entry.app.suspended = true;
            return entry.app.update(AppMsg::Lock);
        }
        let entry = &mut self.entries[index];
        let name = entry.app.me.clone();
        if self.store.as_ref().is_some_and(|store| store.entries().iter().any(|r| r.id == entry.id && r.username.as_ref() == Some(&name))) {
            entry.app.account_label = Some(name);
            return Task::none();
        }
        if let Some(store) = &mut self.store {
            match store.set_username(entry.id, &name) {
                Ok(()) => entry.app.account_label = Some(name),
                Err(error) => self.error = Some(format!("Could not save this account's name: {error}")),
            }
        }
        Task::none()
    }

    fn switch(&mut self, id: AccountId) -> Task<Msg> {
        self.switch_with_popup(id, None)
    }

    fn switch_with_popup(&mut self, id: AccountId, popup: Option<AppMsg>) -> Task<Msg> {
        if self.index(id).is_none_or(|i| self.entries[i].retired) { return Task::none() }
        self.menu = false;
        if self.active == Some(id) { return popup.map_or_else(Task::none, |msg| self.apply(id, msg)); }
        // Persist before changing the display; a failed write must not desynchronize
        // the in-memory registry from the selection restored at the next startup.
        if let Some(store) = &mut self.store && let Err(error) = store.set_active(id) {
            self.error = Some(format!("Could not select the account: {error}"));
            return Task::none();
        }
        let previous = self.active;
        let previous_epoch = self.epoch;
        self.epoch = self.epoch.wrapping_add(1);
        self.active = Some(id);
        let mut tasks = Vec::new();
        // Navigate under the new display epoch before foregrounding the account.
        // Otherwise the old selection is briefly treated as seen and marked read.
        if let Some(msg) = popup { tasks.push(self.apply(id, msg)); }
        for entry in &mut self.entries {
            let active = entry.id == id && !entry.retired && self.auth.password.is_none();
            if active { entry.activity = false; }
            let task = entry.app.set_foreground(active, self.focused);
            let focus = if active { entry.app.focus_open_chat() } else { Task::none() };
            tasks.push(scoped(entry.id, if active { self.epoch } else { previous_epoch }, Task::batch([task, focus])));
        }
        if let Some(previous) = previous { tasks.push(self.dismiss_seen_revocation(previous, false)); }
        self.refresh_activity();
        tasks.push(self.sync_popups());
        Task::batch(tasks)
    }

    fn add_account(&mut self) -> Task<Msg> {
        self.menu = false;
        let dismissed = self.active.map(|id|self.dismiss_seen_revocation(id, true)).unwrap_or_else(Task::none);
        // Reuse editable login/signup forms; unresolved registrations have their own
        // recovery route and must not prevent adding an unrelated account.
        let unfinished = self.active.filter(|id| self.index(*id).is_some_and(|i|self.unfinished(&self.entries[i])))
            .or_else(||self.entries.iter().rev().find(|entry|self.unfinished(entry)).map(|entry|entry.id));
        if let Some(id) = unfinished {
            let prepare = if self.index(id).is_some_and(|i|matches!(self.entries[i].app.screen,Screen::Setup(_) | Screen::Unlock(_) | Screen::VaultError(_))) {
                self.enqueue_account(id)
            } else { Task::none() };
            return Task::batch([dismissed, self.switch(id), prepare]);
        }
        let Some(store) = &mut self.store else { return Task::none() };
        let record = match store.create_account() {
            Ok(record) => record,
            Err(error) => {
                self.error = Some(format!("Could not add an account: {error}"));
                return Task::none();
            }
        };
        match self.make_entry(&record, false) {
            Ok((entry, init)) => {
                self.entries.push(entry);
                let switch = self.switch(record.id);
                let prepare = self.enqueue_account(record.id);
                Task::batch([dismissed, scoped(record.id, self.epoch, init), switch, prepare])
            }
            Err(error) => {
                // The freshly allocated ID stays retired on disk. Existing accounts and
                // every vault/cache are untouched.
                if let Some(store) = &mut self.store {
                    let _ = store.remove(record.id);
                    if let Some(previous) = self.active { let _ = store.set_active(previous); }
                }
                self.error = Some(format!("Could not open the new account: {error}"));
                Task::none()
            }
        }
    }

    fn refresh_activity(&mut self) {
        let active = self.active;
        for entry in &mut self.entries {
            entry.activity = !entry.retired && (entry.app.account_has_attention()
                || matches!(entry.app.screen, Screen::Revoked(_)) && !entry.revocation_seen);
        }
        let other_activity = self.entries.iter().any(|entry| self.selector_entry(entry)
            && Some(entry.id) != active && entry.activity);
        for entry in &mut self.entries { entry.app.other_activity = other_activity; }
    }

    fn live_count(&self) -> usize { self.entries.iter().filter(|entry| !entry.retired && !self.dismissed(entry.id)).count() }

    fn cancel_retirement(&mut self, id: AccountId) -> Task<Msg> {
        let result = self.store.as_mut().ok_or_else(|| std::io::Error::other("The account registry is unavailable."))
            .and_then(|store| store.cancel_retirement(id));
        match result {
            Ok(()) => {
                if self.cancel_pending.remove(&id) && let Some(index) = self.index(id) {
                    self.entries[index].app.suspended = self.entries[index].collision.is_some();
                }
                if self.cancel_pending.is_empty() && self.retire_pending.is_empty() { self.error = None; }
            }
            Err(error) => {
                self.cancel_pending.insert(id);
                if let Some(index) = self.index(id) { self.entries[index].app.suspended = true; }
                self.error = Some(format!("Account removal did not complete and credentials were kept. Storage cleanup failed; retry before continuing: {error}"));
            }
        }
        Task::none()
    }

    fn retire(&mut self, id: AccountId) -> Task<Msg> {
        let Some(index) = self.index(id) else { return Task::none() };
        let Some(context) = self.retire_pending.get(&id).copied() else { return Task::none() };
        let Some(store) = &mut self.store else { return Task::none() };
        if let Err(error) = store.remove(id) {
            // The core has removed only this local vault, but the registry write failed.
            // Keep a terminal page until retirement succeeds; provisioning cannot use it.
            self.entries[index].app.screen = Screen::Revoked(app::RevokedPage {
                token: context.0, nonce: context.1, confirm: false, busy: false,
                error: Some("The local vault was removed. Retry saving the account list above.".into()),
            });
            self.error = Some(format!("Could not retire the forgotten account: {error}"));
            return self.managed_account_finished(id);
        }
        self.retire_pending.remove(&id);
        let key = self.discard_account_key(id);
        self.entries[index].retired = true;
        let prepared = self.managed_account_finished(id);
        let hide = self.entries[index].app.set_foreground(false, false);
        let close = self.entries[index].app.update(AppMsg::CloseRequested);
        let cleanup = scoped(id, self.epoch, Task::batch([hide, close]));
        // The banner owns the Retry button for every pending account removal.
        if self.cancel_pending.is_empty() && self.retire_pending.is_empty() { self.error = None; }
        let next = if self.active == Some(id) {
            self.active = None;
            self.epoch = self.epoch.wrapping_add(1);
            match self.entries.iter().find(|entry| !entry.retired).map(|entry| entry.id) {
                Some(next) => self.switch(next),
                None => self.add_account(),
            }
        } else { Task::none() };
        self.refresh_activity();
        let broker = self.sync_popups();
        Task::batch([cleanup, next, broker, key, prepared])
    }

    fn sync_popups(&mut self) -> Task<Msg> {
        self.sync_popups_opened(None)
    }

    fn sync_popups_opened(&mut self, opened: Option<window::Id>) -> Task<Msg> {
        let before = self.popup_order.clone();
        self.popup_order.retain(|(id, window)| self.entries.iter().any(|entry| entry.id == *id && entry.app.popup_of(*window).is_some()));
        for entry in &self.entries {
            for window in entry.app.popup_windows() {
                self.window_owners.entry(window).or_insert(entry.id);
                if !self.popup_order.contains(&(entry.id, window)) { self.popup_order.push_back((entry.id, window)); }
            }
        }
        let mut tasks = Vec::new();
        while self.popup_order.len() > MAX_POPUPS {
            if let Some((id, window)) = self.popup_order.pop_front() && let Some(index) = self.index(id) {
                tasks.push(scoped(id, self.epoch, self.entries[index].app.close_popup(window)));
            }
        }
        for (slot, (id, window)) in self.popup_order.iter().copied().enumerate() {
            if (self.popup_order != before || opened == Some(window)) && let Some(index) = self.index(id) {
                tasks.push(scoped(id, self.epoch, self.entries[index].app.position_popup(window, slot)));
            }
        }
        Task::batch(tasks)
    }

    fn window_event(&mut self, window: window::Id, event: window::Event) -> Task<Msg> {
        if window == self.main_window {
            match event {
                window::Event::Focused | window::Event::Unfocused => {
                    self.focused = matches!(event, window::Event::Focused);
                    let Some(id) = self.active else { return Task::none() };
                    let Some(index) = self.index(id) else { return Task::none() };
                    let task = self.entries[index].app.update(AppMsg::WindowFocus(self.focused));
                    self.refresh_activity();
                    let broker = self.sync_popups();
                    return Task::batch([scoped(id, self.epoch, task), broker]);
                }
                window::Event::CloseRequested | window::Event::Closed => return self.quit(),
                _ => {}
            }
        } else if let Some(id) = self.window_owners.get(&window).copied() {
            match event {
                window::Event::CloseRequested => return self.apply(id, AppMsg::CloseRequestedOf(window)),
                window::Event::Closed => {
                    self.window_owners.remove(&window);
                    self.admitted_windows.remove(&window);
                    return self.apply(id, AppMsg::WindowClosed(window));
                }
                _ => {}
            }
        }
        Task::none()
    }

    fn quit(&mut self) -> Task<Msg> {
        if self.closing { return Task::none() }
        if self.auth.changing_password() { self.auth.deferred_quit = true; return Task::none(); }
        let lock = self.lock_every_account();
        self.closing = true;
        self.quit_grace_elapsed = false;
        self.menu = false;
        self.epoch = self.epoch.wrapping_add(1);
        let mut tasks = vec![lock];
        for entry in &mut self.entries {
            let hidden = entry.app.set_foreground(false, false);
            let close = entry.app.update(AppMsg::CloseRequested);
            tasks.push(scoped(entry.id, self.epoch, Task::batch([hidden, close])));
        }
        tasks.push(Task::perform(tokio::time::sleep(Duration::from_secs(3)), |_| Msg::ForceQuit));
        Task::batch(tasks)
    }

    fn effect(&mut self, id: AccountId, epoch: u64, effect: Effect) -> Task<Msg> {
        let Some(mut action) = effect.take() else { return Task::none() };
        // A retired App may already have drained while a final popup Close was queued.
        if let Action::Window(window::Action::Close(window)) = &action
            && *window != self.main_window && self.window_owners.get(window) == Some(&id) {
            return window::close(*window);
        }
        let Some(index) = self.index(id) else {
            if let Action::Window(window::Action::Open(window, ..)) = &action
                && !self.admitted_windows.contains(window) && self.window_owners.get(window) == Some(&id) {
                self.window_owners.remove(window);
            }
            if let Action::Clipboard(clipboard::Action::Write { contents, .. }) = &mut action { contents.zeroize(); }
            return Task::none();
        };
        let current = self.current(id, epoch);
        let allowed: Option<Action<Infallible>> = match action {
            Action::Output(msg) => return self.apply(id, msg),
            Action::Widget(operation) if current => Some(Action::Widget(operation)),
            Action::Widget(_) => None,
            Action::Clipboard(clipboard::Action::Write { target, mut contents }) => {
                let clearing = contents.is_empty();
                if (clearing && effect.clipboard_generation == app::clipboard_generation()) || (!clearing && current) {
                    if !clearing {
                        app::note_clipboard_write();
                        self.entries[index].app.secret_clip.admitted_write(&contents);
                    }
                    Some(Action::Clipboard(clipboard::Action::Write { target, contents }))
                } else { contents.zeroize(); None }
            }
            Action::Clipboard(action @ clipboard::Action::Read { .. }) => {
                if self.clipboard_writes > 0 {
                    // A switch can start its fingerprint check after a write was admitted
                    // but before iced performed it. Read only once that write is complete.
                    self.clipboard_reads.push((id, epoch, Effect::new(Action::Clipboard(action))));
                    return Task::none();
                }
                Some(Action::Clipboard(action))
            }
            Action::Window(window::Action::Open(window, settings, channel)) => {
                if !self.closing && window != self.main_window && self.window_owners.get(&window) == Some(&id)
                    && self.entries[index].app.popup_of(window).is_some() {
                    self.admitted_windows.insert(window);
                    Some(Action::Window(window::Action::Open(window, settings, channel)))
                } else {
                    // A popup evicted before its Open was admitted will never emit
                    // Closed. Retain ownership for windows already handed to runtime:
                    // their late Opened callback must still be able to close them.
                    if !self.admitted_windows.contains(&window) && self.entries[index].app.popup_of(window).is_none()
                        && self.window_owners.get(&window) == Some(&id) { self.window_owners.remove(&window); }
                    None
                }
            }
            Action::Window(action) => {
                if self.window_effect_allowed(id, current, &action) { Some(Action::Window(action)) } else { None }
            }
            Action::System(system::Action::NotifyTheme(mode)) if current => Some(Action::System(system::Action::NotifyTheme(mode))),
            Action::System(system::Action::NotifyTheme(_)) => None,
            Action::System(action) => Some(Action::System(action)),
            Action::LoadFont { bytes, channel } => Some(Action::LoadFont { bytes, channel }),
            Action::Image(action) => Some(Action::Image(action)),
            Action::Reload if current => Some(Action::Reload),
            Action::Reload | Action::Exit => None,
        };
        match allowed {
            Some(action @ Action::Clipboard(clipboard::Action::Write { .. })) => {
                self.clipboard_writes += 1;
                iced_runtime::task::effect(action).chain(Task::done(Msg::ClipboardDone))
            }
            Some(action) => iced_runtime::task::effect(action),
            None => Task::none(),
        }
    }

    fn window_effect_allowed(&self, id: AccountId, current: bool, action: &window::Action) -> bool {
        use window::Action as W;
        match action {
            // Opening is separately checked against live popup state. Accounts never
            // close the shared main window; host shutdown owns its lifetime.
            W::Open(..) => false,
            W::Close(window) => *window != self.main_window && self.window_owners.get(window) == Some(&id),
            W::Move(window, point) if *window != self.main_window => {
                self.window_owners.get(window) == Some(&id)
                    && self.index(id).is_some_and(|index| self.entries[index].app.popup_move_current(*window, *point))
            }
            W::GetOldest(_) | W::GetLatest(_) => true,
            W::SetAllowAutomaticTabbing(_) | W::RedrawAll | W::RelayoutAll => current,
            W::Drag(window) | W::DragResize(window, _) | W::Resize(window, _) | W::GetSize(window, _)
            | W::GetMaximized(window, _) | W::Maximize(window, _) | W::GetMinimized(window, _)
            | W::Minimize(window, _) | W::GetPosition(window, _) | W::GetScaleFactor(window, _)
            | W::Move(window, _) | W::SetMode(window, _) | W::GetMode(window, _)
            | W::ToggleMaximize(window) | W::ToggleDecorations(window) | W::RequestUserAttention(window, _)
            | W::GainFocus(window) | W::SetLevel(window, _) | W::ShowSystemMenu(window)
            | W::GetRawId(window, _) | W::SetIcon(window, _) | W::Run(window, _) | W::Screenshot(window, _)
            | W::EnableMousePassthrough(window) | W::DisableMousePassthrough(window)
            | W::SetMinSize(window, _) | W::SetMaxSize(window, _) | W::SetResizable(window, _)
            | W::SetResizeIncrements(window, _) | W::GetMonitorSize(window, _) => {
                if *window == self.main_window { current } else { self.window_owners.get(window) == Some(&id) }
            }
        }
    }

    pub fn subscription(&self) -> Subscription<Msg> {
        let mut subs: Vec<_> = self.entries.iter().filter(|entry| !entry.retired).map(|entry| entry.app.subscription_for(false).with(entry.id)
            .map(|(id, msg)| Msg::Background(id, msg))).collect();
        if !self.closing && self.auth.ready() && self.auth.password.is_none() && let Some(id) = self.active && let Some(index) = self.index(id) {
            subs.push(self.entries[index].app.ui_subscription().with((id, self.epoch))
                .map(|((id, epoch), msg)| Msg::Ui(id, epoch, msg)));
        }
        if !self.closing && (!self.auth.ready() || self.auth.password.is_some()) {
            subs.push(iced::event::listen_with(|event, status, window| {
                use iced::keyboard::{Key, key::Named};
                match event {
                    iced::Event::Keyboard(iced::keyboard::Event::KeyPressed { key: Key::Named(Named::Tab), modifiers, .. })
                        if status == iced::event::Status::Ignored => Some((window, Some(modifiers.shift()))),
                    iced::Event::Keyboard(iced::keyboard::Event::KeyPressed { key: Key::Named(Named::Escape), .. }) => Some((window, None)),
                    _ => None,
                }
            }).with(self.auth.modal_nonce).map(|(nonce, (window, back))| Msg::Global(match back {
                Some(back) => AuthMsg::Tab(nonce, window, back),
                None => AuthMsg::Escape(nonce, window),
            })));
        }
        if !self.closing && self.auth.ready() && self.auth.password.is_none() && self.focused
            && let Some(id) = self.active && let Some(index) = self.index(id)
            && !self.entries[index].revocation_seen && !self.cancel_pending.contains(&id)
            && let Screen::Revoked(page) = &self.entries[index].app.screen {
            let token = page.token;
            // Wait for this screen's frame, not merely a background revocation result.
            subs.push(iced::event::listen_raw(|event, _, window| match event {
                iced::Event::Window(window::Event::RedrawRequested(_)) => Some(window),
                _ => None,
            }).with((id, self.epoch, token)).map(|((id, epoch, token), window)|Msg::RevocationShown(id, epoch, token, window)));
        }
        // This subscription is independent of the selected account and display epoch.
        subs.push(window::events().map(|(window, event)| Msg::Window(window, event)));
        Subscription::batch(subs)
    }

    pub fn view(&self, window: window::Id) -> Element<'_, Msg> {
        if window != self.main_window {
            if let Some(id) = self.window_owners.get(&window).copied() && let Some(index) = self.index(id) {
                return self.entries[index].app.popup_view(window).map(move |msg| Msg::Popup(id, window, msg));
            }
            return space().into();
        }
        if self.closing && !self.auth.has_pending_work() && (self.recovery_write_failed() || self.auth.lock_failed) {
            return container(column![
                text("Could not confirm all local changes were saved").size(22),
                text("Some recent changes may be missing after restart. Check your storage before opening accounts again."),
                button("Close anyway").on_press_maybe(self.clipboard_close_ready().then_some(Msg::ConfirmFailedQuit)),
            ].spacing(16).max_width(500)).center(Fill).into();
        }
        if !self.auth.ready() || self.store.is_none() {
            let gate = self.global_gate();
            return if self.recovery_write_failed() { column![self.recovery_warning(), gate].into() } else { gate };
        }
        let p = Pal::new(self.dark);
        let body = if let Some(id) = self.active && let Some(index) = self.index(id) {
            let epoch = self.epoch;
            if self.cancel_pending.contains(&id) {
                container(column![text("Account removal did not complete. Your credentials are still intact."),
                    button("Retry storage cleanup").on_press(Msg::Retry),
                    button("Accounts").on_press(Msg::Ui(id, epoch, AppMsg::AccountMenu))].spacing(16)).center(Fill).into()
            } else { self.entries[index].app.view().map(move |msg| Msg::Ui(id, epoch, msg)) }
        } else {
            container(column![text("Accounts could not be opened").size(22), button("Try again").on_press(Msg::Retry), button("Quit").on_press(Msg::Quit)].spacing(16))
                .center(Fill).into()
        };
        let mut page = column![];
        if self.recovery_write_failed() { page = page.push(self.recovery_warning()); }
        if let Some(id) = self.active && let Some(index) = self.index(id)
            && let Some(collision) = &self.entries[index].collision {
            let mut controls = row![button("Use existing account").on_press(Msg::ResolveExisting(self.epoch, collision.existing))].spacing(10);
            if !collision.cleanup { controls = controls.push(button("Unlock duplicate to sign out").on_press(Msg::ResolveDuplicate(self.epoch, id))); }
            let explain = if collision.cleanup {
                "Unlock this duplicate local account, then complete the normal sign-out checks below. Its credentials remain intact until you confirm sign out."
            } else {
                "This Keybase account is already added. The duplicate session was locked; its local vault has been kept. Use the existing account, or unlock this duplicate to sign it out."
            };
            page = page.push(container(column![text(explain), controls].spacing(10)).padding(12).width(Fill).style(style::bg(p.blue_grey)));
        }
        if let Some(error) = &self.error {
            let mut line = row![text(error).width(Fill)].spacing(12).align_y(Alignment::Center);
            if !self.retire_pending.is_empty() || !self.cancel_pending.is_empty() { line = line.push(button("Retry").on_press(Msg::Retry)); }
            else { line = line.push(button("×").on_press(Msg::DismissError)); }
            page = page.push(container(line)
                .padding(12).width(Fill).style(style::bg(p.blue_grey)));
        }
        page = page.push(body);
        if self.auth.password.is_some() { return stack![page, self.global_password_modal()].into(); }
        if !self.menu || self.closing { return page.into() }
        let dismiss = mouse_area(container(space()).width(Fill).height(Fill)).on_press(Msg::DismissMenu(self.epoch));
        let menu = container(self.account_menu()).padding(iced::Padding { top: 60.0, right: 0.0, bottom: 0.0, left: 12.0 });
        stack![page, dismiss, menu].into()
    }

    fn recovery_warning(&self) -> Element<'_, Msg> {
        container(row![
            text("Could not confirm recent unsent changes were saved. Check your storage, then review recovered work in your accounts.").width(Fill),
            button("Dismiss warning").on_press(Msg::DismissRecoveryWarning),
        ].spacing(12).align_y(Alignment::Center))
            .padding(12).width(Fill).style(style::bg(Pal::new(self.dark).blue_grey)).into()
    }

    fn account_menu(&self) -> Element<'_, Msg> {
        let p = Pal::new(self.dark);
        let mut choices = column![].spacing(4).width(400);
        for entry in self.entries.iter().filter(|entry| self.selector_entry(entry)) {
            let label = entry.app.account_label.as_deref().or(entry.pending_username.as_deref()).filter(|s| !s.is_empty())
                .unwrap_or("Revoked account").to_owned();
            let epoch = self.epoch;
            let avatar = entry.app.avatar(&label, 28.0, false).map(move |_| Msg::DismissMenu(epoch));
            let mut line = row![avatar, text(label).font(style::SEMIBOLD).size(15).color(p.black).width(Fill)].spacing(10).align_y(Alignment::Center);
            let count = entry.app.account_unread_count();
            if count > 0 {
                let badge = container(text(if count > 999 { "999+".into() } else { count.to_string() }).size(12).color(if entry.activity { Color::WHITE } else { p.black }))
                    .padding([3, 7]).style(style::rounded(if entry.activity { p.orange } else { p.blue_grey }, 20.0, (!entry.activity).then_some(p.black_20)));
                line = line.push(badge);
            } else if entry.activity { line = line.push(text("●").color(p.orange)); }
            if matches!(entry.app.screen, Screen::Revoked(_)) { line = line.push(text("Revoked").size(12).color(p.red_dark)); }
            if matches!(entry.app.screen, Screen::VaultError(_)) { line = line.push(text("Unlock failed").size(12).color(p.red_dark)); }
            let selected = self.active == Some(entry.id);
            if selected {
                if entry.app.is_signed_in() && !entry.app.suspended && entry.collision.is_none() {
                    line = line.push(button(text("Profile").size(12).font(style::SEMIBOLD).color(p.blue_dark))
                        .padding([3, 5]).on_press(Msg::OwnProfile(self.epoch, entry.id))
                        .style(style::plain(Some(p.blue_grey))));
                }
                line = line.push(style::icon(style::Icon::Checkbox, 16.0, p.blue_dark))
                    .push(text("Current").size(12).font(style::SEMIBOLD).color(p.blue_dark));
            }
            choices = choices.push(button(line).padding(10).width(Fill).on_press(Msg::Switch(self.epoch, entry.id))
                .style(style::plain(if selected { Some(p.blue_grey) } else { None })));
        }
        // A duplicate may be discovered in the background. Keep its restricted recovery
        // screen reachable even after the user chooses the existing account.
        for entry in self.entries.iter().filter(|entry| entry.collision.is_some() && !entry.retired
            && !self.dismissed(entry.id) && !matches!(entry.app.screen, Screen::Revoked(_))) {
            let label = entry.app.account_label.as_deref().unwrap_or("Account");
            let recovery = row![
                text(label).size(15).color(p.black).width(Fill),
                text("Duplicate · Sign out").size(13).font(style::SEMIBOLD).color(p.red_dark),
            ].spacing(10).align_y(Alignment::Center);
            choices = choices.push(button(recovery).padding(10).width(Fill)
                .on_press(Msg::Switch(self.epoch, entry.id)).style(style::plain(Some(p.blue_grey))));
        }
        // Pending registration and its paper-key step are durable recovery data,
        // separate from completed accounts and ordinary editable setup.
        for entry in self.entries.iter().filter(|entry| !entry.retired && !self.dismissed(entry.id)
            && entry.collision.is_none() && (matches!(entry.app.screen, Screen::Finishing { .. })
                || matches!(&entry.app.screen, Screen::Signup(page) if page.account.is_some()))) {
            let label = self.entry_username(entry).or(entry.app.account_label.as_deref()).unwrap_or("Account");
            let action = if matches!(entry.app.screen, Screen::Signup(_)) { "Finish signup" } else { "Finish login" };
            choices = choices.push(button(text(format!("{action}: {label}")).size(14).color(p.blue_dark))
                .padding(10).width(Fill).on_press(Msg::Switch(self.epoch, entry.id))
                .style(style::plain(Some(p.blue_grey))));
        }
        let add = button(text("+ Add account").size(15)).padding(12).width(Fill);
        // Editable setup reuses its slot; unresolved registration remains recoverable above.
        let can_add = self.live_count() < MAX_ACCOUNTS || self.entries.iter().any(|entry| self.unfinished(entry));
        choices = choices.push(if can_add { add.on_press(Msg::AddAccount(self.epoch)) } else { add });
        container(scrollable(choices).height(iced::Length::Shrink)).max_height(440).padding(6)
            .style(style::rounded(p.white, 8.0, Some(p.black_20))).into()
    }
}

/// Turn every original runtime effect into a host message. Task::map alone only scopes
/// outputs and would let a hidden account focus widgets or overwrite another clipboard.
fn scoped(id: AccountId, epoch: u64, task: Task<AppMsg>) -> Task<Msg> {
    match iced_runtime::task::into_stream(task) {
        Some(stream) => Task::stream(stream.map(move |action| match action {
            // Focus-query continuations are still input from this displayed account,
            // not background service results. Preserve the menu and display-epoch guards.
            Action::Output(msg) if matches!(unwrapped(&msg), AppMsg::ChatScroll(_)) => Msg::Ui(id, epoch, msg),
            Action::Output(msg) => Msg::Background(id, msg),
            action => Msg::Effect(id, epoch, Effect::new(action)),
        })),
        None => Task::none(),
    }
}

fn unwrapped(mut msg: &AppMsg) -> &AppMsg {
    loop {
        msg = match msg {
            AppMsg::OnWindow(_, msg) | AppMsg::Auth(_, msg) | AppMsg::InConversation(_, msg) | AppMsg::InComposer(_, msg)
            | AppMsg::InTeamPanel(_, msg) | AppMsg::InTeamDialog(_, msg)
            | AppMsg::SearchOptions(_, msg) | AppMsg::InSearch(_, msg) => msg,
            _ => return msg,
        };
    }
}

fn collision_control(msg: &AppMsg) -> bool {
    matches!(unwrapped(msg), AppMsg::AccountMenu | AppMsg::CancelCompose | AppMsg::ToggleTheme
        | AppMsg::FieldA(_) | AppMsg::FieldB(_) | AppMsg::FieldC(_) | AppMsg::ToggleReveal
        | AppMsg::Submit | AppMsg::RetryVault | AppMsg::Tab(_) | AppMsg::AskLogout(_) | AppMsg::LogoutRecovery(_)
        | AppMsg::Logout | AppMsg::DismissBanner | AppMsg::SelectText(_)
        | AppMsg::SecretClip(app::SecretClipMsg::Copy | app::SecretClipMsg::SelectionCopied(_))
        | AppMsg::Add(app::AddMsg::OpenPaper | app::AddMsg::Paper | app::AddMsg::Wrote(_)
            | app::AddMsg::Close | app::AddMsg::PwInput(_) | app::AddMsg::PwSubmit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{Account, Body, ChatMessage, ConvId, ConvSummary, Event, NotifyLevel, Verification};

    struct Temp(std::path::PathBuf);
    impl Temp {
        fn new() -> Self {
            use std::os::unix::fs::DirBuilderExt;
            let mut random = [0; 16];
            getrandom::fill(&mut random).unwrap();
            let path = std::env::temp_dir().join(format!("rustkeybase-host-{}", u128::from_le_bytes(random)));
            std::fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }

    pub(super) fn host() -> Host {
        let mut host = Host::empty(window::Id::unique(), true);
        host.auth = auth::State::testing_ready();
        let mut store = AccountStore::in_memory();
        let first = store.create_account().unwrap();
        let second = store.create_account().unwrap();
        store.set_active(first.id).unwrap();
        host.active = Some(first.id);
        host.store = Some(store);
        for record in [first, second] {
            let (entry, _) = host.make_entry(&record, false).unwrap();
            host.entries.push(entry);
        }
        let ids: Vec<_> = host.entries.iter().map(|entry| entry.id).collect();
        for (index, id) in ids.into_iter().enumerate() {
            drop(host.update(Msg::Background(id, AppMsg::LoggedIn(Ok(Account { username: format!("account{index}") })))));
            host.entries[index].app.notify = Some(NotifyLevel::Off);
        }
        host
    }

    pub(super) fn conversation() -> ConvSummary {
        ConvSummary {
            id: ConvId("group".into()), name: "group".into(), snippet: String::new(), snippet_warning: None,
            unread: false, unread_count: 0, unread_total: None, muted: false, notifications: Default::default(), hidden: false,
            left: false, read_upto: 0, max_id: 0, last_ts: 0, is_team: false, channel: None, headline: None,
            participants: vec!["sender".into(), "account1".into()], reset: Vec::new(), public: false,
            finalized_by: None, superseded_by: None, supersedes: None, retention: Default::default(), error: None,
        }
    }

    fn message() -> ChatMessage {
        ChatMessage {
            id: 5, sender: "sender".into(), sender_device: String::new(), outbox_id: None, ts: 1,
            body: Body::Text("A synthetic message".into()), edited: false, verification: Verification::Verified,
            reactions: Vec::new(), reply_to: None, explode: None, sender_is_bot: false, bot: None,
        }
    }

    pub(super) async fn actions(task: Task<Msg>) -> Vec<Action<Msg>> {
        match iced_runtime::task::into_stream(task) {
            Some(stream) => stream.collect().await,
            None => Vec::new(),
        }
    }

    #[test]
    fn reading_keys_do_not_scroll_the_chat_behind_the_account_menu() {
        let mut host = host();
        let id = host.active.unwrap();
        let conv = conversation();
        let app = &mut host.entries[0].app;
        app.foreground = true;
        app.selected = Some(conv.id.clone());
        app.inbox.data = Some(vec![conv.clone()]);
        app.drafts.insert(conv.id.clone(), iced::widget::text_editor::Content::new());
        let mut thread = app::Thread::default();
        thread.msgs.data = Some(Vec::new());
        thread.from_bottom = 200.0;
        app.threads.insert(conv.id.clone(), thread);
        host.menu = true;
        let key = AppMsg::ChatScroll(app::ChatScrollMsg::Composer(app::ScrollKey::PageDown));
        drop(host.update(Msg::Ui(id, host.epoch, key.clone())));
        assert_eq!(host.entries[0].app.threads[&conv.id].from_bottom, 200.0);
        host.menu = false;
        drop(host.update(Msg::Ui(id, host.epoch, key)));
        assert_eq!(host.entries[0].app.threads[&conv.id].from_bottom, 0.0);
    }

    #[tokio::test]
    async fn account_menu_blocks_shortcuts_and_drops_but_not_escape_or_clipboard_cleanup() {
        let mut host = host();
        let id = host.active.unwrap();
        let epoch = host.epoch;
        let main = host.main_window;
        let ui = |msg| Msg::Ui(id, epoch, msg);
        let main_key = |msg| ui(AppMsg::OnWindow(main, Box::new(msg)));
        let conv = conversation();
        host.entries[0].app.selected = Some(conv.id.clone());
        host.entries[0].app.inbox.data = Some(vec![conv.clone()]);
        host.entries[0].app.threads.insert(conv.id.clone(), app::Thread::default());
        let find = AppMsg::Search(app::SearchMsg::Toggle);
        drop(host.update(main_key(find.clone())));
        drop(host.update(ui(AppMsg::Search(app::SearchMsg::Input("keep my search".into())))));
        drop(host.update(ui(AppMsg::AccountMenu)));
        let context = host.entries[0].app.conversation_context(&conv.id);
        drop(host.update(ui(context.wrap(AppMsg::Measured(conv.id.clone(), app::TAIL_ID, 0, 76.0)))));
        assert_eq!(host.entries[0].app.threads[&conv.id].tail_h, 76.0);
        let stale = host.entries[0].app.conversation_context(&ConvId("other".into()));
        drop(host.update(ui(stale.wrap(AppMsg::Measured(conv.id.clone(), app::TAIL_ID, 0, 99.0)))));
        assert_eq!(host.entries[0].app.threads[&conv.id].tail_h, 76.0, "measurement still requires the live chat");
        for action in [
            find.clone(), AppMsg::NewChat(true), AppMsg::Tab(false),
            AppMsg::Attach(app::AttachMsg::Dropped("unused".into())),
        ] {
            assert_eq!(host.update(main_key(action)).units(), 0);
        }
        let app = &host.entries[0].app;
        assert_eq!(app.search.as_ref().unwrap().input, "keep my search");
        assert!(app.new_chat.is_none() && app.files.dialog.is_none());
        let copied = app::SecretClipMsg::SelectionCopied(app::Fingerprint::of("synthetic selection"));
        let cleanup = host.update(ui(AppMsg::SecretClip(copied)));
        let mut stream = iced_runtime::task::into_stream(cleanup).expect("selection cleanup");
        assert!(matches!(stream.next().await, Some(Action::Output(Msg::Effect(owner, _, _))) if owner == id));
        drop(host.update(ui(AppMsg::OnWindow(window::Id::unique(), Box::new(AppMsg::CancelCompose)))));
        assert!(host.menu, "an unrelated window cannot dismiss the menu");
        drop(host.update(main_key(AppMsg::CancelCompose)));
        assert!(!host.menu);
        assert!(host.entries[0].app.search.is_some(), "Escape dismisses only the menu");
        drop(host.update(main_key(find)));
        assert!(host.entries[0].app.search.is_none());
    }

    #[tokio::test]
    async fn delayed_reading_key_continuations_keep_the_menu_and_account_epoch_guards() {
        let mut host = host();
        let id = host.active.unwrap();
        let other = host.entries[1].id;
        let conv = conversation();
        let app = &mut host.entries[0].app;
        app.foreground = true;
        app.selected = Some(conv.id.clone());
        app.inbox.data = Some(vec![conv.clone()]);
        let mut thread = app::Thread::default();
        thread.msgs.data = Some(Vec::new());
        thread.from_bottom = 200.0;
        app.threads.insert(conv.id.clone(), thread);
        let key = app.conversation_context(&conv.id).wrap(AppMsg::ChatScroll(app::ChatScrollMsg::Apply(app::ScrollKey::PageDown)));
        let epoch = host.epoch;
        let mut queued = actions(scoped(id, epoch, Task::done(key.clone()))).await;
        let Action::Output(continuation) = queued.remove(0) else { panic!("queued key") };
        assert!(matches!(&continuation, Msg::Ui(owner, original, _) if *owner == id && *original == epoch));
        host.menu = true;
        drop(host.update(continuation.clone()));
        assert_eq!(host.entries[0].app.threads[&conv.id].from_bottom, 200.0);
        host.menu = false;
        drop(host.switch(other));
        drop(host.switch(id));
        drop(host.update(continuation));
        assert_eq!(host.entries[0].app.threads[&conv.id].from_bottom, 200.0);
        let mut fresh = actions(scoped(id, host.epoch, Task::done(key))).await;
        let Action::Output(continuation) = fresh.remove(0) else { panic!("current key") };
        drop(host.update(continuation));
        assert_eq!(host.entries[0].app.threads[&conv.id].from_bottom, 0.0);
        assert!(matches!(actions(scoped(id, epoch, Task::done(AppMsg::Ignore))).await.as_slice(),
            [Action::Output(Msg::Background(owner, AppMsg::Ignore))] if *owner == id));
    }

    #[test]
    fn account_menu_profile_opens_only_the_current_signed_in_account() {
        let mut host = host();
        let current = host.active.unwrap();
        let other = host.entries.iter().find(|entry| entry.id != current).unwrap().id;
        let epoch = host.epoch;
        host.menu = true;
        drop(host.update(Msg::OwnProfile(epoch.wrapping_add(1), current)));
        drop(host.update(Msg::OwnProfile(epoch, other)));
        assert!(host.entries.iter().all(|entry| entry.app.people.profile.is_none()));
        let index = host.index(current).unwrap();
        host.entries[index].app.suspended = true;
        drop(host.update(Msg::OwnProfile(epoch, current)));
        assert!(host.entries[index].app.people.profile.is_none());
        host.entries[index].app.suspended = false;
        host.entries[index].collision = Some(Collision { existing: other, cleanup: false, checking: false });
        drop(host.update(Msg::OwnProfile(epoch, current)));
        assert!(host.entries[index].app.people.profile.is_none());
        host.entries[index].collision = None;
        host.menu = false;
        drop(host.update(Msg::OwnProfile(epoch, current)));
        assert!(host.entries.iter().all(|entry| entry.app.people.profile.is_none()));
        host.menu = true;
        drop(host.update(Msg::OwnProfile(epoch, current)));
        assert!(!host.menu);
        assert_eq!(host.active, Some(current));
        let app = &host.entries[host.index(current).unwrap()].app;
        assert_eq!(app.people.profile.as_ref().unwrap().username, app.me);
        assert!(host.entries[host.index(other).unwrap()].app.people.profile.is_none());
    }

    #[tokio::test]
    async fn stale_view_callbacks_and_effects_are_rejected_after_switching_away_and_back() {
        let mut host = host();
        let a = host.entries[0].id;
        let b = host.entries[1].id;
        let epoch = host.epoch;
        drop(host.switch(b));
        drop(host.update(Msg::Ui(a, epoch, AppMsg::Filter("wrong account".into()))));
        assert!(host.entries.iter().all(|entry| entry.app.filter.is_empty()));
        drop(host.switch(a));
        drop(host.update(Msg::Ui(a, epoch, AppMsg::Filter("stale after returning".into()))));
        assert!(host.entries[0].app.filter.is_empty());

        let focus = iced::widget::operation::focus::<AppMsg>(iced::widget::Id::new("account-widget"));
        let wrapped = actions(scoped(a, epoch, focus)).await;
        assert_eq!(wrapped.len(), 1);
        let Action::Output(Msg::Effect(id, old_epoch, effect)) = wrapped.into_iter().next().unwrap() else { panic!("effect was not intercepted") };
        assert!(actions(host.update(Msg::Effect(id, old_epoch, effect))).await.is_empty());

        drop(host.update(Msg::Ui(a, host.epoch, AppMsg::Filter("current".into()))));
        assert_eq!(host.entries[0].app.filter, "current");
        assert!(host.entries[1].app.filter.is_empty());
    }

    #[tokio::test]
    async fn background_messages_stay_with_their_owner_and_do_not_read_its_selected_chat() {
        let mut host = host();
        let a = host.entries[0].id;
        let b = host.entries[1].id;
        let mut conv = conversation();
        conv.notifications.desktop = crate::backend::NotificationMode::AnyActivity;
        host.entries[1].app.inbox.data = Some(vec![conv.clone()]);
        host.entries[1].app.selected = Some(conv.id.clone());
        host.focused = true;
        drop(host.entries[0].app.set_foreground(true, true));
        drop(host.entries[1].app.set_foreground(false, true));
        assert!(!host.entries[1].app.viewing_chat(&conv.id));

        // A fresh synthetic login starts generation 1. No backend futures are run.
        drop(host.update(Msg::Background(b, AppMsg::Data(1, Box::new(app::Data::Event(Event::NewMessage(conv.id.clone(), message())))))));
        // The core publishes badge counts separately from the verified message body.
        drop(host.update(Msg::Background(b, AppMsg::Data(1, Box::new(app::Data::Event(Event::Unread(conv.id.clone(), 1)))))));
        assert!(host.entries[0].app.inbox.data.is_none());
        assert_eq!(host.entries[1].app.inbox.data.as_ref().unwrap()[0].read_upto, 0);
        assert!(host.entries[1].app.account_unread_count() > 0);
        assert!(host.entries[1].activity);
        assert!(host.entries[0].app.other_activity);
        assert_eq!(host.active, Some(a));

        // Service callbacks remain valid when the account is hidden.
        drop(host.update(Msg::Background(b, AppMsg::Filter("background owner".into()))));
        assert_eq!(host.entries[1].app.filter, "background owner");
        assert!(host.entries[0].app.filter.is_empty());
        drop(host.switch(b));
        assert_eq!(host.entries[1].activity, host.entries[1].app.account_has_attention());
        assert!(!host.entries[1].app.other_activity);
    }

    #[tokio::test]
    async fn account_attention_follows_chat_desktop_policy_instead_of_all_unread_messages() {
        use crate::backend::NotificationMode;
        for (mode, body, important) in [
            (NotificationMode::AnyActivity, "ordinary", true),
            (NotificationMode::Mentions, "ordinary", false),
            (NotificationMode::Mentions, "hello @account1", true),
            (NotificationMode::Mentions, "hello @here", false),
            (NotificationMode::Never, "hello @account1", false),
        ] {
            let mut host = host();
            let id = host.entries[1].id;
            let mut chat = conversation();
            chat.notifications.desktop = mode;
            chat.notifications.channel_wide = false;
            host.entries[1].app.inbox.data = Some(vec![chat.clone()]);
            let mut message = message(); message.body = Body::Text(body.into());
            for event in [Event::NewMessage(chat.id.clone(), message), Event::Unread(chat.id.clone(), u32::from(important)), Event::UnreadTotal(chat.id.clone(), Some(1))] {
                drop(host.update(Msg::Background(id, AppMsg::Data(1, Box::new(app::Data::Event(event))))));
            }
            assert_eq!(host.entries[1].app.account_unread_count(), 1);
            assert_eq!(host.entries[1].activity, important, "{mode:?}: {body}");
            assert_eq!(host.entries[0].app.other_activity, important, "{mode:?}: {body}");
        }
    }

    #[tokio::test]
    async fn shared_theme_preserves_independent_account_preferences() {
        let mut host = host();
        let a = host.entries[0].id;
        host.entries[0].app.ui.search_regex = true;
        host.entries[1].app.ui.all_search_regex = true;
        host.entries[0].app.notify = Some(NotifyLevel::Off);
        host.entries[1].app.notify = Some(NotifyLevel::Full);
        drop(host.update(Msg::Ui(a, host.epoch, AppMsg::ToggleTheme)));
        assert!(host.dark && host.entries.iter().all(|entry| entry.app.dark && entry.app.ui.dark));
        assert!(host.entries[0].app.ui.search_regex);
        assert!(!host.entries[1].app.ui.search_regex);
        assert!(!host.entries[0].app.ui.all_search_regex);
        assert!(host.entries[1].app.ui.all_search_regex);
        assert_eq!(host.entries[0].app.notify, Some(NotifyLevel::Off));
        assert_eq!(host.entries[1].app.notify, Some(NotifyLevel::Full));
    }

    #[tokio::test]
    async fn clipboard_effects_are_single_use_redacted_and_account_scoped() {
        let mut host = host();
        let a = host.entries[0].id;
        let epoch = host.epoch;
        let wrapped = actions(scoped(a, epoch, iced::clipboard::write("test clipboard content".to_owned()))).await;
        let Action::Output(Msg::Effect(id, epoch, effect)) = wrapped.into_iter().next().unwrap() else { panic!("clipboard was not intercepted") };
        assert!(!format!("{effect:?}").contains("test clipboard content"));
        let duplicate = effect.clone();
        let permitted = actions(host.update(Msg::Effect(id, epoch, effect))).await;
        assert!(matches!(permitted.first(), Some(Action::Clipboard(clipboard::Action::Write { contents, .. })) if contents == "test clipboard content"));
        assert!(matches!(permitted.last(), Some(Action::Output(Msg::ClipboardDone))));
        drop(host.update(Msg::ClipboardDone));
        assert!(actions(host.update(Msg::Effect(id, epoch, duplicate))).await.is_empty());

        let stale_write = Effect::new(Action::Clipboard(clipboard::Action::Write {
            target: iced::advanced::clipboard::Kind::Standard, contents: "stale copy".into(),
        }));
        drop(host.switch(host.entries[1].id));
        assert!(actions(host.update(Msg::Effect(a, epoch, stale_write))).await.is_empty());

        let late_clear = Effect::new(Action::Clipboard(clipboard::Action::Write {
            target: iced::advanced::clipboard::Kind::Standard, contents: String::new(),
        }));
        app::note_clipboard_write();
        assert!(actions(host.update(Msg::Effect(a, epoch, late_clear))).await.is_empty());
    }

    #[tokio::test]
    async fn account_exit_cannot_quit_other_live_accounts_and_host_waits_for_each_close_guard() {
        let mut host = host();
        let a = host.entries[0].id;
        assert!(actions(host.update(Msg::Effect(a, host.epoch, Effect::new(Action::Exit)))).await.is_empty());
        let quitting = host.update(Msg::Quit);
        assert!(host.closing);
        let completions: Vec<_> = iced_runtime::task::into_stream(quitting).unwrap()
            .filter_map(|action| async move { match action { Action::Output(Msg::Global(msg)) => Some(msg), _ => None } })
            .take(3).collect().await;
        for msg in completions { drop(host.update(Msg::Global(msg))); }
        assert!(!host.auth.has_pending_work());
        assert!(host.entries.iter().all(|entry| entry.app.secret_clip.closing && !entry.app.foreground));
        host.entries[0].app.close_ready = true;
        assert!(actions(host.update(Msg::Background(a, AppMsg::Ignore))).await.is_empty());
        host.entries[1].app.close_ready = true;
        assert!(matches!(actions(host.update(Msg::Background(a, AppMsg::Ignore))).await.as_slice(), [Action::Exit]));
    }

    #[tokio::test]
    async fn quit_timeout_never_bypasses_pending_account_checkpoint_fences() {
        let mut host = host();
        let conv = ConvId("checkpoint-before-lock".into());
        host.entries[0].app.drafts.insert(conv.clone(), iced::widget::text_editor::Content::with_text("synthetic unsent draft"));
        assert!(!host.entries[0].app.drafts[&conv].is_empty());
        let quitting = host.update(Msg::Quit);
        assert!(host.closing && host.auth.has_pending_work());
        assert!(host.entries.iter().all(|entry| entry.app.drafts.is_empty() && entry.app.outboxes.is_empty()));
        assert!(actions(host.update(Msg::ForceQuit)).await.is_empty(), "the clipboard deadline cannot kill pending vault writes");
        let completions: Vec<_> = iced_runtime::task::into_stream(quitting).unwrap()
            .filter_map(|action| async move { match action { Action::Output(Msg::Global(msg)) => Some(msg), _ => None } })
            .take(3).collect().await;
        let mut exits = 0;
        for message in completions {
            let effects = actions(host.update(Msg::Global(message))).await;
            exits += effects.iter().filter(|effect| matches!(effect, Action::Exit)).count();
            if host.auth.has_pending_work() { assert_eq!(exits, 0); }
        }
        assert!(!host.auth.has_pending_work());
        assert_eq!(exits, 1, "only the completed account fences release timed-out clipboard cleanup");
    }

    #[tokio::test]
    async fn failed_recovery_write_is_visible_and_cannot_be_silently_quit() {
        let mut host = host();
        let backend = Arc::new(crate::mock::MockBackend::new());
        backend.fail_recovery_for_test();
        host.entries[0].app.backend = Handle(backend);
        let quitting = host.update(Msg::Quit);
        let completions: Vec<_> = iced_runtime::task::into_stream(quitting).unwrap()
            .filter_map(|action| async move { match action { Action::Output(Msg::Global(msg)) => Some(msg), _ => None } })
            .take(3).collect().await;
        for message in completions {
            assert!(!actions(host.update(Msg::Global(message))).await.iter().any(|effect| matches!(effect, Action::Exit)));
        }
        assert!(!host.auth.has_pending_work() && host.recovery_write_failed());
        assert!(!host.clipboard_close_ready());
        assert!(actions(host.update(Msg::ConfirmFailedQuit)).await.is_empty(), "failure acknowledgement must still wait for clipboard cleanup");
        assert!(host.recovery_write_failed());
        assert!(actions(host.update(Msg::ForceQuit)).await.is_empty());
        assert!(matches!(actions(host.update(Msg::ConfirmFailedQuit)).await.as_slice(), [Action::Exit]));
        assert!(!host.recovery_write_failed(), "only explicit acknowledgement clears the warning");
    }

    #[tokio::test]
    async fn menu_callbacks_are_ignored_after_dismissal_and_existing_logins_are_reused() {
        let mut host = host();
        let a = host.entries[0].id;
        let b = host.entries[1].id;
        host.menu = true;
        let epoch = host.epoch;
        drop(host.update(Msg::DismissMenu(epoch)));
        drop(host.update(Msg::AddAccount(epoch)));
        assert_eq!(host.entries.len(), 2);
        drop(host.update(Msg::Switch(epoch, b)));
        assert_eq!(host.active, Some(a));

        host.entries[0].app.screen = Screen::Login(app::Form::default());
        drop(host.update(Msg::Ui(a, epoch, AppMsg::FieldA("ACCOUNT1".into()))));
        drop(host.update(Msg::Ui(a, epoch, AppMsg::Submit)));
        assert_eq!(host.active, Some(b));
        assert!(host.error.as_ref().is_some_and(|e| e.contains("already added")));
    }

    #[tokio::test]
    async fn popup_limit_and_window_effect_ownership_apply_across_accounts() {
        let mut host = host();
        let a = host.entries[0].id;
        let b = host.entries[1].id;
        let mut windows = Vec::new();
        for i in 0..4 {
            let index = i % 2;
            drop(host.entries[index].app.popup(ConvId("group".into()), "Synthetic title".into(), "Synthetic body".into()));
            let window = *host.entries[index].app.popup_windows().last().unwrap();
            windows.push(window);
            drop(host.sync_popups());
        }
        assert_eq!(host.popup_order.len(), MAX_POPUPS);
        assert!(host.entries[0].app.popup_of(windows[0]).is_none());
        assert_eq!(host.window_owners.get(&windows[3]), Some(&b));
        assert!(!host.window_effect_allowed(a, false, &window::Action::Close(windows[3])));
        assert!(host.window_effect_allowed(b, false, &window::Action::Close(windows[3])));
        assert!(!host.window_effect_allowed(a, true, &window::Action::Close(host.main_window)));
        assert!(!host.window_effect_allowed(b, false, &window::Action::GainFocus(host.main_window)));
        let current_slot = host.popup_order.iter().position(|(_, window)| *window == windows[3]).unwrap();
        assert!(host.window_effect_allowed(b, false, &window::Action::Move(windows[3], iced::Point::new(100.0, 16.0 + current_slot as f32 * 84.0))));
        assert!(!host.window_effect_allowed(b, false, &window::Action::Move(windows[3], iced::Point::new(100.0, 16.0 + ((current_slot + 1) % MAX_POPUPS) as f32 * 84.0))), "a late position callback cannot overwrite a newer global stack slot");

        let popup = windows[3];
        drop(host.update(Msg::Popup(b, popup, AppMsg::Popup(PopupMsg::Open(popup)))));
        assert_eq!(host.active, Some(b));
        assert_eq!(host.entries[1].app.selected, Some(ConvId("group".into())));
        assert!(host.entries[1].app.popup_of(popup).is_none());
    }

    #[tokio::test]
    async fn opening_another_accounts_popup_only_reads_the_chat_it_actually_shows() {
        let mut host = host();
        host.focused = true;
        let owner = host.entries[1].id;
        let app = &mut host.entries[1].app;
        let backend = Arc::new(crate::mock::MockBackend::new());
        app.backend = Handle(backend.clone());
        let previous = ConvId("previous".into());
        let target = ConvId("target".into());
        let mut chats = Vec::new();
        for (i, conv) in [(1, &previous), (2, &target)] {
            let mut chat = conversation();
            chat.id = conv.clone();
            (chat.unread, chat.unread_count, chat.unread_total, chat.max_id) = (true, 1, Some(1), 5);
            chats.push(chat);
            let mut thread = app::Thread::default();
            thread.msgs.data = Some(vec![message()]);
            app.threads.insert(conv.clone(), thread);
            app.schedules.receipts.push(crate::scheduled::ScheduledReceipt {
                id: [i; 16], conv: conv.0.clone(), message_id: 5, sent_at_ms: 10, scheduled_at_ms: 5, notified: true,
            });
            drop(app.popup(conv.clone(), "title".into(), "body".into()));
        }
        app.inbox.data = Some(chats);
        app.selected = Some(previous.clone());
        let windows = app.popup_windows();
        drop(host.sync_popups());
        drop(host.update(Msg::Popup(owner, windows[1], AppMsg::Popup(PopupMsg::Open(windows[1])))));

        assert_eq!(host.active, Some(owner));
        let app = &host.entries[1].app;
        assert!(app.viewing_chat(&target));
        assert_eq!(app.conv(&target).unwrap().read_upto, 5);
        assert_eq!(app.conv(&previous).unwrap().read_upto, 0);
        assert!(app.conv(&previous).unwrap().unread);
        assert_eq!(backend.schedule_ack_requests(), vec![[2; 16]]);
        assert_eq!(app.popup_windows(), vec![windows[0]]);
    }

    #[tokio::test]
    async fn failed_popup_account_selection_keeps_the_hidden_owner_and_its_popup_unchanged() {
        let mut host = host();
        let active = host.active;
        let owner = host.entries[1].id;
        let previous = ConvId("previous".into());
        let app = &mut host.entries[1].app;
        app.selected = Some(previous.clone());
        drop(app.popup(ConvId("target".into()), "title".into(), "body".into()));
        let window = app.popup_windows()[0];
        drop(host.sync_popups());
        // Make the in-memory registry reject set_active without touching any real files.
        host.store.as_mut().unwrap().remove(owner).unwrap();
        drop(host.update(Msg::Popup(owner, window, AppMsg::Popup(PopupMsg::Open(window)))));
        assert!(host.error.as_deref().is_some_and(|error| error.contains("Could not select")));
        assert_eq!(host.active, active);
        let app = &host.entries[1].app;
        assert!(!app.foreground);
        assert_eq!(app.selected, Some(previous));
        assert!(app.popup_of(window).is_some());
    }

    #[tokio::test]
    async fn another_successful_removal_keeps_retry_for_a_failed_registry_write() {
        let mut host = host();
        let a = host.entries[0].id;
        let b = host.entries[1].id;
        let finish = |host: &mut Host, id| {
            let index = host.index(id).unwrap();
            drop(host.entries[index].app.update(AppMsg::Lock));
            host.entries[index].app.screen = Screen::Revoked(app::RevokedPage {
                token: 11, nonce: 5, confirm: true, busy: true, error: None,
            });
            drop(host.update(Msg::Background(id, AppMsg::Revoked(app::RevokedMsg::Forgotten(11, 5, Ok(()))))));
        };
        // Reject the first removal in memory, then restore the intact registry.
        let registry = host.store.replace(AccountStore::in_memory()).unwrap();
        finish(&mut host, a);
        host.store = Some(registry);
        assert!(host.retire_pending.contains_key(&a));
        let error = host.error.clone().expect("failed removal has a Retry banner");

        drop(host.switch(b));
        finish(&mut host, b);
        assert_eq!(host.active, Some(a));
        assert!(host.retire_pending.contains_key(&a));
        assert!(!host.store.as_ref().unwrap().entries().iter().any(|entry| entry.id == b));
        drop(host.update(Msg::DismissError));
        assert_eq!(host.error.as_ref(), Some(&error));
        drop(host.update(Msg::Retry));
        assert!(host.retire_pending.is_empty() && host.error.is_none());
        assert!(!host.store.as_ref().unwrap().entries().iter().any(|entry| entry.id == a));
    }

    #[tokio::test]
    async fn successful_explicit_forget_retires_only_its_slot_and_never_reuses_its_id() {
        let mut host = host();
        let a = host.entries[0].id;
        let b = host.entries[1].id;
        host.entries[1].app.filter = "other account stays alive".into();
        for id in [a, b] {
            let index = host.index(id).unwrap();
            drop(host.entries[index].app.update(AppMsg::Lock));
            host.entries[index].app.screen = Screen::Revoked(app::RevokedPage {
                token: 11, nonce: 5, confirm: true, busy: true, error: None,
            });
            // Stale completion leaves the exact slot terminal and registered.
            drop(host.update(Msg::Background(id, AppMsg::Revoked(app::RevokedMsg::Forgotten(11, 4, Ok(()))))));
            assert!(host.store.as_ref().unwrap().entries().iter().any(|record| record.id == id));
            drop(host.update(Msg::Background(id, AppMsg::Revoked(app::RevokedMsg::Forgotten(11, 5, Ok(()))))));
            assert!(!host.store.as_ref().unwrap().entries().iter().any(|record| record.id == id));
            assert!(host.entries[host.index(id).unwrap()].retired);
            // Neither late credentials nor previously rendered callbacks revive it.
            drop(host.update(Msg::Background(id, AppMsg::LoggedIn(Ok(Account { username: "stale".into() })))));
            assert!(host.entries[host.index(id).unwrap()].retired);
            if id == a {
                assert_eq!(host.active, Some(b));
                assert_eq!(host.entries[host.index(b).unwrap()].app.filter, "other account stays alive");
            }
        }
        let fresh = host.active.unwrap();
        assert_ne!(fresh, a);
        assert_ne!(fresh, b);
        assert_eq!(host.store.as_ref().unwrap().entries().len(), 1);
        assert_eq!(host.live_count(), 1);
        assert!(matches!(host.entries[host.index(fresh).unwrap()].app.screen, Screen::Loading));
    }

    #[tokio::test]
    async fn cleanup_clipboard_read_waits_for_an_admitted_write_even_after_switching_accounts() {
        let mut host = host();
        let a = host.entries[0].id;
        let epoch = host.epoch;
        let write = Effect::new(Action::Clipboard(clipboard::Action::Write {
            target: iced::advanced::clipboard::Kind::Standard, contents: "synthetic secret".into(),
        }));
        let permitted = actions(host.update(Msg::Effect(a, epoch, write))).await;
        assert_eq!(host.clipboard_writes, 1);
        drop(host.switch(host.entries[1].id));

        let (sender, receiver) = iced::futures::channel::oneshot::channel();
        let read = Effect::new(Action::Clipboard(clipboard::Action::Read {
            target: iced::advanced::clipboard::Kind::Standard, channel: sender,
        }));
        assert!(actions(host.update(Msg::Effect(a, epoch, read))).await.is_empty());
        assert_eq!(host.clipboard_reads.len(), 1);

        // Simulate runtime execution, without an OS clipboard: only after the admitted
        // Write has landed can its acknowledgement release the cleanup Read.
        let written = permitted.into_iter().find_map(|action| match action {
            Action::Clipboard(clipboard::Action::Write { contents, .. }) => Some(contents),
            _ => None,
        }).unwrap();
        let released = actions(host.update(Msg::ClipboardDone)).await;
        assert!(host.clipboard_reads.is_empty());
        let mut reads = 0;
        for action in released {
            if let Action::Clipboard(clipboard::Action::Read { channel, .. }) = action {
                reads += 1;
                channel.send(Some(written.clone())).unwrap();
            }
        }
        assert_eq!(reads, 1);
        assert_eq!(receiver.await.unwrap().as_deref(), Some("synthetic secret"));
    }

    #[tokio::test]
    async fn unchanged_popup_order_does_not_repeat_monitor_queries() {
        let mut host = host();
        drop(host.entries[0].app.popup(ConvId("group".into()), "title".into(), "body".into()));
        let window = host.entries[0].app.popup_windows()[0];
        assert!(host.sync_popups().units() > 0);
        assert_eq!(host.sync_popups().units(), 0);
        // A newly opened window needs a query even if the earlier, pre-open query had
        // no monitor yet. Subsequent ordinary updates leave its position alone.
        assert!(host.sync_popups_opened(Some(window)).units() > 0);
        assert_eq!(host.sync_popups().units(), 0);
    }

    #[tokio::test]
    async fn duplicate_login_guard_covers_another_slot_still_provisioning() {
        let mut host = host();
        let a = host.entries[0].id;
        let b = host.entries[1].id;
        let mut pending = app::Form::default();
        pending.a = "provisioning".into();
        pending.busy = true;
        host.entries[1].app.screen = Screen::Login(pending);
        host.entries[0].app.screen = Screen::Login(app::Form::default());
        drop(host.update(Msg::Ui(a, host.epoch, AppMsg::FieldA("PROVISIONING".into()))));
        drop(host.update(Msg::Ui(a, host.epoch, AppMsg::Submit)));
        assert_eq!(host.active, Some(b));
        assert!(host.error.as_ref().unwrap().contains("already added"));
    }

    #[tokio::test]
    async fn verified_duplicate_is_locked_and_can_only_unlock_for_checked_sign_out() {
        let mut host = host();
        let a = host.entries[0].id;
        let b = host.entries[1].id;
        drop(host.update(Msg::Background(b, AppMsg::LoggedIn(Ok(Account { username: "account0".into() })))));
        assert!(host.entries[1].collision.is_some());
        assert!(host.entries[1].app.suspended);
        assert!(matches!(host.entries[1].app.screen, Screen::Unlock(_)));
        assert!(!host.entries[1].app.is_signed_in());
        assert!(host.entries[0].app.is_signed_in());
        assert_eq!(host.entries[1].collision.as_ref().unwrap().existing, a);

        drop(host.switch(b));
        drop(host.update(Msg::ResolveDuplicate(host.epoch, b)));
        assert!(host.entries[1].collision.as_ref().unwrap().cleanup);
        // A synthetic successful unlock. No credential deletion occurs here.
        drop(host.update(Msg::Background(b, AppMsg::LoggedIn(Ok(Account { username: "account0".into() })))));
        assert!(host.entries[1].app.is_signed_in());
        assert_eq!(host.entries[1].app.people.tab, app::Tab::Settings);
        assert_eq!(host.entries[1].app.people.section, app::Section::SignOut);
        assert!(host.entries[1].app.confirm_logout);
        drop(host.update(Msg::Ui(b, host.epoch, AppMsg::Select(ConvId("must not open".into())))));
        drop(host.update(Msg::Ui(b, host.epoch, AppMsg::People(app::PeopleMsg::SetTab(app::Tab::Chat)))));
        assert!(host.entries[1].app.selected.is_none());
        assert_eq!(host.entries[1].app.people.tab, app::Tab::Settings);
        assert_eq!(host.store.as_ref().unwrap().entries().len(), 2);
    }

    #[tokio::test]
    async fn stale_secret_selection_still_checks_the_clipboard_after_a_switch_or_quit() {
        use app::SecretClipMsg::{Checked, Copy, ExitIfIdle, SelectionCopied};
        for quitting in [false, true] {
            let mut host = host();
            let id = host.entries[0].id;
            let epoch = host.epoch;
            if quitting {
                drop(host.update(Msg::Quit));
                // This account finished first while the host waited for the other one.
                drop(host.update(Msg::Background(id, AppMsg::SecretClip(ExitIfIdle))));
                assert!(host.entries[0].app.close_ready);
            } else {
                drop(host.switch(host.entries[1].id));
                drop(host.switch(id));
                host.entries[0].app.people.devices.add = Some(app::AddFlow {
                    attempt: 9, stage: app::AddStage::PaperShown {
                        key: crate::backend::CreatedPaperKey { id: "p".into(), phrase: "replacement phrase".to_owned().into() },
                        wrote: false, busy: false,
                    },
                    error: None, paper: true,
                });
            }
            assert_ne!(host.epoch, epoch);
            assert_eq!(host.update(Msg::Ui(id, epoch, AppMsg::SecretClip(Copy))).units(), 0);
            let copied = SelectionCopied(app::Fingerprint::of("synthetic selection"));
            let task = host.update(Msg::Ui(id, epoch, AppMsg::SecretClip(copied)));
            assert!(host.entries[0].app.secret_clip.shown.is_none());
            if quitting {
                drop(host.update(Msg::Background(id, AppMsg::SecretClip(ExitIfIdle))));
                assert!(!host.entries[0].app.close_ready);
            }
            let mut stream = iced_runtime::task::into_stream(task).expect("selection cleanup");
            let Some(Action::Output(Msg::Effect(owner, original, effect))) = stream.next().await else {
                panic!("expected clipboard check");
            };
            assert_eq!((owner, original), (id, epoch));
            let read = actions(host.update(Msg::Effect(owner, original, effect))).await;
            let Some(Action::Clipboard(clipboard::Action::Read { channel, .. })) = read.into_iter().next() else {
                panic!("stale selection check must be admitted");
            };
            channel.send(Some("unrelated text".to_owned())).unwrap();
            assert!(matches!(stream.next().await, Some(Action::Output(Msg::Background(owner, AppMsg::SecretClip(Checked)))) if owner == id));
            assert!(stream.next().await.is_none());
            drop(host.update(Msg::Background(id, AppMsg::SecretClip(Checked))));
            if quitting {
                drop(host.update(Msg::Background(id, AppMsg::SecretClip(ExitIfIdle))));
                assert!(host.entries[0].app.close_ready);
            }
        }
    }

    async fn queued_secret_copy(host: &mut Host) -> Effect {
        let copy = host.update(Msg::Ui(host.entries[0].id, host.epoch, AppMsg::SecretClip(app::SecretClipMsg::Copy)));
        let mut stream = iced_runtime::task::into_stream(copy).unwrap();
        loop {
            let action = tokio::time::timeout(Duration::from_secs(1), stream.next()).await.unwrap().expect("copy action");
            if let Action::Output(Msg::Effect(_, _, effect)) = action {
                let writing = effect.action.lock().unwrap().as_ref().is_some_and(|action|
                    matches!(action, Action::Clipboard(clipboard::Action::Write { .. })));
                if writing { return effect }
            }
        }
    }

    fn showing_paper(phrase: &str) -> Host {
        let mut host = host();
        host.entries[0].app.people.tab = app::Tab::Devices;
        host.entries[0].app.people.devices.add = Some(app::AddFlow {
            attempt: 9, stage: app::AddStage::PaperShown {
                key: crate::backend::CreatedPaperKey { id: "p".into(), phrase: phrase.to_owned().into() },
                wrote: true, busy: false,
            },
            error: None, paper: true,
        });
        host
    }

    #[tokio::test]
    async fn closing_a_secret_modal_rejects_its_unadmitted_copy_without_changing_screen_variant() {
        let phrase = "synthetic paper phrase for host effect isolation";
        let mut host = showing_paper(phrase);
        let a = host.entries[0].id;
        let epoch = host.epoch;
        let effect = queued_secret_copy(&mut host).await;
        assert!(host.entries[0].app.secret_clip.shown.is_some());
        assert!(matches!(host.entries[0].app.screen, Screen::Main));
        drop(host.update(Msg::Ui(a, epoch, AppMsg::Add(app::AddMsg::Close))));
        drop(host.update(Msg::Background(a, AppMsg::Add(app::AddMsg::PaperSaved(9, Ok(()))))));
        assert!(matches!(host.entries[0].app.screen, Screen::Main));
        assert!(host.entries[0].app.shown_secret().is_none());
        assert_ne!(host.epoch, epoch);
        assert!(!format!("{effect:?}").contains(phrase));
        assert!(actions(host.update(Msg::Effect(a, epoch, effect))).await.is_empty());
    }

    #[tokio::test]
    async fn a_rejected_full_copy_still_clears_the_previously_copied_selection() {
        use app::SecretClipMsg::{Checked, SelectionCopied};
        const PHRASE: &str = "synthetic paper phrase";
        const PART: &str = "paper";
        for (admit, current, clear) in [
            (false, PART, true), (false, "unrelated text", false),
            (true, PHRASE, true), (true, PART, false),
        ] {
            // Other parallel tests can legitimately invalidate a clipboard check.
            // Retry only when an intervening write prevented a required clear.
            for attempt in 0..8 {
                let mut host = showing_paper(PHRASE);
                let a = host.entries[0].id;
                let epoch = host.epoch;
                app::note_clipboard_write(); // Selectable wrote the substring before its report.
                drop(host.update(Msg::Ui(a, epoch, AppMsg::SecretClip(SelectionCopied(app::Fingerprint::of(PART))))));
                let write = Msg::Effect(a, epoch, queued_secret_copy(&mut host).await);
                if admit {
                    let sent = actions(host.update(write.clone())).await;
                    assert!(sent.iter().any(|action| matches!(action,
                        Action::Clipboard(clipboard::Action::Write { contents, .. }) if contents == PHRASE)));
                    drop(host.update(Msg::ClipboardDone));
                }
                let start = app::clipboard_generation();
                drop(host.update(Msg::Ui(a, epoch, AppMsg::Add(app::AddMsg::Close))));
                let closed = host.update(Msg::Background(a, AppMsg::Add(app::AddMsg::PaperSaved(9, Ok(())))));
                if !admit { assert!(actions(host.update(write)).await.is_empty()); }
                let mut cleanup = iced_runtime::task::into_stream(closed).expect("cleanup");
                let (mut reads, mut clears) = (0, 0_u8);
                loop {
                    let action = tokio::time::timeout(Duration::from_secs(1), cleanup.next()).await.unwrap().expect("clipboard check completion");
                    match action {
                        Action::Output(msg @ Msg::Effect(..)) => for effect in actions(host.update(msg)).await {
                            match effect {
                                Action::Clipboard(clipboard::Action::Read { channel, .. }) => {
                                    reads += 1;
                                    channel.send(Some(current.to_owned())).unwrap();
                                }
                                Action::Clipboard(clipboard::Action::Write { contents, .. }) => {
                                    assert!(contents.is_empty());
                                    clears += 1;
                                }
                                _ => {}
                            }
                        },
                        Action::Output(Msg::Background(_, AppMsg::SecretClip(Checked))) => break,
                        _ => {}
                    }
                }
                assert_eq!(reads, 1);
                if clear && clears == 0 && start != app::clipboard_generation() && attempt < 7 { continue; }
                assert_eq!(clears, u8::from(clear));
                break;
            }
        }
    }

    #[tokio::test]
    async fn only_an_accepted_confirmed_forget_persists_retirement_before_its_future_is_polled() {
        let mut host = host();
        let a = host.entries[0].id;
        let backend = Arc::new(crate::mock::MockBackend::new_account());
        backend.revoke_for_test(71);
        host.entries[0].app.backend = Handle(backend);
        drop(host.update(Msg::Background(a, AppMsg::Ignore)));
        let Screen::Revoked(page) = &host.entries[0].app.screen else { panic!("expected revocation") };
        let original = page.nonce;
        drop(host.update(Msg::Ui(a, host.epoch, AppMsg::Revoked(app::RevokedMsg::AskForget(71, original, true)))));
        let Screen::Revoked(page) = &host.entries[0].app.screen else { panic!("expected confirmation") };
        let nonce = page.nonce;
        drop(host.update(Msg::Background(a, AppMsg::Auth(u64::MAX, Box::new(AppMsg::Revoked(app::RevokedMsg::Forget(71, nonce)))))));
        assert!(!host.store.as_ref().unwrap().is_retiring(a).unwrap());
        drop(host.update(Msg::Ui(a, host.epoch, AppMsg::Revoked(app::RevokedMsg::Forget(71, original)))));
        assert!(!host.store.as_ref().unwrap().is_retiring(a).unwrap());

        let task = host.update(Msg::Ui(a, host.epoch, AppMsg::Revoked(app::RevokedMsg::Forget(71, nonce))));
        assert!(host.store.as_ref().unwrap().is_retiring(a).unwrap());
        assert!(matches!(&host.entries[0].app.screen, Screen::Revoked(page) if page.busy));
        // A task exists but no backend request was polled: credentials have not been
        // removed. The durable marker already prevents reusing this ID on restart.
        assert!(task.units() > 0);
        assert_eq!(host.entries[0].app.backend.device_revocation(), Some(71));
        drop(task);
    }

    #[tokio::test]
    async fn startup_retires_marked_ids_without_opening_or_deleting_their_vaults() {
        for keep_other in [true, false] {
            let mut store = AccountStore::in_memory();
            let old = store.create_account().unwrap();
            let other = if keep_other { Some(store.create_account().unwrap()) } else { None };
            store.begin_retirement(old.id).unwrap();
            let mut host = Host::empty(window::Id::unique(), true);
            drop(host.load_store(store));
            assert!(host.error.is_none());
            assert_eq!(host.live_count(), 1);
            assert_ne!(host.active, Some(old.id));
            assert!(!host.store.as_ref().unwrap().entries().iter().any(|record| record.id == old.id));
            assert!(host.entries.iter().all(|entry| entry.id != old.id));
            if let Some(other) = other { assert_eq!(host.active, Some(other.id)); }
        }
    }

    #[tokio::test]
    async fn stale_unlock_completion_cannot_replace_the_pending_account_name() {
        let mut host = host();
        let a = host.entries[0].id;
        host.entries[0].pending_username = Some("original".into());
        host.entries[0].app.screen = Screen::Finishing { busy: true, error: None };
        drop(host.update(Msg::Background(a, AppMsg::Auth(u64::MAX,
            Box::new(AppMsg::Unlocked(Ok(Some(Account { username: "stale".into() }))))))));
        assert_eq!(host.entries[0].pending_username.as_deref(), Some("original"));
        drop(host.update(Msg::Background(a, AppMsg::Unlocked(Ok(Some(Account { username: "ignored".into() }))))));
        assert_eq!(host.entries[0].pending_username.as_deref(), Some("original"));
        host.entries[0].app.screen = Screen::Unlock(app::Form::default());
        drop(host.update(Msg::Background(a, AppMsg::Unlocked(Ok(Some(Account { username: "accepted".into() }))))));
        assert_eq!(host.entries[0].pending_username.as_deref(), Some("accepted"));
    }

    #[tokio::test]
    async fn failed_marker_preparation_rolls_back_before_deletion_and_failed_rollback_has_a_permanent_retry() {
        for fail_rollback in [false, true] {
            let temp = Temp::new();
            let mut store = AccountStore::open_at(temp.0.clone()).unwrap();
            let record = store.create_account().unwrap();
            let vault = store.paths(record.id).unwrap().vault;
            std::fs::write(&vault, b"synthetic intact vault").unwrap();
            let mut host = Host::empty(window::Id::unique(), true);
            drop(host.load_store(store));
            host.auth = auth::State::testing_ready();
            let backend = Arc::new(crate::mock::MockBackend::new_account());
            backend.revoke_for_test(71);
            host.entries[0].app.backend = Handle(backend);
            drop(host.update(Msg::Background(record.id, AppMsg::Ignore)));
            let Screen::Revoked(page) = &host.entries[0].app.screen else { panic!("expected revocation") };
            let nonce = page.nonce;
            drop(host.update(Msg::Ui(record.id, host.epoch, AppMsg::Revoked(app::RevokedMsg::AskForget(71, nonce, true)))));
            let Screen::Revoked(page) = &host.entries[0].app.screen else { panic!("expected confirmation") };
            let nonce = page.nonce;
            host.store.as_mut().unwrap().fail_retirement_for_test(true, fail_rollback);
            let task = host.update(Msg::Ui(record.id, host.epoch, AppMsg::Revoked(app::RevokedMsg::Forget(71, nonce))));
            assert_eq!(task.units(), 0);
            assert!(matches!(&host.entries[0].app.screen, Screen::Revoked(page) if !page.busy));
            assert_eq!(std::fs::read(&vault).unwrap(), b"synthetic intact vault");
            assert_eq!(host.entries[0].app.backend.device_revocation(), Some(71));
            if fail_rollback {
                assert!(host.cancel_pending.contains(&record.id));
                assert!(host.store.as_ref().unwrap().is_retiring(record.id).unwrap());
                drop(host.update(Msg::DismissError));
                assert!(host.error.is_some());
                drop(host.update(Msg::Retry));
                assert!(host.cancel_pending.is_empty());
            }
            assert!(!host.store.as_ref().unwrap().is_retiring(record.id).unwrap());
            assert!(host.store.as_ref().unwrap().entries().iter().any(|entry| entry.id == record.id));
            assert_eq!(std::fs::read(vault).unwrap(), b"synthetic intact vault");
        }
    }

    #[tokio::test]
    async fn retrying_failed_retirement_rollback_resumes_only_a_nonduplicate_account() {
        for duplicate in [false, true] {
            let mut host = host();
            let id = host.entries[0].id;
            let healthy = host.entries[0].app.subscription_for(false).units();
            if duplicate {
                host.entries[0].collision = Some(Collision { existing: host.entries[1].id, cleanup: true, checking: true });
                host.entries[0].app.suspended = true;
            }
            host.entries[0].app.logout_check = Some(Ok(crate::backend::LogoutSafety::Confirm { methods: vec![crate::backend::LogoutRecovery { id: "phone".into(), name: "Phone".into(), paper_key: false }] }));
            host.entries[0].app.logout_recovery = Some("phone".into());
            drop(host.update(Msg::Ui(id, host.epoch, AppMsg::Logout)));
            let generation = 1; // The fixture enters each session once.
            let request = host.entries[0].app.logout_req;
            host.store.as_mut().unwrap().fail_retirement_for_test(false, true);
            drop(host.update(Msg::Background(id, AppMsg::LoggedOut(generation, request,
                Err(crate::backend::BackendError(kbcore::client::LOGOUT_BLOCKED.into()))))));
            assert!(host.cancel_pending.contains(&id));
            assert!(host.entries[0].app.suspended);
            assert!(host.entries[0].app.subscription_for(false).units() < healthy);
            drop(host.update(Msg::Retry));
            assert!(host.cancel_pending.is_empty());
            assert!(!host.store.as_ref().unwrap().is_retiring(id).unwrap());
            assert!(host.entries[0].app.is_signed_in());
            assert_eq!(host.entries[0].app.suspended, duplicate);
            if duplicate { assert!(host.entries[0].app.subscription_for(false).units() < healthy); }
            else { assert_eq!(host.entries[0].app.subscription_for(false).units(), healthy); }
        }
    }

    #[tokio::test]
    async fn only_an_accepted_nondestructive_logout_refusal_cancels_the_marker() {
        let mut host = host();
        let a = host.entries[0].id;
        let b = host.entries[1].id;
        drop(host.update(Msg::Background(b, AppMsg::LoggedIn(Ok(Account { username: "account0".into() })))));
        drop(host.switch(b));
        drop(host.update(Msg::ResolveDuplicate(host.epoch, b)));
        drop(host.update(Msg::Background(b, AppMsg::LoggedIn(Ok(Account { username: "account0".into() })))));
        host.entries[1].app.logout_check = Some(Ok(crate::backend::LogoutSafety::Confirm { methods: vec![crate::backend::LogoutRecovery { id: "phone".into(), name: "Phone".into(), paper_key: false }] }));
        host.entries[1].app.logout_recovery = Some("phone".into());
        drop(host.update(Msg::Ui(b, host.epoch, AppMsg::Logout)));
        assert!(host.store.as_ref().unwrap().is_retiring(b).unwrap());
        let request = host.entries[1].app.logout_req;
        // The helper performs three fresh logins in this slot; only generation 3 is live.
        let refused = || crate::backend::BackendError(kbcore::client::LOGOUT_BLOCKED.into());
        drop(host.update(Msg::Background(b, AppMsg::LoggedOut(2, request, Err(refused())))));
        assert!(host.store.as_ref().unwrap().is_retiring(b).unwrap());
        assert!(host.entries[1].app.logout_busy);
        drop(host.update(Msg::Background(b, AppMsg::LoggedOut(3, request, Err(refused())))));
        assert!(host.entries[1].app.is_signed_in());
        assert!(host.entries[1].app.logout_error.is_some());
        assert!(!host.store.as_ref().unwrap().is_retiring(b).unwrap());
        assert_eq!(host.store.as_ref().unwrap().entries().len(), 2);

        // The normal sign-out recovery can still create a backup, without admitting
        // chat actions or provisioning another device.
        drop(host.update(Msg::Ui(b, host.epoch, AppMsg::Add(app::AddMsg::OpenPaper))));
        assert!(host.entries[1].app.people.devices.add.as_ref().is_some_and(|flow| flow.paper));
        drop(host.update(Msg::Ui(b, host.epoch, AppMsg::Add(app::AddMsg::Close))));
        host.entries[1].app.logout_check = Some(Ok(crate::backend::LogoutSafety::Confirm { methods: vec![crate::backend::LogoutRecovery { id: "phone".into(), name: "Phone".into(), paper_key: false }] }));
        host.entries[1].app.logout_recovery = Some("phone".into());
        drop(host.update(Msg::Ui(b, host.epoch, AppMsg::Logout)));
        let request = host.entries[1].app.logout_req;
        let uncertain = crate::backend::BackendError(format!("login: {}: synthetic I/O failure", kbcore::client::LOGOUT_FAILED));
        drop(host.update(Msg::Background(b, AppMsg::LoggedOut(3, request, Err(uncertain)))));
        assert!(matches!(host.entries[1].app.screen, Screen::VaultError(_)));
        assert!(host.store.as_ref().unwrap().is_retiring(b).unwrap());
        // If a later read establishes that deletion did finish, retire this ID before
        // a Setup form can provision into the old directory.
        drop(host.update(Msg::Ui(b, host.epoch, AppMsg::RetryVault)));
        drop(host.update(Msg::Background(b, AppMsg::Vault(Ok(crate::backend::VaultState::Missing)))));
        assert!(!host.store.as_ref().unwrap().entries().iter().any(|entry| entry.id == b));
        assert_eq!(host.active, Some(a));
    }

    #[tokio::test]
    async fn rejected_popup_open_forgets_only_windows_never_admitted_to_runtime() {
        let mut host = host();
        let a = host.entries[0].id;
        let b = host.entries[1].id;
        let mut windows = Vec::new();
        for i in 0..4 {
            let index = i % 2;
            drop(host.entries[index].app.popup(ConvId("group".into()), "title".into(), "body".into()));
            windows.push(*host.entries[index].app.popup_windows().last().unwrap());
            drop(host.sync_popups());
        }
        let evicted = windows[0];
        assert!(host.entries[0].app.popup_of(evicted).is_none());
        assert_eq!(host.window_owners.get(&evicted), Some(&a));
        let (sender, _) = iced::futures::channel::oneshot::channel();
        let open = Effect::new(Action::Window(window::Action::Open(evicted, window::Settings::default(), sender)));
        assert!(actions(host.update(Msg::Effect(a, host.epoch, open))).await.is_empty());
        assert!(!host.window_owners.contains_key(&evicted));

        let admitted = windows[1];
        let (sender, _) = iced::futures::channel::oneshot::channel();
        let open = Effect::new(Action::Window(window::Action::Open(admitted, window::Settings::default(), sender)));
        let effects = actions(host.update(Msg::Effect(b, host.epoch, open))).await;
        assert!(matches!(effects.as_slice(), [Action::Window(window::Action::Open(window, ..))] if *window == admitted));
        assert!(host.admitted_windows.contains(&admitted));
        drop(host.entries[1].app.close_popup(admitted));
        drop(host.sync_popups());
        let (sender, _) = iced::futures::channel::oneshot::channel();
        let duplicate = Effect::new(Action::Window(window::Action::Open(admitted, window::Settings::default(), sender)));
        assert!(actions(host.update(Msg::Effect(b, host.epoch, duplicate))).await.is_empty());
        assert_eq!(host.window_owners.get(&admitted), Some(&b));
        drop(host.update(Msg::Window(admitted, window::Event::Closed)));
        assert!(!host.window_owners.contains_key(&admitted));
        assert!(!host.admitted_windows.contains(&admitted));
    }

    #[tokio::test]
    async fn queued_owned_popup_close_survives_its_account_entry_being_dropped() {
        let mut host = host();
        let a = host.entries[0].id;
        let b = host.entries[1].id;
        drop(host.entries[0].app.popup(ConvId("group".into()), "private title".into(), "private body".into()));
        let shown = host.entries[0].app.popup_windows()[0];
        drop(host.sync_popups());
        let (sender, _) = iced::futures::channel::oneshot::channel();
        let open = Effect::new(Action::Window(window::Action::Open(shown, window::Settings::default(), sender)));
        let effects = actions(host.update(Msg::Effect(a, host.epoch, open))).await;
        assert!(matches!(effects.as_slice(), [Action::Window(window::Action::Open(window, ..))] if *window == shown));
        let close = host.entries[0].app.close_popup(shown);
        let queued = actions(scoped(a, host.epoch, close)).await;
        let Action::Output(Msg::Effect(owner, epoch, close)) = queued.into_iter().next().unwrap() else { panic!("queued close") };

        drop(host.entries[0].app.popup(ConvId("group".into()), "pending title".into(), "pending body".into()));
        let pending = host.entries[0].app.popup_windows()[0];
        drop(host.sync_popups());
        drop(host.entries[0].app.close_popup(pending));
        host.store.as_mut().unwrap().remove(a).unwrap();
        host.entries.remove(0);
        host.active = Some(b);
        let effects = actions(host.update(Msg::Effect(owner, epoch, close))).await;
        assert!(matches!(effects.as_slice(), [Action::Window(window::Action::Close(window))] if *window == shown));
        assert_eq!(host.window_owners.get(&shown), Some(&a));
        assert!(host.admitted_windows.contains(&shown));
        // The first Close can precede actual creation. A late Opened callback must
        // issue another owned Close without resurrecting the dropped account.
        let late = actions(host.update(Msg::Background(a, AppMsg::Popup(PopupMsg::Opened(shown))))).await;
        assert!(matches!(late.as_slice(), [Action::Window(window::Action::Close(window))] if *window == shown));
        assert_eq!(host.window_owners.get(&shown), Some(&a));

        let (sender, _) = iced::futures::channel::oneshot::channel();
        let open = Effect::new(Action::Window(window::Action::Open(pending, window::Settings::default(), sender)));
        assert!(actions(host.update(Msg::Effect(a, host.epoch, open))).await.is_empty());
        assert!(!host.window_owners.contains_key(&pending));
        drop(host.update(Msg::Window(shown, window::Event::Closed)));
        assert!(!host.window_owners.contains_key(&shown));
        assert!(!host.admitted_windows.contains(&shown));
    }
}
