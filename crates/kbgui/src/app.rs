//! Application state and update logic (Elm architecture).

use std::collections::HashMap;

use iced::futures::channel::oneshot;
use iced::futures::future::{self, Either, FutureExt, Shared};
use iced::futures::{Future, StreamExt};
use iced::keyboard::{Key, key::Named};
use iced::widget::{operation, scrollable, text_editor};
use iced::{Subscription, Task};

use crate::backend::*;

pub const MIN_PASSWORD: usize = 8;
pub const COMPOSER_ID: &str = "composer";
pub const THREAD_ID: &str = "thread";
pub const FIRST_FIELD: &str = "field-a";

type Res<T> = Result<T, BackendError>;

#[derive(Debug, Default)]
pub struct Form {
    pub a: String,
    pub b: String,
    pub error: Option<String>,
    pub busy: bool,
    /// Show the secret field (b) in clear text.
    pub reveal: bool,
    /// Unlock screen only: the backend failed to lock; unlocking stays
    /// disabled and the button retries locking.
    pub lock_failed: bool,
}

#[derive(Debug)]
pub enum Screen {
    Loading,
    /// The vault state could not be read.
    VaultError(String),
    /// First run: choose a password (a) and confirm it (b).
    Setup(Form),
    Unlock(Form),
    /// Username (a) and paper key (b).
    Login(Form),
    Main,
}

#[derive(Debug)]
pub struct Outgoing {
    pub id: OutboxId,
    pub text: String,
    pub error: Option<String>,
}

#[derive(Debug)]
pub enum Thread {
    /// Snapshot in flight; pushes received meanwhile are kept here.
    Loading(Vec<ChatMessage>),
    Loaded {
        msgs: Vec<ChatMessage>,
        /// Outgoing messages not acknowledged yet.
        outbox: Vec<Outgoing>,
        /// Messages after this id get the orange "new" line.
        new_after: Option<MsgId>,
    },
    Failed(String),
}

#[derive(Debug)]
pub enum Inbox {
    /// Snapshot in flight; conversation updates received meanwhile.
    Loading(Vec<ConvSummary>),
    Loaded(Vec<ConvSummary>),
    Failed(String),
}

/// One unlocked session. Dropping it cancels all of its in-flight requests,
/// and results tagged with an older generation are ignored.
struct Session {
    generation: u64,
    _cancel: oneshot::Sender<()>,
    cancelled: Shared<oneshot::Receiver<()>>,
}

pub struct App {
    pub backend: Handle,
    pub dark: bool,
    pub screen: Screen,
    pub me: String,
    pub inbox: Inbox,
    pub filter: String,
    pub selected: Option<ConvId>,
    pub threads: HashMap<ConvId, Thread>,
    pub drafts: HashMap<ConvId, text_editor::Content>,
    pub connection: Connection,
    pub banner: Option<String>,
    pub about: bool,
    session: Option<Session>,
    generation: u64,
}

/// Results of session-scoped backend calls.
#[derive(Debug, Clone)]
pub enum Data {
    Inbox(Res<Vec<ConvSummary>>),
    Thread(ConvId, Res<Vec<ChatMessage>>),
    Sent(ConvId, OutboxId, Res<ChatMessage>),
    Event(Event),
    Done,
}

#[derive(Debug, Clone)]
pub enum Msg {
    Vault(Res<VaultState>),
    RetryVault,
    FieldA(String),
    FieldB(String),
    ToggleReveal,
    Submit,
    SetupDone(Res<()>),
    Unlocked(Res<Option<Account>>),
    LoggedIn(Res<Account>),
    LockDone(Res<()>),
    /// A session-scoped result, tagged with its session generation.
    Data(u64, Data),
    RetryInbox,
    Filter(String),
    Select(ConvId),
    RetryThread(ConvId),
    Edit(text_editor::Action),
    Send,
    Resend(ConvId, OutboxId),
    ToggleTheme,
    ToggleAbout,
    Lock,
    DismissBanner,
    /// Tab pressed (true with Shift).
    Tab(bool),
    Ignore,
}

impl App {
    pub fn new(backend: Handle) -> (Self, Task<Msg>) {
        let dark = std::env::var("RUSTKEYBASE_THEME").is_ok_and(|t| t == "dark");
        let task = Task::perform(backend.vault_state(), Msg::Vault);
        let app = Self {
            backend,
            dark,
            screen: Screen::Loading,
            me: String::new(),
            inbox: Inbox::Loading(Vec::new()),
            filter: String::new(),
            selected: None,
            threads: HashMap::new(),
            drafts: HashMap::new(),
            connection: Connection::Connecting,
            banner: None,
            about: false,
            session: None,
            generation: 0,
        };
        (app, task)
    }

    pub fn subscription(&self) -> Subscription<Msg> {
        // Tab / Shift+Tab move focus between fields.
        let tab = iced::event::listen_with(|ev, status, _| match ev {
            iced::Event::Keyboard(iced::keyboard::Event::KeyPressed { key: Key::Named(Named::Tab), modifiers, .. })
                if status == iced::event::Status::Ignored =>
            {
                Some(Msg::Tab(modifiers.shift()))
            }
            _ => None,
        });
        match &self.session {
            Some(s) => {
                let events = Subscription::run_with((self.backend.clone(), s.generation), |(b, g): &(Handle, u64)| {
                    let g = *g;
                    b.events().map(move |e| Msg::Data(g, Data::Event(e)))
                });
                Subscription::batch([tab, events])
            }
            None => tab,
        }
    }

    pub fn conv(&self, id: &ConvId) -> Option<&ConvSummary> {
        match &self.inbox {
            Inbox::Loaded(l) => l.iter().find(|c| &c.id == id),
            _ => None,
        }
    }

    fn conv_mut(&mut self, id: &ConvId) -> Option<&mut ConvSummary> {
        match &mut self.inbox {
            Inbox::Loaded(l) => l.iter_mut().find(|c| &c.id == id),
            _ => None,
        }
    }

    fn form(&mut self) -> Option<&mut Form> {
        match &mut self.screen {
            Screen::Setup(f) | Screen::Unlock(f) | Screen::Login(f) => Some(f),
            _ => None,
        }
    }

    /// Run a session-scoped backend call: cancelled on lock, and its result
    /// tagged with the current generation.
    fn spawn<T: Send + 'static>(
        &self,
        fut: impl Future<Output = T> + Send + 'static,
        wrap: impl FnOnce(T) -> Data + Send + 'static,
    ) -> Task<Msg> {
        let Some(s) = &self.session else { return Task::none() };
        let (g, cancelled) = (s.generation, s.cancelled.clone());
        Task::future(async move {
            match future::select(Box::pin(fut), cancelled).await {
                Either::Left((v, _)) => Msg::Data(g, wrap(v)),
                Either::Right(_) => Msg::Ignore,
            }
        })
    }

    fn enter_main(&mut self, acct: Account) -> Task<Msg> {
        self.generation += 1;
        let (tx, rx) = oneshot::channel();
        self.session = Some(Session { generation: self.generation, _cancel: tx, cancelled: rx.shared() });
        self.me = acct.username;
        self.connection = Connection::Connecting;
        self.screen = Screen::Main;
        self.load_inbox()
    }

    fn load_inbox(&mut self) -> Task<Msg> {
        self.inbox = Inbox::Loading(Vec::new());
        self.spawn(self.backend.inbox(), Data::Inbox)
    }

    /// Mark the selected conversation read if it is loaded and unread.
    fn mark_read(&mut self) -> Task<Msg> {
        let Some(id) = self.selected.clone() else { return Task::none() };
        let Some(Thread::Loaded { msgs, .. }) = self.threads.get(&id) else { return Task::none() };
        let Some(last) = msgs.last().map(|m| m.id) else { return Task::none() };
        match self.conv_mut(&id) {
            Some(c) if c.unread => {
                c.unread = false;
                c.read_upto = last;
                let task = self.backend.mark_read(id, last);
                // Best effort: the next inbox load shows the server's view.
                self.spawn(task, |_| Data::Done)
            }
            _ => Task::none(),
        }
    }

    fn load_thread(&mut self, id: ConvId) -> Task<Msg> {
        self.threads.insert(id.clone(), Thread::Loading(Vec::new()));
        self.spawn(self.backend.thread(id.clone()), move |r| Data::Thread(id, r))
    }

    fn send(&self, conv: ConvId, out: OutboxId, text: String) -> Task<Msg> {
        self.spawn(self.backend.send(conv.clone(), out, text), move |r| Data::Sent(conv, out, r))
    }

    pub fn update(&mut self, msg: Msg) -> Task<Msg> {
        match msg {
            Msg::Vault(Ok(state)) => {
                self.screen = match state {
                    VaultState::Missing => Screen::Setup(Form::default()),
                    VaultState::Locked => Screen::Unlock(Form::default()),
                };
                return operation::focus(FIRST_FIELD);
            }
            Msg::Vault(Err(e)) => self.screen = Screen::VaultError(e.0),
            Msg::RetryVault => {
                self.screen = Screen::Loading;
                return Task::perform(self.backend.vault_state(), Msg::Vault);
            }
            Msg::FieldA(s) => {
                if let Some(f) = self.form() {
                    f.a = s;
                    f.error = None;
                }
            }
            Msg::FieldB(s) => {
                if let Some(f) = self.form() {
                    f.b = s;
                    f.error = None;
                }
            }
            Msg::ToggleReveal => {
                if let Some(f) = self.form() {
                    f.reveal = !f.reveal;
                }
            }
            Msg::Submit => return self.submit(),
            Msg::SetupDone(r) => match r {
                Ok(()) => {
                    self.screen = Screen::Login(Form::default());
                    return operation::focus(FIRST_FIELD);
                }
                Err(e) => self.fail_form(e),
            },
            Msg::Unlocked(r) => match r {
                Ok(Some(acct)) => return self.enter_main(acct),
                Ok(None) => {
                    self.screen = Screen::Login(Form::default());
                    return operation::focus(FIRST_FIELD);
                }
                Err(e) => self.fail_form(e),
            },
            Msg::LoggedIn(r) => match r {
                Ok(acct) => return self.enter_main(acct),
                Err(e) => self.fail_form(e),
            },
            Msg::LockDone(r) => {
                if let Screen::Unlock(f) = &mut self.screen {
                    f.busy = false;
                    f.lock_failed = r.is_err();
                    f.error = r.err().map(|e| format!("Locking failed: {e}"));
                }
                return operation::focus(FIRST_FIELD);
            }
            Msg::Data(g, d) => {
                if self.session.as_ref().is_some_and(|s| s.generation == g) {
                    return self.on_data(d);
                }
            }
            Msg::RetryInbox => {
                self.threads.clear();
                let mut tasks = vec![self.load_inbox()];
                if let Some(id) = self.selected.clone() {
                    tasks.push(self.load_thread(id));
                }
                return Task::batch(tasks);
            }
            Msg::Filter(s) => self.filter = s,
            Msg::Select(id) => {
                if self.selected.as_ref() == Some(&id) {
                    return Task::none();
                }
                self.selected = Some(id.clone());
                self.drafts.entry(id.clone()).or_default();
                let focus = Task::batch([operation::focus(COMPOSER_ID), to_bottom()]);
                if self.conv(&id).is_some_and(|c| c.error.is_some()) {
                    return Task::none(); // shown as an error; Retry reloads the inbox
                }
                return match self.threads.get(&id) {
                    Some(Thread::Loaded { .. }) => Task::batch([focus, self.mark_read()]),
                    Some(Thread::Loading(_)) => focus,
                    _ => Task::batch([focus, self.load_thread(id)]),
                };
            }
            Msg::RetryThread(id) => return self.load_thread(id),
            Msg::Edit(action) => {
                if let Some(c) = self.selected.as_ref().and_then(|id| self.drafts.get_mut(id)) {
                    c.perform(action);
                }
            }
            Msg::Send => {
                let Some(id) = self.selected.clone() else { return Task::none() };
                let Some(Thread::Loaded { outbox, .. }) = self.threads.get_mut(&id) else { return Task::none() };
                let Some(draft) = self.drafts.get_mut(&id) else { return Task::none() };
                let text = draft.text().trim().to_string();
                if text.is_empty() {
                    return Task::none();
                }
                *draft = text_editor::Content::new();
                let out = OutboxId::random();
                outbox.push(Outgoing { id: out, text: text.clone(), error: None });
                return Task::batch([self.send(id, out, text), to_bottom()]);
            }
            Msg::Resend(id, out) => {
                let Some(Thread::Loaded { outbox, .. }) = self.threads.get_mut(&id) else { return Task::none() };
                let Some(o) = outbox.iter_mut().find(|o| o.id == out) else { return Task::none() };
                o.error = None;
                let text = o.text.clone();
                return self.send(id, out, text);
            }
            Msg::ToggleTheme => self.dark = !self.dark,
            Msg::ToggleAbout => self.about = !self.about,
            Msg::Lock => {
                // End the session (cancels in-flight work, stale results are
                // dropped by generation) and forget everything in memory.
                self.session = None;
                self.inbox = Inbox::Loading(Vec::new());
                self.threads.clear();
                self.drafts.clear();
                self.selected = None;
                self.me.clear();
                // Unlocking is allowed only once the backend has locked.
                self.screen = Screen::Unlock(Form { busy: true, ..Form::default() });
                return Task::perform(self.backend.lock(), Msg::LockDone);
            }
            Msg::DismissBanner => self.banner = None,
            Msg::Tab(back) => return if back { operation::focus_previous() } else { operation::focus_next() },
            Msg::Ignore => {}
        }
        Task::none()
    }

    fn on_data(&mut self, d: Data) -> Task<Msg> {
        match d {
            Data::Inbox(Ok(mut list)) => {
                if let Inbox::Loading(pending) = &mut self.inbox {
                    for s in pending.drain(..) {
                        upsert_conv(&mut list, s);
                    }
                }
                self.inbox = Inbox::Loaded(list);
                // The fetch succeeded, so we are online (the Connected push may
                // have been sent before we subscribed).
                if self.connection == Connection::Connecting {
                    self.connection = Connection::Connected;
                }
            }
            Data::Inbox(Err(e)) => self.inbox = Inbox::Failed(e.0),
            Data::Thread(id, r) => {
                let new_after = self.conv(&id).filter(|c| c.unread).map(|c| c.read_upto);
                let t = match (r, self.threads.remove(&id)) {
                    (Ok(mut msgs), pending) => {
                        // Pushes that arrived during the load win over the snapshot.
                        if let Some(Thread::Loading(pending)) = pending {
                            for m in pending {
                                upsert(&mut msgs, m);
                            }
                        }
                        Thread::Loaded { msgs, outbox: Vec::new(), new_after }
                    }
                    (Err(e), _) => Thread::Failed(e.0),
                };
                self.threads.insert(id.clone(), t);
                if self.selected.as_ref() == Some(&id) {
                    return Task::batch([self.mark_read(), to_bottom(), operation::focus(COMPOSER_ID)]);
                }
            }
            Data::Sent(id, out, r) => {
                if let (Ok(m), Some(c)) = (&r, self.conv_mut(&id)) {
                    if let Body::Text(t) = &m.body {
                        c.snippet = t.clone();
                    }
                    c.last_ts = c.last_ts.max(m.ts);
                }
                let Some(Thread::Loaded { msgs, outbox, new_after }) = self.threads.get_mut(&id) else {
                    return Task::none();
                };
                match r {
                    Ok(m) => {
                        outbox.retain(|o| o.id != out);
                        *new_after = None;
                        upsert(msgs, m);
                    }
                    Err(e) => {
                        if let Some(o) = outbox.iter_mut().find(|o| o.id == out) {
                            o.error = Some(e.0);
                        }
                    }
                }
            }
            Data::Event(ev) => return self.on_event(ev),
            Data::Done => {}
        }
        Task::none()
    }

    fn fail_form(&mut self, e: BackendError) {
        if let Some(f) = self.form() {
            f.busy = false;
            f.error = Some(e.0);
        }
    }

    fn submit(&mut self) -> Task<Msg> {
        let b = self.backend.clone();
        match &mut self.screen {
            Screen::Setup(f) if !f.busy => {
                if f.a.chars().count() < MIN_PASSWORD {
                    f.error = Some(format!("Password must be at least {MIN_PASSWORD} characters."));
                } else if f.a != f.b {
                    f.error = Some("Passwords don't match.".into());
                } else {
                    f.busy = true;
                    return Task::perform(b.create_vault(f.a.clone()), Msg::SetupDone);
                }
            }
            Screen::Unlock(f) if f.lock_failed && !f.busy => return Task::done(Msg::Lock),
            Screen::Unlock(f) if !f.busy && !f.a.is_empty() => {
                f.busy = true;
                return Task::perform(b.unlock(std::mem::take(&mut f.a)), Msg::Unlocked);
            }
            Screen::Login(f) if !f.busy => {
                f.busy = true;
                let paper = f.b.split_whitespace().collect::<Vec<_>>().join(" ");
                return Task::perform(b.login(f.a.clone(), paper), Msg::LoggedIn);
            }
            _ => {}
        }
        Task::none()
    }

    fn on_event(&mut self, ev: Event) -> Task<Msg> {
        match ev {
            Event::Connection(c) => self.connection = c,
            Event::NewMessage(id, m) => match self.threads.get_mut(&id) {
                Some(Thread::Loaded { msgs, .. }) => upsert(msgs, m),
                Some(Thread::Loading(pending)) => upsert(pending, m),
                _ => {}
            },
            Event::ConvUpdated(s) => match &mut self.inbox {
                Inbox::Loaded(list) | Inbox::Loading(list) => upsert_conv(list, s),
                Inbox::Failed(_) => {}
            },
            Event::Resync => {
                // Events were lost: refetch the inbox and the open thread.
                self.threads.clear();
                let mut tasks = vec![self.load_inbox()];
                if let Some(id) = self.selected.clone() {
                    tasks.push(self.load_thread(id));
                }
                return Task::batch(tasks);
            }
        }
        self.mark_read()
    }
}

/// The thread is bottom-anchored, so offset 0 is the newest message.
fn to_bottom<T>() -> Task<T> {
    operation::snap_to(THREAD_ID, scrollable::RelativeOffset::START)
}

/// Insert or replace by message id, keeping id order.
fn upsert(msgs: &mut Vec<ChatMessage>, m: ChatMessage) {
    match msgs.binary_search_by_key(&m.id, |x| x.id) {
        Ok(i) => msgs[i] = m,
        Err(i) => msgs.insert(i, m),
    }
}

fn upsert_conv(list: &mut Vec<ConvSummary>, s: ConvSummary) {
    match list.iter_mut().find(|c| c.id == s.id) {
        Some(c) => *c = s,
        None => list.push(s),
    }
}

/// Composer keys: Enter sends, Shift+Enter inserts a newline.
pub fn composer_keys(kp: text_editor::KeyPress) -> Option<text_editor::Binding<Msg>> {
    let focused = matches!(kp.status, text_editor::Status::Focused { .. });
    if focused && kp.key == Key::Named(Named::Enter) && !kp.modifiers.shift() {
        return Some(text_editor::Binding::Custom(Msg::Send));
    }
    text_editor::Binding::from_key_press(kp)
}
