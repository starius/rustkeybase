//! Application state and update logic (Elm architecture).

use std::collections::HashMap;

use iced::futures::channel::oneshot;
use iced::futures::future::{self, Either, FutureExt, Shared};
use iced::futures::{Future, StreamExt};
use iced::keyboard::{Key, key::Named};
use iced::widget::{operation, scrollable, text_editor};
use iced::{Subscription, Task};
use zeroize::{Zeroize, Zeroizing};

use crate::backend::*;

pub const MIN_PASSWORD: usize = 8;
pub const COMPOSER_ID: &str = "composer";
pub const THREAD_ID: &str = "thread";
pub const FIRST_FIELD: &str = "field-a";

type Res<T> = Result<T, BackendError>;

/// A credentials form. Both fields may hold secrets and are wiped on drop.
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

impl Drop for Form {
    fn drop(&mut self) {
        self.a.zeroize();
        self.b.zeroize();
    }
}

/// Replace a possibly secret string, wiping the old contents.
fn set_secret(field: &mut String, new: String) {
    field.zeroize();
    *field = new;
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

/// Items merged by key: a later version replaces an earlier one.
pub trait Merge: Sized {
    fn merge(list: &mut Vec<Self>, item: Self);
}

impl Merge for ChatMessage {
    fn merge(msgs: &mut Vec<Self>, m: Self) {
        match msgs.binary_search_by_key(&m.id, |x| x.id) {
            Ok(i) => msgs[i] = m,
            Err(i) => msgs.insert(i, m),
        }
    }
}

impl Merge for ConvSummary {
    fn merge(list: &mut Vec<Self>, s: Self) {
        match list.iter_mut().find(|c| c.id == s.id) {
            Some(c) => *c = s,
            None => list.push(s),
        }
    }
}

/// A list fetched as a snapshot and kept current by pushes. Each fetch has
/// its own request id: only the latest one is accepted, and pushes that
/// arrive while it is in flight are merged into its result.
#[derive(Debug)]
pub struct Loadable<T> {
    pub data: Option<Vec<T>>,
    /// Error of the last fetch (data, if any, is from an earlier fetch).
    pub error: Option<String>,
    in_flight: Option<u64>,
    pending: Vec<T>,
}

impl<T> Default for Loadable<T> {
    fn default() -> Self {
        Self { data: None, error: None, in_flight: None, pending: Vec::new() }
    }
}

impl<T: Merge + Clone> Loadable<T> {
    fn start(&mut self, req: u64) {
        self.in_flight = Some(req);
        self.pending.clear();
    }

    fn push(&mut self, item: T) {
        if self.in_flight.is_some() {
            T::merge(&mut self.pending, item.clone());
        }
        if let Some(d) = &mut self.data {
            T::merge(d, item);
        }
    }

    /// Accept the result of request `req`; false if it is stale.
    fn finish(&mut self, req: u64, r: Res<Vec<T>>) -> bool {
        if self.in_flight != Some(req) {
            return false;
        }
        self.in_flight = None;
        match r {
            Ok(mut v) => {
                for p in self.pending.drain(..) {
                    T::merge(&mut v, p);
                }
                self.data = Some(v);
                self.error = None;
            }
            Err(e) => {
                self.pending.clear();
                self.error = Some(e.0);
            }
        }
        true
    }

    pub fn loading(&self) -> bool {
        self.in_flight.is_some()
    }
}

#[derive(Debug, Default)]
pub struct Thread {
    pub msgs: Loadable<ChatMessage>,
    /// Messages after this id get the orange "new" line.
    pub new_after: Option<MsgId>,
    /// Scroll position from the last viewport notification: distance from
    /// the bottom (the scrollable is bottom-anchored) and content height.
    pub from_bottom: f32,
    content_h: f32,
    /// Messages were appended while scrolled up: on the next layout, move the
    /// offset by the growth so the visible messages stay put.
    hold: bool,
}

/// Within this distance of the bottom, the thread follows new messages.
const STICK_PX: f32 = 4.0;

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
    pub inbox: Loadable<ConvSummary>,
    pub filter: String,
    pub selected: Option<ConvId>,
    pub threads: HashMap<ConvId, Thread>,
    /// Unacknowledged sends, independent of thread reloads.
    pub outboxes: HashMap<ConvId, Vec<Outgoing>>,
    pub drafts: HashMap<ConvId, text_editor::Content>,
    pub connection: Connection,
    /// Whether this session has been connected before (reconnects resync).
    was_connected: bool,
    pub banner: Option<String>,
    pub about: bool,
    session: Option<Session>,
    generation: u64,
    next_req: u64,
}

/// Results of session-scoped backend calls.
#[derive(Debug, Clone)]
pub enum Data {
    Inbox(u64, Res<Vec<ConvSummary>>),
    Thread(ConvId, u64, Res<Vec<ChatMessage>>),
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
    Resync,
    Filter(String),
    Select(ConvId),
    RetryThread(ConvId),
    /// The thread scrollable moved or its content changed size.
    Scrolled(ConvId, scrollable::Viewport),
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
            inbox: Loadable::default(),
            filter: String::new(),
            selected: None,
            threads: HashMap::new(),
            outboxes: HashMap::new(),
            drafts: HashMap::new(),
            connection: Connection::Connecting,
            was_connected: false,
            banner: None,
            about: false,
            session: None,
            generation: 0,
            next_req: 0,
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
        self.inbox.data.as_ref()?.iter().find(|c| &c.id == id)
    }

    fn conv_mut(&mut self, id: &ConvId) -> Option<&mut ConvSummary> {
        self.inbox.data.as_mut()?.iter_mut().find(|c| &c.id == id)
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

    fn req(&mut self) -> u64 {
        self.next_req += 1;
        self.next_req
    }

    fn enter_main(&mut self, acct: Account) -> Task<Msg> {
        self.generation += 1;
        let (tx, rx) = oneshot::channel();
        self.session = Some(Session { generation: self.generation, _cancel: tx, cancelled: rx.shared() });
        self.me = acct.username;
        self.connection = Connection::Connecting;
        self.was_connected = false;
        self.screen = Screen::Main;
        self.load_inbox()
    }

    fn load_inbox(&mut self) -> Task<Msg> {
        let req = self.req();
        self.inbox.start(req);
        self.spawn(self.backend.inbox(), move |r| Data::Inbox(req, r))
    }

    fn load_thread(&mut self, id: ConvId) -> Task<Msg> {
        let req = self.req();
        self.threads.entry(id.clone()).or_default().msgs.start(req);
        self.spawn(self.backend.thread(id.clone()), move |r| Data::Thread(id, req, r))
    }

    /// Refetch after possibly missed pushes: the inbox and the open thread;
    /// other threads are dropped and reloaded when opened. Outboxes survive.
    fn resync(&mut self) -> Task<Msg> {
        let selected = self.selected.clone();
        self.threads.retain(|id, _| Some(id) == selected.as_ref());
        let mut tasks = vec![self.load_inbox()];
        if let Some(id) = selected {
            tasks.push(self.load_thread(id));
        }
        Task::batch(tasks)
    }

    /// Mark the selected conversation read if it is loaded and unread.
    fn mark_read(&mut self) -> Task<Msg> {
        let Some(id) = self.selected.clone() else { return Task::none() };
        let Some(last) = self.threads.get(&id).and_then(|t| t.msgs.data.as_ref()?.last()).map(|m| m.id) else {
            return Task::none();
        };
        match self.conv_mut(&id) {
            Some(c) if c.unread => {
                c.unread = false;
                c.read_upto = last;
                // Best effort: the next inbox load shows the server's view.
                let task = self.backend.mark_read(id, last);
                self.spawn(task, |_| Data::Done)
            }
            _ => Task::none(),
        }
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
                    set_secret(&mut f.a, s);
                    f.error = None;
                }
            }
            Msg::FieldB(s) => {
                if let Some(f) = self.form() {
                    set_secret(&mut f.b, s);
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
            Msg::Resync => return self.resync(),
            Msg::Filter(s) => self.filter = s,
            Msg::Select(id) => {
                if self.selected.as_ref() == Some(&id) {
                    return Task::none();
                }
                self.selected = Some(id.clone());
                self.drafts.entry(id.clone()).or_default();
                if self.conv(&id).is_some_and(|c| c.error.is_some()) {
                    return Task::none(); // shown as an error; Retry resyncs
                }
                if let Some(t) = self.threads.get_mut(&id) {
                    (t.from_bottom, t.content_h, t.hold) = (0.0, 0.0, false);
                }
                let focus = Task::batch([operation::focus(COMPOSER_ID), to_bottom()]);
                return match self.threads.get(&id) {
                    Some(t) if t.msgs.data.is_some() => Task::batch([focus, self.mark_read()]),
                    Some(t) if t.msgs.loading() => focus,
                    _ => Task::batch([focus, self.load_thread(id)]),
                };
            }
            Msg::RetryThread(id) => return self.load_thread(id),
            Msg::Scrolled(id, vp) => return self.scrolled(id, vp),
            Msg::Edit(action) => {
                if let Some(c) = self.selected.as_ref().and_then(|id| self.drafts.get_mut(id)) {
                    c.perform(action);
                }
            }
            Msg::Send => {
                let Some(id) = self.selected.clone() else { return Task::none() };
                let Some(draft) = self.drafts.get_mut(&id) else { return Task::none() };
                let text = draft.text().trim().to_string();
                if text.is_empty() {
                    return Task::none();
                }
                *draft = text_editor::Content::new();
                let out = OutboxId::random();
                self.outboxes.entry(id.clone()).or_default().push(Outgoing { id: out, text: text.clone(), error: None });
                return Task::batch([self.send(id, out, text), to_bottom()]);
            }
            Msg::Resend(id, out) => {
                let Some(o) = self.outboxes.get_mut(&id).and_then(|v| v.iter_mut().find(|o| o.id == out)) else {
                    return Task::none();
                };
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
                self.inbox = Loadable::default();
                self.threads.clear();
                self.outboxes.clear();
                self.drafts.clear();
                self.selected = None;
                self.me.clear();
                // Unlocking is allowed only once the backend has locked.
                let mut form = Form::default();
                form.busy = true;
                self.screen = Screen::Unlock(form);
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
            Data::Inbox(req, r) => {
                if self.inbox.finish(req, r) && self.inbox.error.is_none() {
                    // The fetch succeeded, so we are online (the Connected
                    // push may have been sent before we subscribed). Re-mark
                    // the open thread read: the snapshot may predate it.
                    let online = self.set_connection(Connection::Connected);
                    return Task::batch([online, self.mark_read()]);
                }
            }
            Data::Thread(id, req, r) => {
                let unread_from = self.conv(&id).filter(|c| c.unread).map(|c| c.read_upto);
                let Some(t) = self.threads.get_mut(&id) else { return Task::none() };
                let first = t.msgs.data.is_none();
                if !t.msgs.finish(req, r) {
                    return Task::none();
                }
                if first {
                    t.new_after = unread_from;
                }
                if self.selected.as_ref() == Some(&id) {
                    let mut tasks = vec![self.mark_read()];
                    if first {
                        tasks.extend([to_bottom(), operation::focus(COMPOSER_ID)]);
                    }
                    return Task::batch(tasks);
                }
            }
            Data::Sent(id, out, r) => match r {
                Ok(m) => {
                    if let Some(v) = self.outboxes.get_mut(&id) {
                        v.retain(|o| o.id != out);
                    }
                    if let Some(c) = self.conv_mut(&id) {
                        if let Body::Text(t) = &m.body {
                            c.snippet = t.clone();
                        }
                        c.last_ts = c.last_ts.max(m.ts);
                    }
                    // Lands in the thread, or in its in-flight reload.
                    if let Some(t) = self.threads.get_mut(&id) {
                        t.new_after = None;
                        t.msgs.push(m);
                    }
                }
                Err(e) => {
                    if let Some(o) = self.outboxes.get_mut(&id).and_then(|v| v.iter_mut().find(|o| o.id == out)) {
                        o.error = Some(e.0);
                    }
                }
            },
            Data::Event(ev) => return self.on_event(ev),
            Data::Done => {}
        }
        Task::none()
    }

    fn scrolled(&mut self, id: ConvId, vp: scrollable::Viewport) -> Task<Msg> {
        let Some(t) = self.threads.get_mut(&id) else { return Task::none() };
        let (h, from_bottom) = (vp.content_bounds().height, vp.absolute_offset().y);
        let grown = h - t.content_h;
        t.content_h = h;
        let hold = std::mem::take(&mut t.hold);
        if hold && grown > 0.0 && from_bottom > STICK_PX {
            t.from_bottom = from_bottom + grown;
            let to = scrollable::AbsoluteOffset { x: None, y: Some(t.from_bottom) };
            return operation::scroll_to(THREAD_ID, to);
        }
        t.from_bottom = from_bottom;
        Task::none()
    }

    fn set_connection(&mut self, c: Connection) -> Task<Msg> {
        let reconnected = c == Connection::Connected && self.connection != c && self.was_connected;
        self.was_connected |= c == Connection::Connected;
        self.connection = c;
        // Pushes may have been missed while disconnected.
        if reconnected { self.resync() } else { Task::none() }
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
                    return Task::perform(b.create_vault(Zeroizing::new(f.a.clone())), Msg::SetupDone);
                }
            }
            Screen::Unlock(f) if f.lock_failed && !f.busy => return Task::done(Msg::Lock),
            Screen::Unlock(f) if !f.busy && !f.a.is_empty() => {
                f.busy = true;
                return Task::perform(b.unlock(Zeroizing::new(std::mem::take(&mut f.a))), Msg::Unlocked);
            }
            Screen::Login(f) if !f.busy => {
                f.busy = true;
                let paper = Zeroizing::new(f.b.split_whitespace().collect::<Vec<_>>().join(" "));
                return Task::perform(b.login(f.a.clone(), paper), Msg::LoggedIn);
            }
            _ => {}
        }
        Task::none()
    }

    fn on_event(&mut self, ev: Event) -> Task<Msg> {
        match ev {
            Event::Connection(c) => return Task::batch([self.set_connection(c), self.mark_read()]),
            Event::NewMessage(id, m) => {
                let open = self.selected.as_ref() == Some(&id);
                if let Some(t) = self.threads.get_mut(&id) {
                    let appended = t.msgs.data.as_ref().is_some_and(|d| d.last().is_none_or(|l| l.id < m.id));
                    // Reading history: don't move the view (at the bottom,
                    // the anchor follows the new message by itself).
                    if open && appended && t.from_bottom > STICK_PX {
                        t.hold = true;
                    }
                    t.msgs.push(m);
                }
            }
            Event::ConvUpdated(s) => self.inbox.push(s),
            // Events were lost: refetch.
            Event::Resync => return self.resync(),
        }
        self.mark_read()
    }
}

/// The thread is bottom-anchored, so offset 0 is the newest message.
fn to_bottom<T>() -> Task<T> {
    operation::snap_to(THREAD_ID, scrollable::RelativeOffset::START)
}

/// Composer keys: Enter sends, Shift+Enter inserts a newline.
pub fn composer_keys(kp: text_editor::KeyPress) -> Option<text_editor::Binding<Msg>> {
    let focused = matches!(kp.status, text_editor::Status::Focused { .. });
    if focused && kp.key == Key::Named(Named::Enter) && !kp.modifiers.shift() {
        return Some(text_editor::Binding::Custom(Msg::Send));
    }
    text_editor::Binding::from_key_press(kp)
}
