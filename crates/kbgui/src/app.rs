//! Application state and update logic (Elm architecture).

use std::collections::HashMap;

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
}

#[derive(Debug)]
pub enum Screen {
    Loading,
    /// First run: choose a password (a) and confirm it (b).
    Setup(Form),
    Unlock(Form),
    /// Username (a) and paper key (b).
    Login(Form),
    Main,
}

#[derive(Debug)]
pub enum Thread {
    Loading,
    Loaded {
        msgs: Vec<ChatMessage>,
        /// Outgoing messages not acknowledged yet: (local id, text, error).
        outbox: Vec<(u64, String, Option<String>)>,
        /// Messages after this id get the orange "new" line.
        new_after: Option<MsgId>,
    },
    Failed(String),
}

pub struct App {
    pub backend: Handle,
    pub dark: bool,
    pub screen: Screen,
    pub me: String,
    pub inbox: Option<Res<Vec<ConvSummary>>>,
    pub filter: String,
    pub selected: Option<ConvId>,
    pub threads: HashMap<ConvId, Thread>,
    pub drafts: HashMap<ConvId, text_editor::Content>,
    pub connection: Connection,
    pub banner: Option<String>,
    next_local: u64,
}

#[derive(Debug, Clone)]
pub enum Msg {
    Vault(Res<VaultState>),
    FieldA(String),
    FieldB(String),
    Submit,
    SetupDone(Res<()>),
    Unlocked(Res<Option<Account>>),
    LoggedIn(Res<Account>),
    Inbox(Res<Vec<ConvSummary>>),
    RetryInbox,
    Filter(String),
    Select(ConvId),
    Thread(ConvId, Res<Vec<ChatMessage>>),
    RetryThread(ConvId),
    Edit(text_editor::Action),
    Send,
    Sent(ConvId, u64, Res<ChatMessage>),
    Resend(ConvId, u64),
    Event(Event),
    ToggleTheme,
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
            inbox: None,
            filter: String::new(),
            selected: None,
            threads: HashMap::new(),
            drafts: HashMap::new(),
            connection: Connection::Connecting,
            banner: None,
            next_local: 0,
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
        match self.screen {
            Screen::Main => Subscription::batch([
                tab,
                Subscription::run_with(self.backend.clone(), |b: &Handle| b.events()).map(Msg::Event),
            ]),
            _ => tab,
        }
    }

    pub fn conv(&self, id: &ConvId) -> Option<&ConvSummary> {
        self.inbox.as_ref()?.as_ref().ok()?.iter().find(|c| &c.id == id)
    }

    fn conv_mut(&mut self, id: &ConvId) -> Option<&mut ConvSummary> {
        self.inbox.as_mut()?.as_mut().ok()?.iter_mut().find(|c| &c.id == id)
    }

    fn form(&mut self) -> Option<&mut Form> {
        match &mut self.screen {
            Screen::Setup(f) | Screen::Unlock(f) | Screen::Login(f) => Some(f),
            _ => None,
        }
    }

    fn enter_main(&mut self, acct: Account) -> Task<Msg> {
        self.me = acct.username;
        self.screen = Screen::Main;
        self.load_inbox()
    }

    fn load_inbox(&mut self) -> Task<Msg> {
        self.inbox = None;
        Task::perform(self.backend.inbox(), Msg::Inbox)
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
                Task::perform(self.backend.mark_read(id, last), |_| Msg::Ignore)
            }
            _ => Task::none(),
        }
    }

    fn load_thread(&mut self, id: ConvId) -> Task<Msg> {
        self.threads.insert(id.clone(), Thread::Loading);
        Task::perform(self.backend.thread(id.clone()), move |r| Msg::Thread(id.clone(), r))
    }

    fn send(&mut self, conv: ConvId, local: u64, text: String) -> Task<Msg> {
        Task::perform(self.backend.send(conv.clone(), text), move |r| Msg::Sent(conv.clone(), local, r))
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
            Msg::Vault(Err(e)) => self.banner = Some(format!("Could not read the local vault: {e}")),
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
            Msg::Inbox(r) => self.inbox = Some(r),
            Msg::RetryInbox => return self.load_inbox(),
            Msg::Filter(s) => self.filter = s,
            Msg::Select(id) => {
                if self.selected.as_ref() == Some(&id) {
                    return Task::none();
                }
                self.selected = Some(id.clone());
                self.drafts.entry(id.clone()).or_default();
                let focus = Task::batch([operation::focus(COMPOSER_ID), to_bottom()]);
                return match self.threads.get(&id) {
                    Some(Thread::Loaded { .. }) => Task::batch([focus, self.mark_read()]),
                    Some(Thread::Loading) => focus,
                    _ => Task::batch([focus, self.load_thread(id)]),
                };
            }
            Msg::Thread(id, r) => {
                let new_after = self.conv(&id).filter(|c| c.unread).map(|c| c.read_upto);
                let t = match r {
                    Ok(msgs) => Thread::Loaded { msgs, outbox: Vec::new(), new_after },
                    Err(e) => Thread::Failed(e.0),
                };
                self.threads.insert(id.clone(), t);
                if self.selected.as_ref() == Some(&id) {
                    return Task::batch([self.mark_read(), to_bottom(), operation::focus(COMPOSER_ID)]);
                }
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
                self.next_local += 1;
                outbox.push((self.next_local, text.clone(), None));
                let local = self.next_local;
                return Task::batch([self.send(id, local, text), to_bottom()]);
            }
            Msg::Sent(id, local, r) => {
                if let (Ok(m), Some(c)) = (&r, self.conv_mut(&id)) {
                    if let Body::Text(t) = &m.body {
                        c.snippet = t.clone();
                    }
                    c.last_ts = m.ts;
                }
                let Some(Thread::Loaded { msgs, outbox, new_after }) = self.threads.get_mut(&id) else {
                    return Task::none();
                };
                match r {
                    Ok(m) => {
                        outbox.retain(|o| o.0 != local);
                        *new_after = None;
                        upsert(msgs, m);
                    }
                    Err(e) => {
                        if let Some(o) = outbox.iter_mut().find(|o| o.0 == local) {
                            o.2 = Some(e.0);
                        }
                    }
                }
            }
            Msg::Resend(id, local) => {
                let Some(Thread::Loaded { outbox, .. }) = self.threads.get_mut(&id) else { return Task::none() };
                let Some(o) = outbox.iter_mut().find(|o| o.0 == local) else { return Task::none() };
                o.2 = None;
                let text = o.1.clone();
                return self.send(id, local, text);
            }
            Msg::Event(ev) => return self.on_event(ev),
            Msg::ToggleTheme => self.dark = !self.dark,
            Msg::Lock => {
                // Forget everything in memory; the vault must be unlocked again.
                self.inbox = None;
                self.threads.clear();
                self.drafts.clear();
                self.selected = None;
                self.screen = Screen::Unlock(Form::default());
                return Task::batch([Task::perform(self.backend.lock(), |_| Msg::Ignore), operation::focus(FIRST_FIELD)]);
            }
            Msg::DismissBanner => self.banner = None,
            Msg::Tab(back) => return if back { operation::focus_previous() } else { operation::focus_next() },
            Msg::Ignore => {}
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
            Event::NewMessage(id, m) => {
                if let Some(Thread::Loaded { msgs, .. }) = self.threads.get_mut(&id) {
                    upsert(msgs, m);
                }
            }
            Event::ConvUpdated(s) => {
                if let Some(Ok(list)) = &mut self.inbox {
                    match list.iter_mut().find(|c| c.id == s.id) {
                        Some(c) => *c = s,
                        None => list.push(s),
                    }
                }
            }
        }
        self.mark_read()
    }
}

/// The thread is bottom-anchored, so offset 0 is the newest message.
fn to_bottom<T>() -> Task<T> {
    operation::snap_to(THREAD_ID, scrollable::RelativeOffset::START)
}

fn upsert(msgs: &mut Vec<ChatMessage>, m: ChatMessage) {
    match msgs.binary_search_by_key(&m.id, |x| x.id) {
        Ok(i) => msgs[i] = m,
        Err(i) => msgs.insert(i, m),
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
