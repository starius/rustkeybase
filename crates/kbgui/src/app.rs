//! Application state and update logic (Elm architecture).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use iced::futures::channel::oneshot;
use iced::futures::future::{self, Either, FutureExt, Shared};
use iced::futures::{Future, StreamExt};
use iced::keyboard::{Key, key::Named};
use iced::widget::{operation, scrollable, text_editor};
use iced::{Subscription, Task};
use zeroize::{Zeroize, Zeroizing};

use crate::backend::*;
use crate::teams::{Info, TeamData, TeamDialog, TeamMsg};

mod attach;
mod commands;
mod device_login;
mod people;
mod picker;
mod search;
pub use attach::{AttachMsg, CAPTION_ID, Dialog, Download, Files, Preview};
pub use picker::{FILENAME_ID, FilePicker, Kind, LOCATION_ID, PickMode, PickerMsg};
pub use commands::{CommandDone, SuggestMsg, Suggestion};
pub use device_login::{LinkMsg, LinkPage, PHRASE_ID};
pub use search::{RESULTS_ID, SEARCH_ID, Search, SearchMsg, SearchStatus, msg_widget_id};
pub use people::{People, PeopleData, PeopleMsg, ProfilePanel, Section, Tab};

pub const MIN_PASSWORD: usize = 8;
pub const COMPOSER_ID: &str = "composer";
pub const THREAD_ID: &str = "thread";
pub const PICKER_ID: &str = "emoji-search";
pub const FIRST_FIELD: &str = "field-a";
pub const NEW_CHAT_ID: &str = "new-chat-search";
/// Wait this long after the last keystroke before searching (as the official team builder).
const SEARCH_DEBOUNCE: Duration = Duration::from_millis(250);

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
    /// Login screen only: the name of the device to provision (c), or the
    /// explicit choice to act as the paper key itself instead.
    pub c: String,
    pub paper_only: bool,
    /// Login screen only: log in with another device (kex2) instead of a paper key, and
    /// whether that device is a phone.
    pub device: bool,
    pub phone: bool,
    /// The device login being started from this form (see `LinkMsg`).
    pub link_attempt: u64,
}

impl Form {
    /// The login form, with the official client's default device name.
    pub fn login() -> Self {
        let mut f = Self::default();
        f.c = kbcore::provision::default_device_name().into();
        f
    }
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
    /// Username (a), paper key (b) and the new device's name (c).
    Login(Form),
    /// Logging in with another device: the secret phrase page.
    DeviceLink(LinkPage),
    /// After unlocking: finishing an interrupted login (busy), or why it is not finished yet.
    Finishing { busy: bool, error: Option<String> },
    Main,
}

#[derive(Debug)]
pub struct Outgoing {
    pub id: OutboxId,
    pub text: String,
    pub reply_to: Option<MsgId>,
    /// Exploding: the lifetime (seconds).
    pub explode: Option<u64>,
    pub error: Option<String>,
}

/// What the composer is doing besides writing a new message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compose {
    Edit(MsgId),
    Reply(MsgId),
}

/// The "New chat" dialog (the official team-building screen, Keybase users only).
#[derive(Debug, Default)]
pub struct NewChat {
    pub query: String,
    /// Results of a successful search for `query` (cleared when the query changes, a search
    /// fails or a user is picked); `None` until then.
    pub results: Option<Vec<UserHit>>,
    /// The (trimmed) query `results` are for.
    results_for: String,
    pub searching: bool,
    pub error: Option<String>,
    /// Chosen usernames, in the order picked.
    pub picked: Vec<String>,
    /// Waiting for the conversation to be opened or created.
    pub starting: bool,
    /// The latest search request: older results and debounce timers are dropped.
    search_req: u64,
}

/// Typing indicators expire like Go's typing monitor.
const TYPING_TTL: Duration = Duration::from_secs(10);
/// How often we tell the server we are still typing (the official throttle).
const TYPING_EVERY: Duration = Duration::from_secs(1);
/// Load older history when the view is this close to the top.
const PAGE_AT_PX: f32 = 300.0;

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

    /// Drop the items matching `gone` (also from the pushes kept for the fetch in flight).
    pub(crate) fn remove(&mut self, gone: impl Fn(&T) -> bool) {
        self.pending.retain(|x| !gone(x));
        if let Some(d) = &mut self.data {
            d.retain(|x| !gone(x));
        }
    }

    pub(crate) fn push(&mut self, item: T) {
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

/// A read-marker update: read up to, or unread from, a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadMarker {
    Read(MsgId),
    Unread(MsgId),
}

/// The read-marker updates of one conversation: one in flight, the latest one waiting.
#[derive(Debug, Default)]
struct ReadOps {
    busy: bool,
    /// The update in flight.
    current: Option<ReadMarker>,
    next: Option<ReadMarker>,
    /// The last update done, and the last request id issued then: inbox snapshots of requests
    /// up to it may predate it.
    settled: Option<(ReadMarker, u64)>,
}

impl ReadOps {
    /// What the server will show once the queue is done.
    fn latest(&self) -> Option<ReadMarker> {
        self.next.or(self.current).or(self.settled.map(|(op, _)| op))
    }
}

#[derive(Debug, Default)]
pub struct Thread {
    pub msgs: Loadable<ChatMessage>,
    /// Messages after this id get the orange "new" line.
    pub new_after: Option<MsgId>,
    /// `new_after` is from "Mark as unread": the line goes above the next message even if it
    /// is ours.
    pub marked_unread: bool,
    /// Scroll position from the last viewport notification: distance from
    /// the bottom (the scrollable is bottom-anchored) and content height.
    pub from_bottom: f32,
    content_h: f32,
    /// Messages were appended while scrolled up: on the next layout, move the
    /// offset by the growth so the visible messages stay put.
    hold: bool,
    /// Older history may exist on the server.
    pub more: bool,
    pub older_loading: bool,
    pub older_error: Option<String>,
    /// Where the next older page starts (the backend's cursor; `None`: before the oldest
    /// loaded message).
    cursor: Option<MsgId>,
    /// Older-page request id: a page for an earlier request (before a reload) is dropped.
    older_req: u64,
    /// Pushed changes of messages older than the loaded window: they win over the page that
    /// later brings those messages (which may have been fetched before the change).
    below: HashMap<MsgId, ChatMessage>,
}

impl Thread {
    /// A pushed change of a message: applied, or kept for when its page is loaded.
    fn change(&mut self, m: ChatMessage) {
        let first = self.msgs.data.as_ref().and_then(|d| d.first()).map(|f| f.id);
        match first {
            Some(f) if m.id < f && !self.msgs.loading() => {
                self.below.insert(m.id, m);
            }
            _ => self.msgs.push(m),
        }
    }
}

/// Within this distance of the bottom, the thread follows new messages.
const STICK_PX: f32 = 4.0;

/// One unlocked session. Dropping it cancels all of its in-flight requests,
/// and results tagged with an older generation are ignored.
pub(crate) struct Session {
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
    /// Tabs, profiles, devices and settings.
    pub people: People,
    /// The device we act as (loaded with the session).
    pub device: Option<DeviceInfo>,
    /// Settings: provisioning this computer from paper-key-only mode.
    pub provision_name: String,
    pub provision_busy: bool,
    pub provision_error: Option<String>,
    pub confirm_logout: bool,
    /// The notification setting; `None` (nothing is notified) until loaded from the vault.
    pub notify: Option<NotifyLevel>,
    /// Bumped on every setting change: a load or failed save of an older generation is stale.
    notify_gen: u64,
    /// Bumped whenever the policy changes or the session ends: a queued notification job only
    /// delivers if it is unchanged.
    notifier: Notifier,
    /// The message under the mouse (shows its actions).
    pub hovered: Option<MsgId>,
    /// Editing or replying, per conversation.
    pub compose: HashMap<ConvId, Compose>,
    /// The composer's text (and reply target) put aside while editing a message; restored
    /// when the edit ends.
    stash: HashMap<ConvId, (String, Option<Compose>)>,
    /// An edit that failed while another was being composed: reopened when that one ends.
    failed_edit: HashMap<ConvId, std::collections::VecDeque<(MsgId, String)>>,
    /// Explosion times of exploding messages being edited (in the composer, in flight or
    /// failed), kept apart from threads (which a resync may drop): past it, the edit's text
    /// goes.
    edit_deadlines: HashMap<(ConvId, MsgId), i64>,
    /// Messages seen exploded (by time or early by a delete), kept apart from threads (which a
    /// resync may drop): late results for them are dropped.
    exploded: std::collections::HashSet<(ConvId, MsgId)>,
    /// Emoji picker for a message, and its search text.
    pub picker: Option<(ConvId, MsgId)>,
    pub picker_query: String,
    pub confirm_delete: Option<(ConvId, MsgId)>,
    /// Marked unread while open, with the newest message then loaded: not marked read again
    /// until the user selects it anew or a newer message arrives in it (the official client
    /// marks read on navigation and new messages, not while it just stays open).
    kept_unread: Option<(ConvId, MsgId)>,
    /// Read-marker updates per conversation, one at a time in the order the user caused them
    /// (the latest waiting one replaces older waiting ones), so an earlier one finishing late
    /// can't undo a later one.
    read_ops: HashMap<ConvId, ReadOps>,
    pub new_chat: Option<NewChat>,
    /// The info panel of the open conversation (members, channels, settings).
    pub info: Option<Info>,
    /// "Create a team" / "Create a channel".
    pub dialog: Option<TeamDialog>,
    /// The composer's exploding-message lifetime (seconds) per conversation.
    pub explode: HashMap<ConvId, u64>,
    /// The lifetime picker is open.
    pub explode_menu: bool,
    /// Who is typing where (expiring).
    pub typing: HashMap<ConvId, Vec<(String, Instant)>>,
    /// When we last told the server we are typing, and where.
    typing_sent: Option<(ConvId, Instant)>,
    pub focused: bool,
    /// Attachment previews, downloads, uploads and the attach dialog.
    pub files: Files,
    /// The search bar of the open conversation (Ctrl+F).
    pub search: Option<Search>,
    /// Bot commands per conversation (for `!` suggestions and bot aliases).
    pub bot_cmds: HashMap<ConvId, BotCommands>,
    /// Conversations whose bot commands were requested this session.
    bot_cmds_req: std::collections::HashSet<ConvId>,
    /// The highlighted composer suggestion.
    pub suggest_sel: usize,
    /// Suggestions dismissed (Esc) in this conversation until its text changes.
    suggest_closed: Option<ConvId>,
    pub(crate) session: Option<Session>,
    generation: u64,
    next_req: u64,
}

/// Results of session-scoped backend calls.
#[derive(Debug, Clone)]
pub enum Data {
    Inbox(u64, Res<Vec<ConvSummary>>),
    Thread(ConvId, u64, Res<(Vec<ChatMessage>, Option<MsgId>)>),
    Sent(ConvId, OutboxId, Res<ChatMessage>),
    Older(ConvId, u64, Res<(Vec<ChatMessage>, Option<MsgId>)>),
    /// Result of an edit, delete or reaction.
    Changed(ConvId, Res<Vec<ChatMessage>>),
    /// An edit's result: on failure its text goes back into the composer.
    /// An edit's result, with the target's explosion time if it is exploding.
    Edited(ConvId, MsgId, String, Option<i64>, Res<Vec<ChatMessage>>),
    /// The setting loaded, or (`true`) a failed save, for the setting generation it was
    /// started at.
    Notify(u64, Res<NotifyLevel>, bool),
    Device(Res<DeviceInfo>),
    Provisioned(Res<()>),
    /// The search debounce for request `req` elapsed.
    SearchDue(u64),
    Searched(u64, Res<Vec<UserHit>>),
    /// The conversation opened from the "New chat" dialog.
    Started(Res<ConvSummary>),
    /// Teams and channels.
    Team(TeamData),
    Event(Event),
    Attach(attach::AttachData),
    BotCommands(ConvId, Res<BotCommands>),
    /// A built-in `/command` finished.
    Command(Res<CommandDone>),
    People(PeopleData),
    Done,
    ReadMarker(ConvId, ReadMarker, Res<()>),
}

#[derive(Debug, Clone)]
pub enum Msg {
    Vault(Res<VaultState>),
    RetryVault,
    FieldA(String),
    FieldB(String),
    /// Login: the new device's name.
    FieldC(String),
    /// Login: act as the paper key instead of provisioning a device.
    TogglePaperOnly,
    /// Login with another device (kex2).
    Link(LinkMsg),
    ToggleReveal,
    Submit,
    SetupDone(Res<()>),
    Unlocked(Res<Option<Account>>),
    LoggedIn(Res<Account>),
    LockDone(Res<()>),
    /// A session-scoped result, tagged with its session generation.
    Data(u64, Box<Data>),
    Resync,
    Filter(String),
    Select(ConvId),
    RetryThread(ConvId),
    /// The thread scrollable moved or its content changed size.
    Scrolled(ConvId, scrollable::Viewport),
    LoadOlder(ConvId),
    Edit(text_editor::Action),
    Send,
    Hover(MsgId),
    Unhover(MsgId),
    StartEdit(MsgId),
    /// Up arrow in the empty composer.
    EditLast,
    StartReply(MsgId),
    /// "Mark as unread" from this message of the open conversation.
    MarkUnread(MsgId),
    /// Esc in the composer: stop editing/replying.
    CancelCompose,
    AskDelete(MsgId),
    ConfirmDelete,
    CancelDelete,
    OpenPicker(MsgId),
    ClosePicker,
    PickerQuery(String),
    React(MsgId, String),
    OpenUrl(String),
    WindowFocus(bool),
    /// Expire typing indicators, explode messages.
    Tick,
    /// Open (true) or close the exploding-message lifetime picker.
    ExplodeMenu(bool),
    /// Set (or turn off) the composer's exploding-message lifetime.
    SetExplode(Option<u64>),
    /// Use the retention policy's lifetime ("(Chat policy)" in the picker).
    ExplodePolicy,
    /// Open (or close) the "New chat" dialog.
    NewChat(bool),
    NewChatQuery(String),
    /// Enter in the search box: pick the first result, or start with an empty query.
    NewChatSubmit,
    Pick(String),
    Unpick(String),
    StartChat,
    /// Settings (paper-key-only mode): the name of the device to provision.
    ProvisionName(String),
    Provision,
    /// Settings: ask to log out (true) or cancel (false).
    AskLogout(bool),
    Logout,
    LoggedOut(Res<()>),
    SetNotify(NotifyLevel),
    Resend(ConvId, OutboxId),
    ToggleTheme,
    ToggleAbout,
    Lock,
    DismissBanner,
    /// Something done outside the app (a link, a file manager) failed: show it.
    Failed(String),
    /// Tab pressed (true with Shift).
    Tab(bool),
    Attach(AttachMsg),
    /// Teams, channels and conversation settings.
    Team(TeamMsg),
    /// Search in the open conversation.
    Search(SearchMsg),
    /// The composer's command suggestions.
    Suggest(SuggestMsg),
    People(PeopleMsg),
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
            people: People::default(),
            device: None,
            provision_name: kbcore::provision::default_device_name().into(),
            provision_busy: false,
            provision_error: None,
            confirm_logout: false,
            notify: None,
            notify_gen: 0,
            notifier: Notifier::new(),
            hovered: None,
            compose: HashMap::new(),
            stash: HashMap::new(),
            failed_edit: HashMap::new(),
            edit_deadlines: HashMap::new(),
            exploded: std::collections::HashSet::new(),
            picker: None,
            picker_query: String::new(),
            confirm_delete: None,
            kept_unread: None,
            read_ops: HashMap::new(),
            new_chat: None,
            info: None,
            dialog: None,
            explode: HashMap::new(),
            explode_menu: false,
            typing: HashMap::new(),
            typing_sent: None,
            focused: true,
            files: Files::default(),
            search: None,
            bot_cmds: HashMap::new(),
            bot_cmds_req: Default::default(),
            suggest_sel: 0,
            suggest_closed: None,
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
            // Also when a text field has it: Esc closes the emoji picker from its search box.
            iced::Event::Keyboard(iced::keyboard::Event::KeyPressed { key: Key::Named(Named::Escape), .. }) => {
                Some(Msg::CancelCompose)
            }
            // Ctrl/Cmd+N: new chat (the official shortcut).
            iced::Event::Keyboard(iced::keyboard::Event::KeyPressed { key: Key::Character(c), modifiers, .. })
                if modifiers.command() && c.as_str() == "n" =>
            {
                Some(Msg::NewChat(true))
            }
            // Ctrl/Cmd+F: search in the conversation; Ctrl+G / Ctrl+Shift+G: older / newer hit.
            iced::Event::Keyboard(iced::keyboard::Event::KeyPressed { key: Key::Character(c), modifiers, .. })
                if modifiers.command() && c.as_str() == "f" =>
            {
                Some(Msg::Search(SearchMsg::Toggle))
            }
            iced::Event::Keyboard(iced::keyboard::Event::KeyPressed { key: Key::Character(c), modifiers, .. })
                if modifiers.command() && c.as_str().eq_ignore_ascii_case("g") =>
            {
                Some(Msg::Search(SearchMsg::Step(!modifiers.shift())))
            }
            iced::Event::Window(iced::window::Event::Focused) => Some(Msg::WindowFocus(true)),
            iced::Event::Window(iced::window::Event::Unfocused) => Some(Msg::WindowFocus(false)),
            iced::Event::Window(iced::window::Event::FileDropped(p)) => Some(Msg::Attach(AttachMsg::Dropped(p))),
            _ => None,
        });
        let mut subs = vec![tab];
        if let Some(s) = &self.session {
            subs.push(Subscription::run_with((self.backend.clone(), s.generation), |(b, g): &(Handle, u64)| {
                let g = *g;
                b.events().map(move |e| Msg::Data(g, Box::new(Data::Event(e))))
            }));
        }
        // Typing indicators expire; exploding messages count down and explode.
        if !self.typing.is_empty() || self.any_live_exploding() || !self.edit_deadlines.is_empty() {
            subs.push(iced::time::every(Duration::from_secs(1)).map(|_| Msg::Tick));
        }
        Subscription::batch(subs)
    }

    fn any_live_exploding(&self) -> bool {
        self.threads.values().any(|t| t.msgs.data.iter().flatten().any(ChatMessage::live_exploding))
    }

    /// Explode loaded messages whose time has come: their text is wiped.
    fn explode_due(&mut self) {
        let now = crate::view::now_ms();
        let mut gone = Vec::new();
        for (conv, t) in self.threads.iter_mut() {
            for list in [t.msgs.data.as_mut(), Some(&mut t.msgs.pending)].into_iter().flatten() {
                for m in list.iter_mut().filter(|m| m.live_exploding() && m.explode.is_some_and(|e| e <= now)) {
                    if let Body::Text(text) | Body::Placeholder(text) = &mut m.body {
                        text.zeroize();
                    }
                    m.body = Body::Exploded { by: None };
                    m.reactions.clear();
                    gone.push((conv.clone(), m.id));
                }
            }
            for m in t.below.values_mut().filter(|m| m.live_exploding() && m.explode.is_some_and(|e| e <= now)) {
                m.body = Body::Exploded { by: None };
            }
        }
        let due: Vec<(ConvId, MsgId)> =
            self.edit_deadlines.iter().filter(|(_, d)| **d <= now).map(|(k, _)| k.clone()).collect();
        for (conv, id) in gone.into_iter().chain(due) {
            self.purge_exploded(&conv, id);
        }
    }

    /// The composer's exploding lifetime in `conv`: the one chosen, at most what the
    /// conversation's retention policy forces, which applies when none is chosen (the official
    /// `explodingModeSeconds`).
    pub fn composer_lifetime(&self, conv: &ConvId) -> Option<u64> {
        let forced = self.conv(conv).and_then(ConvSummary::forced_lifetime);
        kbcore::chat::retention::send_lifetime(kbcore::chat::MT_TEXT, self.explode.get(conv).copied(), forced)
    }

    /// The explosion time of message `target` being edited, if it is exploding.
    fn edit_deadline(&self, conv: &ConvId, target: MsgId) -> Option<i64> {
        self.msg(conv, target)
            .and_then(|m| m.explode)
            .or_else(|| self.edit_deadlines.get(&(conv.clone(), target)).copied())
    }

    /// Whether message `id` of `conv` is shown as exploded.
    fn is_exploded(&self, conv: &ConvId, id: MsgId) -> bool {
        self.exploded.contains(&(conv.clone(), id))
            || self.threads.get(conv).is_some_and(|t| {
            [t.msgs.data.as_ref(), Some(&t.msgs.pending)]
                .into_iter()
                .flatten()
                .flatten()
                .any(|m| m.id == id && matches!(m.body, Body::Exploded { .. }))
        })
    }

    /// Everything the UI still holds of an exploded message goes: its edit in the composer
    /// (the editor gets back what was put aside), failed edits waiting to be reopened, a reply
    /// to it being composed, and its decoded preview.
    fn purge_exploded(&mut self, conv: &ConvId, id: MsgId) {
        self.edit_deadlines.remove(&(conv.clone(), id));
        self.exploded.insert((conv.clone(), id));
        match self.compose.get(conv) {
            Some(Compose::Edit(t)) if *t == id => {
                if let Some(q) = self.failed_edit.get_mut(conv) {
                    for (_, text) in q.iter_mut().filter(|(t, _)| *t == id) {
                        text.zeroize();
                    }
                    q.retain(|(t, _)| *t != id);
                }
                self.end_edit(conv);
            }
            Some(Compose::Reply(t)) if *t == id => {
                self.compose.remove(conv);
            }
            _ => {}
        }
        if let Some(q) = self.failed_edit.get_mut(conv) {
            for (_, text) in q.iter_mut().filter(|(t, _)| *t == id) {
                text.zeroize();
            }
            q.retain(|(t, _)| *t != id);
        }
        if let Some((_, c)) = self.stash.get_mut(conv)
            && matches!(c, Some(Compose::Reply(t) | Compose::Edit(t)) if *t == id)
        {
            *c = None;
        }
        self.drop_preview(conv, id);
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
    pub(crate) fn spawn<T: Send + 'static>(
        &self,
        fut: impl Future<Output = T> + Send + 'static,
        wrap: impl FnOnce(T) -> Data + Send + 'static,
    ) -> Task<Msg> {
        let Some(s) = &self.session else { return Task::none() };
        let (g, cancelled) = (s.generation, s.cancelled.clone());
        Task::future(async move {
            match future::select(Box::pin(fut), cancelled).await {
                Either::Left((v, _)) => Msg::Data(g, Box::new(wrap(v))),
                Either::Right(_) => Msg::Ignore,
            }
        })
    }

    pub(crate) fn req(&mut self) -> u64 {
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
        let g = self.notify_gen;
        let notify = self.spawn(self.backend.notify_level(), move |r| Data::Notify(g, r, false));
        let device = self.spawn(self.backend.device(), Data::Device);
        Task::batch([self.load_inbox(), notify, device])
    }

    fn load_inbox(&mut self) -> Task<Msg> {
        let req = self.req();
        self.inbox.start(req);
        self.spawn(self.backend.inbox(), move |r| Data::Inbox(req, r))
    }

    fn load_thread(&mut self, id: ConvId) -> Task<Msg> {
        let req = self.req();
        let t = self.threads.entry(id.clone()).or_default();
        t.msgs.start(req);
        // In-flight older pages belong to the replaced history.
        t.older_req = req;
        t.older_loading = false;
        t.cursor = None;
        t.below.clear();
        self.spawn(self.backend.thread(id.clone()), move |r| Data::Thread(id, req, r))
    }

    /// Refetch after possibly missed pushes: the inbox and the open thread;
    /// other threads are dropped and reloaded when opened. Outboxes survive.
    fn resync(&mut self) -> Task<Msg> {
        let selected = self.selected.clone();
        self.threads.retain(|id, _| Some(id) == selected.as_ref());
        self.bot_cmds_req.clear();
        let mut tasks = vec![self.load_inbox()];
        if let Some(id) = selected {
            tasks.push(self.load_bot_commands(&id));
            tasks.push(self.load_thread(id));
        }
        Task::batch(tasks)
    }

    fn load_older(&mut self, id: ConvId) -> Task<Msg> {
        let Some(t) = self.threads.get_mut(&id) else { return Task::none() };
        let first = t.msgs.data.as_ref().and_then(|d| d.first()).map(|m| m.id);
        let Some(before) = t.cursor.or(first) else { return Task::none() };
        if !t.more || t.older_loading || t.msgs.loading() {
            return Task::none();
        }
        t.older_loading = true;
        t.older_error = None;
        let req = self.req();
        let t = self.threads.get_mut(&id).expect("checked above");
        t.older_req = req;
        self.spawn(self.backend.older(id.clone(), before), move |r| Data::Older(id, req, r))
    }

    /// Mark the selected conversation read if it is loaded and unread (and the
    /// window has focus: reading happens on screen).
    fn mark_read(&mut self) -> Task<Msg> {
        let Some(id) = self.selected.clone() else { return Task::none() };
        if !self.focused || self.kept_unread.as_ref().is_some_and(|(k, _)| *k == id) {
            return Task::none();
        }
        let Some(last) = self.threads.get(&id).and_then(|t| t.msgs.data.as_ref()?.last()).map(|m| m.id) else {
            return Task::none();
        };
        // Also when an unread update is still on its way (the flags may be from an older
        // snapshot): it must not win over this read.
        let unread_pending = self.read_ops.get(&id).and_then(ReadOps::latest).is_some_and(|op| matches!(op, ReadMarker::Unread(_)));
        match self.conv_mut(&id) {
            Some(c) if c.unread || c.unread_count > 0 || unread_pending => {
                c.unread = false;
                c.unread_count = 0;
                c.read_upto = last;
                // Best effort: the next inbox load shows the server's view.
                self.read_marker(id, ReadMarker::Read(last))
            }
            _ => Task::none(),
        }
    }

    /// Inbox snapshots may predate read-marker updates still under way: show those updates.
    fn reapply_read_intents(&mut self) {
        let pending: Vec<_> = self.read_ops.iter().filter_map(|(id, q)| Some((id.clone(), q.latest()?))).collect();
        for (id, op) in pending {
            let count = match op {
                ReadMarker::Unread(from) => self.loaded_unread(&id, from),
                ReadMarker::Read(_) => 0,
            };
            let Some(c) = self.conv_mut(&id) else { continue };
            // Only where the summary's read marker shows it predates the update: unread
            // messages beyond the marker (newer ones) stay unread.
            match op {
                ReadMarker::Read(upto) if c.read_upto < upto => {
                    (c.unread, c.unread_count) = (false, 0);
                    c.read_upto = c.read_upto.max(upto);
                }
                ReadMarker::Unread(from) if c.read_upto != from.saturating_sub(1) => {
                    c.unread = true;
                    c.read_upto = from.saturating_sub(1);
                    if c.unread_count == 0 {
                        c.unread_count = count;
                    }
                }
                _ => {}
            }
        }
    }

    /// The loaded messages from `from` on: the unread count until the server's arrives (ours
    /// too: the server counts everything after the read marker).
    fn loaded_unread(&self, id: &ConvId, from: MsgId) -> u32 {
        let msgs = self.threads.get(id).and_then(|t| t.msgs.data.as_ref());
        msgs.iter().copied().flatten().filter(|m| m.id >= from && m.body != Body::Deleted).count() as u32
    }

    /// Queue a read-marker update for `id`: it runs after the one in flight, if any.
    fn read_marker(&mut self, id: ConvId, op: ReadMarker) -> Task<Msg> {
        let q = self.read_ops.entry(id.clone()).or_default();
        if q.busy {
            q.next = Some(op);
            return Task::none();
        }
        q.busy = true;
        q.current = Some(op);
        let fut = match op {
            ReadMarker::Read(upto) => self.backend.mark_read(id.clone(), upto),
            ReadMarker::Unread(from) => self.backend.mark_unread(id.clone(), from),
        };
        self.spawn(fut, move |r| Data::ReadMarker(id, op, r))
    }

    fn read_marker_done(&mut self, id: ConvId, op: ReadMarker, r: Res<()>) -> Task<Msg> {
        let next = match self.read_ops.get_mut(&id) {
            Some(q) => {
                q.busy = false;
                q.current = None;
                q.next.take()
            }
            None => None,
        };
        if let Some(next) = next {
            // A later update is due: it decides the state, failed or not.
            return self.read_marker(id, next);
        }
        if r.is_ok() {
            // Kept until an inbox snapshot requested after now arrives.
            let seq = self.next_req;
            if let Some(q) = self.read_ops.get_mut(&id) {
                q.settled = Some((op, seq));
            }
            return Task::none();
        }
        self.read_ops.remove(&id);
        match (op, r) {
            (ReadMarker::Unread(_), Err(e)) => {
                kbcore::log_warn!("mark as unread failed");
                self.banner = Some(format!("Couldn't mark as unread: {}", e.0));
                // Back to the server's view: the conversation was not marked unread.
                self.kept_unread.take_if(|(k, _)| *k == id);
                if let Some(t) = self.threads.get_mut(&id)
                    && t.marked_unread
                {
                    (t.new_after, t.marked_unread) = (None, false);
                }
                Task::batch([self.load_inbox(), self.mark_read()])
            }
            // Best effort, as before: the next inbox load shows the server's view.
            _ => Task::none(),
        }
    }

    fn send(&self, conv: ConvId, out: OutboxId, text: String, reply_to: Option<MsgId>, explode: Option<u64>) -> Task<Msg> {
        // (In paper-key-only mode the core refuses exploding sends, with the reason.)
        let fut = match explode {
            Some(l) => self.backend.send_exploding(conv.clone(), out, text, reply_to, l),
            None => self.backend.send(conv.clone(), out, text, reply_to),
        };
        self.spawn(fut, move |r| Data::Sent(conv, out, r))
    }

    /// Queue `text` in the outbox of `conv` and send it (a reply if composing one).
    fn send_text(&mut self, id: ConvId, text: String, compose: Option<Compose>) -> Task<Msg> {
        let reply_to = match compose {
            Some(Compose::Reply(p)) => Some(p),
            _ => None,
        };
        let out = OutboxId::random();
        let explode = self.composer_lifetime(&id);
        self.outboxes.entry(id.clone()).or_default().push(Outgoing { id: out, text: text.clone(), reply_to, explode, error: None });
        Task::batch([self.send(id, out, text, reply_to, explode), to_bottom()])
    }

    /// Run an edit/delete/reaction; the result updates the thread.
    fn change(&self, conv: ConvId, fut: BoxFuture<Vec<ChatMessage>>) -> Task<Msg> {
        self.spawn(fut, move |r| Data::Changed(conv, r))
    }

    fn msg(&self, conv: &ConvId, id: MsgId) -> Option<&ChatMessage> {
        self.threads.get(conv)?.msgs.data.as_ref()?.iter().find(|m| m.id == id)
    }

    /// Tell the server we are (still) typing, throttled; or that we stopped.
    fn typing_update(&mut self, conv: &ConvId, typing: bool) -> Task<Msg> {
        let now = Instant::now();
        let fresh = |s: &Option<(ConvId, Instant)>| s.as_ref().is_some_and(|(c, t)| c == conv && now - *t < TYPING_EVERY);
        if typing {
            if fresh(&self.typing_sent) {
                return Task::none();
            }
            self.typing_sent = Some((conv.clone(), now));
        } else {
            if self.typing_sent.as_ref().is_none_or(|(c, _)| c != conv) {
                return Task::none();
            }
            self.typing_sent = None;
        }
        self.spawn(self.backend.typing(conv.clone(), typing), |_| Data::Done)
    }

    /// Invalidate queued notifications (policy changed). The UI does not wait for it.
    fn bump_notify_fence(&self) -> Task<Msg> {
        Task::perform(self.notifier.fence(), |_| Msg::Ignore)
    }

    /// Edit `target` with `text` in the composer, putting the composer's own text aside.
    fn enter_edit(&mut self, id: &ConvId, target: MsgId, text: &str) {
        if let Some(d) = self.edit_deadline(id, target) {
            self.edit_deadlines.insert((id.clone(), target), d);
        }
        let current = self.drafts.get(id).map(|d| d.text()).unwrap_or_default();
        let compose = self.compose.get(id).copied();
        if !matches!(compose, Some(Compose::Edit(_))) && (!current.trim().is_empty() || compose.is_some()) {
            self.stash.insert(id.clone(), (current, compose));
        }
        self.compose.insert(id.clone(), Compose::Edit(target));
        self.set_draft(id, text);
    }

    /// Leave edit mode: the composer gets back what was put aside (then a failed edit, if any).
    fn end_edit(&mut self, id: &ConvId) {
        self.compose.remove(id);
        let (text, compose) = self.stash.remove(id).unwrap_or_default();
        self.set_draft(id, text.trim_end_matches('\n'));
        if let Some(c) = compose {
            self.compose.insert(id.clone(), c);
        }
        if let Some((target, text)) = self.failed_edit.get_mut(id).and_then(|q| q.pop_front()) {
            self.enter_edit(id, target, &text);
        }
    }

    fn set_draft(&mut self, id: &ConvId, text: &str) {
        self.drafts.insert(id.clone(), text_editor::Content::with_text(text));
        if let Some(d) = self.drafts.get_mut(id) {
            d.perform(text_editor::Action::Move(text_editor::Motion::DocumentEnd));
        }
    }

    /// A desktop notification for a new message, if the privacy setting and
    /// focus allow it. Off the UI thread (D-Bus on Linux).
    fn notify(&self, conv: &ConvId, m: &ChatMessage) {
        let level = match self.notify {
            None | Some(NotifyLevel::Off) => return,
            Some(l) => l,
        };
        if self.session.is_none() || m.sender == self.me || (self.focused && self.selected.as_ref() == Some(conv)) {
            return;
        }
        let Some(text) = notification_text(m) else { return };
        let Some(c) = self.conv(conv) else { return };
        if c.muted || c.read_upto >= m.id {
            return;
        }
        let place = match &c.channel {
            Some(ch) => format!("{}#{ch}", c.name),
            None => c.name.clone(),
        };
        let (summary, body) = match level {
            NotifyLevel::Full if place == m.sender => (m.sender.clone(), text),
            NotifyLevel::Full => (format!("{} in {place}", m.sender), text),
            _ if place == m.sender => ("Keybase".to_string(), format!("New message from {}", m.sender)),
            _ => (place, format!("New message from {}", m.sender)),
        };
        self.notifier.show(summary, body);
    }

    pub fn update(&mut self, msg: Msg) -> Task<Msg> {
        let task = self.update_inner(msg);
        // Previews of newly shown image attachments.
        let previews = self.fetch_previews();
        Task::batch([task, previews])
    }

    fn update_inner(&mut self, msg: Msg) -> Task<Msg> {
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
            Msg::FieldC(s) => {
                if let Screen::Login(f) = &mut self.screen {
                    f.c = s;
                    f.error = None;
                }
            }
            Msg::TogglePaperOnly => {
                if let Screen::Login(f) = &mut self.screen
                    && !f.busy
                {
                    f.paper_only = !f.paper_only;
                    f.error = None;
                }
            }
            Msg::ToggleReveal => {
                if let Some(f) = self.form() {
                    f.reveal = !f.reveal;
                }
            }
            Msg::Submit => return self.submit(),
            Msg::Link(m) => return self.link_update(m),
            Msg::SetupDone(r) => match r {
                Ok(()) => {
                    self.screen = Screen::Login(Form::login());
                    return operation::focus(FIRST_FIELD);
                }
                Err(e) => self.fail_form(e),
            },
            Msg::Unlocked(r) => match r {
                Ok(Some(_)) => return self.link_update(LinkMsg::Finish),
                Ok(None) => {
                    self.screen = Screen::Login(Form::login());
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
                    return self.on_data(*d);
                }
            }
            Msg::Resync => return self.resync(),
            Msg::Filter(s) => self.filter = s,
            Msg::Select(id) => {
                if self.selected.as_ref() == Some(&id) {
                    return Task::none();
                }
                self.selected = Some(id.clone());
                self.kept_unread = None;
                self.drafts.entry(id.clone()).or_default();
                self.search.take_if(|s| s.conv != id);
                self.suggest_sel = 0;
                let bots = self.load_bot_commands(&id);
                // The info panel follows the selection.
                let info = match self.info.as_ref().map(|i| (i.conv != id, i.tab)) {
                    Some((true, tab)) => self.open_info(id.clone(), tab),
                    _ => Task::none(),
                };
                if self.conv(&id).is_some_and(|c| c.error.is_some()) {
                    return Task::batch([info, bots]); // shown as an error; Retry resyncs
                }
                if let Some(t) = self.threads.get_mut(&id) {
                    (t.from_bottom, t.content_h, t.hold) = (0.0, 0.0, false);
                }
                self.hovered = None;
                self.picker = None;
                self.people.tab = Tab::Chat;
                // In the background: never delays the thread.
                let ids = self.identify_members(&id);
                let focus = Task::batch([operation::focus(COMPOSER_ID), to_bottom(), info, bots, ids]);
                return match self.threads.get(&id) {
                    Some(t) if t.msgs.data.is_some() => Task::batch([focus, self.mark_read()]),
                    Some(t) if t.msgs.loading() => focus,
                    _ => Task::batch([focus, self.load_thread(id)]),
                };
            }
            Msg::RetryThread(id) => return self.load_thread(id),
            Msg::Scrolled(id, vp) => return self.scrolled(id, vp),
            Msg::LoadOlder(id) => {
                if let Some(t) = self.threads.get_mut(&id) {
                    t.older_error = None;
                }
                return self.load_older(id);
            }
            Msg::Edit(action) => {
                let Some(id) = self.selected.clone() else { return Task::none() };
                let is_edit = action.is_edit();
                let Some(c) = self.drafts.get_mut(&id) else { return Task::none() };
                c.perform(action);
                let empty = c.text().trim().is_empty();
                if is_edit {
                    self.suggest_sel = 0;
                    self.suggest_closed = None;
                }
                // Edits of an existing message are not "typing" (as the official client).
                if is_edit && !matches!(self.compose.get(&id), Some(Compose::Edit(_))) {
                    return self.typing_update(&id, !empty);
                }
            }
            Msg::Send => {
                let Some(id) = self.selected.clone() else { return Task::none() };
                let Some(draft) = self.drafts.get(&id) else { return Task::none() };
                let text = draft.text().trim().to_string();
                let compose = self.compose.get(&id).copied();
                if text.is_empty() {
                    return Task::none();
                }
                if let Some(Compose::Edit(target)) = compose {
                    self.end_edit(&id);
                    let unchanged = self.msg(&id, target).is_some_and(|m| m.body == Body::Text(text.clone()));
                    if unchanged {
                        return Task::none();
                    }
                    let deadline = self.edit_deadline(&id, target);
                    let fut = self.backend.edit(id.clone(), target, text.clone());
                    return self.spawn(fut, move |r| Data::Edited(id, target, text, deadline, r));
                }
                self.drafts.insert(id.clone(), text_editor::Content::new());
                self.compose.remove(&id);
                let stop = self.typing_update(&id, false);
                // Built-in commands run here; /me and /shrug turn into the text to send.
                let text = match self.slash_command(&id, &text) {
                    Some((task, None)) => return Task::batch([stop, task]),
                    Some((task, Some(t))) => return Task::batch([stop, task, self.send_text(id, t, compose)]),
                    None => text,
                };
                return Task::batch([stop, self.send_text(id, text, compose)]);
            }
            Msg::Resend(id, out) => {
                let Some(o) = self.outboxes.get_mut(&id).and_then(|v| v.iter_mut().find(|o| o.id == out)) else {
                    return Task::none();
                };
                o.error = None;
                let (text, reply_to, explode) = (o.text.clone(), o.reply_to, o.explode);
                return self.send(id, out, text, reply_to, explode);
            }
            Msg::Hover(h) => self.hovered = Some(h),
            Msg::Unhover(h) => {
                if self.hovered == Some(h) {
                    self.hovered = None;
                }
            }
            Msg::StartEdit(target) => {
                let Some(id) = self.selected.clone() else { return Task::none() };
                let Some(Body::Text(text)) = self.msg(&id, target).map(|m| m.body.clone()) else { return Task::none() };
                // Typing into the composer stops: what follows is an edit, not a message.
                let stop = self.typing_update(&id, false);
                self.enter_edit(&id, target, &text);
                return Task::batch([stop, operation::focus(COMPOSER_ID)]);
            }
            Msg::EditLast => {
                let Some(id) = self.selected.clone() else { return Task::none() };
                let last = self.threads.get(&id).and_then(|t| t.msgs.data.as_ref()).and_then(|d| {
                    d.iter().rev().find(|m| m.sender == self.me && matches!(m.body, Body::Text(_))).map(|m| m.id)
                });
                if let Some(last) = last {
                    return self.update(Msg::StartEdit(last));
                }
            }
            Msg::StartReply(target) => {
                let Some(id) = self.selected.clone() else { return Task::none() };
                if matches!(self.compose.get(&id), Some(Compose::Edit(_))) {
                    self.end_edit(&id);
                }
                self.compose.insert(id, Compose::Reply(target));
                return operation::focus(COMPOSER_ID);
            }
            Msg::MarkUnread(from) => {
                let Some(id) = self.selected.clone() else { return Task::none() };
                let Ok(upto) = kbcore::client::unread_marker(from) else { return Task::none() };
                let Some(t) = self.threads.get_mut(&id) else { return Task::none() };
                let tail = t.msgs.data.iter().flatten().map(|m| m.id).max().unwrap_or(from);
                t.new_after = Some(upto);
                t.marked_unread = true;
                self.kept_unread = Some((id.clone(), tail));
                // The server's count (pushed back) settles it.
                let count = self.loaded_unread(&id, from);
                if let Some(c) = self.conv_mut(&id) {
                    c.unread = true;
                    c.unread_count = count;
                    c.read_upto = upto;
                }
                return self.read_marker(id, ReadMarker::Unread(from));
            }
            Msg::CancelCompose => {
                if self.picker.take().is_some()
                    || self.files.picker.take().is_some()
                    || std::mem::take(&mut self.explode_menu)
                    || self.confirm_delete.take().is_some()
                    || self.new_chat.take_if(|n| !n.starting).is_some()
                    || self.files.dialog.take().is_some()
                    || (!self.people.devices.busy && self.people.devices.confirm.take().is_some())
                    || self.people.profile.take_if(|p| !p.busy).is_some()
                {
                    return Task::none();
                }
                let Some(id) = self.selected.clone() else { return Task::none() };
                if !self.suggestions(&id).is_empty() {
                    return self.on_suggest(SuggestMsg::Close);
                }
                match self.compose.get(&id) {
                    Some(Compose::Edit(_)) => self.end_edit(&id),
                    Some(Compose::Reply(_)) => {
                        self.compose.remove(&id);
                    }
                    None if self.search.is_some() => return self.search_update(SearchMsg::Close),
                    None => {}
                }
            }
            Msg::AskDelete(target) => {
                if let Some(id) = self.selected.clone() {
                    self.confirm_delete = Some((id, target));
                }
            }
            Msg::CancelDelete => self.confirm_delete = None,
            Msg::ConfirmDelete => {
                let Some((id, target)) = self.confirm_delete.take() else { return Task::none() };
                if self.compose.get(&id) == Some(&Compose::Edit(target)) {
                    self.end_edit(&id);
                } else if self.compose.get(&id) == Some(&Compose::Reply(target)) {
                    self.compose.remove(&id);
                }
                let fut = self.backend.delete(id.clone(), target);
                return self.change(id, fut);
            }
            Msg::OpenPicker(target) => {
                if let Some(id) = self.selected.clone() {
                    self.picker = Some((id, target));
                    self.picker_query.clear();
                    return operation::focus(PICKER_ID);
                }
            }
            Msg::ClosePicker => self.picker = None,
            Msg::PickerQuery(q) => self.picker_query = q,
            Msg::React(target, emoji) => {
                self.picker = None;
                let Some(id) = self.selected.clone() else { return Task::none() };
                let fut = self.backend.react(id.clone(), target, emoji);
                return self.change(id, fut);
            }
            Msg::OpenUrl(url) => {
                // Only web links; the official client opens them without asking.
                if url.starts_with("https://") || url.starts_with("http://") {
                    return Task::perform(crate::launch::open_url(url), |r| match r {
                        Ok(()) => Msg::Ignore,
                        Err(e) => Msg::Failed(format!("Couldn't open the link: {e}")),
                    });
                }
            }
            Msg::WindowFocus(f) => {
                self.focused = f;
                if f {
                    return self.mark_read();
                }
            }
            Msg::Tick => {
                let now = Instant::now();
                for v in self.typing.values_mut() {
                    v.retain(|(_, t)| now - *t < TYPING_TTL);
                }
                self.typing.retain(|_, v| !v.is_empty());
                self.explode_due();
            }
            Msg::ExplodeMenu(open) => self.explode_menu = open,
            Msg::ExplodePolicy => {
                // "(Chat policy)": no timer of our own, the policy's lifetime applies.
                self.explode_menu = false;
                if let Some(id) = self.selected.clone() {
                    self.explode.remove(&id);
                }
                return operation::focus(COMPOSER_ID);
            }
            Msg::SetExplode(lifetime) => {
                self.explode_menu = false;
                let Some(id) = self.selected.clone() else { return Task::none() };
                match lifetime {
                    // Not offered in paper-key-only mode (the picker explains why).
                    Some(_) if self.device.as_ref().is_some_and(|d| d.paper_only) => {}
                    // Kept as chosen: the composer applies the retention policy on top.
                    Some(l) => {
                        self.explode.insert(id, l);
                    }
                    None => {
                        self.explode.remove(&id);
                    }
                }
                return operation::focus(COMPOSER_ID);
            }
            Msg::People(m) => return self.on_people(m),
            Msg::ProvisionName(s) => {
                self.provision_name = s;
                self.provision_error = None;
            }
            Msg::Provision if !self.provision_busy => {
                if let Err(e) = kbcore::provision::check_device_name(&self.provision_name) {
                    self.provision_error = Some(e.to_string().trim_start_matches("login: ").to_string());
                    return Task::none();
                }
                self.provision_busy = true;
                self.provision_error = None;
                let fut = self.backend.provision(self.provision_name.trim().to_string());
                return self.spawn(fut, Data::Provisioned);
            }
            Msg::Provision => {}
            Msg::AskLogout(ask) => self.confirm_logout = ask,
            Msg::Logout => {
                self.end_session();
                self.screen = Screen::Loading;
                let fenced = self.notifier.fence();
                let logout = self.backend.logout();
                return Task::perform(
                    async move {
                        let (_, r) = tokio::join!(fenced, logout);
                        r
                    },
                    Msg::LoggedOut,
                );
            }
            Msg::LoggedOut(r) => {
                self.screen = match r {
                    Ok(()) => Screen::Setup(Form::default()),
                    Err(e) => Screen::VaultError(format!("Logging out failed: {e}")),
                };
                return operation::focus(FIRST_FIELD);
            }
            Msg::NewChat(open) => {
                if !open {
                    self.new_chat.take_if(|n| !n.starting);
                    return Task::none();
                }
                if self.session.is_some() && self.new_chat.is_none() {
                    self.new_chat = Some(NewChat::default());
                }
                return operation::focus(NEW_CHAT_ID);
            }
            Msg::NewChatQuery(q) => {
                let req = self.req();
                let Some(n) = &mut self.new_chat else { return Task::none() };
                n.query = q;
                n.search_req = req;
                n.error = None;
                n.results = None;
                if n.query.trim().is_empty() {
                    n.searching = false;
                    return Task::none();
                }
                n.searching = true;
                return self.spawn(async { tokio::time::sleep(SEARCH_DEBOUNCE).await }, move |_| Data::SearchDue(req));
            }
            Msg::NewChatSubmit => {
                let Some(n) = &self.new_chat else { return Task::none() };
                if n.query.trim().is_empty() {
                    return self.update(Msg::StartChat);
                }
                // Only a finished, successful search for exactly this query.
                let current = !n.searching && n.error.is_none() && n.results_for == n.query.trim();
                if let Some(first) = n.results.as_ref().filter(|_| current).and_then(|r| r.first()) {
                    return self.update(Msg::Pick(first.username.clone()));
                }
            }
            Msg::Pick(u) => {
                let req = self.req();
                let Some(n) = &mut self.new_chat else { return Task::none() };
                // Pending searches are for the old query.
                n.search_req = req;
                if !n.picked.contains(&u) {
                    n.picked.push(u);
                }
                // As the official builder: the query is cleared for the next name.
                n.query.clear();
                n.results = None;
                n.results_for.clear();
                n.searching = false;
                n.error = None;
                return operation::focus(NEW_CHAT_ID);
            }
            Msg::Unpick(u) => {
                if let Some(n) = &mut self.new_chat {
                    n.picked.retain(|p| *p != u);
                }
            }
            Msg::StartChat => {
                let Some(n) = &mut self.new_chat else { return Task::none() };
                if n.picked.is_empty() || n.starting {
                    return Task::none();
                }
                n.starting = true;
                n.error = None;
                let fut = self.backend.new_conversation(n.picked.clone());
                return self.spawn(fut, Data::Started);
            }
            Msg::SetNotify(l) => {
                let old = self.notify.replace(l);
                if old != Some(l) {
                    self.notify_gen += 1;
                    let fence = self.bump_notify_fence();
                    let g = self.notify_gen;
                    let fut = self.backend.set_notify_level(l);
                    let save = self.spawn(fut, move |r| match r {
                        Ok(()) => Data::Done,
                        Err(e) => Data::Notify(g, Err(BackendError(format!("Couldn't save the setting: {e}"))), true),
                    });
                    return Task::batch([fence, save]);
                }
            }
            Msg::ToggleTheme => self.dark = !self.dark,
            Msg::ToggleAbout => self.about = !self.about,
            Msg::Lock => {
                self.end_session();
                // Unlocking is allowed only once the backend has locked.
                let mut form = Form::default();
                form.busy = true;
                self.screen = Screen::Unlock(form);
                // Lock completes only once no notification of this session is being delivered.
                let fenced = self.notifier.fence();
                let lock = self.backend.lock();
                return Task::perform(
                    async move {
                        // Lock the core concurrently, so a slow notification
                        // proxy never delays cancellation and key cleanup.
                        let (_, locked) = tokio::join!(fenced, lock);
                        locked
                    },
                    Msg::LockDone,
                );
            }
            Msg::DismissBanner => self.banner = None,
            Msg::Failed(e) => {
                if self.session.is_some() {
                    self.banner = Some(e);
                }
            }
            Msg::Tab(back) => return if back { operation::focus_previous() } else { operation::focus_next() },
            Msg::Attach(m) => return self.on_attach(m),
            Msg::Team(m) => return self.team_update(m),
            Msg::Search(m) => return self.search_update(m),
            Msg::Suggest(m) => return self.on_suggest(m),
            Msg::Ignore => {}
        }
        Task::none()
    }

    fn on_data(&mut self, d: Data) -> Task<Msg> {
        match d {
            Data::SearchDue(req) => {
                let Some(n) = &self.new_chat else { return Task::none() };
                if n.search_req != req {
                    return Task::none();
                }
                let fut = self.backend.search_users(n.query.trim().to_string());
                return self.spawn(fut, move |r| Data::Searched(req, r));
            }
            Data::Searched(req, r) => {
                let Some(n) = &mut self.new_chat else { return Task::none() };
                if n.search_req != req {
                    return Task::none();
                }
                n.searching = false;
                match r {
                    Ok(v) => {
                        n.results = Some(v);
                        n.results_for = n.query.trim().to_string();
                    }
                    Err(e) => {
                        n.results = None;
                        n.error = Some(format!("Search failed: {e}"));
                    }
                }
            }
            Data::Started(r) => {
                let Some(n) = &mut self.new_chat else { return Task::none() };
                n.starting = false;
                match r {
                    Ok(s) => {
                        self.new_chat = None;
                        let id = s.id.clone();
                        self.inbox.push(s);
                        return self.update(Msg::Select(id));
                    }
                    Err(e) => n.error = Some(e.0),
                }
            }
            Data::Inbox(req, r) => {
                if self.inbox.finish(req, r) && self.inbox.error.is_none() {
                    // Updates done before this request are in the snapshot.
                    self.read_ops.retain(|_, q| q.busy || q.next.is_some() || q.settled.is_some_and(|(_, seq)| req <= seq));
                    self.reapply_read_intents();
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
                let (r, cursor) = match r {
                    Ok((msgs, cursor)) => (Ok(msgs), cursor),
                    Err(e) => (Err(e), None),
                };
                if !t.msgs.finish(req, r) {
                    return Task::none();
                }
                if first {
                    t.new_after = unread_from;
                }
                // A (re)load holds only the newest page again; paging goes by the raw cursor,
                // also when the page shows nothing (only edits/reactions).
                if t.msgs.error.is_none() {
                    t.cursor = cursor;
                    t.more = cursor.is_some();
                }
                let search = self.search_thread_changed(&id);
                if self.selected.as_ref() == Some(&id) {
                    let mut tasks = vec![self.mark_read(), search];
                    if first {
                        tasks.extend([to_bottom(), operation::focus(COMPOSER_ID)]);
                    }
                    return Task::batch(tasks);
                }
                return search;
            }
            Data::Sent(id, out, r) => match r {
                Ok(m) => {
                    if let Some(v) = self.outboxes.get_mut(&id) {
                        v.retain(|o| o.id != out);
                    }
                    if let Some(c) = self.conv_mut(&id) {
                        // Exploding content stays in the thread (as the core's snippets).
                        if m.explode.is_some() {
                            c.snippet = format!("{}: [exploding message]", m.sender);
                            c.snippet_warning = None;
                        } else if let Verification::Warning(w) = &m.verification {
                            c.snippet = format!("{}: {}", m.sender, kbcore::client::WARNED_SNIPPET);
                            c.snippet_warning = Some(w.clone());
                        } else if let Body::Text(t) = &m.body {
                            c.snippet = t.clone();
                            c.snippet_warning = None;
                        }
                        c.last_ts = c.last_ts.max(m.ts);
                    }
                    // Shown (pushed) before "Mark as unread": it doesn't undo that.
                    let fenced = self.kept_unread.as_ref().is_some_and(|(k, tail)| *k == id && m.id <= *tail);
                    // Lands in the thread, or in its in-flight reload.
                    if let Some(t) = self.threads.get_mut(&id) {
                        if !fenced {
                            (t.new_after, t.marked_unread) = (None, false);
                        }
                        t.msgs.push(m);
                    }
                    if !fenced {
                        self.kept_unread.take_if(|(k, _)| *k == id);
                    }
                }
                Err(e) => {
                    if let Some(o) = self.outboxes.get_mut(&id).and_then(|v| v.iter_mut().find(|o| o.id == out)) {
                        o.error = Some(e.0);
                    }
                }
            },
            Data::Older(id, req, r) => {
                let Some(t) = self.threads.get_mut(&id) else { return Task::none() };
                // A reload (or another page request) started since: not ours to apply.
                if t.older_req != req || !t.older_loading {
                    return Task::none();
                }
                t.older_loading = false;
                match r {
                    Ok((msgs, next)) => {
                        // Paging goes on by the raw cursor even if this page showed nothing.
                        t.more = next.is_some();
                        t.cursor = next;
                        if let Some(d) = &mut t.msgs.data {
                            for m in msgs {
                                let m = t.below.remove(&m.id).unwrap_or(m);
                                // Already there (pushed meanwhile): the push is newer.
                                if d.binary_search_by_key(&m.id, |x| x.id).is_err() {
                                    ChatMessage::merge(d, m);
                                }
                            }
                        }
                    }
                    Err(e) => t.older_error = Some(e.0),
                }
                return self.search_thread_changed(&id);
            }
            Data::Changed(id, r) => match r {
                Ok(msgs) => {
                    let gone: Vec<MsgId> =
                        msgs.iter().filter(|m| matches!(m.body, Body::Exploded { .. })).map(|m| m.id).collect();
                    if let Some(t) = self.threads.get_mut(&id) {
                        for m in msgs {
                            t.change(m);
                        }
                    }
                    for m in gone {
                        self.purge_exploded(&id, m);
                    }
                }
                Err(e) => self.banner = Some(e.0),
            },
            Data::Edited(id, target, mut text, deadline, r) => match r {
                Ok(msgs) => return self.on_data(Data::Changed(id, Ok(msgs))),
                // The message exploded meanwhile (also if its thread is gone): the edit is not
                // kept.
                Err(_)
                    if self.is_exploded(&id, target)
                        || deadline.is_some_and(|d| d <= crate::view::now_ms()) =>
                {
                    text.zeroize();
                    self.edit_deadlines.remove(&(id, target));
                }
                Err(e) => {
                    if let Some(d) = deadline {
                        self.edit_deadlines.insert((id.clone(), target), d);
                    }
                    self.banner = Some(format!("Couldn't edit the message: {}", e.0));
                    if matches!(self.compose.get(&id), Some(Compose::Edit(_))) {
                        self.failed_edit.entry(id).or_default().push_back((target, text));
                    } else {
                        self.enter_edit(&id, target, &text);
                    }
                }
            },
            // A result for an older setting generation is stale (the user changed it since).
            Data::Notify(g, _, _) if g != self.notify_gen => {}
            Data::Notify(_, Ok(l), _) => self.notify = Some(l),
            Data::Notify(_, Err(e), save) => {
                self.banner = Some(e.0);
                if save {
                    // The save failed: nothing is notified until the durable setting is reloaded.
                    self.notify_gen += 1;
                    let fence = self.bump_notify_fence();
                    self.notify = None;
                    let g = self.notify_gen;
                    return Task::batch([fence, self.spawn(self.backend.notify_level(), move |r| Data::Notify(g, r, false))]);
                }
            }
            Data::Event(ev) => return self.on_event(ev),
            Data::Team(d) => return self.team_data(d),
            Data::Device(r) => self.device = r.ok(),
            Data::Provisioned(r) => {
                self.provision_busy = false;
                match r {
                    Ok(()) => {
                        // The backend now acts as the new device: reload everything.
                        let device = self.spawn(self.backend.device(), Data::Device);
                        return Task::batch([device, self.resync()]);
                    }
                    Err(e) => self.provision_error = Some(e.0),
                }
            }
            Data::Attach(d) => return self.on_attach_data(d),
            Data::BotCommands(id, r) => match r {
                Ok(b) => {
                    self.bot_cmds.insert(id, b);
                }
                // Best effort: asked again when the conversation is opened next.
                Err(_) => {
                    self.bot_cmds_req.remove(&id);
                }
            },
            Data::Command(r) => return self.on_command_done(r),
            Data::People(d) => return self.on_people_data(d),
            Data::Done => {}
            Data::ReadMarker(id, op, r) => return self.read_marker_done(id, op, r),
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
        let to_top = h - vp.bounds().height - from_bottom;
        if to_top < PAGE_AT_PX && t.more && !t.older_loading && t.older_error.is_none() {
            return self.load_older(id);
        }
        Task::none()
    }

    /// End the session (cancels in-flight work, stale results are dropped by
    /// generation) and forget everything in memory.
    fn end_session(&mut self) {
        self.session = None;
        self.notify = None;
        self.notify_gen += 1;
        self.compose.clear();
        self.stash.clear();
        self.failed_edit.clear();
        self.edit_deadlines.clear();
        self.exploded.clear();
        self.picker = None;
        self.confirm_delete = None;
        self.kept_unread = None;
        self.read_ops.clear();
        self.new_chat = None;
        self.info = None;
        self.dialog = None;
        self.typing.clear();
        self.typing_sent = None;
        self.people = People::default();
        self.hovered = None;
        self.inbox = Loadable::default();
        self.threads.clear();
        self.outboxes.clear();
        self.clear_files();
        self.drafts.clear();
        self.search = None;
        self.bot_cmds.clear();
        self.bot_cmds_req.clear();
        self.suggest_sel = 0;
        self.suggest_closed = None;
        self.selected = None;
        self.me.clear();
        self.device = None;
        self.provision_busy = false;
        self.provision_error = None;
        self.confirm_logout = false;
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
            Screen::Login(f) if !f.busy && f.device => return self.submit_device_login(),
            Screen::Login(f) if !f.busy => {
                let device = if f.paper_only {
                    None
                } else if let Err(e) = kbcore::provision::check_device_name(&f.c) {
                    f.error = Some(e.to_string().trim_start_matches("login: ").to_string());
                    return Task::none();
                } else {
                    Some(f.c.trim().to_string())
                };
                f.busy = true;
                let paper = Zeroizing::new(f.b.split_whitespace().collect::<Vec<_>>().join(" "));
                return Task::perform(b.login(f.a.clone(), paper, device), Msg::LoggedIn);
            }
            _ => {}
        }
        Task::none()
    }

    fn on_event(&mut self, ev: Event) -> Task<Msg> {
        match ev {
            Event::Connection(c) => return Task::batch([self.set_connection(c), self.mark_read()]),
            Event::Changed(id, m) => {
                let gone = matches!(m.body, Body::Exploded { .. }).then_some(m.id);
                if let Some(t) = self.threads.get_mut(&id) {
                    t.change(m);
                }
                if let Some(m) = gone {
                    self.purge_exploded(&id, m);
                }
            }
            Event::Unread(id, n) => {
                if let Some(c) = self.conv_mut(&id) {
                    c.unread_count = n;
                }
                // Open and on screen: it is read (mark_read below).
            }
            Event::Typing(id, user, typing) => {
                let v = self.typing.entry(id.clone()).or_default();
                v.retain(|(u, _)| *u != user);
                if typing {
                    v.push((user, Instant::now()));
                }
                if v.is_empty() {
                    self.typing.remove(&id);
                }
                return Task::none();
            }
            Event::NewMessage(id, m) => {
                self.notify(&id, &m);
                // A message ends its sender's typing.
                if let Some(v) = self.typing.get_mut(&id) {
                    v.retain(|(u, _)| *u != m.sender);
                }
                let open = self.selected.as_ref() == Some(&id);
                // A newer message ends "Mark as unread": the open conversation is read again
                // (not a late or repeated push of one that was loaded then).
                self.kept_unread.take_if(|(k, tail)| *k == id && m.id > *tail);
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
            Event::ConvUpdated(s) => {
                // Fetched after the server's change: a done update is in it.
                if self.read_ops.get(&s.id).is_some_and(|q| !q.busy && q.next.is_none()) {
                    self.read_ops.remove(&s.id);
                }
                self.apply_summary(s);
                self.reapply_read_intents();
            }
            // Events were lost: refetch.
            Event::Resync => return self.resync(),
            Event::TeamWarning(w) => self.banner = Some(w),
        }
        self.mark_read()
    }
}

/// The thread is bottom-anchored, so offset 0 is the newest message.
fn to_bottom<T>() -> Task<T> {
    operation::snap_to(THREAD_ID, scrollable::RelativeOffset::START)
}

/// Composer keys: Enter sends, Shift+Enter inserts a newline; Up in an empty
/// composer edits our last message, Esc stops editing/replying.
pub fn composer_keys(empty: bool, composing: bool, suggesting: bool) -> impl Fn(text_editor::KeyPress) -> Option<text_editor::Binding<Msg>> {
    move |kp| {
        let focused = matches!(kp.status, text_editor::Status::Focused { .. });
        if focused && suggesting && let Some(b) = commands::suggest_binding(&kp) {
            return Some(b);
        }
        if focused {
            match kp.key {
                Key::Named(Named::Enter) if !kp.modifiers.shift() => return Some(text_editor::Binding::Custom(Msg::Send)),
                Key::Named(Named::ArrowUp) if empty && !composing => return Some(text_editor::Binding::Custom(Msg::EditLast)),
                Key::Named(Named::Escape) if composing => return Some(text_editor::Binding::Custom(Msg::CancelCompose)),
                _ => {}
            }
        }
        text_editor::Binding::from_key_press(kp)
    }
}

/// Desktop notifications, delivered one at a time by a worker thread: the D-Bus call may block
/// (e.g. a slow notification proxy), so the UI never waits on it. Each notification carries the
/// policy generation it was queued under; the worker drops it unless that is still current.
struct Notifier {
    tx: std::sync::mpsc::Sender<NotifyJob>,
    generation: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

enum NotifyJob {
    Show { generation: u64, summary: String, body: String },
    /// Acknowledged once every job queued before it is done.
    Fence(oneshot::Sender<()>),
}

impl Notifier {
    fn new() -> Notifier {
        use std::sync::atomic::Ordering::SeqCst;
        let (tx, rx) = std::sync::mpsc::channel::<NotifyJob>();
        let generation = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let current = generation.clone();
        std::thread::Builder::new()
            .name("notifications".into())
            .spawn(move || {
                for job in rx {
                    match job {
                        NotifyJob::Show { generation, summary, body } => {
                            if generation == current.load(SeqCst)
                                && notify_rust::Notification::new().appname("Keybase").summary(&summary).body(&body).show().is_err()
                            {
                                // Not the error's text: D-Bus errors can echo what was sent.
                                kbcore::log_warn!("desktop notification failed");
                            }
                        }
                        NotifyJob::Fence(ack) => {
                            let _ = ack.send(());
                        }
                    }
                }
            })
            .expect("spawn the notification thread");
        Notifier { tx, generation }
    }

    fn show(&self, summary: String, body: String) {
        let generation = self.generation.load(std::sync::atomic::Ordering::SeqCst);
        let _ = self.tx.send(NotifyJob::Show { generation, summary, body });
    }

    /// Invalidate everything queued so far (now, not when awaited); the future completes once
    /// a delivery in progress, if any, has finished.
    fn fence(&self) -> impl Future<Output = ()> + Send + 'static {
        self.generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (ack, done) = oneshot::channel();
        let _ = self.tx.send(NotifyJob::Fence(ack));
        async move {
            let _ = done.await;
        }
    }
}

/// The body of a new message's notification (full preview), if it is notified at all.
fn notification_text(m: &ChatMessage) -> Option<String> {
    Some(match &m.body {
        // Exploding content never leaves the thread (as the official app).
        Body::Text(_) | Body::Attachment(_) if m.explode.is_some() => "💣 exploding message.".to_string(),
        // Nor does a warned message's: its warning is shown only next to it in the app.
        Body::Text(_) | Body::Attachment(_) if matches!(m.verification, Verification::Warning(_)) => {
            "Message with a verification warning.".to_string()
        }
        Body::Text(t) => t.clone(),
        Body::Attachment(a) => format!("[attachment: {}]", if a.title.is_empty() { &a.filename } else { &a.title }),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warned_messages_are_notified_without_their_content() {
        let mut m = ChatMessage {
            id: 5,
            sender: "alice".into(),
            sender_device: "phone".into(),
            ts: 0,
            body: Body::Text("pay to 1234".into()),
            edited: false,
            verification: Verification::Verified,
            reactions: Vec::new(),
            reply_to: None,
            explode: None,
            sender_is_bot: false,
            bot: None,
        };
        assert_eq!(notification_text(&m).as_deref(), Some("pay to 1234"));
        m.verification = Verification::Warning("sent from a device that has since been revoked".into());
        let text = notification_text(&m).unwrap();
        assert!(!text.contains("1234"), "{text}");
    }

    #[test]
    fn an_own_warned_send_keeps_its_content_out_of_the_snippet() {
        let mut a = app();
        let id = ConvId("c".into());
        a.inbox.data = Some(vec![ConvSummary {
            id: id.clone(),
            name: "alice".into(),
            snippet: String::new(),
            snippet_warning: None,
            unread: false,
            unread_count: 0,
            muted: false,
            hidden: false,
            left: false,
            read_upto: 0,
            last_ts: 0,
            is_team: false,
            channel: None,
            headline: None,
            participants: Vec::new(),
            reset: Vec::new(),
            public: false,
            finalized_by: None,
            superseded_by: None,
            supersedes: None,
            retention: Default::default(),
            error: None,
        }]);
        let m = ChatMessage {
            id: 5,
            sender: "me".into(),
            sender_device: "d".into(),
            ts: 1,
            body: Body::Text("secret plan".into()),
            edited: false,
            verification: Verification::Warning("w".into()),
            reactions: Vec::new(),
            reply_to: None,
            explode: None,
            sender_is_bot: false,
            bot: None,
        };
        let _ = a.on_data(Data::Sent(id.clone(), OutboxId([0; 16]), Ok(m)));
        let c = a.conv(&id).unwrap();
        assert!(!c.snippet.contains("secret"), "{}", c.snippet);
        assert_eq!(c.snippet_warning.as_deref(), Some("w"));
    }

    fn summary(id: &ConvId) -> ConvSummary {
        ConvSummary {
            id: id.clone(),
            name: "alice".into(),
            snippet: String::new(),
            snippet_warning: None,
            unread: false,
            unread_count: 0,
            muted: false,
            hidden: false,
            left: false,
            read_upto: 0,
            last_ts: 0,
            is_team: false,
            channel: None,
            headline: None,
            participants: Vec::new(),
            reset: Vec::new(),
            public: false,
            finalized_by: None,
            superseded_by: None,
            supersedes: None,
            error: None,
            retention: Default::default(),
        }
    }

    fn text(id: MsgId, sender: &str) -> ChatMessage {
        ChatMessage {
            id,
            sender: sender.into(),
            sender_device: "d".into(),
            ts: id as i64,
            body: Body::Text(format!("m{id}")),
            edited: false,
            verification: Verification::Verified,
            reactions: Vec::new(),
            reply_to: None,
            explode: None,
            sender_is_bot: false,
            bot: None,
        }
    }

    #[test]
    fn marked_unread_stays_unread_until_a_new_message_or_reselect() {
        let mut a = app();
        a.me = "me".into();
        let (id, other) = (ConvId("c".into()), ConvId("d".into()));
        a.inbox.data = Some(vec![summary(&id), summary(&other)]);
        a.selected = Some(id.clone());
        let mut t = Thread::default();
        t.msgs.data = Some(vec![text(2, "alice"), text(3, "me"), text(4, "alice"), text(5, "alice")]);
        a.threads.insert(id.clone(), t);

        let _ = a.update(Msg::MarkUnread(3));
        let c = a.conv(&id).unwrap();
        assert!(c.unread);
        assert_eq!((c.unread_count, c.read_upto), (3, 2));
        let t = &a.threads[&id];
        assert_eq!((t.new_after, t.marked_unread), (Some(2), true));

        // The server's own pushes and focus changes don't mark it read again.
        let _ = a.on_event(Event::Unread(id.clone(), 2));
        let _ = a.on_event(Event::Connection(Connection::Connected));
        let _ = a.update(Msg::WindowFocus(true));
        assert!(a.conv(&id).unwrap().unread);

        // A new message does (it is open and on screen).
        let _ = a.on_event(Event::NewMessage(id.clone(), text(6, "alice")));
        let c = a.conv(&id).unwrap();
        assert!(!c.unread && c.unread_count == 0 && c.read_upto == 6);

        // Selecting it anew does too.
        let _ = a.update(Msg::MarkUnread(4));
        assert!(a.conv(&id).unwrap().unread);
        let _ = a.update(Msg::Select(other.clone()));
        assert!(a.conv(&id).unwrap().unread);
        let _ = a.update(Msg::Select(id.clone()));
        assert!(!a.conv(&id).unwrap().unread);
    }

    /// An app with conversations `c` (open, messages 2..=5) and `d`.
    fn opened() -> (App, ConvId, ConvId) {
        let mut a = app();
        a.me = "me".into();
        let (id, other) = (ConvId("c".into()), ConvId("d".into()));
        a.inbox.data = Some(vec![summary(&id), summary(&other)]);
        a.selected = Some(id.clone());
        let mut t = Thread::default();
        t.msgs.data = Some(vec![text(2, "alice"), text(3, "me"), text(4, "alice"), text(5, "alice")]);
        a.threads.insert(id.clone(), t);
        (a, id, other)
    }

    #[test]
    fn read_marker_updates_run_one_at_a_time_latest_last() {
        let (mut a, id, _) = opened();
        a.conv_mut(&id).unwrap().unread = true;
        let _ = a.update(Msg::WindowFocus(true)); // an automatic read: in flight
        assert!(a.read_ops[&id].busy);
        let _ = a.update(Msg::MarkUnread(3));
        let _ = a.update(Msg::MarkUnread(4));
        // Waits for the read; only the latest intent is kept.
        assert_eq!(a.read_ops[&id].next, Some(ReadMarker::Unread(4)));
        let _ = a.on_data(Data::ReadMarker(id.clone(), ReadMarker::Read(5), Ok(())));
        assert!(a.read_ops[&id].busy && a.read_ops[&id].next.is_none());
        let _ = a.on_data(Data::ReadMarker(id.clone(), ReadMarker::Unread(4), Ok(())));
        assert!(!a.read_ops[&id].busy);
        assert!(a.conv(&id).unwrap().unread);
    }

    #[test]
    fn a_done_unread_outlives_inbox_snapshots_requested_before_it() {
        let (mut a, id, other) = opened();
        let _ = a.load_inbox();
        let old = a.inbox.in_flight.unwrap();
        let _ = a.update(Msg::MarkUnread(3));
        let _ = a.on_data(Data::ReadMarker(id.clone(), ReadMarker::Unread(3), Ok(())));
        // The snapshot requested before the update finished shows it read: not believed.
        let _ = a.on_data(Data::Inbox(old, Ok(vec![summary(&id), summary(&other)])));
        assert!(a.conv(&id).unwrap().unread);
        // Reselecting reads it.
        let _ = a.update(Msg::Select(other.clone()));
        let _ = a.update(Msg::Select(id.clone()));
        assert!(!a.conv(&id).unwrap().unread);
        assert_eq!(a.read_ops[&id].current, Some(ReadMarker::Read(5)));
        let _ = a.on_data(Data::ReadMarker(id.clone(), ReadMarker::Read(5), Ok(())));
        // A snapshot requested afterwards is the server's view (seen from another conversation:
        // an open one would be read again).
        let _ = a.update(Msg::Select(other.clone()));
        let _ = a.load_inbox();
        let new = a.inbox.in_flight.unwrap();
        let mut fresh = summary(&id);
        (fresh.unread, fresh.unread_count) = (true, 1);
        let _ = a.on_data(Data::Inbox(new, Ok(vec![fresh, summary(&other)])));
        assert!(!a.read_ops.contains_key(&id));
        assert!(a.conv(&id).unwrap().unread);
    }

    #[test]
    fn a_failed_mark_unread_is_shown_and_undone() {
        let (mut a, id, _) = opened();
        let _ = a.update(Msg::MarkUnread(3));
        let _ = a.on_data(Data::ReadMarker(id.clone(), ReadMarker::Unread(3), Err(BackendError("offline".into()))));
        assert!(a.banner.as_deref().is_some_and(|b| b.contains("offline")));
        assert!(a.kept_unread.is_none());
        let t = &a.threads[&id];
        assert_eq!((t.new_after, t.marked_unread), (None, false));
        // Open and on screen: read again (queued, as the server never changed).
        assert!(!a.conv(&id).unwrap().unread);
    }

    #[test]
    fn only_a_newer_message_ends_mark_as_unread() {
        let (mut a, id, _) = opened();
        let _ = a.update(Msg::MarkUnread(3));
        // A late or repeated push of a loaded message.
        let _ = a.on_event(Event::NewMessage(id.clone(), text(5, "alice")));
        assert!(a.conv(&id).unwrap().unread);
        let _ = a.on_event(Event::NewMessage(id.clone(), text(6, "alice")));
        assert!(!a.conv(&id).unwrap().unread);
    }

    #[test]
    fn a_late_send_result_shown_before_marking_keeps_it_unread() {
        let (mut a, id, _) = opened();
        let _ = a.update(Msg::MarkUnread(3));
        // Our message #5 was pushed (and shown) before marking; its send completes now.
        let _ = a.on_data(Data::Sent(id.clone(), OutboxId([0; 16]), Ok(text(5, "me"))));
        assert!(a.kept_unread.is_some() && a.threads[&id].marked_unread);
        // A newer send ends it.
        let _ = a.on_data(Data::Sent(id.clone(), OutboxId([1; 16]), Ok(text(6, "me"))));
        assert!(a.kept_unread.is_none() && !a.threads[&id].marked_unread);
    }

    #[test]
    fn an_older_inbox_snapshot_keeps_a_pending_unread_and_reselect_reads() {
        let (mut a, id, other) = opened();
        let _ = a.update(Msg::MarkUnread(3));
        // A snapshot from before the unread landed shows it read.
        let _ = a.load_inbox();
        let req = a.inbox.in_flight.unwrap();
        let _ = a.on_data(Data::Inbox(req, Ok(vec![summary(&id), summary(&other)])));
        let c = a.conv(&id).unwrap();
        assert!(c.unread && c.unread_count == 3 && c.read_upto == 2);
        // Reselecting reads it again, after the unread.
        let _ = a.update(Msg::Select(other.clone()));
        let _ = a.update(Msg::Select(id.clone()));
        assert_eq!(a.read_ops[&id].next, Some(ReadMarker::Read(5)));
        assert!(!a.conv(&id).unwrap().unread);
        // A snapshot from before the read: still read.
        let _ = a.load_inbox();
        let req = a.inbox.in_flight.unwrap();
        let mut stale = summary(&id);
        (stale.unread, stale.unread_count) = (true, 3);
        let _ = a.on_data(Data::Inbox(req, Ok(vec![stale, summary(&other)])));
        assert!(!a.conv(&id).unwrap().unread);
    }

    #[test]
    fn a_done_read_keeps_newer_unread_messages_unread() {
        let (mut a, id, other) = opened();
        a.conv_mut(&id).unwrap().unread = true;
        let _ = a.update(Msg::WindowFocus(true));
        let _ = a.on_data(Data::ReadMarker(id.clone(), ReadMarker::Read(5), Ok(())));
        let _ = a.update(Msg::Select(other.clone()));
        // #6 arrived after the read: the server's update shows it unread.
        let mut s = summary(&id);
        (s.unread, s.unread_count, s.read_upto) = (true, 1, 5);
        let _ = a.on_event(Event::ConvUpdated(s.clone()));
        let c = a.conv(&id).unwrap();
        assert!(c.unread && c.unread_count == 1);
        assert!(!a.read_ops.contains_key(&id));
        // Also in a snapshot past the read marker while the read is still settling.
        a.read_ops.insert(id.clone(), ReadOps { settled: Some((ReadMarker::Read(5), u64::MAX)), ..Default::default() });
        let _ = a.load_inbox();
        let req = a.inbox.in_flight.unwrap();
        let _ = a.on_data(Data::Inbox(req, Ok(vec![s, summary(&other)])));
        assert!(a.conv(&id).unwrap().unread);
    }

    fn hit(u: &str) -> UserHit {
        UserHit { username: u.into(), full_name: None }
    }

    fn app() -> App {
        let (mut a, _) = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        a.new_chat = Some(NewChat::default());
        a
    }

    fn req(a: &App) -> u64 {
        a.new_chat.as_ref().unwrap().search_req
    }

    #[test]
    fn enter_never_picks_a_result_of_another_query() {
        let mut a = app();
        let _ = a.update(Msg::NewChatQuery("ali".into()));
        let _ = a.on_data(Data::Searched(req(&a), Ok(vec![hit("alice")])));
        // A replacement search fails: alice must not be picked by Enter.
        let _ = a.update(Msg::NewChatQuery("bo".into()));
        let _ = a.on_data(Data::Searched(req(&a), Err(BackendError("down".into()))));
        let _ = a.update(Msg::NewChatSubmit);
        let n = a.new_chat.as_ref().unwrap();
        assert!(n.picked.is_empty() && n.results.is_none());
        // While the replacement search is pending, neither.
        let _ = a.update(Msg::NewChatQuery("ca".into()));
        let _ = a.update(Msg::NewChatSubmit);
        assert!(a.new_chat.as_ref().unwrap().picked.is_empty());
        // Its own successful results: Enter picks the first.
        let _ = a.on_data(Data::Searched(req(&a), Ok(vec![hit("carol")])));
        let _ = a.update(Msg::NewChatSubmit);
        assert_eq!(a.new_chat.as_ref().unwrap().picked, vec!["carol".to_string()]);
    }

    #[test]
    fn picking_drops_pending_searches() {
        let mut a = app();
        let _ = a.update(Msg::NewChatQuery("da".into()));
        let pending = req(&a);
        let _ = a.update(Msg::Pick("dave".into()));
        let _ = a.on_data(Data::Searched(pending, Ok(vec![hit("dave")])));
        let _ = a.on_data(Data::SearchDue(pending));
        let n = a.new_chat.as_ref().unwrap();
        assert!(n.results.is_none() && !n.searching);
    }
}
