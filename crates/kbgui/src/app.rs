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
use crate::teams::{DialogContext, Info, PanelContext, TeamData, TeamDialog, TeamMsg};
use notify::Notifier;
pub(crate) use notify::desktop_allowed;

mod add_device;
mod cache;
mod attach;
mod avatars;
mod commands;
mod mentions;
pub use mentions::{mention_list_id, MentionToken};
mod device_login;
mod startup;
mod signup;
mod team_join;
mod links;
mod notify;
mod attention;
mod outbox;
mod recovery;
mod secret_clip;
mod people;
mod profile_follows;
pub use profile_follows::{FOLLOW_LIST_ID, FOLLOW_PAGE_SIZE, FollowData, FollowPanel, ProfileFollowMsg};
mod full_name;
mod following;
mod picker;
mod popup;
mod reacji;
mod undo;
pub(crate) use undo::EditorKey;
mod revoked;
mod read;
pub mod scheduled;
mod search;
mod inbox;
mod search_all;
mod window;
mod chat_keys;
pub use chat_keys::{ChatScrollMsg, ScrollKey};
mod escape;
mod formatting;
#[cfg(test)]
mod preference_tests;
pub use formatting::Format;
#[cfg(test)]
mod escape_tests;
#[cfg(test)]
mod escape_inline_tests;
pub use window::{Row, TAIL_ID};
pub use popup::{Popup, PopupMsg};
pub use outbox::{DeadlineQuery, Outgoing};
pub use attach::{AttachMsg, CAPTION_ID, Dialog, Download, FileContext, Files, Preview};
pub use picker::{FILENAME_ID, FilePicker, Kind, LOCATION_ID, PickMode, PickerMsg};
pub use commands::{SuggestMsg, Suggestion};
pub use add_device::{ADD_PASSWORD_ID, ADD_PHRASE_ID, AddFlow, AddMsg, AddStage, kind as add_kind};
pub use device_login::{LinkMsg, LinkPage, PHRASE_ID};
pub use signup::{NameCheck, SIGNUP_DEVICE_ID, SIGNUP_USERNAME_ID, SignupMsg, SignupPage, SignupStep};
pub use search::{RESULTS_ID, SEARCH_ID, Search, SearchMsg, SearchStatus};
pub use search_all::{AllHit, AllMsg, AllSearch, AllStatus};
pub use read::ReadMarker;
pub use scheduled::{Schedules, ScheduledMsg, ScheduledData};
pub use team_join::{JOIN_INPUT_ID, JoinData, JoinDialog, JoinMsg};
pub use revoked::{RevokedMsg, RevokedPage};
pub use reacji::{COLS as REACJI_COLS, GridRow, REACJI_GRID_ID, ROW_H as REACJI_ROW_H, Reacji, ReacjiContext, ReacjiMsg};
pub use secret_clip::{ClipState, Fingerprint, SecretClipMsg, SecretClips, note_clipboard_write, clipboard_generation};
pub use cache::{CAP_PRESETS, CacheMsg, SETTINGS_ID};
pub use people::{People, PeopleData, PeopleMsg, ProfilePanel, Section, Tab};
pub use full_name::{FULL_NAME_INPUT, FullName, FullNameData, FullNameMsg};

pub const MIN_PASSWORD: usize = 8;
pub const COMPOSER_ID: &str = "composer";
/// Different conversations must not share queued keyboard/layout scroll effects.
pub(crate) fn thread_id(conv: &ConvId) -> iced::widget::Id {
    format!("thread:{}", conv.0).into()
}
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
    /// Login screen only: the name of the device to provision (c).
    pub c: String,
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
    /// Terminal until this exact revoked local vault is explicitly removed.
    Revoked(RevokedPage),
    /// First run: choose a password (a) and confirm it (b).
    Setup(Form),
    Unlock(Form),
    /// Username (a), paper key (b) and the new device's name (c).
    Login(Form),
    /// Logging in with another device: the secret phrase page.
    DeviceLink(LinkPage),
    /// Creating an account (and its paper key).
    Signup(Box<SignupPage>),
    /// After unlocking: finishing an interrupted login (busy), or why it is not finished yet.
    Finishing { busy: bool, error: Option<String> },
    Main,
}

/// What the composer is doing besides writing a new message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compose {
    Edit(MsgId),
    Reply(MsgId),
}

/// The session and conversation that produced a rendered chat action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationContext {
    generation: u64,
    conv: ConvId,
}

impl ConversationContext {
    pub(crate) fn wrap(&self, msg: Msg) -> Msg {
        Msg::InConversation(self.clone(), Box::new(msg))
    }
}

/// The exact editor intent that produced a queued key or text action.
#[derive(Debug, Clone)]
pub struct ComposerContext {
    conversation: ConversationContext,
    version: u64,
    compose: Option<Compose>,
}

impl ComposerContext {
    pub(crate) fn wrap(&self, message: Msg) -> Msg {
        Msg::InComposer(self.clone(), Box::new(message))
    }
}

/// One particular deletion confirmation, never reused by a replacement dialog.
#[derive(Debug)]
pub struct DeleteConfirm {
    pub request: u64,
    origin: ConversationContext,
    pub target: MsgId,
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
    /// Bumped on every change of `data` (for what is derived from it).
    pub version: u64,
    /// Error of the last fetch (data, if any, is from an earlier fetch).
    pub error: Option<String>,
    in_flight: Option<u64>,
    pending: Vec<T>,
}

impl<T> Default for Loadable<T> {
    fn default() -> Self {
        Self { data: None, version: 0, error: None, in_flight: None, pending: Vec::new() }
    }
}

impl<T: Merge + Clone> Loadable<T> {
    fn start(&mut self, req: u64) {
        self.in_flight = Some(req);
        self.pending.clear();
    }

    /// Drop the items matching `gone` (also from the pushes kept for the fetch in flight).
    pub(crate) fn remove(&mut self, gone: impl Fn(&T) -> bool) {
        self.version += 1;
        self.pending.retain(|x| !gone(x));
        if let Some(d) = &mut self.data {
            d.retain(|x| !gone(x));
        }
    }

    pub(crate) fn push(&mut self, item: T) {
        self.version += 1;
        if self.in_flight.is_some() {
            T::merge(&mut self.pending, item.clone());
        }
        if let Some(d) = &mut self.data {
            T::merge(d, item);
        }
    }

    /// Keep `item` only for the fetch in flight (not in the data shown now).
    pub(crate) fn push_pending(&mut self, item: T) {
        if self.in_flight.is_some() {
            T::merge(&mut self.pending, item);
        }
    }

    /// `data` was changed in place.
    pub(crate) fn touch(&mut self) {
        self.version += 1;
    }

    /// Show `v` for request `req` while it is still in flight, if nothing is shown (the pushes
    /// kept for it stay kept); false otherwise.
    fn preview(&mut self, req: u64, mut v: Vec<T>, include: impl Fn(&T) -> bool) -> bool {
        if self.in_flight != Some(req) || self.data.is_some() {
            return false;
        }
        for p in self.pending.iter().filter(|item| include(item)) {
            T::merge(&mut v, p.clone());
        }
        self.version += 1;
        self.data = Some(v);
        true
    }

    /// Whether `req` is the request in flight.
    fn is_current(&self, req: u64) -> bool {
        self.in_flight == Some(req)
    }

    /// Accept the result of request `req`; false if it is stale.
    fn finish(&mut self, req: u64, r: Res<Vec<T>>) -> bool {
        if self.in_flight != Some(req) {
            return false;
        }
        self.version += 1;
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

/// Keep known deletions for the session, even after a thread is evicted.
/// A history cutoff is exclusive and independent for each conversation.
#[derive(Default)]
pub(crate) struct Deletions {
    ids: std::collections::HashSet<(ConvId, MsgId)>,
    before: HashMap<ConvId, MsgId>,
}

impl Deletions {
    fn by_history(&self, conv: &ConvId, id: MsgId) -> bool {
        self.before.get(conv).is_some_and(|upto| id < *upto)
    }

    fn contains(&self, key: &(ConvId, MsgId)) -> bool {
        self.by_history(&key.0, key.1) || self.ids.contains(key)
    }

    fn insert(&mut self, key: (ConvId, MsgId)) {
        if !self.by_history(&key.0, key.1) { self.ids.insert(key); }
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool { self.ids.is_empty() && self.before.is_empty() }
}

#[derive(Debug, Default)]
pub struct Thread {
    pub msgs: Loadable<ChatMessage>,
    /// Messages after this id get the orange "new" line.
    pub new_after: Option<MsgId>,
    pub scheduled_after: Option<MsgId>,
    /// `new_after` is from "Mark as unread": the line goes above the next message even if it
    /// is ours.
    pub marked_unread: bool,
    /// Scroll position from the last viewport notification (or the one asked for since):
    /// distance from the bottom (the scrollable is bottom-anchored); the viewport's size and
    /// the content's height.
    pub from_bottom: f32,
    pub view_h: f32,
    pub view_w: f32,
    content_h: f32,
    /// The list's rows (see [`window`]), derived from `msgs`, `new_after` and the width.
    pub rows: Vec<Row>,
    rows_key: Option<(u64, Option<MsgId>, bool, u32)>,
    /// Measured row heights, and the height of what is below the rows (unsent messages,
    /// uploads).
    pub heights: window::Heights,
    pub tail_h: f32,
    /// A message being scrolled to (re-aimed as the rows around it are measured).
    jump: Option<window::Jump>,
    /// Newer history exists past the loaded window (dropped while reading far back, or not
    /// loaded after a jump): it pages in when scrolled down.
    pub newer: bool,
    pub newer_loading: bool,
    pub newer_error: Option<String>,
    /// Where the next newer page starts (after this id).
    newer_cursor: Option<MsgId>,
    newer_req: u64,
    /// A jump to this message waits for the page around it.
    around: Option<(u64, MsgId)>,
    /// Older history may exist on the server.
    pub more: bool,
    pub older_loading: bool,
    pub older_error: Option<String>,
    /// Where the next older page starts (the backend's cursor; `None`: before the oldest
    /// loaded message).
    cursor: Option<MsgId>,
    /// Older-page request id: a page for an earlier request (before a reload) is dropped.
    older_req: u64,
    /// Displayed rows may be stale until a successful fetch replaces the live end.
    previewed: bool,
    /// Pushed changes of messages older than the loaded window: they win over the page that
    /// later brings those messages (which may have been fetched before the change).
    below: HashMap<MsgId, ChatMessage>,
    /// Pushes (changes and new messages) that arrived while a page around a message or a newer
    /// page was being fetched: that page may predate them, so they win when it is installed.
    during: HashMap<MsgId, ChatMessage>,
}

impl Drop for Thread {
    /// A thread that goes (resync, background, window replaced) leaves no plaintext behind.
    fn drop(&mut self) {
        for m in self.msgs.data.iter_mut().flatten() {
            window::wipe(m);
        }
        for m in self.other_copies() {
            window::wipe(m);
        }
    }
}

impl Thread {
    /// Only a synchronized live end may accept pushes as contiguous history.
    pub(crate) fn has_live_tail(&self) -> bool {
        !self.newer && !self.previewed
    }

    /// The newest messages may not be shown, and nothing already fetching them will show
    /// them: "Jump to recent messages" is offered. A cached preview whose fresh page is on
    /// its way is not offered it (that page replaces it), unless that load fails.
    pub(crate) fn offers_recent(&self) -> bool {
        self.newer || (self.previewed && !self.msgs.loading())
    }

    /// A window request (around a message, or a newer page) is in flight.
    fn fetching_window(&self) -> bool {
        self.around.is_some() || self.newer_loading
    }

    /// Forget the pushes kept for a window request, wiping them.
    pub(crate) fn clear_during(&mut self) {
        for (_, mut m) in self.during.drain() {
            window::wipe(&mut m);
        }
    }

    /// Every copy of a message this thread holds besides `msgs.data`.
    fn other_copies(&mut self) -> impl Iterator<Item = &mut ChatMessage> {
        self.msgs.pending.iter_mut().chain(self.below.values_mut()).chain(self.during.values_mut())
    }

    /// Keep push `m` for the window request in flight, if any.
    fn note_during(&mut self, m: &ChatMessage) {
        if self.fetching_window() {
            self.during.insert(m.id, m.clone());
        }
    }

    /// A pushed change of a message: applied, or kept for when its page is loaded (a newer
    /// page brings its current state anyway).
    fn change(&mut self, m: ChatMessage) {
        self.note_during(&m);
        let first = self.cursor.or_else(|| self.msgs.data.as_ref()?.first().map(|m| m.id));
        let last = self.msgs.data.as_ref().and_then(|d| d.last()).map(|f| f.id);
        match (first, last) {
            (Some(f), _) if m.id < f => {
                if self.msgs.loading() { self.msgs.push_pending(m); }
                else { self.below.insert(m.id, m); }
            }
            (_, end) if !self.has_live_tail() && end.is_none_or(|l| m.id > l) => self.msgs.push_pending(m),
            _ => self.msgs.push(m),
        }
    }

    /// Old edit and reaction targets can arrive while a newest-page fetch is in flight.
    /// Keep them for older pages without extending the displayed window across a gap.
    fn defer_older_changes(&mut self, cursor: Option<MsgId>) {
        let Some(first) = cursor else { return };
        let split = self.msgs.pending.partition_point(|m| m.id < first);
        self.below.extend(self.msgs.pending.drain(..split).map(|m| (m.id, m)));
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

/// Admit the backend future only while its originating session is still live.
/// Cancellation must win before the backend is first polled: it may share an
/// account client that has already been unlocked into a replacement session.
async fn session_call<T>(
    generation: u64,
    cancelled: Shared<oneshot::Receiver<()>>,
    fut: impl Future<Output = T> + Send + 'static,
    wrap: impl FnOnce(T) -> Data + Send + 'static,
) -> Msg {
    match future::select(cancelled, Box::pin(fut)).await {
        Either::Left(_) => Msg::Ignore,
        Either::Right((value, _)) => Msg::Data(generation, Box::new(wrap(value))),
    }
}

pub struct App {
    /// Account-local UI state hosted in the shared application window.
    pub embedded: bool,
    pub foreground: bool,
    /// A duplicate account is restricted to safe credential cleanup.
    pub suspended: bool,
    pub close_ready: bool,
    pub other_activity: bool,
    pub account_label: Option<String>,
    ui_dir: Option<std::path::PathBuf>,
    managed_vault_request: Option<u64>,
    pub schedules: Schedules,
    attention: attention::State,
    pub backend: Handle,
    pub dark: bool,
    /// The UI preferences kept outside the vault (`settings.toml`).
    pub ui: crate::settings::UiSettings,
    pub screen: Screen,
    pub me: String,
    pub inbox: Loadable<ConvSummary>,
    inbox_removals: inbox::Removals,
    inbox_badges: inbox::Badges,
    stale_inbox: inbox::Stale,
    startup_retry: startup::StartupRetry,
    pub filter: String,
    pub selected: Option<ConvId>,
    pub threads: HashMap<ConvId, Thread>,
    /// Unacknowledged sends, independent of thread reloads.
    pub outboxes: HashMap<ConvId, Vec<Outgoing>>,
    unsent: recovery::State,
    outbox_state: outbox::OutboxState,
    pub drafts: HashMap<ConvId, text_editor::Content>,
    /// Undo history of each draft (memory only).
    undo: HashMap<ConvId, undo::History>,
    composer_versions: HashMap<ConvId, u64>,
    pub connection: Connection,
    /// Whether this session has been connected before (reconnects resync).
    was_connected: bool,
    pub banner: Option<String>,
    pub about: bool,
    pub team_join: Option<JoinDialog>,
    /// Tabs, profiles, devices and settings.
    pub people: People,
    /// The device we act as (loaded with the session).
    pub device: Option<DeviceInfo>,
    pub confirm_logout: bool,
    /// Settings → Sign out: whether logging out leaves a way back (checked when asked).
    pub logout_check: Option<Res<LogoutSafety>>,
    /// The check request in flight (older answers are dropped).
    pub logout_req: u64,
    /// "I have this paper key written down" (when the vault holds the only way back).
    pub logout_recovery: Option<String>,
    /// Signing out (the checked logout is running), and why it was refused.
    pub logout_busy: bool,
    pub logout_error: Option<String>,
    /// The notification setting; `None` (nothing is notified) until loaded from the vault.
    pub notify: Option<NotifyLevel>,
    deferred_notifications: notify::Deferred,
    /// After an outage, the chats whose notification policy is known to be current: a
    /// policy changed elsewhere while offline must not decide an alert. `None`: all are.
    /// A chat becomes current by a policy pushed after the reconnect, all of them by an
    /// inbox fetched after it (summaries may have been fetched before it).
    pub(crate) policies_stale: Option<std::collections::HashSet<ConvId>>,
    notified_messages: notify::Delivered,
    /// A privacy change is being saved (including its reload after a failure).
    pub notify_busy: bool,
    /// The app's window (the others are notification popups).
    pub main_window: iced::window::Id,
    /// Notification popups on screen, oldest first.
    popups: Vec<Popup>,
    /// Popups to close at the end of this update (the session ended).
    popups_closing: Vec<iced::window::Id>,
    /// The message cache's state (Settings), and a change or clear in progress.
    pub cache: Option<CacheStatus>,
    pub cache_busy: bool,
    pub cache_error: Option<String>,
    /// Bumped by every cache status load or change (and at session end): only the answer to
    /// the latest one is shown.
    cache_gen: u64,
    /// The latest status load is a background refresh: a failure is not shown.
    cache_quiet: bool,
    /// A lower size waiting for the user's confirmation (it evicts history).
    pub cache_cap_confirm: Option<u64>,
    /// The full bar was hidden while full since this time: it stays hidden until then changes
    /// (or the cache is seen not full). Per session.
    cache_notice_hidden: Option<Option<i64>>,
    /// Bumped on every setting change: a load or failed save of an older generation is stale.
    notify_gen: u64,
    /// Bumped whenever the policy changes or the session ends: a queued notification job only
    /// delivers if it is unchanged.
    notifier: Notifier,
    /// The message under the mouse (shows its actions).
    pub hovered: Option<MsgId>,
    /// A brief notice at the bottom of the window ("Copied"), and its number: only the latest
    /// one's timer clears it.
    pub toast: Option<(&'static str, u64)>,
    /// A secret phrase copied from the page showing it, to be cleared from the clipboard.
    pub secret_clip: SecretClips,
    /// The one active text selection (see `selectable`): only that widget keeps and copies its
    /// selection.
    pub text_selection: Option<crate::selectable::SelKey>,
    /// The inbox list's scroll offset and height (for the pictures in view).
    pub inbox_view: (f32, f32),
    /// The latest explicit destination to show once the thread has synced.
    pending_jump: Option<(ConvId, links::Landing)>,
    link_request: Option<links::Request>,
    /// One fully blocked PageUp, belonging to this in-flight older-page request.
    pending_page_up: Option<u64>,
    /// Profile pictures (in memory only) and whether they are shown.
    pub avatars: avatars::Avatars,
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
    /// Messages seen deleted, likewise kept apart from threads: a page fetched before the
    /// delete does not bring them back.
    deleted: Deletions,
    /// Emoji picker for a message, and its search text.
    pub picker: Option<ReacjiContext>,
    pub picker_query: String,
    /// The emoji picker's grid, skin tone and recently used emoji.
    pub reacji: Reacji,
    pub confirm_delete: Option<DeleteConfirm>,
    /// Marked unread while open, with the newest message then loaded: not marked read again
    /// until the user selects it anew or a newer message arrives in it (the official client
    /// marks read on navigation and new messages, not while it just stays open).
    kept_unread: Option<(ConvId, MsgId)>,
    /// Read-marker updates under way or not yet shown by the server, per conversation
    /// (see `read`).
    reads: HashMap<ConvId, read::ReadState>,
    /// Failed automatic reads wait before retrying; kept apart from optimistic markers.
    read_retries: HashMap<ConvId, u64>,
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
    /// The search across all conversations (the inbox search box's "Messages").
    pub all: Option<AllSearch>,
    /// Unsubmitted global sender filter; never saved outside this account session.
    pub all_from: String,
    pub all_from_open: bool,
    pub all_from_scroll: f32,
    pub all_error: Option<String>,
    pub all_options_open: bool,
    /// The inbox search box was used last (Esc clears it).
    filter_active: bool,
    /// Bot commands per conversation (for `!` suggestions and bot aliases).
    pub bot_cmds: HashMap<ConvId, BotCommands>,
    /// Conversations whose bot commands were requested this session.
    bot_cmds_req: std::collections::HashSet<ConvId>,
    /// The highlighted composer suggestion.
    pub suggest_sel: usize,
    /// Lazy channel-member lists for @ completion, cleared with the account session.
    mention_members: HashMap<ConvId, mentions::Members>,
    mention_names: mentions::NameState,
    /// Suggestions dismissed (Esc) until this conversation's text or mention token changes.
    suggest_closed: Option<ConvId>,
    pub(crate) session: Option<Session>,
    generation: u64,
    /// Never reset: credential completions from a retired local account are discarded.
    auth_epoch: u64,
    /// Retiring an epoch cancels credential requests too, even before their first poll.
    auth_changed: tokio::sync::watch::Sender<u64>,
    next_req: u64,
}

/// Results of session-scoped backend calls.
#[derive(Debug, Clone)]
pub enum Data {
    FullName(FullNameData),
    LinkResolved(u64, Res<Option<ConvSummary>>),
    Inbox(u64, Res<Vec<ConvSummary>>),
    InboxStopped(u64, BackendError),
    StartupRetry(u64),
    StaleInboxRetry(u64),
    Attention(u64, Res<Vec<kbcore::client::UnreadBadge>>),
    AttentionRetry(u64),
    NativeFallback(notify::NotificationOrigin, Option<notify::NativeFallback>),
    Thread(ConvId, u64, Res<(Vec<ChatMessage>, Option<MsgId>)>),
    /// The newest cached messages for thread request `req`, shown until it finishes.
    ThreadCached(ConvId, u64, Res<Option<(Vec<ChatMessage>, Option<MsgId>)>>),
    /// The message cache's state (after a load or a change).
    Cache(u64, Res<CacheStatus>),
    /// A change of the cache (on/off, size, clear) and the status loaded after it, whether
    /// or not it succeeded (a failed change may have saved part of it).
    CacheChanged(u64, Res<()>, Res<CacheStatus>),
    Sent(ConvId, OutboxId, Res<ChatMessage>),
    SendTooLong(ConvId, OutboxId),
    SendReplyUnavailable(ConvId, OutboxId),
    SendExplodingBotUnsupported(ConvId, OutboxId),
    OutgoingDeadlines(DeadlineQuery, Res<Vec<OutgoingDeadline>>),
    RecoverySaved(Res<()>),
    Older(ConvId, u64, Res<(Vec<ChatMessage>, Option<MsgId>)>),
    Newer(ConvId, u64, Res<(Vec<ChatMessage>, Option<MsgId>)>),
    /// The page around a message jumped to, with the older and newer cursors.
    Around(ConvId, u64, Res<(Vec<ChatMessage>, Option<MsgId>, Option<MsgId>)>),
    /// Result of an edit, delete or reaction.
    Changed(ConvId, Res<Vec<ChatMessage>>),
    /// An edit's result: on failure its text goes back into the composer.
    /// An edit's result, with the target's explosion time if it is exploding.
    Edited(ConvId, MsgId, String, Option<i64>, Res<Vec<ChatMessage>>),
    /// The setting loaded, or (`true`) a save result, for the setting generation it was
    /// started at.
    Notify(u64, Res<NotifyLevel>, bool),
    Device(Res<DeviceInfo>),
    LogoutCheck(u64, Res<LogoutSafety>),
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
    MentionMembers(ConvId, u64, Res<Vec<TeamMember>>),
    MentionNames(u64, Res<Vec<UserHit>>),
    /// A built-in `/command` finished.
    Command(Res<ConvSummary>),
    Join(JoinData),
    Scheduled(ScheduledData),
    People(PeopleData),
    /// "Add a device" results.
    Add(AddMsg),
    Done,
    ReadMarker(ConvId, ReadMarker, Res<()>),
    ReadRetry(ConvId, u64),
    /// Profile pictures of users (or teams) asked for at avatar generation `g`.
    Avatars(u64, bool, Vec<String>, Res<Vec<(String, Option<Image>)>>),
    /// The "Show profile pictures" setting, loaded.
    AvatarsShown(Res<bool>),
    /// The account's recently picked reaction emoji, loaded.
    RecentEmoji(Res<Vec<String>>),
    /// The setting change numbered so, to this value, was saved (or not).
    AvatarsSaved(u64, bool, Res<()>),
    /// A page of the running thread search (of scan generation `scan`), or its end.
    Search(ConvId, u64, Option<Res<SearchPage>>),
    /// An event of the search across all conversations `id`, or its end.
    All(u64, Option<AllEvent>),
}

/// A managed open can discover that a previously confirmed removal finished while its
/// GUI completion was interrupted. Only the accepted auth callback may retire that slot.
#[derive(Debug, Clone)]
pub enum ManagedVaultResult {
    Ready(Option<Account>),
    MissingRetiring,
}

#[derive(Debug, Clone)]
pub enum Msg {
    FullName(u64, FullNameMsg),
    Vault(Res<VaultState>),
    ManagedVault(u64, Res<ManagedVaultResult>),
    /// Authentication/lifecycle completions, retained even after a terminal page is forgotten.
    Auth(u64, Box<Msg>),
    RetryVault,
    FieldA(String),
    FieldB(String),
    /// Login: the new device's name.
    FieldC(String),
    /// Login with another device (kex2).
    Link(LinkMsg),
    /// Creating an account.
    Signup(SignupMsg),
    ToggleReveal,
    Submit,
    SetupDone(Res<()>),
    Unlocked(Res<Option<Account>>),
    LoggedIn(Res<Account>),
    LoginFailed(BackendError, Res<Option<Account>>),
    LockDone(Res<()>),
    Revoked(RevokedMsg),
    /// A session-scoped result, tagged with its session generation.
    Data(u64, Box<Data>),
    Resync,
    Filter(String),
    Select(ConvId),
    /// Conversation navigation that will open its search instead of the composer.
    SelectForSearch(ConvId),
    RetryThread(ConvId),
    /// The thread scrollable moved or its content changed size.
    Scrolled(ConvId, scrollable::Viewport),
    /// A row of the thread was laid out this tall (`TAIL_ID`: what is below the rows), for the
    /// row look `key`.
    Measured(ConvId, MsgId, u8, f32),
    LoadOlder(ConvId),
    LoadNewer(ConvId),
    /// Scroll the open thread to a message (loading the history around it if needed).
    JumpTo(MsgId),
    /// Back to the newest messages.
    JumpRecent(ConvId),
    ChatScroll(ChatScrollMsg),
    Edit(text_editor::Action),
    /// Undo, redo or a word deletion in the composer.
    EditorKey(EditorKey),
    Format(Format),
    Send,
    Hover(MsgId),
    Unhover(MsgId),
    StartEdit(MsgId),
    /// Up arrow in the empty composer.
    EditLast,
    StartReply(MsgId),
    /// "Mark as unread" from this message of the open conversation.
    MarkUnread(MsgId),
    /// Escape closes transient controls and leaves unsaved edits intact.
    CancelCompose,
    /// The composer's explicit close button, scoped to its rendered intent.
    DiscardCompose,
    AskDelete(MsgId),
    ConfirmDelete(u64),
    CancelDelete(u64),
    OpenPicker(ConvId, MsgId),
    /// The emoji picker's grid, tabs and skin tone.
    Reacji(ReacjiContext, ReacjiMsg),
    React(ConvId, MsgId, String),
    OpenUrl(String),
    /// Something was copied to the clipboard: say so briefly.
    Copied,
    /// A text selection was started here: it is the active one.
    SelectText(crate::selectable::SelKey),
    /// The inbox list scrolled: its offset and height.
    InboxScrolled(f32, f32),
    /// Copy a message's text (as sent) or a link to it.
    CopyText(MsgId),
    CopyLink(MsgId),
    /// Copy this text as it is (a path shown in Settings).
    CopyValue(String),
    /// Copying a secret phrase shown (cleared from the clipboard later).
    SecretClip(SecretClipMsg),
    /// The window's close button: clear a copied secret phrase, then quit.
    CloseRequested,
    /// The toast numbered so has been shown long enough.
    ToastDone(u64),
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
    /// Settings: ask to log out (true) or cancel (false).
    AskLogout(bool),
    /// "I have this paper key written down".
    LogoutRecovery(String),
    Logout,
    LoggedOut(u64, u64, Res<()>),
    SetNotify(NotifyLevel),
    /// Settings: show profile pictures (or not: none are requested).
    SetAvatars(bool),
    /// Settings: turn the message cache on or off, or clear it.
    SetCache(bool),
    ClearCache,
    /// The cache's size, and the full bar.
    Cache(CacheMsg),
    Resend(ConvId, OutboxId),
    RestoreOutgoing(ConvId, OutboxId),
    CopyOutgoing(ConvId, OutboxId),
    DismissClearedWork(ConvId),
    RecoveryDialog(bool),
    CopyUnavailable(ConvId),
    DiscardUnavailable(ConvId),
    DiscardOutgoing(ConvId, OutboxId),
    ToggleTheme,
    ToggleAbout,
    /// Handled by the multi-account host.
    AccountMenu,
    /// Open the shared app-password dialog, handled by the multi-account host.
    GlobalPassword,
    Join(JoinMsg),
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
    Scheduled(u64, ScheduledMsg),
    Search(SearchMsg),
    /// Message-search controls retain the account session that rendered them.
    SearchOptions(u64, Box<Msg>),
    SearchRegex(bool),
    AllRegex(bool),
    /// The particular local-search panel that rendered a callback.
    InSearch(u64, Box<Msg>),
    /// Search across all conversations.
    All(AllMsg),
    /// The composer's command and @mention suggestions.
    Suggest(SuggestMsg),
    People(PeopleMsg),
    /// Devices → "Add a device".
    Add(AddMsg),
    /// Notification popups.
    Popup(PopupMsg),
    /// An event of one of the app's windows (only the main window's count).
    OnWindow(iced::window::Id, Box<Msg>),
    /// Rendered chat and panel callbacks retain their origin until handled.
    InConversation(ConversationContext, Box<Msg>),
    InComposer(ComposerContext, Box<Msg>),
    InTeamPanel(PanelContext, Box<Msg>),
    InTeamDialog(DialogContext, Box<Msg>),
    /// The window manager asks to close a window: the main one quits through
    /// [`Msg::CloseRequested`], a popup just goes.
    CloseRequestedOf(iced::window::Id),
    WindowClosed(iced::window::Id),
    Ignore,
}

impl Msg {
    /// Scope every asynchronous credential-flow callback, including nested signup/link steps.
    fn auth_scoped(self, epoch: u64) -> Self {
        if matches!(&self, Msg::ManagedVault(..) | Msg::Vault(_) | Msg::SetupDone(_) | Msg::Unlocked(_) | Msg::LoggedIn(_) | Msg::LoginFailed(..)
            | Msg::LockDone(_) | Msg::Link(_) | Msg::Signup(_)) {
            Msg::Auth(epoch, Box::new(self))
        } else { self }
    }

    /// What kind of message this is (for timing logs; no content).
    pub fn kind(&self) -> &'static str {
        match self {
            Msg::Scrolled(..) | Msg::InboxScrolled(..) | Msg::Reacji(_, ReacjiMsg::Scrolled(_)) => "scrolled",
            Msg::Measured(..) => "measured",
            Msg::Select(_) => "select",
            Msg::Tick => "tick",
            Msg::Hover(_) | Msg::Unhover(_) => "hover",
            Msg::Search(_) | Msg::All(_) => "search",
            Msg::Data(_, d) => match **d {
                Data::Thread(..) => "data thread",
                Data::Older(..) => "data older",
                Data::Newer(..) => "data newer",
                Data::Around(..) => "data around",
                Data::Search(..) | Data::All(..) => "data search",
                Data::Event(_) => "data event",
                Data::Attach(_) => "data attach",
                _ => "data",
            },
            Msg::OnWindow(_, m) | Msg::Auth(_, m) | Msg::InConversation(_, m) | Msg::InComposer(_, m) | Msg::InTeamPanel(_, m) | Msg::InTeamDialog(_, m) | Msg::SearchOptions(_, m) | Msg::InSearch(_, m) => m.kind(),
            _ => "other",
        }
    }
}

impl App {
    pub(crate) fn conversation_context(&self, conv: &ConvId) -> ConversationContext {
        ConversationContext { generation: self.generation, conv: conv.clone() }
    }

    fn conversation_current(&self, origin: &ConversationContext) -> bool {
        !self.secret_clip.closing && matches!(self.screen, Screen::Main)
            && self.people.tab == Tab::Chat
            && self.session.as_ref().is_some_and(|s| s.generation == origin.generation)
            && self.selected.as_ref() == Some(&origin.conv)
    }

    pub(crate) fn composer_context(&self, conv: &ConvId) -> ComposerContext {
        ComposerContext { conversation: self.conversation_context(conv),
            version: self.composer_versions.get(conv).copied().unwrap_or_default(),
            compose: self.compose.get(conv).copied() }
    }

    pub(crate) fn composer_scope(&self, conv: &ConvId) -> iced::widget::Id {
        format!("composer:{}:{}:{}", self.generation, conv.0,
            self.composer_versions.get(conv).copied().unwrap_or_default()).into()
    }

    fn composer_current(&self, origin: &ComposerContext) -> bool {
        self.conversation_current(&origin.conversation)
            && self.composer_versions.get(&origin.conversation.conv).copied().unwrap_or_default() == origin.version
            && self.compose.get(&origin.conversation.conv).copied() == origin.compose
    }

    fn replace_composer_intent(&mut self, conv: &ConvId) {
        let version = self.req();
        self.composer_versions.insert(conv.clone(), version);
    }

    pub(crate) fn panel_context(&self, info: &Info) -> PanelContext {
        PanelContext::new(self.generation, info)
    }

    pub(crate) fn team_dialog_context(&self, dialog: &TeamDialog) -> DialogContext {
        DialogContext::new(self.generation, dialog)
    }

    fn panel_current(&self, origin: &PanelContext) -> bool {
        !self.secret_clip.closing && matches!(self.screen, Screen::Main)
            && self.people.tab == Tab::Chat
            && self.session.as_ref().is_some_and(|s| origin.in_session(s.generation))
            && self.info.as_ref().is_some_and(|info| origin.matches(info))
    }

    /// Save the UI preferences (in the background).
    pub fn save_ui(&self) {
        if self.embedded {
            if let Some(dir) = &self.ui_dir {
                crate::settings::save_in(self.ui, dir.clone());
            }
        } else {
            crate::settings::save(self.ui);
        }
    }

    #[cfg(test)]
    pub fn new(backend: Handle) -> (Self, Task<Msg>) {
        let (main_window, open) = iced::window::open(iced::window::Settings {
            size: iced::Size::new(1100.0, 720.0),
            // Closing goes through the app: a copied secret phrase is cleared from the
            // clipboard first.
            exit_on_close_request: false,
            platform_specific: iced::window::settings::PlatformSpecific {
                application_id: "rustkeybase".into(),
                ..Default::default()
            },
            ..Default::default()
        });
        let (app, task) = Self::new_for_window(backend, main_window, None, false);
        (app, Task::batch([open.discard(), task]))
    }

    pub fn new_embedded(backend: Handle, main_window: iced::window::Id, ui_dir: Option<std::path::PathBuf>) -> (Self, Task<Msg>) {
        Self::new_for_window(backend, main_window, ui_dir, true)
    }

    fn new_for_window(backend: Handle, main_window: iced::window::Id, ui_dir: Option<std::path::PathBuf>, embedded: bool) -> (Self, Task<Msg>) {
        let ui = match &ui_dir {
            Some(dir) => crate::settings::UiSettings::load_from(dir),
            None if embedded => crate::settings::UiSettings::default(),
            None => crate::settings::load(),
        };
        let dark = ui.dark_for(std::env::var("RUSTKEYBASE_THEME").ok().as_deref());
        let app = Self {
            embedded,
            foreground: true,
            suspended: false,
            close_ready: false,
            other_activity: false,
            account_label: None,
            ui_dir,
            managed_vault_request: None,
            schedules: Schedules::default(),
            attention: attention::State::default(),
            backend,
            dark,
            ui,
            screen: Screen::Loading,
            me: String::new(),
            inbox: Loadable::default(),
            inbox_removals: Default::default(),
            inbox_badges: Default::default(),
            stale_inbox: Default::default(),
            startup_retry: Default::default(),
            filter: String::new(),
            selected: None,
            threads: HashMap::new(),
            outboxes: HashMap::new(),
            unsent: Default::default(),
            outbox_state: outbox::OutboxState::default(),
            drafts: HashMap::new(),
            undo: HashMap::new(),
            composer_versions: HashMap::new(),
            connection: Connection::Connecting,
            was_connected: false,
            banner: None,
            about: false,
            team_join: None,
            people: People::default(),
            device: None,
            confirm_logout: false,
            logout_check: None,
            logout_req: 0,
            logout_recovery: None,
            logout_busy: false,
            logout_error: None,
            notify: None,
            deferred_notifications: Default::default(),
            policies_stale: None,
            notified_messages: Default::default(),
            notify_busy: false,
            main_window,
            popups: Vec::new(),
            popups_closing: Vec::new(),
            cache: None,
            cache_busy: false,
            cache_error: None,
            cache_gen: 0,
            cache_quiet: false,
            cache_cap_confirm: None,
            cache_notice_hidden: None,
            notify_gen: 0,
            notifier: Notifier::new(),
            hovered: None,
            toast: None,
            secret_clip: SecretClips::default(),
            text_selection: None,
            inbox_view: (0.0, 0.0),
            pending_jump: None,
            link_request: None,
            pending_page_up: None,
            avatars: Default::default(),
            compose: HashMap::new(),
            stash: HashMap::new(),
            failed_edit: HashMap::new(),
            edit_deadlines: HashMap::new(),
            exploded: std::collections::HashSet::new(),
            deleted: Deletions::default(),
            picker: None,
            picker_query: String::new(),
            reacji: Reacji::default(),
            confirm_delete: None,
            kept_unread: None,
            reads: HashMap::new(),
            read_retries: HashMap::new(),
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
            all: None,
            all_from: String::new(),
            all_from_open: false,
            all_from_scroll: 0.0,
            all_error: None,
            all_options_open: false,
            filter_active: false,
            bot_cmds: HashMap::new(),
            bot_cmds_req: Default::default(),
            suggest_sel: 0,
            mention_members: HashMap::new(),
            mention_names: Default::default(),
            suggest_closed: None,
            session: None,
            generation: 0,
            auth_epoch: 0,
            auth_changed: tokio::sync::watch::channel(0).0,
            next_req: 0,
        };
        let task = app.credential(app.backend.vault_state(), Msg::Vault);
        (app, task)
    }

    pub fn subscription_for(&self, active: bool) -> Subscription<Msg> {
        let mut subs = vec![
            // Active while unlocking/finishing too: the account session may never open.
            Subscription::run_with(self.backend.clone(), |b: &Handle| {
                b.revocations().map(|token| Msg::Revoked(RevokedMsg::Detected(token)))
            }),
        ];
        if active { subs.push(self.ui_subscription()); }
        if !self.embedded {
            subs.push(iced::window::close_requests().map(Msg::CloseRequestedOf));
            subs.push(iced::window::close_events().map(Msg::WindowClosed));
        }
        if let Some(s) = &self.session && !self.suspended {
            subs.push(Subscription::run_with((self.backend.clone(), s.generation), |(b, g): &(Handle, u64)| {
                let g = *g;
                b.events().map(move |e| Msg::Data(g, Box::new(Data::Event(e))))
            }));
        }
        // The cache's status (the full bar).
        if self.session.is_some() && matches!(self.screen, Screen::Main) && !self.suspended {
            subs.push(iced::time::every(cache::REFRESH).map(|_| Msg::Cache(CacheMsg::Refresh)));
        }
        // Typing indicators expire; exploding messages count down and explode.
        if !self.suspended && (!self.typing.is_empty() || self.has_deferred_notifications() || self.has_expiring_attention() || self.any_live_exploding() || !self.edit_deadlines.is_empty() || self.has_outgoing() || self.schedules.editor.as_ref().is_some_and(|editor| editor.plaintext_until_ms.is_some()) || self.schedules.messages.iter().any(|m| matches!(m.status, crate::scheduled::ScheduledStatus::Pending | crate::scheduled::ScheduledStatus::Sending | crate::scheduled::ScheduledStatus::RetryPending | crate::scheduled::ScheduledStatus::Uncertain))) {
            subs.push(iced::time::every(Duration::from_secs(1)).map(|_| Msg::Tick));
        }
        Subscription::batch(subs)
    }

    /// Window input has a separate subscription identity so account switching cannot
    /// restart authenticated backend streams or admit an old keyboard event.
    pub fn ui_subscription(&self) -> Subscription<Msg> {
        // Tab / Shift+Tab move focus between fields.
        iced::event::listen_with(|ev, status, window| {
            let m = match ev {
            iced::Event::Keyboard(iced::keyboard::Event::KeyPressed { key: Key::Named(Named::Tab), modifiers, .. })
                if status == iced::event::Status::Ignored =>
            {
                Some(Msg::Tab(modifiers.shift()))
            }
            iced::Event::Keyboard(iced::keyboard::Event::KeyPressed { key: Key::Named(key), modifiers, .. })
                if status == iced::event::Status::Ignored && modifiers.is_empty() && ScrollKey::from_named(key).is_some() =>
            {
                ScrollKey::from_named(key).map(|key| Msg::ChatScroll(ChatScrollMsg::Check(key)))
            }
            // Also when a text field has it: Esc closes the emoji picker from its search box.
            iced::Event::Keyboard(iced::keyboard::Event::KeyPressed { key: Key::Named(Named::Escape), .. }) => {
                Some(Msg::CancelCompose)
            }
            // The Main view consumes these before a printable key can edit its fields.
            event @ iced::Event::Keyboard(iced::keyboard::Event::KeyPressed { .. }) => window_shortcut(&event),
            iced::Event::Window(iced::window::Event::FileDropped(p)) => Some(Msg::Attach(AttachMsg::Dropped(p))),
            _ => None,
            };
            m.map(|m| Msg::OnWindow(window, Box::new(m)))
        })
    }

    /// The host supplies a wrapped account key; embedded account forms never accept a password.
    pub fn begin_managed_vault(&mut self, request: u64, future: BoxFuture<ManagedVaultResult>) -> Task<Msg> {
        self.end_session();
        self.managed_vault_request = Some(request);
        self.screen = Screen::Loading;
        let closing = Task::batch(self.popups_closing.drain(..).map(iced::window::close));
        Task::batch([closing, self.credential(future, move |result| Msg::ManagedVault(request, result))])
    }

    pub fn managed_vault_pending(&self, request: u64) -> bool {
        self.managed_vault_request == Some(request)
    }

    /// Invalidate credentials synchronously, including on a terminal revoked page. The host
    /// owns the uncancellable backend-lock barrier for the whole application.
    pub fn begin_global_lock(&mut self) -> Task<Msg> {
        self.end_session();
        self.managed_vault_request = None;
        if !matches!(self.screen, Screen::Revoked(_)) { self.screen = Screen::Loading; }
        let closing = Task::batch(self.popups_closing.drain(..).map(iced::window::close));
        Task::batch([self.bump_notify_fence(), closing, self.secret_clip_check()])
    }

    /// The host waits for the desktop worker as well as the backend before admitting
    /// another global unlock. In-flight notification delivery may outlive session work.
    pub fn global_notification_fence(&self) -> impl Future<Output = ()> + Send + 'static {
        self.notifier.fence()
    }

    pub fn is_signed_in(&self) -> bool {
        self.session.is_some() && matches!(self.screen, Screen::Main)
    }

    pub fn viewing_chat(&self, conv: &ConvId) -> bool {
        self.foreground && self.focused && self.is_signed_in()
            && self.people.tab == Tab::Chat && self.selected.as_ref() == Some(conv)
            && !self.suspended && !self.has_modal()
    }

    pub fn account_unread_count(&self) -> u32 {
        self.inbox.data.iter().flatten().map(|c| c.unread_total.unwrap_or_else(|| c.unread_count.max(u32::from(c.unread)))).fold(0u32, u32::saturating_add).saturating_add(self.schedules.receipts.len().min(u32::MAX as usize) as u32)
    }

    pub fn set_foreground(&mut self, active: bool, window_focused: bool) -> Task<Msg> {
        if !active { self.pending_page_up = None; self.link_request = None; }
        if self.foreground != active { self.text_selection = None; }
        self.foreground = active;
        self.focused = active && window_focused;
        let typing = if !active {
            self.suspend_attachment_dialog();
            self.all_from_open = false;
            if let Some(search) = &mut self.search { search.from_open = false; }
            self.typing_sent.as_ref().map(|(conv, _)| conv.clone())
                .map_or_else(Task::none, |conv| self.typing_update(&conv, false))
        } else { Task::none() };
        let attachment = self.resume_attachment_dialog();
        let clipboard = self.secret_clip_check();
        let read = if self.focused { self.mark_read() } else { Task::none() };
        let scheduled = self.selected.clone().filter(|conv| self.viewing_chat(conv)).map_or_else(Task::none, |conv| self.read_scheduled(&conv));
        let popups = self.drop_seen_popups();
        let pictures = self.want_avatars();
        let names = self.load_mention_names();
        let previews = self.fetch_previews();
        Task::batch([typing, attachment, clipboard, read, popups, pictures, names, previews, scheduled])
    }

    /// Restore typing after an explicit account switch, only when its chat has a
    /// visible, enabled composer. Background service updates never request this.
    pub(crate) fn focus_open_chat(&mut self) -> Task<Msg> {
        let Some(id) = self.selected.as_ref() else { return Task::none() };
        if !self.foreground || !self.is_signed_in() || self.suspended || self.secret_clip.closing
            || self.people.tab != Tab::Chat || self.has_modal()
            || !self.drafts.contains_key(id)
            || !self.threads.get(id).is_some_and(|thread| thread.msgs.data.is_some())
            || !self.can_compose_in(id) {
            return Task::none();
        }
        self.text_selection = None;
        operation::focus(COMPOSER_ID)
    }

    /// Show `text` briefly at the bottom of the window.
    pub(crate) fn show_toast(&mut self, text: &'static str) -> Task<Msg> {
        let n = self.toast.map_or(0, |(_, k)| k + 1);
        self.toast = Some((text, n));
        Task::perform(tokio::time::sleep(Duration::from_millis(1500)), move |_| Msg::ToastDone(n))
    }

    fn any_live_exploding(&self) -> bool {
        self.threads.values().any(|t| {
            t.msgs.data.iter().flatten().chain(&t.msgs.pending).chain(t.below.values()).chain(t.during.values()).any(ChatMessage::live_exploding)
        })
    }

    /// Explode loaded messages whose time has come: their text is wiped.
    fn explode_due(&mut self) {
        let now = crate::view::now_ms();
        let mut gone = Vec::new();
        for (conv, t) in self.threads.iter_mut() {
            for m in t.msgs.data.iter_mut().flatten().filter(|m| m.live_exploding() && m.explode.is_some_and(|e| e <= now)) {
                explode(m);
                gone.push((conv.clone(), m.id));
            }
            // Pushes kept for pages in flight, and changes of messages not loaded, too.
            for m in t.other_copies().filter(|m| m.live_exploding() && m.explode.is_some_and(|e| e <= now)) {
                explode(m);
                gone.push((conv.clone(), m.id));
            }
        }
        let due: Vec<(ConvId, MsgId)> =
            self.edit_deadlines.iter().filter(|(_, d)| **d <= now).map(|(k, _)| k.clone()).collect();
        let attention = self.expired_attention(now);
        for (conv, id) in gone.into_iter().chain(due) {
            self.purge_exploded(&conv, id);
        }
        for (conv, id) in attention {
            // Attention alone holds no plaintext. Keep a tombstone whenever a
            // thread or search can still install an older copy; otherwise the
            // bounded live-mention collection needs no session-long ID record.
            let key = (conv.clone(), id);
            let remember = self.exploded.contains(&key) || self.threads.contains_key(&conv)
                || self.search.as_ref().is_some_and(|search| search.conv == conv) || self.all.is_some();
            self.purge_exploded(&conv, id);
            if !remember { self.exploded.remove(&key); }
        }
    }

    /// The composer's exploding lifetime in `conv`: the one chosen, at most what the
    /// conversation's retention policy forces, which applies when none is chosen (the official
    /// `explodingModeSeconds`).
    pub fn composer_lifetime(&self, conv: &ConvId) -> Option<u64> {
        let forced = self.conversation_summary(conv).and_then(ConvSummary::forced_lifetime);
        kbcore::chat::retention::send_lifetime(kbcore::chat::MT_TEXT, self.explode.get(conv).copied(), forced)
    }

    /// The explosion time of message `target` being edited, if it is exploding.
    fn edit_deadline(&self, conv: &ConvId, target: MsgId) -> Option<i64> {
        self.msg(conv, target)
            .and_then(|m| m.explode)
            .or_else(|| self.edit_deadlines.get(&(conv.clone(), target)).copied())
    }

    /// Only known deletions and explosions invalidate actions, even after the row is gone.
    fn target_gone(&self, conv: &ConvId, id: MsgId) -> bool {
        let key = (conv.clone(), id);
        self.deleted.contains(&key) || self.exploded.contains(&key)
            || self.threads.get(conv).is_some_and(|t| {
            [t.msgs.data.as_ref(), Some(&t.msgs.pending)]
                .into_iter()
                .flatten()
                .flatten()
                .any(|m| m.id == id && matches!(m.body, Body::Deleted | Body::Exploded { .. }))
        })
    }

    /// Everything the UI still holds of an exploded message goes: its edit in the composer
    /// (the editor gets back what was put aside), failed edits waiting to be reopened, a reply
    /// to it being composed, and its decoded preview.
    /// A pushed or returned change of message `m` of `conv`: deletes are remembered apart from
    /// threads, and the search hits follow it.
    fn changed(&mut self, conv: &ConvId, m: &ChatMessage) {
        self.update_deferred_notification(conv, m);
        if matches!(m.body, Body::Deleted) {
            self.purge_deleted(conv, m.id);
        } else if m.edited || matches!(m.verification, Verification::Warning(_)) || matches!(m.body, Body::Placeholder(_)) {
            self.dismiss_message_popups(conv, m.id);
        }
        self.note_attention(conv, m);
        self.search_follow(conv, m);
        self.all_follow(conv, m);
    }

    fn purge_exploded(&mut self, conv: &ConvId, id: MsgId) {
        self.attention_gone(conv, id);
        self.dismiss_message_popups(conv, id);
        self.search_gone(conv, id);
        self.all_gone(conv, id);
        // An expired result may belong to a page that is no longer current: clear the
        // shown copy too, without depending on that result being installed.
        if let Some(t) = self.threads.get_mut(conv) {
            let mut shown_changed = false;
            for m in t.msgs.data.iter_mut().flatten().filter(|m| m.id == id && !matches!(m.body, Body::Exploded { .. })) {
                explode(m);
                shown_changed = true;
            }
            for m in t.other_copies().filter(|m| m.id == id && !matches!(m.body, Body::Exploded { .. })) {
                explode(m);
            }
            if shown_changed { t.msgs.touch(); }
        }
        self.edit_deadlines.remove(&(conv.clone(), id));
        self.exploded.insert((conv.clone(), id));
        self.purge_quoted_parent(conv, id);
        self.purge_message_actions(conv, |target| target == id);
        self.drop_preview(conv, id);
    }

    /// Deletion learned from any verified result also retires copies held by newer requests.
    fn purge_deleted(&mut self, conv: &ConvId, id: MsgId) {
        self.deleted.insert((conv.clone(), id));
        self.attention_gone(conv, id);
        self.dismiss_message_popups(conv, id);
        self.search_gone(conv, id);
        self.all_gone(conv, id);
        if let Some(thread) = self.threads.get_mut(conv) {
            let mut shown_changed = false;
            for message in thread.msgs.data.iter_mut().flatten().filter(|message| message.id == id && !matches!(message.body, Body::Deleted)) {
                window::wipe(message);
                message.body = Body::Deleted;
                message.reactions.clear();
                shown_changed = true;
            }
            for message in thread.other_copies().filter(|message| message.id == id && !matches!(message.body, Body::Deleted)) {
                window::wipe(message);
                message.body = Body::Deleted;
                message.reactions.clear();
            }
            if shown_changed { thread.msgs.touch(); }
        }
        self.edit_deadlines.remove(&(conv.clone(), id));
        self.purge_quoted_parent(conv, id);
        self.purge_message_actions(conv, |target| target == id);
        self.drop_preview(conv, id);
    }

    fn purge_history(&mut self, conv: &ConvId, upto: MsgId) {
        let before = self.deleted.before.entry(conv.clone()).or_default();
        if upto <= *before { return; }
        *before = upto;
        // Reuse the account-wide policy fence: already queued native bodies
        // must not outlive an authorized history deletion.
        drop(self.notifier.fence());
        self.retire_deferred_notifications(|chat| chat == conv);
        if let Some(t) = self.threads.get_mut(conv) {
            if let Some(rows) = &mut t.msgs.data { rows.retain_mut(|m| keep_history(m, upto)); }
            t.msgs.pending.retain_mut(|m| keep_history(m, upto));
            t.below.retain(|_, m| keep_history(m, upto));
            t.during.retain(|_, m| keep_history(m, upto));
            t.heights.retain(|id| id >= upto);
            t.msgs.touch();
            t.sync_rows(&self.me);
        }
        if let Some(s) = self.search.as_mut().filter(|s| &s.conv == conv) { s.purge_history(upto); }
        if let Some(all) = &mut self.all { all.purge_history(conv, upto); }
        self.edit_deadlines.retain(|(c, id), _| c != conv || *id >= upto);
        self.purge_message_actions(conv, |target| target < upto);
        self.pending_jump.take_if(|(c, landing)| c == conv && matches!(landing, links::Landing::Message(id) if *id < upto));
        self.dismiss_popups(|chat, message| chat == conv && message.is_some_and(|id| id < upto));
        self.purge_history_attention(conv, upto);
        let gone: Vec<_> = self.files.previews.keys()
            .filter_map(|(c, id)| (c == conv && *id < upto).then_some(*id)).collect();
        for id in gone { self.drop_preview(conv, id); }
    }

    /// Stop referencing a gone message without losing the unrelated draft put aside for it.
    fn purge_message_actions(&mut self, conv: &ConvId, gone: impl Fn(MsgId) -> bool) {
        self.unsent.edit_sources.retain(|(chat, target), _| chat != conv || !gone(*target));
        self.unsent.edits.retain(|(chat, target), _| chat != conv || !gone(*target));
        self.unsent.exploding_edits.retain(|(chat, target)| chat != conv || !gone(*target));
        self.picker.take_if(|picker| &picker.conv == conv && gone(picker.target));
        self.confirm_delete.take_if(|confirm| &confirm.origin.conv == conv && gone(confirm.target));
        if let Some(q) = self.failed_edit.get_mut(conv) {
            for (_, text) in q.iter_mut().filter(|(t, _)| gone(*t)) {
                text.zeroize();
            }
            q.retain(|(t, _)| !gone(*t));
        }
        if let Some((_, c)) = self.stash.get_mut(conv)
            && matches!(c, Some(Compose::Reply(t) | Compose::Edit(t)) if gone(*t))
        {
            *c = None;
        }
        match self.compose.get(conv) {
            Some(Compose::Edit(target)) if gone(*target) => self.end_edit(conv),
            Some(Compose::Reply(target)) if gone(*target) => {
                self.compose.remove(conv);
                self.replace_composer_intent(conv);
            }
            _ => {}
        }
    }

    /// A surviving reply must not keep the gone parent's plaintext in its quoted preview.
    fn purge_quoted_parent(&mut self, conv: &ConvId, id: MsgId) {
        self.purge_deferred_quoted_parent(conv, id);
        if let Some(thread) = self.threads.get_mut(conv) {
            let mut shown_changed = false;
            for message in thread.msgs.data.iter_mut().flatten() {
                shown_changed |= forget_quoted_parent(message, id);
            }
            for message in thread.other_copies() { forget_quoted_parent(message, id); }
            if shown_changed { thread.msgs.touch(); }
        }
        if let Some(search) = self.search.as_mut().filter(|search| search.conv == *conv) {
            search.purge_parent(id);
        }
    }

    fn settle_quoted_parent(&self, conv: &ConvId, message: &mut ChatMessage) {
        settle_quoted_parent(&self.exploded, &self.deleted, conv, message);
    }

    pub fn conv(&self, id: &ConvId) -> Option<&ConvSummary> {
        self.inbox.data.as_ref()?.iter().find(|c| &c.id == id)
    }

    /// Verified metadata can arrive before the initial inbox snapshot. Prefer the
    /// displayed copy when present: its read state may include newer local intent.
    pub(crate) fn conversation_summary(&self, id: &ConvId) -> Option<&ConvSummary> {
        self.conv(id).or_else(|| self.inbox.pending.iter().find(|summary| summary.id == *id))
    }

    pub(crate) fn can_compose_in(&self, id: &ConvId) -> bool {
        self.conversation_summary(id).is_some_and(|chat| !chat.left && chat.error.is_none()
            && chat.reset.is_empty() && chat.finalized_by.is_none())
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
        Task::future(session_call(g, cancelled, fut, wrap))
    }

    pub(crate) fn req(&mut self) -> u64 {
        self.next_req += 1;
        self.next_req
    }

    fn retire_auth(&mut self) {
        self.auth_epoch += 1;
        self.auth_changed.send_replace(self.auth_epoch);
    }

    /// Check cancellation before polling a credential request. Its result keeps the epoch
    /// too, since an already queued completion can outlive cancellation of the future.
    fn credential<T: Send + 'static>(
        &self,
        request: impl Future<Output = T> + Send + 'static,
        wrap: impl FnOnce(T) -> Msg + Send + 'static,
    ) -> Task<Msg> {
        Task::future(self.credential_future(request, wrap))
    }

    fn credential_future<T: Send + 'static>(
        &self,
        request: impl Future<Output = T> + Send + 'static,
        wrap: impl FnOnce(T) -> Msg + Send + 'static,
    ) -> std::pin::Pin<Box<dyn Future<Output = Msg> + Send>> {
        let epoch = self.auth_epoch;
        let mut changed = self.auth_changed.subscribe();
        Box::pin(async move {
            tokio::select! {
                biased;
                _ = changed.wait_for(|current| *current != epoch) => Msg::Ignore,
                result = request => wrap(result).auth_scoped(epoch),
            }
        })
    }

    /// The notification fence is unconditional; only the backend lock is admitted
    /// under the current credential epoch. A deferred old lock must not reach a
    /// replacement account after terminal recovery.
    fn lock_future(&self) -> std::pin::Pin<Box<dyn Future<Output = Msg> + Send>> {
        let fenced = self.notifier.fence();
        let lock = self.credential_future(self.backend.lock(), Msg::LockDone);
        Box::pin(async move {
            // Start the core lock concurrently, then wait for notification delivery
            // to finish before allowing the unlock screen to accept credentials.
            let (_, locked) = tokio::join!(fenced, lock);
            locked
        })
    }

    fn enter_main(&mut self, acct: Account) -> Task<Msg> {
        self.retire_auth();
        self.notified_messages = Default::default();
        self.stale_inbox = Default::default();
        self.generation += 1;
        let (tx, rx) = oneshot::channel();
        self.session = Some(Session { generation: self.generation, _cancel: tx, cancelled: rx.shared() });
        self.me = acct.username;
        self.connection = Connection::Connecting;
        self.was_connected = false;
        self.startup_retry = Default::default();
        self.screen = Screen::Main;
        self.restore_unsent();
        let g = self.notify_gen;
        let notify = self.spawn(self.backend.notify_level(), move |r| Data::Notify(g, r, false));
        let notify = Task::batch([
            notify,
            self.spawn(self.backend.avatars_shown(), Data::AvatarsShown),
            self.spawn(self.backend.recent_emoji(), Data::RecentEmoji),
        ]);
        let device = self.spawn(self.backend.device(), Data::Device);
        // For the full bar.
        let cache = self.load_cache_status(true);
        Task::batch([self.load_inbox(), notify, device, cache, self.load_schedules(None), self.load_following(false)])
    }

    pub(crate) fn load_inbox(&mut self) -> Task<Msg> {
        self.startup_retry.request = None;
        self.startup_retry.refresh_after_inbox = false;
        let req = self.req();
        self.inbox_removals.clear();
        self.inbox_badges.clear();
        self.inbox.start(req);
        self.spawn(self.backend.inbox(), move |r| match r {
            Ok(inbox) => Data::Inbox(req, Ok(inbox)),
            Err(InboxError { error, retryable: true }) => Data::Inbox(req, Err(error)),
            Err(InboxError { error, retryable: false }) => Data::InboxStopped(req, error),
        })
    }

    fn load_thread(&mut self, id: ConvId) -> Task<Msg> {
        let req = self.req();
        let t = self.threads.entry(id.clone()).or_default();
        if self.pending_page_up == Some(t.older_req) { self.pending_page_up = None; }
        t.msgs.start(req);
        // Cancel paging, but keep the displayed window's boundaries until replacement.
        // A detached window must not append new pushes or mark a gap read on failure.
        t.older_req = req;
        t.older_loading = false;
        t.newer_loading = false;
        t.newer_req = req;
        t.around = None;
        t.clear_during();
        let cached = self.spawn(self.backend.thread_cached(id.clone()), {
            let id = id.clone();
            move |r| Data::ThreadCached(id, req, r)
        });
        let fresh = self.spawn(self.backend.thread(id.clone()), move |r| Data::Thread(id, req, r));
        Task::batch([cached, fresh])
    }

    /// Refetch after possibly missed pushes: the inbox and the open thread;
    /// other threads are dropped and reloaded when opened. Outboxes survive.
    fn resync(&mut self) -> Task<Msg> {
        self.deferred_notifications = Default::default();
        self.policies_stale = Some(Default::default());
        // Other conversations may have lost history while disconnected. Drop
        // retained hits and their stream; keep the query/options for a fresh scan.
        self.all = None;
        let selected = self.selected.clone();
        self.threads.retain(|id, _| Some(id) == selected.as_ref());
        self.bot_cmds_req.clear();
        self.mention_members.clear();
        self.reset_mention_names(true);
        // Keep a pending startup request instead of duplicating its work. Its
        // remote snapshot may predate the disconnect, so fetch once more after
        // it completes; repeated reconnects coalesce into this one flag.
        let inbox = if !self.startup_retry.initialized && self.inbox.loading() {
            self.startup_retry.refresh_after_inbox = true;
            Task::none()
        } else {
            self.load_inbox()
        };
        let mut tasks = vec![inbox, self.load_following(false)];
        if let Some(id) = selected {
            // A lagged subscriber can miss the stale-thread event itself.
            // Do not append or mark past that gap if the reload fails.
            if let Some(t) = self.threads.get_mut(&id) {
                t.previewed = true;
            }
            tasks.push(self.load_bot_commands(&id));
            tasks.push(self.load_mention_members(&id));
            tasks.push(self.load_thread(id));
        }
        Task::batch(tasks)
    }

    #[cfg(test)]
    pub(crate) fn load_older_for_test(&mut self, id: &ConvId) -> Task<Msg> {
        self.load_older(id.clone())
    }

    fn load_older(&mut self, id: ConvId) -> Task<Msg> {
        let Some(t) = self.threads.get_mut(&id) else { return Task::none() };
        let first = t.msgs.data.as_ref().and_then(|d| d.first()).map(|m| m.id);
        let Some(before) = t.cursor.or(first) else { return Task::none() };
        // While the window is being replaced (a jump), its old cursor means nothing.
        if !t.more || t.older_loading || t.msgs.loading() || t.around.is_some() {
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
        if self.read_retries.contains_key(&id) { return Task::none(); }
        if !self.viewing_chat(&id) || self.kept_unread.as_ref().is_some_and(|(k, _)| *k == id) {
            return Task::none();
        }
        let Some(last) = self.threads.get(&id).filter(|t| t.has_live_tail())
            .and_then(|t| t.msgs.data.as_ref()?.last()).map(|m| m.id) else {
            return Task::none();
        };
        match self.conv(&id) {
            Some(c) if c.unread || c.unread_count > 0 || c.unread_total.is_some_and(|n| n > 0) => self.set_read_marker(id, ReadMarker::Read(last)),
            _ => Task::none(),
        }
    }

    /// Queue `text` in the outbox of `conv` and send it (a reply if composing one).
    fn send_text(&mut self, id: ConvId, text: String, compose: Option<Compose>) -> Task<Msg> {
        self.send_text_with_id(id, OutboxId::random(), text, compose)
    }

    fn send_text_with_id(&mut self, id: ConvId, out: OutboxId, mut text: String, compose: Option<Compose>) -> Task<Msg> {
        // A nested GUI update can retire the session before its caller resumes.
        if self.session.is_none() || !matches!(self.screen, Screen::Main) || self.secret_clip.closing {
            text.zeroize();
            return Task::none();
        }
        let reply_to = match compose {
            Some(Compose::Reply(p)) => Some(p),
            _ => None,
        };
        let explode = self.composer_lifetime(&id);
        let serial = self.req();
        self.outboxes.entry(id.clone()).or_default().push(Outgoing::new(out, text.clone(), reply_to, explode, serial));
        let recent = self.go_recent(id.clone());
        Task::batch([self.send(id, out, text, reply_to, explode), recent])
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
            if !self.viewing_chat(conv) || fresh(&self.typing_sent) {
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

    /// The notification policy changed (what they show or where): queued desktop notifications
    /// are dropped and the popups shown so far close (their text wiped).
    fn notify_policy_changed(&mut self) -> Task<Msg> {
        self.deferred_notifications = Default::default();
        Task::batch([self.bump_notify_fence(), self.close_popups()])
    }

    fn bump_notify_fence(&self) -> Task<Msg> {
        Task::perform(self.notifier.fence(), |_| Msg::Ignore)
    }

    fn has_working_edit(&self, conv: &ConvId) -> bool {
        let Some(Compose::Edit(target)) = self.compose.get(conv) else { return false; };
        let Some(Body::Text(original)) = self.msg(conv, *target).map(|m| &m.body) else { return true; };
        self.drafts.get(conv).is_none_or(|draft| draft.text().trim_end_matches('\n') != original.trim_end_matches('\n'))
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
        if let Some(Compose::Edit(target)) = self.compose.get(id) { self.unsent.edit_sources.remove(&(id.clone(), *target)); }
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

    /// The desktop has no notification service (the last notification failed for that).
    pub fn notifications_unavailable(&self) -> bool {
        self.notifier.no_service()
    }

    /// The draft of `id` changed (an edit, or `is_edit` false: the cursor or selection), its
    /// mention token having been `before`: suggestions, typing notices and mention lookups follow.
    fn draft_changed(&mut self, id: &ConvId, before: Option<MentionToken>, is_edit: bool) -> Task<Msg> {
        let id = id.clone();
        let Some(c) = self.drafts.get(&id) else { return Task::none() };
        let empty = c.text().trim().is_empty();
        let after = self.draft_mention_token(&id);
        if is_edit || before != after {
            self.suggest_sel = 0;
            self.suggest_closed = None;
            self.reset_mention_names(false);
        }
        // Edits of an existing message are not "typing" (as the official client).
        let typing = if is_edit && !matches!(self.compose.get(&id), Some(Compose::Edit(_))) {
            self.typing_update(&id, !empty)
        } else { Task::none() };
        let members = self.load_mention_members(&id);
        let names = self.load_mention_names();
        let pictures = if self.mention_token(&id).is_some() { self.want_avatars() } else { Task::none() };
        let list_top = if (is_edit || before != after)
            && (self.mention_token(&id).is_some() || !self.suggestions(&id).is_empty()) {
            operation::snap_to(mention_list_id(&id), scrollable::RelativeOffset::START)
        } else { Task::none() };
        Task::batch([typing, members, names, pictures, list_top])
    }

    fn set_draft(&mut self, id: &ConvId, text: &str) {
        self.replace_composer_intent(id);
        // A replaced draft (sent, an edit started or ended, work restored) cannot be undone
        // back into the composer.
        self.undo.remove(id);
        self.drafts.insert(id.clone(), text_editor::Content::with_text(text));
        if let Some(d) = self.drafts.get_mut(id) {
            d.perform(text_editor::Action::Move(text_editor::Motion::DocumentEnd));
        }
    }

    /// A notification for a new message, if the privacy setting and focus allow it: by the
    /// desktop's notification service (off the UI thread: D-Bus on Linux) or as the app's own
    /// popup, as set in Settings.
    fn notify(&mut self, conv: &ConvId, m: &ChatMessage) -> Task<Msg> {
        let level = match self.notify {
            None | Some(NotifyLevel::Off) => return Task::none(),
            Some(level) => level,
        };
        if self.suspended || self.secret_clip.closing || self.logout_busy || self.session.is_none()
            || m.sender.eq_ignore_ascii_case(&self.me) || self.viewing_chat(conv)
            || self.target_gone(conv, m.id) || m.explode.is_some_and(|at| at <= crate::view::now_ms()) {
            return Task::none();
        }
        let Some(text) = notification_text(m) else { return Task::none() };
        let Some(c) = self.alert_policy(conv) else {
            self.defer_notification(conv, m);
            return Task::none();
        };
        if c.muted || c.read_upto >= m.id || !notify::desktop_allowed(c, m, &self.me) {
            return Task::none();
        }
        let place = match &c.channel {
            Some(ch) => format!("{}#{ch}", c.name),
            None => c.name.clone(),
        };
        let (summary, body) = match level {
            NotifyLevel::Full if place == m.sender => (m.sender.clone(), text),
            NotifyLevel::Full => (format!("{} in {place}", m.sender), text),
            _ if place == m.sender => (crate::APP_NAME.to_string(), format!("New message from {}", m.sender)),
            _ => (place, format!("New message from {}", m.sender)),
        };
        let summary = if self.embedded { format!("{summary} · {}", self.me) } else { summary };
        let origin = notify::NotificationOrigin::Message {
            conv: conv.clone(), id: m.id, mentions: notify::mention_flags(m, &self.me).unwrap_or_default(), expires: m.explode,
        };
        if !self.notified_messages.claim(conv, m.id) { return Task::none(); }
        self.show_notification(origin, summary, body)
    }

    pub fn update(&mut self, msg: Msg) -> Task<Msg> {
        // Observe the synchronous core marker before processing even a previously queued
        // message/notification or credential completion. The event stream is only a wakeup.
        let terminal = self.backend.device_revocation().map(|token| self.on_revoked(RevokedMsg::Detected(token))).unwrap_or_else(Task::none);
        let updated = self.update_inner(msg);
        self.keep_pending_page_up();
        let attachment = self.resume_attachment_dialog();
        // A modal opened by a keyboard shortcut replaces a sender popup too.
        if self.has_modal() {
            self.all_from_open = false;
            self.all_from_scroll = 0.0;
            if let Some(search) = &mut self.search { search.from_open = false; search.from_scroll = 0.0; }
        }
        let epoch = self.auth_epoch;
        let task = Task::batch([terminal, updated.map(move |m| m.auth_scoped(epoch))]);
        self.expire_scheduled_views();
        // The open thread's rows follow its messages, including scheduled-send attention.
        let scheduled_boundary = self.selected.as_ref().and_then(|id| self.scheduled_boundary(id));
        let me = self.me.clone();
        if let Some(t) = self.selected.as_ref().and_then(|id| self.threads.get_mut(id)) {
            t.scheduled_after = scheduled_boundary;
            t.sync_rows(&me);
        }
        // Previews of newly shown image attachments.
        let previews = self.fetch_previews();
        // A secret phrase copied from a page that is gone (closed, locked) leaves the clipboard.
        let clip = self.secret_clip_check();
        let closing: Vec<_> = self.popups_closing.drain(..).map(iced::window::close).collect();
        let seen = self.drop_seen_popups();
        let rescan = self.all_rescan();
        let outbox = self.flush_outbox_metadata();
        let scheduled = Task::batch([self.scheduled_attention(), self.schedule_refresh_if_needed()]);
        let attention = self.refresh_attention();
        let deferred = self.flush_deferred_notifications();
        let stale_inbox = self.reconcile_stale_inbox();
        // Navigation, a modal, or losing window focus ends typing in the old chat.
        let typing = self.typing_sent.as_ref().map(|(conv, _)| conv.clone())
            .filter(|conv| !self.viewing_chat(conv))
            .map_or_else(Task::none, |conv| self.typing_update(&conv, false));
        let recovery = self.checkpoint_unsent_if_changed();
        Task::batch([task, attachment, previews, clip, Task::batch(closing), seen, rescan, outbox, scheduled, attention, deferred, stale_inbox, typing, recovery])
    }

    fn update_inner(&mut self, msg: Msg) -> Task<Msg> {
        let search_selection = matches!(&msg, Msg::SelectForSearch(_));
        // A terminal screen must not be replaced by a late login/unlock/setup completion.
        if matches!(self.screen, Screen::Revoked(_)) && !matches!(&msg,
            Msg::Revoked(_) | Msg::SecretClip(_) | Msg::CloseRequested | Msg::CloseRequestedOf(_)
            | Msg::WindowClosed(_) | Msg::OnWindow(_, _) | Msg::WindowFocus(_) | Msg::Popup(_) | Msg::CancelCompose
        ) {
            return Task::none();
        }
        match msg {
            Msg::Auth(epoch, m) if epoch == self.auth_epoch => return self.update_inner(*m),
            Msg::Auth(..) => {},
            Msg::Revoked(m) => return self.on_revoked(m),
            Msg::ManagedVault(request, _) if self.managed_vault_request != Some(request) => {},
            Msg::ManagedVault(_, result) => {
                self.managed_vault_request = None;
                return match result {
                    Ok(ManagedVaultResult::Ready(account)) => self.update_inner(Msg::Unlocked(Ok(account))),
                    Ok(ManagedVaultResult::MissingRetiring) => self.update_inner(Msg::Vault(Ok(VaultState::Missing))),
                    Err(error) => { self.screen = Screen::VaultError(error.0); Task::none() }
                };
            }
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
                return self.credential(self.backend.vault_state(), Msg::Vault);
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
            Msg::ToggleReveal => {
                if let Some(f) = self.form() {
                    f.reveal = !f.reveal;
                }
            }
            Msg::Submit => return self.submit(),
            Msg::Link(m) => return self.link_update(m),
            Msg::Signup(m) => return self.signup_update(m),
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
                Err(e) => return self.credential(self.backend.pending_login(), move |r| Msg::LoginFailed(e.clone(), r)),
            },
            Msg::LoginFailed(error, pending) => match pending {
                Ok(Some(account)) => {
                    self.account_label = Some(account.username);
                    // Drop the editable form and its paper phrase. This vault belongs to
                    // the stored account even when the network cannot settle it yet.
                    self.screen = Screen::Finishing { busy: false, error: Some(error.0) };
                }
                _ => self.fail_form(error),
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
                    let task = self.on_data(*d);
                    // What came in may show new names (inbox, thread, members, a profile).
                    let pics = self.want_avatars();
                    let names = self.load_mention_names();
                    if self.pending_jump.is_some() {
                        return Task::batch([task, pics, names, self.try_pending_jump()]);
                    }
                    return Task::batch([task, pics, names]);
                }
            }
            Msg::Resync => return self.resync(),
            Msg::Filter(s) => {
                self.pending_page_up = None;
                self.filter = s;
                self.all_filter_changed();
                return self.want_avatars();
            }
            Msg::Select(id) | Msg::SelectForSearch(id) => {
                self.link_request = None;
                self.pending_jump.take_if(|(conv, _)| *conv != id);
                if self.selected.as_ref() == Some(&id) {
                    if self.people.tab != Tab::Chat { return self.on_people(PeopleMsg::SetTab(Tab::Chat)); }
                    return if self.viewing_chat(&id) { self.read_scheduled(&id) } else { Task::none() };
                }
                self.text_selection = None;
                self.filter_active = false;
                self.suspend_attachment_dialog();
                // The thread left keeps only its newest messages.
                let left = self.selected.replace(id.clone()).map(|old| self.background(old)).unwrap_or_else(Task::none);
                self.confirm_delete = None;
                self.kept_unread = None;
                self.drafts.entry(id.clone()).or_default();
                self.replace_composer_intent(&id);
                self.search.take_if(|s| s.conv != id);
                self.suggest_sel = 0;
                self.mention_members.remove(&id);
                self.reset_mention_names(false);
                let bots = self.load_bot_commands(&id);
                // The info panel follows the selection.
                let info = match self.info.as_ref().map(|i| (i.conv != id, i.tab)) {
                    Some((true, tab)) => self.open_info(id.clone(), tab),
                    _ => Task::none(),
                };
                if self.conv(&id).is_some_and(|c| c.error.is_some()) {
                    let attachment = self.resume_attachment_dialog();
                    return Task::batch([info, bots, left, attachment]); // shown as an error; Retry resyncs
                }
                if let Some(t) = self.threads.get_mut(&id) {
                    (t.from_bottom, t.content_h, t.jump) = (0.0, 0.0, None);
                }
                self.hovered = None;
                self.picker = None;
                self.people.tab = Tab::Chat;
                let attachment = self.resume_attachment_dialog();
                // In the background: never delays the thread.
                let ids = self.identify_members(&id);
                let mentions = Task::batch([
                    self.load_mention_members(&id),
                    self.load_mention_names(),
                    operation::snap_to(mention_list_id(&id), scrollable::RelativeOffset::START),
                ]);
                // A chat link's jump scrolls instead: a snap to the bottom batched with it could
                // run after it and undo it.
                let snap = if self.link_jump_to(&id) { Task::none() } else { to_bottom(&id) };
                let focus_id = if self.files.dialog.is_some() { attach::CAPTION_ID } else if search_selection { SEARCH_ID } else { COMPOSER_ID };
                let scheduled = if self.viewing_chat(&id) { self.read_scheduled(&id) } else { Task::none() };
                let focus = Task::batch([operation::focus(focus_id), snap, info, bots, ids, mentions, left, scheduled, attachment]);
                return match self.threads.get(&id) {
                    Some(t) if t.msgs.data.is_some() => Task::batch([focus, self.mark_read()]),
                    Some(t) if t.msgs.loading() => focus,
                    _ => Task::batch([focus, self.load_thread(id)]),
                };
            }
            Msg::RetryThread(id) => return self.load_thread(id),
            Msg::Scrolled(id, vp) => {
                let t = self.scrolled(id, vp);
                // Rows came into view: their senders' pictures.
                return Task::batch([t, self.want_avatars()]);
            }
            Msg::Measured(id, msg, key, h) => return self.measured(id, msg, key, h),
            Msg::LoadOlder(id) => {
                if let Some(t) = self.threads.get_mut(&id) {
                    t.older_error = None;
                }
                return self.load_older(id);
            }
            Msg::LoadNewer(id) => {
                if let Some(t) = self.threads.get_mut(&id) {
                    t.newer_error = None;
                }
                return self.load_newer(id);
            }
            Msg::JumpTo(msg) => {
                let Some(id) = self.selected.clone() else { return Task::none() };
                return self.jump_to(id, msg, None);
            }
            Msg::JumpRecent(id) => return self.go_recent(id),
            Msg::ChatScroll(message) => return self.chat_scroll_update(message),
            Msg::Format(format) => return self.format_selection(format),
            Msg::EditorKey(key) => {
                if !matches!(self.screen, Screen::Main) || self.people.tab != Tab::Chat || self.has_modal() || self.session.is_none() {
                    return Task::none();
                }
                let Some(id) = self.selected.clone() else { return Task::none() };
                self.filter_active = false;
                self.pending_page_up = None;
                let before = self.draft_mention_token(&id);
                let Some(content) = self.drafts.get_mut(&id) else { return Task::none() };
                let history = self.undo.entry(id.clone()).or_default();
                let changed = match key {
                    // One step, undone to before the word was selected for deletion.
                    EditorKey::DeleteWord(backward) => {
                        let actions = word_deletion(content, backward);
                        history.edit(content, undo::Kind::Other, |content| for action in actions { content.perform(action) });
                        true
                    }
                    EditorKey::Undo => history.undo(content),
                    EditorKey::Redo => history.redo(content),
                };
                return if changed { self.draft_changed(&id, before, true) } else { Task::none() };
            }
            Msg::Edit(action) => {
                self.filter_active = false;
                let Some(id) = self.selected.clone() else { return Task::none() };
                let is_edit = action.is_edit();
                let before = self.draft_mention_token(&id);
                let Some(c) = self.drafts.get_mut(&id) else { return Task::none() };
                self.pending_page_up = None;
                if is_edit {
                    let kind = undo::Kind::of(&action);
                    self.undo.entry(id.clone()).or_default().edit(c, kind, |c| c.perform(action));
                } else {
                    if let Some(history) = self.undo.get_mut(&id) { history.pause(); }
                    c.perform(action);
                }
                return self.draft_changed(&id, before, is_edit);
            }
            Msg::Send => {
                let Some(id) = self.selected.clone() else { return Task::none() };
                if !self.can_compose_in(&id) { return Task::none(); }
                let Some(draft) = self.drafts.get(&id) else { return Task::none() };
                let text = draft.text().trim().to_string();
                let compose = self.compose.get(&id).copied();
                if text.is_empty() {
                    return Task::none();
                }
                if kbcore::chat::disabled_composer_command(&text) {
                    self.banner = Some("This slash command is disabled. Choose the destination or action explicitly in the app.".into());
                    return Task::none();
                }
                if matches!(compose, Some(Compose::Edit(_))) && kbcore::chat::check_composer_text(&text, None).is_err() {
                    self.banner = Some("This message is too long (maximum 10,000 UTF-8 bytes). Shorten the text before saving.".into());
                    return Task::none();
                }
                if let Some(Compose::Edit(target)) = compose {
                    if self.unsent.edits.contains_key(&(id.clone(), target)) || self.unsent.exploding_edits.contains(&(id.clone(), target)) {
                        self.banner = Some("An edit of this message is still awaiting confirmation. Wait before submitting another edit.".into());
                        return Task::none();
                    }
                    self.end_edit(&id);
                    let unchanged = self.msg(&id, target).is_some_and(|m| m.body == Body::Text(text.clone()));
                    if unchanged {
                        return Task::none();
                    }
                    let deadline = self.edit_deadline(&id, target);
                    if deadline.is_some() { self.unsent.exploding_edits.insert((id.clone(), target)); }
                    else { self.unsent.edits.insert((id.clone(), target), kbcore::vault::SecretString::new(text.clone())); }
                    let recovery = self.checkpoint_unsent();
                    let fut = self.backend.edit(id.clone(), target, text.clone());
                    let fut = Box::pin(async move { recovery.await?; fut.await });
                    return self.spawn(fut, move |r| Data::Edited(id, target, text, deadline, r));
                }
                // Resolve only local text transforms before checking what will be sent.
                let (command, sending) = match self.slash_command(&id, &text) {
                    Some((task, result)) => (task, result),
                    None => (Task::none(), Some(text)),
                };
                if let Some(sending) = &sending {
                    if kbcore::chat::disabled_composer_command(sending) {
                        self.banner = Some("This slash command is disabled. Choose its destination or action explicitly in the app.".into());
                        return Task::none();
                    }
                    let reply_to = match compose { Some(Compose::Reply(id)) => Some(id), _ => None };
                    if kbcore::chat::check_composer_text(sending, reply_to).is_err() {
                        self.banner = Some("This message is too long (maximum 10,000 UTF-8 bytes). Shorten the text before sending.".into());
                        return Task::none();
                    }
                }
                self.set_draft(&id, "");
                self.compose.remove(&id);
                let stop = self.typing_update(&id, false);
                let send = sending.map_or_else(Task::none, |text| self.send_text(id, text, compose));
                return Task::batch([stop, command, send]);
            }
            Msg::Resend(id, out) => {
                self.expire_outgoing(Instant::now());
                let Some(o) = self.outboxes.get_mut(&id).and_then(|v| v.iter_mut().find(|o| o.id == out)) else {
                    return Task::none();
                };
                if o.rejected || o.expired { return Task::none(); }
                o.error = None;
                let (text, reply_to, explode) = (o.text.clone(), o.reply_to, o.explode);
                return self.send(id, out, text, reply_to, explode);
            }
            Msg::RestoreOutgoing(conv, out) => return self.restore_outgoing(conv, out),
            Msg::CopyOutgoing(conv, out) => {
                self.expire_outgoing(Instant::now());
                if self.selected.as_ref() == Some(&conv) && self.is_signed_in()
                    && let Some(message) = self.outboxes.get(&conv).and_then(|messages| messages.iter().find(|m| m.id == out && m.rejected && !m.expired)) {
                    let text = message.text.clone();
                    return self.update_inner(Msg::CopyValue(text));
                }
            }
            Msg::DismissClearedWork(conv) => {
                if self.selected.as_ref() == Some(&conv) && self.is_signed_in() && !self.has_modal() {
                    self.unsent.notices.remove(&conv);
                }
            }
            Msg::RecoveryDialog(open) => self.set_recovery_dialog(open),
            Msg::CopyUnavailable(conv) => {
                if self.recovery_dialog_open() && self.is_signed_in() && self.recovery_unlisted(&conv)
                    && let Some(text) = self.unavailable_work_text(&conv) {
                    return self.update_inner(Msg::CopyValue(text));
                }
            }
            Msg::DiscardUnavailable(conv) => self.discard_unavailable_work(&conv),
            Msg::DiscardOutgoing(conv, out) => {
                if self.selected.as_ref() == Some(&conv) && self.is_signed_in() && !self.has_modal()
                    && self.outboxes.get(&conv).is_some_and(|rows| rows.iter().any(|row| row.id == out && !row.delivery_pending())) {
                    self.acknowledge_outgoing(&conv, out);
                }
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
                if self.has_working_edit(&id) {
                    self.banner = Some("Finish or cancel the current edit before choosing another message action.".into());
                    return operation::focus(COMPOSER_ID);
                }
                // Typing into the composer stops: what follows is an edit, not a message.
                let stop = self.typing_update(&id, false);
                self.unsent.edit_sources.insert((id.clone(), target), kbcore::vault::SecretString::new(text.clone()));
                self.enter_edit(&id, target, &text);
                return Task::batch([stop, operation::focus(COMPOSER_ID)]);
            }
            Msg::EditLast => {
                let Some(id) = self.selected.clone() else { return Task::none() };
                // A character or a reply can arrive in the same event batch as Up,
                // before the editor rebuilds its empty-composer key binding.
                if self.compose.contains_key(&id) || !self.drafts.get(&id).is_some_and(|draft| draft.is_empty()) {
                    return Task::none();
                }
                let last = self.threads.get(&id).and_then(|t| t.msgs.data.as_ref()).and_then(|d| {
                    d.iter().rev().find(|m| m.sender == self.me && matches!(m.body, Body::Text(_))).map(|m| m.id)
                });
                if let Some(last) = last {
                    return self.update(Msg::StartEdit(last));
                }
            }
            Msg::StartReply(target) => {
                let Some(id) = self.selected.clone() else { return Task::none() };
                if self.target_gone(&id, target) { return Task::none(); }
                if self.has_working_edit(&id) {
                    self.banner = Some("Finish or cancel the current edit before choosing another message action.".into());
                    return operation::focus(COMPOSER_ID);
                }
                if matches!(self.compose.get(&id), Some(Compose::Edit(_))) {
                    // Set the restored draft's reply target before end_edit can promote
                    // a failed edit. That recovery must remain labeled as an edit.
                    self.stash.entry(id.clone()).or_default().1 = Some(Compose::Reply(target));
                    self.end_edit(&id);
                } else {
                    self.replace_composer_intent(&id);
                    self.compose.insert(id, Compose::Reply(target));
                }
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
                return self.set_read_marker(id, ReadMarker::Unread(from));
            }
            Msg::CancelCompose => {
                if let Some(close) = self.escape_close_message() { return self.update_inner(close); }
                // Credential pages and blocked dialogs never pass Escape to chat controls.
                if !matches!(self.screen, Screen::Main) || self.people.tab != Tab::Chat { return Task::none(); }
                // Focused search controls consume Escape before an underlying edit.
                if self.filter_active {
                    return self.all_update(AllMsg::Close);
                }
                if self.search.is_some() { return self.search_update(SearchMsg::Close); }
                let Some(id) = self.selected.clone() else { return Task::none() };
                if self.mention_token(&id).is_some() || !self.suggestions(&id).is_empty() {
                    return self.on_suggest(SuggestMsg::Close);
                }
                match self.compose.get(&id) {
                    Some(Compose::Edit(_)) if !self.has_working_edit(&id) => self.end_edit(&id),
                    Some(Compose::Edit(_)) => {},
                    Some(Compose::Reply(_)) => {
                        self.compose.remove(&id);
                        self.replace_composer_intent(&id);
                    }
                    None if self.search.is_some() => return self.search_update(SearchMsg::Close),
                    None => {}
                }
            }
            Msg::DiscardCompose => {
                if self.has_modal() || !matches!(self.screen, Screen::Main) || self.people.tab != Tab::Chat { return Task::none(); }
                let Some(id) = self.selected.clone() else { return Task::none() };
                match self.compose.get(&id) {
                    Some(Compose::Edit(_)) => self.end_edit(&id),
                    Some(Compose::Reply(_)) => {
                        self.compose.remove(&id);
                        self.replace_composer_intent(&id);
                    }
                    None => {}
                }
            }
            Msg::AskDelete(target) => {
                if let Some(id) = self.selected.clone() && !self.target_gone(&id, target) {
                    let request = self.req();
                    self.confirm_delete = Some(DeleteConfirm { request, origin: self.conversation_context(&id), target });
                }
            }
            Msg::CancelDelete(request) => {
                self.confirm_delete.take_if(|c| c.request == request);
            }
            Msg::ConfirmDelete(request) => {
                let Some(c) = &self.confirm_delete else { return Task::none() };
                if c.request != request || !self.conversation_current(&c.origin) {
                    return Task::none();
                }
                let c = self.confirm_delete.take().expect("checked above");
                let (id, target) = (c.origin.conv, c.target);
                if self.compose.get(&id) == Some(&Compose::Edit(target)) {
                    self.end_edit(&id);
                } else if self.compose.get(&id) == Some(&Compose::Reply(target)) {
                    self.compose.remove(&id);
                    self.replace_composer_intent(&id);
                }
                let fut = self.backend.delete(id.clone(), target);
                return self.change(id, fut);
            }
            Msg::OpenPicker(conv, target) => return self.open_reacji(conv, target),
            Msg::Reacji(context, m) => return self.on_reacji(context, m),
            Msg::React(id, target, emoji) => {
                // Reaction pills, like picker choices, belong to their original conversation.
                if self.selected.as_ref() != Some(&id) || self.target_gone(&id, target) {
                    return Task::none();
                }
                self.picker = None;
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
                // Links to conversations and messages open here.
                if url.starts_with("keybase://") {
                    return self.open_chat_link(&url);
                }
            }
            Msg::CopyText(id) => {
                let Some(conv) = self.selected.clone() else { return Task::none() };
                return self.copy_text(conv, id);
            }
            Msg::CopyLink(id) => return self.copy_link(id),
            Msg::Copied => return self.show_toast("Copied"),
            Msg::CopyValue(v) => {
                secret_clip::note_clipboard_write();
                return Task::batch([iced::clipboard::write(v), self.show_toast("Copied")]);
            }
            Msg::SecretClip(m) => return self.secret_clip_update(m),
            Msg::CloseRequested => return self.close_main_window(),
            Msg::SelectText(k) => self.text_selection = Some(k),
            Msg::InboxScrolled(top, h) => {
                self.inbox_view = (top, h);
                return self.want_avatars();
            }
            Msg::ToastDone(n) => {
                if self.toast.is_some_and(|(_, k)| k == n) {
                    self.toast = None;
                }
            }
            Msg::WindowFocus(f) => {
                self.focused = f && self.foreground;
                if self.focused {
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
                self.expire_outgoing(Instant::now());
                return Task::batch([self.poll_outbox_metadata(), self.poll_schedules()]);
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
            Msg::FullName(generation, message) if generation == self.generation => return self.full_name_update(message),
            Msg::FullName(..) => {},
            Msg::People(m) => return self.on_people(m),
            Msg::Add(m) => return self.add_update(m),
            Msg::AskLogout(_) if self.logout_busy => {}
            Msg::AskLogout(ask) => {
                self.confirm_logout = ask;
                self.logout_recovery = None;
                self.logout_error = None;
                if ask {
                    return self.check_logout();
                }
                self.logout_check = None;
            }
            Msg::LogoutRecovery(id) => {
                if !self.logout_busy && self.logout_check.as_ref().is_some_and(|check| matches!(check, Ok(safety) if safety.allows(Some(&id)))) {
                    self.logout_recovery = Some(id);
                }
            },
            Msg::Logout if self.logout_busy || !logout_allowed(self.logout_check.as_ref(), self.logout_recovery.as_deref()) => {}
            Msg::Logout => {
                // The backend checks again right before deleting anything, and fails safe.
                self.logout_busy = true;
                self.logout_error = None;
                let (generation, request) = (self.generation, self.logout_req);
                let fenced = self.notifier.fence();
                let logout = self.backend.logout_checked(self.logout_recovery.clone());
                let epoch = self.auth_epoch;
                let changed = self.auth_changed.subscribe();
                return Task::perform(
                    async move {
                        // A queued request must not begin on replacement credentials.
                        // Once admitted, let the checked destructive operation finish;
                        // the core binds it to the original store during replacement.
                        let guarded = async move {
                            if changed.has_changed().is_err() || *changed.borrow() != epoch { return None; }
                            Some(logout.await)
                        };
                        let (_, r) = tokio::join!(fenced, guarded);
                        r
                    },
                    move |result| result.map_or(Msg::Ignore, |result| Msg::LoggedOut(generation, request, result)),
                );
            }
            Msg::LoggedOut(generation, request, _)
                if generation != self.generation || request != self.logout_req || !self.logout_busy => {}
            Msg::LoggedOut(_, _, r) => {
                self.logout_busy = false;
                match r {
                    // Notifications queued while the check ran are dropped too.
                    Ok(()) => {
                        self.end_session();
                        drop(self.notifier.fence());
                        self.screen = Screen::Setup(Form::default());
                    }
                    Err(e) if logout_deletion_failed(&e.0) => {
                        self.end_session();
                        drop(self.notifier.fence());
                        self.screen = Screen::VaultError(e.0);
                    }
                    // Refused or not checked: nothing was deleted; check again.
                    Err(e) => {
                        self.logout_error = Some(e.0.trim_start_matches("login: ").trim_start_matches("client: ").to_string());
                        return self.check_logout();
                    }
                }
                return operation::focus(FIRST_FIELD);
            }
            Msg::NewChat(open) => {
                if !open {
                    self.new_chat.take_if(|n| !n.starting);
                    return Task::none();
                }
                if !self.is_signed_in() || self.secret_clip.closing
                    || self.modal_close_message().is_some_and(|close| !matches!(close, Msg::NewChat(false))) {
                    return Task::none();
                }
                if self.new_chat.is_none() {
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
            Msg::SetAvatars(on) => return self.set_avatars_shown(on),
            Msg::SetNotify(l) => {
                if self.notify_busy {
                    return Task::none();
                }
                let old = self.notify.replace(l);
                if old != Some(l) {
                    self.notify_busy = true;
                    self.notify_gen += 1;
                    let fence = self.notify_policy_changed();
                    let g = self.notify_gen;
                    let fut = self.backend.set_notify_level(l);
                    let save = self.spawn(fut, move |r| match r {
                        Ok(()) => Data::Notify(g, Ok(l), true),
                        Err(e) => Data::Notify(g, Err(BackendError(format!("Couldn't save the setting: {e}"))), true),
                    });
                    return Task::batch([fence, save]);
                }
            }
            Msg::SetCache(on) => {
                let fut = self.backend.set_cache_enabled(on);
                return self.cache_change(fut);
            }
            Msg::ClearCache => {
                let fut = self.backend.clear_cache();
                return self.cache_change(fut);
            }
            Msg::Cache(m) => return self.on_cache(m),
            Msg::ToggleTheme => {
                self.dark = !self.dark;
                self.ui.dark = self.dark;
                self.save_ui();
            }
            Msg::ToggleAbout => self.about = !self.about,
            Msg::AccountMenu | Msg::GlobalPassword => {},
            Msg::Join(m) => return self.join_update(m),
            Msg::Lock => {
                self.end_session();
                // Unlocking is allowed only once the backend has locked.
                let mut form = Form::default();
                form.busy = true;
                self.screen = Screen::Unlock(form);
                return Task::future(self.lock_future());
            }
            Msg::DismissBanner => self.banner = None,
            Msg::Failed(e) => {
                if self.session.is_some() {
                    self.banner = Some(e);
                }
            }
            Msg::Tab(back) => {
                self.text_selection = None;
                self.pending_page_up = None;
                if self.has_modal() {
                    use iced::advanced::widget::{Id, operation as widget_operation};
                    let modal = Id::new(crate::view::MODAL_ID);
                    return if back {
                        iced_runtime::task::effect(iced_runtime::Action::widget(widget_operation::scope(modal, widget_operation::focusable::focus_previous())))
                    } else {
                        iced_runtime::task::effect(iced_runtime::Action::widget(widget_operation::scope(modal, widget_operation::focusable::focus_next())))
                    };
                }
                return if back { operation::focus_previous() } else { operation::focus_next() };
            }
            Msg::Attach(m) => return self.on_attach(m),
            Msg::Team(m) => {
                // Opening the info panel shows its members.
                let t = self.team_update(m);
                return Task::batch([t, self.want_avatars()]);
            }
            Msg::SearchOptions(generation, m) if !self.secret_clip.closing && !self.has_modal() && matches!(self.screen, Screen::Main)
                && self.session.as_ref().is_some_and(|s| s.generation == generation) => return self.update_inner(*m),
            Msg::SearchOptions(..) => {},
            Msg::InSearch(context, message) if !self.secret_clip.closing && !self.has_modal() && matches!(self.screen, Screen::Main)
                && self.session.is_some() && self.search.as_ref().is_some_and(|s| s.context() == context) => return self.update_inner(*message),
            Msg::InSearch(..) => {},
            Msg::SearchRegex(on) => self.set_search_regex(on),
            Msg::AllRegex(on) => self.set_all_search_regex(on),
            Msg::Scheduled(generation, message) if generation == self.generation => return self.scheduled_update(message),
            Msg::Scheduled(..) => {},
            Msg::Search(m) => {
                if matches!(&m, SearchMsg::Toggle | SearchMsg::Step(_))
                    && (!self.is_signed_in() || self.secret_clip.closing || self.people.tab != Tab::Chat || self.has_modal()) {
                    return Task::none();
                }
                self.pending_page_up = None;
                self.filter_active = false;
                let task = self.search_update(m);
                return Task::batch([task, self.want_avatars()]);
            }
            Msg::All(m) => {
                self.pending_page_up = None;
                let task = self.all_update(m);
                return Task::batch([task, self.want_avatars()]);
            }
            Msg::Suggest(m) => return self.on_suggest(m),
            Msg::Popup(m) => return self.on_popup(m),
            Msg::OnWindow(id, m) if id == self.main_window => return self.update_inner(*m),
            Msg::OnWindow(..) => {}
            Msg::InConversation(origin, m) if self.conversation_current(&origin) => return self.update_inner(*m),
            Msg::InComposer(origin, m) if self.composer_current(&origin) => return self.update_inner(*m),
            Msg::InTeamPanel(origin, m) if self.panel_current(&origin) => return self.update_inner(*m),
            Msg::InTeamDialog(origin, m)
                if !self.secret_clip.closing && matches!(self.screen, Screen::Main)
                    && self.session.as_ref().is_some_and(|s| origin.in_session(s.generation))
                    && self.dialog.as_ref().is_some_and(|d| origin.matches(d)) => return self.update_inner(*m),
            Msg::InConversation(..) | Msg::InComposer(..) | Msg::InTeamPanel(..) | Msg::InTeamDialog(..) => {}
            Msg::CloseRequestedOf(id) if id == self.main_window => return self.update_inner(Msg::CloseRequested),
            Msg::CloseRequestedOf(id) => return self.close_popup(id),
            Msg::WindowClosed(id) => return self.window_closed(id),
            Msg::Ignore => {}
        }
        Task::none()
    }

    fn on_data(&mut self, mut d: Data) -> Task<Msg> {
        self.expire_outgoing(Instant::now());
        self.normalize_outbox_data(&mut d);
        match d {
            Data::LinkResolved(request, result) => return self.link_resolved(request, result),
            Data::OutgoingDeadlines(query, result) => self.outgoing_deadlines(query, result),
            Data::RecoverySaved(result) => {
                if result.is_err() { self.banner = Some("Couldn't save encrypted unsent work. Check local storage before closing the app.".into()); }
            }
            Data::Search(conv, scan, page) => return self.search_page(conv, scan, page),
            Data::All(id, ev) => self.all_event(id, ev),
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
                        self.apply_summary(s);
                        return self.update(Msg::Select(id));
                    }
                    Err(e) => n.error = Some(e.0),
                }
            }
            Data::Attention(request, result) => return self.attention_done(request, result),
            Data::AttentionRetry(request) => return self.attention_retry(request),
            Data::NativeFallback(origin, fallback) => return self.native_fallback(origin, fallback),
            Data::StartupRetry(request) => return self.startup_retry_ready(request),
            Data::StaleInboxRetry(request) => return self.stale_inbox_retry(request),
            Data::InboxStopped(req, error) => {
                if !self.inbox.is_current(req) { return Task::none(); }
                self.startup_retry.stopped = true;
                self.startup_retry.request = None;
                return self.on_data(Data::Inbox(req, Err(error)));
            }
            Data::Inbox(req, mut r) => {
                let mut previous = std::collections::HashSet::new();
                if self.inbox.is_current(req) && let Ok(summaries) = &mut r {
                    self.inbox_removals.filter(summaries);
                    // A count-only push is newer than this snapshot, and may also
                    // postdate a full summary waiting in Loadable's pending merge.
                    self.inbox_badges.apply(summaries);
                    self.inbox_badges.apply(&mut self.inbox.pending);
                }
                if self.inbox.is_current(req) && let Ok(summaries) = &r {
                    previous.extend(self.inbox.data.iter().flatten().map(|s| s.id.clone()));
                    for summary in summaries { self.chat_notification_policy_changed(summary); }
                    self.attention_snapshot(req, summaries);
                }
                let accepted = self.inbox.finish(req, r);
                if accepted { self.inbox_removals.clear(); self.inbox_badges.clear(); }
                if accepted && self.inbox.error.is_none() {
                    let refresh = self.startup_retry.refresh_after_inbox;
                    self.startup_retry = Default::default();
                    // A snapshot fetched after the reconnect carries every chat's policy.
                    if !refresh { self.policies_stale = None; }
                    // A reused pre-reconnect snapshot is useful for display, but
                    // does not complete startup. set_connection starts its one
                    // serial replacement through the normal guarded path.
                    self.startup_retry.initialized = !refresh;
                    // A missed leave can appear as an omission. Check after pending rejoins merge.
                    for summary in self.inbox.data.iter().flatten() { previous.remove(&summary.id); }
                    if !previous.is_empty() { self.close_omitted_chats(|id| previous.contains(id)); }
                    for id in self.reads.keys().cloned().collect::<Vec<_>>() {
                        self.read_summary(&id, Some(req));
                    }
                    // Verification of an old snapshot can finish after the socket
                    // went offline. It says nothing about connectivity now; let a
                    // real reconnect or the bounded startup retry fetch its replacement.
                    if refresh && self.connection != Connection::Connected {
                        return self.schedule_startup_retry();
                    }
                    // The fetch succeeded, so we are online (the Connected
                    // push may have been sent before we subscribed). Re-mark
                    // the open thread read: the snapshot may predate it.
                    let online = self.set_connection(Connection::Connected);
                    return Task::batch([online, self.mark_read()]);
                }
                if accepted && self.inbox.error.is_some() {
                    return self.schedule_startup_retry();
                }
            }
            Data::ThreadCached(id, req, r) => {
                let Some(t) = self.threads.get_mut(&id) else { return Task::none() };
                // Only while the thread's own load is still on its way, and nothing is shown.
                let Ok(Some((msgs, cursor))) = r else { return Task::none() };
                // Even a push that beat this preview must wait for the fresh tail.
                let last = msgs.last().map(|m| m.id);
                if t.msgs.preview(req, msgs, |m| {
                    last.is_some_and(|end| m.id <= end) && cursor.is_none_or(|first| m.id >= first)
                }) {
                    t.previewed = true;
                    // This may remain the displayed page if the network sync fails.
                    t.cursor = cursor;
                    t.more = cursor.is_some();
                }
            }
            Data::Thread(id, req, r) => {
                let unread_from = self.conv(&id).filter(|c| c.unread).map(|c| c.read_upto);
                let Some(t) = self.threads.get_mut(&id) else { return Task::none() };
                if !t.msgs.is_current(req) { return Task::none(); }
                // The cached preview is replaced (and wiped) by the synced page.
                let first = t.msgs.data.is_none() || t.previewed;
                if t.previewed && r.is_ok() {
                    t.previewed = false;
                    for m in t.msgs.data.iter_mut().flatten() {
                        window::wipe(m);
                    }
                    t.msgs.data = None;
                }
                let (r, cursor) = match r {
                    Ok((msgs, cursor)) => {
                        t.below.clear();
                        t.defer_older_changes(cursor);
                        (Ok(msgs), cursor)
                    }
                    Err(e) => {
                        // The old (possibly cached) window remains in place.
                        t.defer_older_changes(t.cursor);
                        (Err(e), None)
                    }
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
                    t.older_error = None;
                    t.newer = false;
                    t.newer_cursor = None;
                    t.newer_error = None;
                }
                if self.selected.as_ref() == Some(&id) {
                    let mut tasks = vec![self.mark_read()];
                    if first {
                        // A destination chosen while the first page loaded takes precedence.
                        if !self.link_jump_to(&id) { tasks.push(self.show_unread(&id)); }
                        // A delayed first page must not take focus from a search or modal.
                        let searching = self.search.as_ref().is_some_and(|s| s.conv == id);
                        if self.people.tab == Tab::Chat && !searching && !self.filter_active && !self.has_modal() {
                            self.text_selection = None;
                            tasks.push(focus_unclaimed_composer(self.composer_scope(&id)));
                        }
                    }
                    return Task::batch(tasks);
                }
            }
            Data::Sent(id, out, r) => match r {
                Ok(m) => {
                    self.acknowledge_outgoing(&id, out);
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
                    return self.settle_sent_message(&id, m).0;
                }
                Err(e) => {
                    if let Some(o) = self.outboxes.get_mut(&id).and_then(|v| v.iter_mut().find(|o| o.id == out))
                        && !o.expired {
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
                let pending = self.pending_page_up == Some(req);
                if pending { self.pending_page_up = None; }
                let first_visible = t.msgs.data.iter().flatten().find(|m| m.body != Body::Deleted).map(|m| m.id);
                t.older_loading = false;
                match r {
                    Ok((msgs, next)) => {
                        // Paging goes on by the raw cursor even if this page showed nothing.
                        t.more = next.is_some();
                        t.cursor = next;
                        let msgs: Vec<ChatMessage> = msgs.into_iter().map(|m| settle(&self.exploded, &self.deleted, &id, m)).collect();
                        let t = self.threads.get_mut(&id).expect("checked above");
                        if let Some(d) = &mut t.msgs.data {
                            for m in msgs {
                                let m = t.below.remove(&m.id).unwrap_or(m);
                                // Already there (pushed meanwhile): the push is newer.
                                if d.binary_search_by_key(&m.id, |x| x.id).is_err() {
                                    ChatMessage::merge(d, m);
                                }
                            }
                        }
                        t.msgs.touch();
                        let new_first = t.msgs.data.iter().flatten().find(|m| m.body != Body::Deleted).map(|m| m.id);
                        let added_visible = new_first.is_some_and(|new| first_visible.is_none_or(|old| new < old));
                        let replay = pending && added_visible && self.scrolling_chat().as_ref() == Some(&id);
                        return self.cap_window_with_page_up(&id, false, replay);
                    }
                    Err(e) => t.older_error = Some(e.0),
                }
            }
            Data::Newer(id, req, r) => return self.newer_page(id, req, r),
            Data::Around(id, req, r) => return self.around_page(id, req, r),
            Data::Changed(id, r) => match r {
                Ok(msgs) => {
                    let gone: Vec<MsgId> =
                        msgs.iter().filter(|m| matches!(m.body, Body::Exploded { .. })).map(|m| m.id).collect();
                    for m in &msgs {
                        self.changed(&id, m);
                    }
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
            Data::SendTooLong(conv, out) => {
                self.reject_outgoing(&conv, out, "This message exceeds Keybase's byte limit after mentions are encoded. Restore the full draft and shorten it before sending.");
            }
            Data::SendReplyUnavailable(conv, out) => {
                self.reject_outgoing(&conv, out, "The reply target is unavailable. Restore the full text without its reply before sending again.");
                if let Some(message) = self.outboxes.get_mut(&conv).and_then(|messages| messages.iter_mut().find(|m| m.id == out && !m.expired)) {
                    message.reply_unavailable = true;
                }
            }
            Data::SendExplodingBotUnsupported(conv, out) => {
                self.reject_outgoing(&conv, out, "Exploding messages to restricted bots are not supported. Restore the full draft and change its timer, mentions, or chat retention policy before sending.");
            }
            Data::Edited(id, target, mut text, deadline, r) => {
                if self.unsent.edits.get(&(id.clone(), target)).is_some_and(|saved| saved.expose() == text) {
                    self.unsent.edits.remove(&(id.clone(), target));
                }
                self.unsent.exploding_edits.remove(&(id.clone(), target));
                match r {
                Ok(msgs) => return self.on_data(Data::Changed(id, Ok(msgs))),
                // A gone message (also if its thread is gone) cannot reopen an edit.
                Err(_)
                    if self.target_gone(&id, target)
                        || deadline.is_some_and(|d| d <= crate::view::now_ms()) =>
                {
                    text.zeroize();
                    if deadline.is_some() { self.unsent.notices.insert(id.clone()); }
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
                }
            },
            // A result for an older setting generation is stale (the user changed it since).
            Data::Cache(g, _) if g != self.cache_gen => {}
            Data::Cache(_, r) => self.on_cache_status(r),
            Data::CacheChanged(g, ..) if g != self.cache_gen => {}
            Data::CacheChanged(_, change, status) => self.on_cache_changed(change, status),
            Data::Notify(g, _, _) if g != self.notify_gen => {}
            Data::Notify(_, Ok(l), _) => {
                self.notify_busy = false;
                self.notify = Some(l);
            }
            Data::Notify(_, Err(e), save) => {
                self.banner = Some(e.0);
                if save {
                    // The save failed: nothing is notified until the durable setting is reloaded.
                    self.notify_gen += 1;
                    let fence = self.notify_policy_changed();
                    self.notify = None;
                    let g = self.notify_gen;
                    return Task::batch([fence, self.spawn(self.backend.notify_level(), move |r| Data::Notify(g, r, false))]);
                }
                self.notify_busy = false;
            }
            Data::Event(ev) => return self.on_event(ev),
            Data::Team(d) => return self.team_data(d),
            Data::Device(r) => self.device = r.ok(),
            Data::LogoutCheck(n, r) => {
                if self.confirm_logout && n == self.logout_req {
                    self.logout_check = Some(r);
                }
            }
            Data::Attach(d) => return self.on_attach_data(d),
            Data::MentionMembers(conv, request, result) => self.mention_members_ready(conv, request, result),
            Data::MentionNames(request, result) => self.mention_names_ready(request, result),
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
            Data::Join(d) => return self.join_data(d),
            Data::Scheduled(d) => return self.scheduled_data(d),
            Data::FullName(data) => return self.full_name_data(data),
            Data::People(d) => return self.on_people_data(d),
            Data::Add(m) => return self.add_update(m),
            Data::Done => {}
            Data::ReadMarker(id, op, r) => return self.read_marker_done(id, op, r),
            Data::ReadRetry(id, request) => return self.read_retry(id, request),
            Data::Avatars(g, team, names, r) => self.avatars_loaded(g, team, names, r),
            Data::AvatarsShown(r) => return self.avatars_setting(r),
            Data::RecentEmoji(r) => match r {
                Ok(saved) => self.reacji.restore(&saved),
                Err(e) => kbcore::log_warn!("recent emoji not loaded: {e}"),
            },
            Data::AvatarsSaved(n, on, r) => return self.avatars_saved(n, on, r),
        }
        Task::none()
    }

    /// Ask the backend whether signing out leaves a way back (a new request: older answers
    /// are dropped).
    pub(super) fn check_logout(&mut self) -> Task<Msg> {
        self.logout_req += 1;
        self.logout_check = None;
        self.logout_recovery = None;
        let n = self.logout_req;
        let fut = self.backend.logout_safety();
        self.spawn(fut, move |r| Data::LogoutCheck(n, r))
    }

    /// End the session (cancels in-flight work, stale results are dropped by
    /// generation) and forget everything in memory.
    fn end_session(&mut self) {
        // Admission is synchronous; core lock drains it even though the session
        // below is cancelled and all GUI plaintext is immediately forgotten.
        if self.unsent.ready { drop(self.checkpoint_unsent()); }
        self.unsent = recovery::State::default();
        self.retire_auth();
        self.deferred_notifications = Default::default();
        self.policies_stale = None;
        self.notified_messages = Default::default();
        self.stale_inbox = Default::default();
        self.session = None;
        self.startup_retry = Default::default();
        self.schedules = Schedules::default();
        self.attention = attention::State::default();
        self.filter.zeroize();
        if let Some(mut banner) = self.banner.take() {
            banner.zeroize();
        }
        self.pending_jump = None;
        self.link_request = None;
        self.pending_page_up = None;
        self.team_join = None;
        self.avatars.clear();
        self.avatars.shown = None;
        self.avatars.saving = None;
        self.text_selection = None;
        self.notify = None;
        self.notify_busy = false;
        // Nothing is shown while locked: the popups close (and their text is wiped).
        self.popups_closing.extend(self.popups.drain(..).map(|p| p.window));
        // A cache request of this session will not answer (its task is dropped).
        self.cache = None;
        self.cache_busy = false;
        self.cache_error = None;
        self.cache_gen += 1;
        self.cache_quiet = false;
        self.cache_cap_confirm = None;
        self.cache_notice_hidden = None;
        self.notify_gen += 1;
        self.compose.clear();
        self.stash.clear();
        self.failed_edit.clear();
        self.edit_deadlines.clear();
        self.exploded.clear();
        self.deleted = Deletions::default();
        self.picker = None;
        self.picker_query.zeroize();
        self.reacji.clear_session();
        self.confirm_delete = None;
        self.kept_unread = None;
        self.reads.clear();
        self.read_retries.clear();
        self.new_chat = None;
        self.info = None;
        self.dialog = None;
        self.typing.clear();
        self.typing_sent = None;
        self.people = People::default();
        self.hovered = None;
        self.inbox = Loadable::default();
        self.inbox_removals.clear();
        self.inbox_badges.clear();
        self.threads.clear();
        self.outboxes.clear();
        self.outbox_state = outbox::OutboxState::default();
        self.clear_files();
        self.drafts.clear();
        self.undo.clear();
        self.composer_versions.clear();
        self.search = None;
        self.all = None;
        self.all_from.zeroize();
        self.all_from_open = false;
        self.all_from_scroll = 0.0;
        self.all_error = None;
        self.all_options_open = false;
        self.filter_active = false;
        self.bot_cmds.clear();
        self.bot_cmds_req.clear();
        self.suggest_sel = 0;
        self.suggest_closed = None;
        self.mention_members.clear();
        self.reset_mention_names(true);
        self.selected = None;
        self.me.clear();
        self.device = None;
        self.confirm_logout = false;
        self.logout_check = None;
        self.logout_recovery = None;
        self.logout_busy = false;
        self.logout_error = None;
    }

    fn set_connection(&mut self, c: Connection) -> Task<Msg> {
        // The initial Connected push may predate our subscription. Remember an
        // observed outage even if was_connected is still false (Connecting can
        // arrive between Offline and Connected).
        if c == Connection::Offline && !self.startup_retry.initialized && self.inbox.loading() {
            self.startup_retry.refresh_after_inbox = true;
        }
        if c == Connection::Offline { self.policies_stale.get_or_insert_default(); }
        let reconnected = c == Connection::Connected && self.connection != c && self.was_connected;
        self.was_connected |= c == Connection::Connected;
        self.connection = c;
        if c == Connection::Connected && self.startup_retry.stopped { return Task::none(); }
        // Explicit chat navigation can load a window before the initial inbox.
        if reconnected { return self.resync(); }
        if c == Connection::Connected && !self.startup_retry.initialized {
            if !self.inbox.loading() && self.session.is_some()
                && matches!(self.screen, Screen::Main) && !self.suspended
                && !self.logout_busy && !self.secret_clip.closing {
                return self.load_inbox();
            }
            return Task::none();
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
        if self.embedded && matches!(self.screen, Screen::Setup(_) | Screen::Unlock(_)) { return Task::none(); }
        let b = self.backend.clone();
        match &mut self.screen {
            Screen::Setup(f) if !f.busy => {
                if f.a.chars().count() < MIN_PASSWORD {
                    f.error = Some(format!("Password must be at least {MIN_PASSWORD} characters."));
                } else if f.a != f.b {
                    f.error = Some("Passwords don't match.".into());
                } else {
                    f.busy = true;
                    let request = b.create_vault(Zeroizing::new(f.a.clone()));
                    return self.credential(request, Msg::SetupDone);
                }
            }
            Screen::Unlock(f) if f.lock_failed && !f.busy => return Task::done(Msg::Lock),
            Screen::Unlock(f) if !f.busy && !f.a.is_empty() => {
                f.busy = true;
                let request = b.unlock(Zeroizing::new(std::mem::take(&mut f.a)));
                return self.credential(request, Msg::Unlocked);
            }
            Screen::Login(f) if !f.busy && f.device => return self.submit_device_login(),
            Screen::Login(f) if !f.busy => {
                // Paper-key-only logins are made by kbcli only (vaults in that mode still open).
                let device = if let Err(e) = kbcore::provision::check_device_name(&f.c) {
                    f.error = Some(e.to_string().trim_start_matches("login: ").to_string());
                    return Task::none();
                } else {
                    Some(f.c.trim().to_string())
                };
                f.busy = true;
                let paper = Zeroizing::new(f.b.split_whitespace().collect::<Vec<_>>().join(" "));
                let request = b.login(f.a.clone(), paper, device);
                return self.credential(request, Msg::LoggedIn);
            }
            _ => {}
        }
        Task::none()
    }

    fn on_event(&mut self, ev: Event) -> Task<Msg> {
        match ev {
            Event::Connection(c) => return Task::batch([self.set_connection(c), self.mark_read()]),
            Event::HistoryDeleted(id, upto) => self.purge_history(&id, upto),
            Event::ThreadStale(id) => {
                self.note_stale_conversation(&id);
                self.retire_deferred_notifications(|conv| conv == &id);
                let Some(t) = self.threads.get_mut(&id) else { return Task::none() };
                t.previewed = true;
                // A detached window already needs a newer page before it can show
                // live messages. Preserve its viewport unless a pre-gap fetch could
                // still attach it to the live tail.
                if t.newer && !t.msgs.loading() && !t.fetching_window() {
                    return Task::none();
                }
                // Treat the old rows like a cached preview, including on failure.
                // Supersede any request which might have started before the gap.
                return if self.selected.as_ref() == Some(&id) {
                    self.load_thread(id)
                } else {
                    self.background(id)
                };
            }
            Event::NewMessage(id, mut m) | Event::Changed(id, mut m) if self.deleted.by_history(&id, m.id) => {
                window::wipe(&mut m);
                return Task::none();
            }
            Event::Changed(id, m) => {
                let gone = matches!(m.body, Body::Exploded { .. }).then_some(m.id);
                self.changed(&id, &m);
                if let Some(t) = self.threads.get_mut(&id) {
                    t.change(m);
                }
                if let Some(m) = gone {
                    self.purge_exploded(&id, m);
                }
            }
            Event::UnreadTotal(id, total) => {
                self.record_inbox_total(&id, total);
                self.attention_total(&id, total);
                self.unread_total_update(&id, total);
            }
            Event::Unread(id, n) => {
                self.record_inbox_count(&id, n);
                self.attention_badge(&id);
                if let Some(c) = self.conv_mut(&id) {
                    c.unread_count = n;
                }
                self.read_server_update(&id, None);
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
                // A first message's summary can be lost (a reconnect while it loads and a
                // failed inbox refresh): fetch the chat again in a bounded retry.
                self.note_stale_conversation(&id);
                self.note_attention(&id, &m);
                let notified = self.notify(&id, &m);
                // A message ends its sender's typing.
                if let Some(v) = self.typing.get_mut(&id) {
                    v.retain(|(u, _)| *u != m.sender);
                }
                let open = self.selected.as_ref() == Some(&id);
                // A newer message ends "Mark as unread": the open conversation is read again
                // (not a late or repeated push of one that was loaded then).
                self.kept_unread.take_if(|(k, tail)| *k == id && m.id > *tail);
                let new = m.id;
                let mut task = Task::none();
                if let Some(t) = self.threads.get_mut(&id) {
                    t.note_during(&m);
                    if !t.has_live_tail() {
                        // Keep pushes for a fetch in flight. Otherwise the next synced
                        // page will supply them along with any missed messages.
                        t.msgs.push_pending(m);
                    } else {
                        let appended = t.msgs.data.as_ref().is_some_and(|d| d.last().is_none_or(|l| l.id < m.id));
                        t.msgs.push(m);
                        // Reading history: the view stays put (at the bottom, the anchor
                        // follows the new message by itself).
                        if open && appended && t.from_bottom > STICK_PX {
                            task = self.keep_view_below(&id, new);
                        }
                    }
                    self.read_server_update(&id, Some(new));
                }
                return Task::batch([task, self.bound(&id), self.mark_read(), notified]);
            }
            Event::ConvUpdated(s) => self.apply_summary(s),
            Event::Policy { conv, muted, notifications } => self.apply_chat_policy(&conv, muted, notifications),
            Event::ConvMetadataUpdated(s) => self.apply_metadata_summary(s),
            // Events were lost: refetch.
            Event::Resync => return self.resync(),
            Event::TeamWarning(w) => self.banner = Some(w),
            Event::TeamWarningCleared(w) => {
                if self.banner.as_ref() == Some(&w) { self.banner = None; }
            }
            Event::DeviceRevoked(token) => return self.on_revoked(RevokedMsg::Detected(token)),
        }
        self.mark_read()
    }
}

/// Message `m` explodes here: its plaintext is wiped.
fn explode(m: &mut ChatMessage) {
    // One this device had no key for no longer says so (as the core shows it); any other
    // warning stays.
    if let (Body::Placeholder(s), Verification::Warning(w)) = (&m.body, &m.verification)
        && kbcore::chat::no_key_here(s)
        && let Some(rest) = w.strip_prefix(kbcore::client::NOT_OPENED_HERE)
    {
        let rest = rest.strip_prefix("; ").unwrap_or(rest);
        m.verification = if rest.is_empty() { Verification::Verified } else { Verification::Warning(rest.into()) };
    }
    window::wipe(m);
    m.body = Body::Exploded { by: None };
    m.reactions.clear();
}

/// `m` of `conv` as last seen: a message seen exploded or deleted stays so (and loses its
/// plaintext) even if `m` was fetched before that.
pub(crate) fn settle(
    exploded: &std::collections::HashSet<(ConvId, MsgId)>,
    deleted: &Deletions,
    conv: &ConvId,
    mut m: ChatMessage,
) -> ChatMessage {
    let key = (conv.clone(), m.id);
    if exploded.contains(&key) && !matches!(m.body, Body::Exploded { .. }) {
        explode(&mut m);
    } else if deleted.contains(&key) && !matches!(m.body, Body::Deleted) {
        window::wipe(&mut m);
        m.body = Body::Deleted;
    }
    settle_quoted_parent(exploded, deleted, conv, &mut m);
    m
}

/// Retire the deleted rows and only the quoted parent of a surviving reply.
fn keep_history(message: &mut ChatMessage, upto: MsgId) -> bool {
    if message.id < upto {
        window::wipe(message);
        return false;
    }
    if let Some(parent) = message.reply_to.as_ref().map(|r| r.id).filter(|id| *id < upto) {
        forget_quoted_parent(message, parent);
    }
    true
}

fn forget_quoted_parent(message: &mut ChatMessage, parent: MsgId) -> bool {
    let Some(reply) = message.reply_to.as_mut().filter(|reply| reply.id == parent) else { return false };
    if let Some((_, mut plaintext)) = reply.parent.take() {
        plaintext.zeroize();
        true
    } else { false }
}

fn settle_quoted_parent(
    exploded: &std::collections::HashSet<(ConvId, MsgId)>,
    deleted: &Deletions,
    conv: &ConvId,
    message: &mut ChatMessage,
) {
    let Some(parent) = message.reply_to.as_ref().map(|reply| reply.id) else { return };
    let key = (conv.clone(), parent);
    if exploded.contains(&key) || deleted.contains(&key) { forget_quoted_parent(message, parent); }
}

/// The thread is bottom-anchored, so offset 0 is the newest message.
fn to_bottom<T>(conv: &ConvId) -> Task<T> {
    operation::snap_to(thread_id(conv), scrollable::RelativeOffset::START)
}

/// A delayed page may focus its own composer only if no field now owns focus.
/// Query the actual widget tree, including unnamed inputs, then focus within
/// the rendered navigation's scope without an asynchronous message round trip.
fn focus_unclaimed_composer(scope: iced::widget::Id) -> Task<Msg> {
    use iced::advanced::widget::{Id, Operation, operation as widget_operation};
    use widget_operation::{Outcome, focusable::Focusable};
    struct Unclaimed { scope: Id, focused: bool }
    impl Operation for Unclaimed {
        fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) { visit(self); }
        fn focusable(&mut self, _: Option<&Id>, _: iced::Rectangle, state: &mut dyn Focusable) {
            self.focused |= state.is_focused();
        }
        fn finish(&self) -> Outcome<()> {
            if self.focused { Outcome::None } else {
                Outcome::Chain(Box::new(widget_operation::scope(self.scope.clone(),
                    widget_operation::focusable::focus(Id::new(COMPOSER_ID)))))
            }
        }
    }
    iced_runtime::task::effect(iced_runtime::Action::widget(Unclaimed { scope, focused: false }))
}

/// Shared by the Main view's input boundary and the subscription that owns the action.
pub(crate) fn window_shortcut(event: &iced::Event) -> Option<Msg> {
    let iced::Event::Keyboard(iced::keyboard::Event::KeyPressed { key, physical_key, modifiers, .. }) = event else { return None };
    if !modifiers.command() || modifiers.alt() { return None; }
    match key.to_latin(*physical_key) {
        Some('n') => Some(Msg::NewChat(true)),
        Some('f') => Some(Msg::Search(SearchMsg::Toggle)),
        Some('g' | 'G') => Some(Msg::Search(SearchMsg::Step(!modifiers.shift()))),
        _ => None,
    }
}

/// The undo, redo and word deletion keys of a focused multi-line editor ([`EditorKey`]). What
/// they change is decided when they are applied: earlier keys of the same batch may still
/// change the editor first.
pub(crate) fn editor_key(kp: &text_editor::KeyPress) -> Option<EditorKey> {
    if !matches!(kp.status, text_editor::Status::Focused { .. }) {
        return None;
    }
    if kp.modifiers.jump() {
        match kp.key {
            Key::Named(Named::Backspace) => return Some(EditorKey::DeleteWord(true)),
            Key::Named(Named::Delete) => return Some(EditorKey::DeleteWord(false)),
            _ => {}
        }
    }
    if !kp.modifiers.command() || kp.modifiers.alt() {
        return None;
    }
    match kp.key.to_latin(kp.physical_key) {
        Some('z' | 'Z') if kp.modifiers.shift() => Some(EditorKey::Redo),
        Some('z' | 'Z') => Some(EditorKey::Undo),
        Some('y' | 'Y') if !kp.modifiers.shift() => Some(EditorKey::Redo),
        // As in terminals: the word before the cursor.
        Some('w' | 'W') if !kp.modifiers.shift() => Some(EditorKey::DeleteWord(true)),
        _ => None,
    }
}

/// The actions that delete the word before (`backward`) or after the cursor of `content` as
/// it is now, or only its selection if that holds any text, as Ctrl+Backspace and Ctrl+Delete
/// do in single-line inputs.
pub(crate) fn word_deletion(content: &text_editor::Content, backward: bool) -> Vec<text_editor::Action> {
    use text_editor::{Action, Edit, Motion};
    use zeroize::Zeroize;
    let delete = Action::Edit(if backward { Edit::Backspace } else { Edit::Delete });
    // The selected text itself: a double-clicked word has its anchor at the cursor.
    let selected = content.selection().is_some_and(|mut s| {
        let any = !s.is_empty();
        s.zeroize();
        any
    });
    if selected {
        return vec![delete];
    }
    let cursor = content.cursor();
    // Word motions are visual, reversed on a right-to-left line (cosmic-text's `shape.rtl`).
    let rtl = content.line(cursor.position.line).is_some_and(|line| {
        let mut text = line.text.into_owned();
        let rtl = unicode_bidi::BidiInfo::new(&text, None).paragraphs.first().is_some_and(|p| p.level.is_rtl());
        text.zeroize();
        rtl
    });
    let motion = if backward != rtl { Motion::WordLeft } else { Motion::WordRight };
    // An empty word or line selection (a blank line clicked three times) keeps its mode while
    // extended, and would grow by whole words or lines: collapse it first.
    let collapse = cursor.selection.is_some().then_some(Action::Move(motion));
    collapse.into_iter().chain([Action::Select(motion), delete]).collect()
}

/// Composer keys: Enter sends, Shift+Enter inserts a newline; Up in an empty
/// composer edits our last message; Escape preserves unsaved edits.
pub fn composer_keys(empty: bool, composing: bool, suggesting: bool, mentioning: bool) -> impl Fn(text_editor::KeyPress) -> Option<text_editor::Binding<Msg>> {
    move |kp| {
        let focused = matches!(kp.status, text_editor::Status::Focused { .. });
        if focused && kp.modifiers.command() && !kp.modifiers.alt() {
            let format = match kp.key.to_latin(kp.physical_key) {
                Some('b' | 'B') => Some(Format::Bold),
                Some('i' | 'I') => Some(Format::Italic),
                Some('s' | 'S') => Some(Format::Strike),
                _ => None,
            };
            if let Some(format) = format { return Some(text_editor::Binding::Custom(Msg::Format(format))); }
        }
        if focused && empty && kp.modifiers.is_empty()
            && let Key::Named(key) = kp.key
            && let Some(key) = ScrollKey::from_named(key)
        {
            return Some(text_editor::Binding::Custom(Msg::ChatScroll(ChatScrollMsg::Composer(key))));
        }
        if focused && (suggesting || mentioning) && let Some(b) = commands::suggest_binding(&kp, mentioning) {
            return Some(b);
        }
        if focused {
            match kp.key {
                Key::Named(Named::Enter) if !kp.modifiers.shift() => return Some(text_editor::Binding::Custom(Msg::Send)),
                Key::Named(Named::ArrowUp) if empty && !composing => return Some(text_editor::Binding::Custom(Msg::EditLast)),
                // The window subscription owns Escape, including captured keys.
                Key::Named(Named::Escape) => return Some(text_editor::Binding::Custom(Msg::Ignore)),
                _ => {}
            }
        }
        text_editor::Binding::from_key_press(kp)
    }
}

/// A chain-active candidate alone is insufficient: the user must select the exact
/// surviving recovery method they can still use.
pub fn logout_allowed(check: Option<&Res<LogoutSafety>>, recovery: Option<&str>) -> bool {
    matches!(check, Some(Ok(safety)) if safety.allows(recovery))
}

/// Only our outer error prefix identifies a failure after the session closed. A remote
/// error's description may contain these words inside a refused safety check.
fn logout_deletion_failed(error: &str) -> bool {
    let error = error.strip_prefix("login: ").unwrap_or(error);
    error.strip_prefix(kbcore::client::LOGOUT_FAILED).is_some_and(|tail| tail.starts_with(':'))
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
pub(crate) mod tests {
    use super::*;

    #[test]
    fn recovered_team_audits_clear_only_the_warning_they_reported_in_this_session() {
        let mut a = app();
        drop(a.enter_main(Account { username: "me".into() }));
        let generation = a.session.as_ref().unwrap().generation;
        let warning = "test-team: box summary hash mismatch".to_string();
        let event = |generation, event| Msg::Data(generation, Box::new(Data::Event(event)));
        drop(a.update(event(generation, Event::TeamWarning(warning.clone()))));
        assert_eq!(a.banner.as_ref(), Some(&warning));
        drop(a.update(event(generation, Event::TeamWarningCleared("another-team: old warning".into()))));
        assert_eq!(a.banner.as_ref(), Some(&warning));
        drop(a.update(event(generation, Event::TeamWarningCleared(warning.clone()))));
        assert!(a.banner.is_none());
        a.banner = Some("A more recent operation failed".into());
        drop(a.update(event(generation, Event::TeamWarningCleared(warning.clone()))));
        assert_eq!(a.banner.as_deref(), Some("A more recent operation failed"));
        drop(a.enter_main(Account { username: "another_account".into() }));
        a.banner = Some(warning.clone());
        drop(a.update(event(generation, Event::TeamWarningCleared(warning.clone()))));
        assert_eq!(a.banner.as_ref(), Some(&warning), "an old session cannot dismiss the new account's warning");
    }

    #[test]
    fn a_cancelled_session_never_first_polls_its_backend_call() {
        use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
        let mut a = app();
        let (cancel, cancelled) = oneshot::channel();
        a.session = Some(Session { generation: 7, _cancel: cancel, cancelled: cancelled.shared() });
        let polled = Arc::new(AtomicUsize::new(0));
        let count = polled.clone();
        let session = a.session.as_ref().unwrap();
        let pending = session_call(session.generation, session.cancelled.clone(), async move {
            count.fetch_add(1, Ordering::SeqCst);
        }, |_| Data::Device(Err(BackendError("old call should never run".into()))));
        a.end_session();
        // The shared client may already hold a new account before iced first
        // polls the old task. The cancelled call must not enter that client.
        let (cancel, cancelled) = oneshot::channel();
        a.session = Some(Session { generation: 8, _cancel: cancel, cancelled: cancelled.shared() });
        assert!(matches!(pending.now_or_never(), Some(Msg::Ignore)));
        assert_eq!(polled.load(Ordering::SeqCst), 0);
        let session = a.session.as_ref().unwrap();
        let count = polled.clone();
        let current = session_call(session.generation, session.cancelled.clone(), async move {
            count.fetch_add(1, Ordering::SeqCst);
        }, |_| Data::Device(Err(BackendError("live call completed".into()))));
        assert!(matches!(current.now_or_never(), Some(Msg::Data(8, _))));
        assert_eq!(polled.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn hidden_accounts_and_other_tabs_never_mark_the_selected_chat_read() {
        let mut a = app();
        drop(a.enter_main(Account { username: "me".into() }));
        a.new_chat = None;
        let id = ConvId("c".into());
        a.selected = Some(id.clone());
        let mut conv = summary(&id);
        conv.max_id = 5;
        conv.unread = true;
        a.inbox.data = Some(vec![conv]);
        let mut thread = Thread::default();
        thread.msgs.data = Some(vec![text(5, "alice")]);
        a.threads.insert(id.clone(), thread);
        a.foreground = false;
        a.focused = true;
        assert!(!a.viewing_chat(&id));
        assert_eq!(a.mark_read().units(), 0);
        assert!(a.reads.is_empty());
        a.foreground = true;
        a.people.tab = Tab::Settings;
        assert_eq!(a.mark_read().units(), 0);
        assert!(a.reads.is_empty());
        let task = a.update(Msg::People(PeopleMsg::SetTab(Tab::Chat)));
        assert!(a.viewing_chat(&id));
        assert!(task.units() > 0 && !a.reads.is_empty());
    }

    #[test]
    fn account_badges_include_unread_chats_without_desktop_notification_counts() {
        let mut a = app();
        let mut conv = summary(&ConvId("silent".into()));
        conv.unread = true;
        conv.unread_count = 0;
        conv.unread_total = None;
        a.inbox.data = Some(vec![conv]);
        assert_eq!(a.account_unread_count(), 1);
        a.inbox.data.as_mut().unwrap()[0].unread_count = 4;
        assert_eq!(a.account_unread_count(), 4);
        let conv = &mut a.inbox.data.as_mut().unwrap()[0];
        conv.unread_count = 0;
        conv.unread_total = Some(17);
        assert_eq!(a.account_unread_count(), 17);
        a.inbox.data.as_mut().unwrap()[0].unread_total = Some(0);
        assert_eq!(a.account_unread_count(), 0, "an authoritative zero overrides an older unread flag");
    }

    #[test]
    fn logout_failure_classification_does_not_trust_embedded_remote_text() {
        assert!(logout_deletion_failed("login: Logging out failed: io: permission denied"));
        assert!(!logout_deletion_failed("login: Couldn't check that you can sign in again, so nothing was deleted (api: Logging out failed: remote text)"));
        assert!(!logout_deletion_failed("login: Logging out failed for an unrelated reason"));
    }

    #[test]
    fn stale_logout_completion_cannot_replace_a_newer_screen_or_attempt() {
        let mut a = app();
        a.screen = Screen::Main;
        a.generation = 4;
        a.logout_req = 8;
        a.logout_busy = true;
        drop(a.update(Msg::LoggedOut(3, 8, Ok(()))));
        drop(a.update(Msg::LoggedOut(4, 7, Ok(()))));
        assert!(matches!(a.screen, Screen::Main));
        assert!(a.logout_busy);
        // Locking cancels the attempt even before another session is established.
        a.end_session();
        a.screen = Screen::Unlock(Form::default());
        drop(a.update(Msg::LoggedOut(4, 8, Ok(()))));
        assert!(matches!(a.screen, Screen::Unlock(_)));
    }

    #[test]
    fn checked_logout_suppresses_notifications_until_it_is_refused_or_finished() {
        let mut a = app();
        let id = ConvId("c".into());
        let (cancel, cancelled) = oneshot::channel();
        a.session = Some(Session { generation: 1, _cancel: cancel, cancelled: cancelled.shared() });
        a.inbox.data = Some(vec![summary(&id)]);
        a.notify = Some(NotifyLevel::SenderOnly);
        a.focused = false;
        a.logout_busy = true;
        drop(a.notify(&id, &text(5, "alice")));
        assert!(a.popups.is_empty(), "a pending sign-out must suppress popup delivery too");
        a.logout_busy = false;
        drop(a.notify(&id, &text(5, "alice")));
        assert_eq!(a.popups.len(), 1);
    }

    #[test]
    fn warned_messages_are_notified_without_their_content() {
        let mut m = ChatMessage {
            id: 5,
            sender: "alice".into(),
            sender_device: "phone".into(),
            outbox_id: None,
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
            unread_total: Some(0),
            muted: false,
            notifications: Default::default(),
            hidden: false,
            left: false,
            read_upto: 0,
            max_id: 0,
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
            outbox_id: None,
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

    pub(crate) fn summary(id: &ConvId) -> ConvSummary {
        ConvSummary {
            id: id.clone(),
            name: "alice".into(),
            snippet: String::new(),
            snippet_warning: None,
            unread: false,
            unread_count: 0,
            unread_total: Some(0),
            muted: false,
            notifications: ChatNotifications { desktop: NotificationMode::AnyActivity, mobile: NotificationMode::AnyActivity, channel_wide: true },
            hidden: false,
            left: false,
            read_upto: 0,
            max_id: 0,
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

    pub(crate) fn text(id: MsgId, sender: &str) -> ChatMessage {
        ChatMessage {
            id,
            sender: sender.into(),
            sender_device: "d".into(),
            outbox_id: None,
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
    fn a_cached_thread_remains_a_preview_across_stale_completions_reloads_and_retries() {
        for scenario in ["stale", "reload", "retry"] {
            let (mut app, conv, _) = opened();
            app.threads.remove(&conv);
            app.selected = None;
            drop(app.load_thread(conv.clone()));
            let first = app.threads[&conv].msgs.in_flight.unwrap();
            if scenario == "stale" { drop(app.load_thread(conv.clone())); }
            let cached = app.threads[&conv].msgs.in_flight.unwrap();
            drop(app.on_data(Data::ThreadCached(conv.clone(), cached, Ok(Some((vec![text(4, "alice")], None))))));
            if scenario == "stale" {
                drop(app.on_data(Data::Thread(conv.clone(), first, Ok((vec![text(3, "alice")], None)))));
            } else {
                if scenario == "retry" {
                    drop(app.on_data(Data::Thread(conv.clone(), first, Err(BackendError("offline".into())))));
                }
                drop(app.load_thread(conv.clone()));
            }
            let thread = &app.threads[&conv];
            assert!(thread.previewed, "{scenario}");
            assert_eq!(thread.msgs.data.as_ref().unwrap()[0].id, 4);
            let current = thread.msgs.in_flight.unwrap();
            app.conv_mut(&conv).unwrap().unread = true;
            drop(app.on_data(Data::Thread(conv.clone(), current, Ok((vec![text(6, "alice")], None)))));
            let thread = &app.threads[&conv];
            assert!(!thread.previewed);
            assert_eq!(thread.new_after, Some(5), "the first synced page sets the unread marker");
            assert_eq!(thread.msgs.data.as_ref().unwrap().iter().map(|m| m.id).collect::<Vec<_>>(), [6]);
        }
    }

    #[test]
    fn a_successful_jump_replaces_a_cached_preview_left_by_a_failed_thread_load() {
        let (mut app, conv, _) = opened();
        app.threads.remove(&conv);
        drop(app.load_thread(conv.clone()));
        let request = app.threads[&conv].msgs.in_flight.unwrap();
        drop(app.on_data(Data::ThreadCached(conv.clone(), request, Ok(Some((vec![], None))))));
        drop(app.on_data(Data::Thread(conv.clone(), request, Err(BackendError("offline".into())))));
        assert!(app.threads[&conv].previewed);
        drop(app.jump_to(conv.clone(), 4, None));
        let (around, _) = app.threads[&conv].around.unwrap();
        drop(app.on_data(Data::Around(conv.clone(), around, Ok((vec![text(4, "alice")], None, None)))));
        assert!(!app.threads[&conv].previewed);
    }

    #[test]
    fn ctrl_backspace_and_ctrl_delete_delete_a_word_in_multiline_editors() {
        use iced::keyboard::{Modifiers, key};
        use text_editor::{Action, Content, Motion};
        let press = |named, modifiers, focused: bool| text_editor::KeyPress {
            key: Key::Named(named), modified_key: Key::Named(named),
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified), modifiers, text: None,
            status: if focused { text_editor::Status::Focused { is_hovered: false } } else { text_editor::Status::Active },
        };
        assert_eq!(editor_key(&press(Named::Backspace, Modifiers::CTRL, true)), Some(EditorKey::DeleteWord(true)));
        assert_eq!(editor_key(&press(Named::Delete, Modifiers::CTRL, true)), Some(EditorKey::DeleteWord(false)));
        let letter = |c: &str, modifiers| text_editor::KeyPress {
            key: Key::Character(c.into()), modified_key: Key::Character(c.into()),
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified), modifiers, text: None,
            status: text_editor::Status::Focused { is_hovered: false },
        };
        let ctrl_shift = Modifiers::CTRL | Modifiers::SHIFT;
        assert_eq!(editor_key(&letter("w", Modifiers::CTRL)), Some(EditorKey::DeleteWord(true)));
        assert_eq!(editor_key(&letter("z", Modifiers::CTRL)), Some(EditorKey::Undo));
        assert_eq!(editor_key(&letter("y", Modifiers::CTRL)), Some(EditorKey::Redo));
        assert_eq!(editor_key(&letter("Z", ctrl_shift)), Some(EditorKey::Redo));
        for (c, modifiers) in [("w", Modifiers::empty()), ("z", Modifiers::CTRL | Modifiers::ALT), ("b", Modifiers::CTRL), ("w", ctrl_shift)] {
            assert_eq!(editor_key(&letter(c, modifiers)), None, "{c} {modifiers:?}");
        }
        // Plain keys, other modifiers and an unfocused editor keep their usual meaning.
        assert_eq!(editor_key(&press(Named::Backspace, Modifiers::empty(), true)), None);
        assert_eq!(editor_key(&press(Named::Delete, Modifiers::SHIFT, true)), None);
        assert_eq!(editor_key(&press(Named::Backspace, Modifiers::CTRL, false)), None);
        assert_eq!(editor_key(&press(Named::ArrowLeft, Modifiers::CTRL, true)), None);
        let key = |content: &mut Content, backward| {
            for action in word_deletion(content, backward) { content.perform(action); }
        };
        let mut c = Content::with_text("hello big world");
        c.perform(Action::Move(Motion::DocumentEnd));
        key(&mut c, true);
        assert_eq!(c.text(), "hello big ");
        key(&mut c, true);
        assert_eq!(c.text(), "hello ");
        c.perform(Action::Move(Motion::DocumentStart));
        key(&mut c, false);
        assert_eq!(c.text().trim(), "");
        // On a second line, and only the selection when there is one.
        let mut c = Content::with_text("one two\nthree four");
        c.perform(Action::Move(Motion::DocumentEnd));
        key(&mut c, true);
        assert_eq!(c.text(), "one two\nthree ");
        c.perform(Action::Select(Motion::Left));
        c.perform(Action::Select(Motion::Left));
        key(&mut c, true);
        assert_eq!(c.text(), "one two\nthre");
        c.perform(Action::Move(Motion::DocumentStart));
        c.perform(Action::Select(Motion::Right));
        key(&mut c, false);
        assert_eq!(c.text(), "ne two\nthre");
        // A double-clicked word (its anchor at the cursor) is only that word.
        let mut c = Content::with_text("hello big world");
        for _ in 0.."hello b".len() { c.perform(Action::Move(Motion::Right)); }
        c.perform(Action::SelectWord);
        assert_eq!(c.selection().as_deref(), Some("big"));
        key(&mut c, true);
        assert_eq!(c.text(), "hello  world");
        // A triple-clicked blank line: only the line break goes, not a paragraph next to it.
        for backward in [true, false] {
            let mut c = Content::with_text("keep this paragraph\n\nnext paragraph");
            c.perform(Action::Move(Motion::Down));
            c.perform(Action::SelectLine);
            assert!(c.cursor().selection.is_some() && c.selection().unwrap_or_default().is_empty());
            key(&mut c, backward);
            assert_eq!(c.text(), "keep this paragraph\nnext paragraph", "backward: {backward}");
        }
        // Right to left: Backspace still deletes the word before the cursor (in reading order).
        let mut c = Content::with_text("שלום עולם טוב");
        c.perform(Action::Move(Motion::DocumentEnd));
        key(&mut c, true);
        assert_eq!(c.text(), "שלום עולם ");
        c.perform(Action::Move(Motion::DocumentStart));
        key(&mut c, false);
        assert_eq!(c.text().trim(), "עולם");
        // In the composer it applies to the draft as it is then: a selection made by an
        // earlier key of the same batch is what goes.
        let (mut app, conv, _) = opened();
        app.set_draft(&conv, "one two three");
        drop(app.update(Msg::Edit(Action::Move(Motion::DocumentEnd))));
        drop(app.update(Msg::Edit(Action::Select(Motion::WordLeft))));
        drop(app.update(Msg::EditorKey(EditorKey::DeleteWord(true))));
        assert_eq!(app.drafts[&conv].text(), "one two ");
        drop(app.update(Msg::EditorKey(EditorKey::DeleteWord(true))));
        assert_eq!(app.drafts[&conv].text(), "one ");
    }

    #[test]
    fn undo_and_redo_in_the_composer_end_where_the_draft_is_replaced() {
        let (mut app, conv, _) = opened();
        let typed = |app: &mut App, text: &str| for c in text.chars() {
            drop(app.update(Msg::Edit(text_editor::Action::Edit(text_editor::Edit::Insert(c)))));
        };
        app.set_draft(&conv, "");
        typed(&mut app, "hello world");
        // A word deleted with Ctrl+W, and bold formatting: one step each.
        drop(app.update(Msg::EditorKey(EditorKey::DeleteWord(true))));
        assert_eq!(app.drafts[&conv].text(), "hello ");
        // Undone, the word comes back as it was typed: not selected.
        drop(app.update(Msg::EditorKey(EditorKey::Undo)));
        typed(&mut app, "!");
        assert_eq!(app.drafts[&conv].text(), "hello world!");
        drop(app.update(Msg::EditorKey(EditorKey::Undo)));
        drop(app.update(Msg::EditorKey(EditorKey::Redo)));
        assert_eq!(app.drafts[&conv].text(), "hello world!");
        drop(app.update(Msg::EditorKey(EditorKey::Undo)));
        drop(app.update(Msg::EditorKey(EditorKey::DeleteWord(true))));
        assert_eq!(app.drafts[&conv].text(), "hello ");
        drop(app.update(Msg::Edit(text_editor::Action::SelectAll)));
        drop(app.update(Msg::Format(Format::Bold)));
        assert_eq!(app.drafts[&conv].text(), "*hello* ");
        let undo = |app: &mut App| drop(app.update(Msg::EditorKey(EditorKey::Undo)));
        undo(&mut app);
        assert_eq!(app.drafts[&conv].text(), "hello ");
        undo(&mut app);
        assert_eq!(app.drafts[&conv].text(), "hello world");
        drop(app.update(Msg::EditorKey(EditorKey::Redo)));
        assert_eq!(app.drafts[&conv].text(), "hello ");
        // Each conversation has its own history.
        let other = ConvId("d".into());
        drop(app.update(Msg::Select(other.clone())));
        undo(&mut app);
        assert_eq!(app.drafts.get(&other).map(|d| d.text()).unwrap_or_default().trim(), "");
        drop(app.update(Msg::Select(conv.clone())));
        undo(&mut app);
        assert_eq!(app.drafts[&conv].text(), "hello world");
        // A replaced draft (here: sent and cleared) cannot be undone back.
        app.set_draft(&conv, "");
        undo(&mut app);
        assert_eq!(app.drafts[&conv].text(), "");
        assert!(!app.undo.contains_key(&conv) || app.drafts[&conv].text().is_empty());
        // Nor anything after the session ends.
        typed(&mut app, "x");
        app.end_session();
        assert!(app.undo.is_empty());
    }

    #[test]
    fn a_cached_preview_offers_recent_messages_only_once_its_fresh_page_failed() {
        let (mut app, conv, _) = opened();
        app.threads.remove(&conv);
        drop(app.load_thread(conv.clone()));
        let request = app.threads[&conv].msgs.in_flight.unwrap();
        drop(app.on_data(Data::ThreadCached(conv.clone(), request, Ok(Some((vec![text(4, "alice")], None))))));
        assert!(app.threads[&conv].previewed && !app.threads[&conv].offers_recent());
        drop(app.on_data(Data::Thread(conv.clone(), request, Err(BackendError("offline".into())))));
        assert!(app.threads[&conv].offers_recent(), "the way to retry");
        drop(app.load_thread(conv.clone()));
        assert!(!app.threads[&conv].offers_recent());
        let request = app.threads[&conv].msgs.in_flight.unwrap();
        drop(app.on_data(Data::Thread(conv.clone(), request, Ok((vec![text(5, "alice")], None)))));
        assert!(!app.threads[&conv].offers_recent());
        // A window detached from the newest messages always offers them.
        app.threads.get_mut(&conv).unwrap().newer = true;
        assert!(app.threads[&conv].offers_recent());
    }

    /// An app with conversations `c` (open, messages 2..=5, all read) and `d`.
    fn opened() -> (App, ConvId, ConvId) {
        let mut a = app();
        drop(a.enter_main(Account { username: "me".into() }));
        a.new_chat = None;
        let (id, other) = (ConvId("c".into()), ConvId("d".into()));
        let mut c = summary(&id);
        (c.read_upto, c.max_id) = (5, 5);
        a.inbox.data = Some(vec![c, summary(&other)]);
        a.selected = Some(id.clone());
        let mut t = Thread::default();
        t.msgs.data = Some(vec![text(2, "alice"), text(3, "me"), text(4, "alice"), text(5, "alice")]);
        a.threads.insert(id.clone(), t);
        (a, id, other)
    }

    #[test]
    fn oversized_and_transformed_messages_stay_in_the_original_composer() {
        for original in ["x".repeat(10_001), "😀".repeat(2_501), format!("/shrug {}", "x".repeat(9_997))] {
            let (mut app, conv, _) = opened();
            let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
            app.backend = Handle(backend.clone());
            app.set_draft(&conv, &original);
            let exact = app.drafts[&conv].text();
            drop(app.update(Msg::Send));
            assert_eq!(app.drafts[&conv].text(), exact, "invalid text must remain fully editable");
            assert!(app.outboxes.is_empty() && backend.send_requests().is_empty());
            assert!(app.banner.as_deref().is_some_and(|message| message.contains("too long")));
        }
        let (mut app, conv, _) = opened();
        app.set_draft(&conv, "unfinished ordinary draft");
        drop(app.update(Msg::StartEdit(3)));
        app.set_draft(&conv, &"x".repeat(10_001));
        let exact = app.drafts[&conv].text();
        drop(app.update(Msg::Send));
        assert_eq!(app.drafts[&conv].text(), exact);
        assert_eq!(app.compose.get(&conv), Some(&Compose::Edit(3)));
        assert_eq!(app.stash[&conv].0.trim_end(), "unfinished ordinary draft");
    }

    #[tokio::test]
    async fn definitive_length_rejection_preserves_full_text_without_overwriting_new_work() {
        use iced_runtime::{Action, clipboard};
        for text in ["mentions expanded beyond the encoded limit".to_string(), "x".repeat(17 * 1024)] {
            let (mut app, conv, other) = opened();
            let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
            app.backend = Handle(backend.clone());
            app.set_draft(&conv, "newer unfinished draft");
            app.set_draft(&other, "another chat's text");
            let out = OutboxId([8; 16]);
            app.outboxes.insert(conv.clone(), vec![Outgoing::new(out, text.clone(), Some(2), Some(86_400), 1)]);
            drop(app.on_data(Data::SendTooLong(conv.clone(), out)));
            assert!(app.outboxes[&conv][0].rejected);
            drop(app.update(Msg::Resend(conv.clone(), out)));
            assert!(backend.send_requests().is_empty(), "known rejected payloads cannot be retried blindly");
            drop(app.update(Msg::RestoreOutgoing(conv.clone(), out)));
            assert_eq!(app.drafts[&conv].text().trim_end(), "newer unfinished draft");
            assert_eq!(app.outboxes[&conv][0].text, text);
            let mut effects = iced_runtime::task::into_stream(app.update(Msg::CopyOutgoing(conv.clone(), out))).unwrap();
            let mut copied = false;
            while let Some(action) = effects.next().await {
                if let Action::Clipboard(clipboard::Action::Write { contents, .. }) = action {
                    assert_eq!(contents, text);
                    copied = true;
                    break;
                }
            }
            assert!(copied, "full text is available even when its rendered preview is bounded");
            app.set_draft(&conv, "");
            app.explode.insert(conv.clone(), 30);
            drop(app.update(Msg::RestoreOutgoing(conv.clone(), out)));
            assert_eq!(app.explode.get(&conv), Some(&30), "restoring must not replace a newer shorter timer");
            assert_eq!(app.drafts[&conv].text().trim_end(), text);
            assert_eq!(app.compose.get(&conv), Some(&Compose::Reply(2)));
            assert!(app.outboxes[&conv].is_empty());
            assert_eq!(app.drafts[&other].text().trim_end(), "another chat's text");
        }
    }

    #[test]
    fn unavailable_reply_recovery_explicitly_detaches_the_parent_and_keeps_all_text() {
        use crate::app::press_test_util::PointerUi;
        use iced::mouse;
        let (mut app, conv, _) = opened();
        let out = OutboxId([42; 16]);
        let full = "first synthetic line\nsecond line\nlast line remains editable";
        app.outboxes.insert(conv.clone(), vec![Outgoing::new(out, full.into(), Some(2), None, 1)]);
        drop(app.on_data(Data::SendReplyUnavailable(conv.clone(), out)));
        assert!(app.outboxes[&conv][0].rejected && app.outboxes[&conv][0].reply_unavailable);
        assert_eq!(app.outboxes[&conv][0].reply_to, Some(2), "the retained attempt is not silently rewritten");
        let mut ui = PointerUi::new();
        let point = ui.label(&app, "Restore without reply");
        assert!(point.x < 1100.0 && point.y < 720.0, "recovery actions must fit the viewport: {point:?}");
        for event in [mouse::Event::ButtonPressed(mouse::Button::Left), mouse::Event::ButtonReleased(mouse::Button::Left)] {
            for message in ui.event(&app, event, point) { drop(app.update(message)); }
        }
        assert_eq!(app.drafts[&conv].text().trim_end(), full);
        assert!(!app.compose.contains_key(&conv), "even a stale visible parent must be detached explicitly");
        assert!(app.outboxes[&conv].is_empty());
    }

    #[test]
    fn legacy_oversized_outboxes_are_rejected_before_backend_retry_and_valid_limits_still_send() {
        let (mut app, conv, _) = opened();
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
        app.backend = Handle(backend.clone());
        let out = OutboxId([9; 16]);
        app.outboxes.insert(conv.clone(), vec![Outgoing::new(out, "x".repeat(10_001), None, None, 1)]);
        drop(app.update(Msg::Resend(conv.clone(), out)));
        assert!(app.outboxes[&conv][0].rejected && backend.send_requests().is_empty());
        app.set_draft(&conv, &"x".repeat(10_000));
        drop(app.update(Msg::Send));
        assert_eq!(backend.send_requests().len(), 1);
        assert!(app.drafts[&conv].is_empty());
        let (mut app, conv, _) = opened();
        app.set_draft(&conv, "/shrug /dm @alice secret");
        drop(app.update(Msg::Send));
        assert_eq!(app.drafts[&conv].text().trim_end(), "/shrug /dm @alice secret");
        assert!(app.outboxes.is_empty());
    }

    #[test]
    fn composer_versions_retire_old_modes_without_invalidating_another_chat() {
        let (mut app, conv, other) = opened();
        app.set_draft(&conv, "normal text");
        let normal = app.composer_context(&conv);
        app.set_draft(&other, "background replacement");
        assert!(app.composer_current(&normal));
        drop(app.update(Msg::StartReply(3)));
        assert!(!app.composer_current(&normal));
        let reply = app.composer_context(&conv);
        drop(app.update(Msg::CancelCompose));
        assert!(!app.composer_current(&reply));
        assert!(!app.composer_current(&normal), "returning to the same mode does not revive its old callbacks");
        let current = app.composer_context(&conv);
        app.end_session();
        assert!(!app.composer_current(&current));
    }

    #[test]
    fn search_escape_and_repeated_message_actions_preserve_a_working_edit() {
        let (mut app, conv, _) = opened();
        app.set_draft(&conv, "ordinary draft kept underneath");
        drop(app.update(Msg::StartEdit(3)));
        let unsaved = "first rewritten paragraph\nsecond rewritten paragraph";
        app.set_draft(&conv, unsaved);
        drop(app.search_update(SearchMsg::Toggle));
        drop(app.search_update(SearchMsg::Input("needle".into())));
        drop(app.update(Msg::CancelCompose));
        assert!(app.search.is_none(), "Escape must dismiss search before editing");
        assert_eq!(app.compose.get(&conv), Some(&Compose::Edit(3)));
        assert_eq!(app.drafts[&conv].text().trim_end(), unsaved);
        for action in [Msg::StartEdit(3), Msg::StartEdit(4), Msg::StartReply(4)] {
            drop(app.update(action));
            assert_eq!(app.compose.get(&conv), Some(&Compose::Edit(3)));
            assert_eq!(app.drafts[&conv].text().trim_end(), unsaved);
        }
        // A cleared global field still has focus and must consume Escape first.
        for query in ["needle", ""] {
            drop(app.update(Msg::Filter(query.into())));
            drop(app.update(Msg::CancelCompose));
            assert_eq!(app.compose.get(&conv), Some(&Compose::Edit(3)));
            assert_eq!(app.drafts[&conv].text().trim_end(), unsaved);
        }
        // Escape outside search must also leave dirty edits intact.
        drop(app.update(Msg::CancelCompose));
        assert_eq!(app.drafts[&conv].text().trim_end(), unsaved);
        assert_eq!(app.compose.get(&conv), Some(&Compose::Edit(3)));
        let origin = app.composer_context(&conv);
        drop(app.update(origin.wrap(Msg::DiscardCompose)));
        assert_eq!(app.drafts[&conv].text().trim_end(), "ordinary draft kept underneath");
        assert!(!app.compose.contains_key(&conv));
    }

    #[test]
    fn explicit_edit_cancellation_is_fenced_to_the_rendered_composer() {
        let (mut app, conv, other) = opened();
        app.set_draft(&conv, "ordinary draft");
        drop(app.update(Msg::StartEdit(3)));
        let old = app.composer_context(&conv);
        // Escape still dismisses an unchanged edit.
        drop(app.update(Msg::CancelCompose));
        assert!(!app.compose.contains_key(&conv));
        drop(app.update(Msg::StartEdit(3)));
        app.set_draft(&conv, "replacement edit");
        drop(app.update(old.wrap(Msg::DiscardCompose)));
        assert_eq!(app.compose.get(&conv), Some(&Compose::Edit(3)));
        assert_eq!(app.drafts[&conv].text().trim_end(), "replacement edit");
        let current = app.composer_context(&conv);
        app.selected = Some(other.clone());
        drop(app.update(current.wrap(Msg::DiscardCompose)));
        assert_eq!(app.compose.get(&conv), Some(&Compose::Edit(3)));
        app.selected = Some(conv.clone());
        drop(app.update(current.wrap(Msg::DiscardCompose)));
        assert_eq!(app.drafts[&conv].text().trim_end(), "ordinary draft");
        assert!(!app.compose.contains_key(&conv));
    }

    #[test]
    fn starting_a_reply_restores_the_original_draft_with_the_new_target() {
        for (original, replying) in [("", false), ("unfinished draft", false), ("unfinished reply", true)] {
            let (mut app, conv, _) = opened();
            app.set_draft(&conv, original);
            if replying { app.compose.insert(conv.clone(), Compose::Reply(2)); }
            drop(app.update_inner(Msg::StartEdit(3)));
            // An unchanged edit may be replaced by an explicit Reply action.
            drop(app.update_inner(Msg::StartReply(4)));

            assert_eq!(app.compose.get(&conv), Some(&Compose::Reply(4)));
            assert_eq!(app.drafts[&conv].text().trim_end(), original);
            assert!(!app.stash.contains_key(&conv));
        }
    }

    #[test]
    fn starting_a_reply_does_not_turn_a_promoted_failed_edit_into_a_new_reply() {
        for original in ["", "unfinished ordinary draft"] {
            for submit_recovery in [false, true] {
                let (mut app, conv, other) = opened();
                app.threads.get_mut(&conv).unwrap().msgs.push(text(6, "me"));
                app.set_draft(&conv, original);
                app.set_draft(&other, "other chat draft");
                // Submit A, then edit B while A's request is in flight.
                drop(app.update_inner(Msg::StartEdit(3)));
                app.set_draft(&conv, "failed edit text");
                drop(app.update_inner(Msg::Send));
                drop(app.update_inner(Msg::StartEdit(6)));
                app.set_draft(&conv, "unfinished edit B");
                drop(app.on_data(Data::Edited(conv.clone(), 3, "failed edit text".into(), None,
                    Err(BackendError("edit request failed".into())))));
                assert_eq!(app.failed_edit[&conv].len(), 1);

                drop(app.update_inner(Msg::StartReply(4)));
                assert_eq!(app.compose.get(&conv), Some(&Compose::Edit(6)), "a dirty edit cannot be replaced by Reply");
                assert_eq!(app.drafts[&conv].text().trim_end(), "unfinished edit B");
                assert_eq!(app.failed_edit[&conv].len(), 1, "the failed edit still awaits recovery");
                // Once B is unchanged, Reply can replace it and promote the failed
                // edit while keeping the reply target with the underlying draft.
                app.set_draft(&conv, "m6");
                drop(app.update_inner(Msg::StartReply(4)));

                assert_eq!(app.compose.get(&conv), Some(&Compose::Edit(3)), "recovery text must still be an edit");
                assert_eq!(app.drafts[&conv].text().trim_end(), "failed edit text");
                let (draft, compose) = &app.stash[&conv];
                assert_eq!(draft.trim_end(), original);
                assert_eq!(*compose, Some(Compose::Reply(4)));
                drop(app.update_inner(if submit_recovery { Msg::Send } else { Msg::DiscardCompose }));
                assert_eq!(app.compose.get(&conv), Some(&Compose::Reply(4)));
                assert_eq!(app.drafts[&conv].text().trim_end(), original);
                assert_eq!(app.drafts[&other].text().trim_end(), "other chat draft");
                assert!(!app.stash.contains_key(&conv) && app.failed_edit[&conv].is_empty());
                assert!(!app.has_outgoing(), "submitting the recovery edits A; it never sends A as a new reply");
            }
        }
    }

    #[test]
    fn gone_edit_targets_restore_the_draft_without_restoring_a_stashed_reply_to_them() {
        for deleted in [true, false] {
            let (mut app, conv, _) = opened();
            app.set_draft(&conv, "unfinished ordinary draft");
            app.compose.insert(conv.clone(), Compose::Reply(3));
            drop(app.update_inner(Msg::StartEdit(3)));
            app.set_draft(&conv, "unfinished edit");
            app.failed_edit.entry(conv.clone()).or_default().push_back((3, "older failed edit".into()));
            let mut gone = text(3, "me");
            gone.body = if deleted { Body::Deleted } else { Body::Exploded { by: None } };
            drop(app.on_data(Data::Event(Event::Changed(conv.clone(), gone))));

            assert!(!app.compose.contains_key(&conv));
            assert!(!app.stash.contains_key(&conv));
            assert!(app.failed_edit[&conv].is_empty());
            assert_eq!(app.drafts[&conv].text().trim_end(), "unfinished ordinary draft");
            assert_eq!(app.deleted.contains(&(conv.clone(), 3)), deleted);
            assert_eq!(app.exploded.contains(&(conv.clone(), 3)), !deleted);
        }
    }

    #[test]
    fn deletion_retires_matching_replies_and_failed_edits_without_changing_other_drafts() {
        let (mut app, conv, other) = opened();
        app.set_draft(&conv, "reply draft");
        app.set_draft(&other, "another chat's draft");
        app.compose.insert(conv.clone(), Compose::Reply(2));
        app.failed_edit.insert(conv.clone(), [(2, "gone edit".into()), (3, "unrelated edit".into())].into());
        let mut gone = text(2, "alice");
        gone.body = Body::Deleted;
        drop(app.on_data(Data::Changed(conv.clone(), Ok(vec![gone.clone()]))));
        assert!(!app.compose.contains_key(&conv));
        assert_eq!(app.failed_edit[&conv].iter().map(|(id, _)| *id).collect::<Vec<_>>(), [3]);
        assert_eq!(app.drafts[&conv].text().trim_end(), "reply draft");
        assert_eq!(app.drafts[&other].text().trim_end(), "another chat's draft");

        // A reply put aside for an unrelated active edit must not be restored either.
        app.failed_edit.clear();
        app.compose.insert(conv.clone(), Compose::Reply(2));
        drop(app.update_inner(Msg::StartEdit(3)));
        let editing = app.drafts[&conv].text();
        drop(app.on_data(Data::Changed(conv.clone(), Ok(vec![gone]))));
        assert_eq!(app.compose.get(&conv), Some(&Compose::Edit(3)));
        assert_eq!(app.drafts[&conv].text(), editing);
        app.end_edit(&conv);
        assert!(!app.compose.contains_key(&conv));
        assert_eq!(app.drafts[&conv].text().trim_end(), "reply draft");
    }

    #[test]
    fn a_late_edit_failure_cannot_reopen_a_deleted_target_after_its_thread_is_gone() {
        let (mut app, conv, _) = opened();
        drop(app.update_inner(Msg::StartEdit(3)));
        app.set_draft(&conv, "submitted edit");
        drop(app.update_inner(Msg::Send));
        let mut gone = text(3, "me");
        gone.body = Body::Deleted;
        drop(app.on_data(Data::Event(Event::Changed(conv.clone(), gone))));
        app.threads.remove(&conv);
        app.set_draft(&conv, "new ordinary draft");

        drop(app.on_data(Data::Edited(conv.clone(), 3, "submitted edit".into(), None, Err(BackendError("late failure".into())))));

        assert!(!app.compose.contains_key(&conv));
        assert!(!app.failed_edit.contains_key(&conv));
        assert_eq!(app.drafts[&conv].text().trim_end(), "new ordinary draft");
        assert!(app.banner.is_none());
    }

    #[test]
    fn a_stale_deleted_page_wipes_retained_copies_and_search_hits_before_it_is_rejected() {
        let (mut app, conv, _) = opened();
        drop(app.search_update(SearchMsg::Toggle));
        drop(app.search_update(SearchMsg::Input("m3".into())));
        drop(app.search_update(SearchMsg::Submit));
        assert_eq!(app.search.as_ref().unwrap().hits.len(), 1);
        let original = app.msg(&conv, 3).unwrap().clone();
        drop(app.load_thread(conv.clone()));
        let stale = app.threads[&conv].msgs.in_flight.unwrap();
        drop(app.load_thread(conv.clone()));
        let thread = app.threads.get_mut(&conv).unwrap();
        let current = thread.msgs.in_flight;
        thread.msgs.push_pending(original.clone());
        thread.below.insert(3, original.clone());
        thread.during.insert(3, original.clone());
        let mut gone = original.clone();
        gone.body = Body::Deleted;

        drop(app.on_data(Data::Thread(conv.clone(), stale, Ok((vec![gone], None)))));

        let thread = app.threads.get_mut(&conv).unwrap();
        assert_eq!(thread.msgs.in_flight, current, "the newer load remains in flight");
        assert!(thread.msgs.data.iter().flatten().filter(|message| message.id == 3).all(|message| message.body == Body::Deleted));
        assert!(thread.other_copies().filter(|message| message.id == 3).all(|message| message.body == Body::Deleted));
        assert!(app.search.as_ref().unwrap().hits.is_empty());
        assert!(app.deleted.contains(&(conv.clone(), 3)) && !app.exploded.contains(&(conv.clone(), 3)));
        drop(app.on_data(Data::Changed(conv.clone(), Ok(vec![original]))));
        assert_eq!(app.msg(&conv, 3).unwrap().body, Body::Deleted, "later old plaintext stays gone");
    }

    #[test]
    fn history_deletion_clears_copies_and_composer_targets_and_fences_late_pages() {
        let (mut app, conv, other) = opened();
        app.set_draft(&conv, "keep my draft");
        app.compose.insert(conv.clone(), Compose::Reply(2));
        app.enter_edit(&conv, 3, "editing");
        let mut reply = text(4, "alice");
        reply.reply_to = Some(ReplyRef { id: 2, parent: Some(("alice".into(), "old quote".into())), warnings: vec![] });
        let stale = || vec![text(2, "alice"), text(3, "me"), reply.clone(), text(5, "alice")];
        drop(app.load_thread(conv.clone()));
        let t = app.threads.get_mut(&conv).unwrap();
        let request = t.msgs.in_flight.unwrap();
        t.msgs.data = Some(stale());
        t.msgs.push_pending(text(3, "me"));
        t.below.insert(2, text(2, "alice"));
        t.during.insert(3, text(3, "me"));
        app.files.previews.insert((conv.clone(), 2), Preview::Loading);
        drop(app.on_data(Data::Event(Event::HistoryDeleted(conv.clone(), 4))));
        drop(app.on_data(Data::Event(Event::HistoryDeleted(conv.clone(), 3))));
        assert!(app.msg(&conv, 3).is_none());
        assert!(app.msg(&conv, 4).unwrap().reply_to.as_ref().unwrap().parent.is_none());
        assert!(app.threads.get_mut(&conv).unwrap().other_copies().all(|m| m.id >= 4));
        assert!(app.files.previews.is_empty());
        assert!(app.target_gone(&conv, 3) && !app.target_gone(&other, 3));
        assert!(!app.compose.contains_key(&conv));
        assert_eq!(app.drafts[&conv].text().trim_end(), "keep my draft");
        drop(app.on_data(Data::Thread(conv.clone(), request, Ok((stale(), Some(2))))));
        drop(app.on_data(Data::Event(Event::NewMessage(conv.clone(), text(3, "me")))));
        drop(app.on_data(Data::Sent(conv.clone(), OutboxId([3; 16]), Ok(text(3, "me")))));
        assert!(app.msg(&conv, 3).is_none());
        assert!(app.msg(&conv, 4).unwrap().reply_to.as_ref().unwrap().parent.is_none());

        // The cutoff belongs to the session, even before a window exists.
        drop(app.on_data(Data::Event(Event::HistoryDeleted(other.clone(), 4))));
        drop(app.load_thread(other.clone()));
        let request = app.threads[&other].msgs.in_flight.unwrap();
        drop(app.on_data(Data::ThreadCached(other.clone(), request, Ok(Some((stale(), None))))));
        assert!(app.msg(&other, 3).is_none() && app.msg(&other, 4).is_some());
        app.end_session();
        assert!(!app.target_gone(&conv, 3));
    }

    #[test]
    fn gone_parent_quotes_are_removed_without_changing_reply_bodies_or_other_chats() {
        for deleted in [true, false] {
            let (mut app, conv, other) = opened();
            let mut reply = text(5, "alice");
            reply.reply_to = Some(ReplyRef { id: 3, parent: Some(("me".into(), "parent plaintext".into())), warnings: vec![] });
            let thread = app.threads.get_mut(&conv).unwrap();
            thread.msgs.push(reply.clone());
            thread.msgs.push_pending(reply.clone());
            thread.below.insert(reply.id, reply.clone());
            thread.during.insert(reply.id, reply.clone());
            let mut another = Thread::default();
            another.msgs.data = Some(vec![reply.clone()]);
            app.threads.insert(other.clone(), another);
            let mut gone = text(3, "me");
            gone.body = if deleted { Body::Deleted } else { Body::Exploded { by: None } };

            drop(app.on_data(Data::Event(Event::Changed(conv.clone(), gone))));

            let shown = app.msg(&conv, reply.id).unwrap();
            assert_eq!(shown.body, reply.body);
            assert_eq!(shown.reply_to.as_ref().unwrap().id, 3);
            assert!(shown.reply_to.as_ref().unwrap().parent.is_none());
            assert!(app.threads.get_mut(&conv).unwrap().other_copies().filter(|message| message.id == reply.id)
                .all(|message| message.reply_to.as_ref().unwrap().parent.is_none()));
            assert_eq!(app.msg(&other, reply.id).unwrap().reply_to, reply.reply_to);
            // Future stale snapshots are sanitized too, even without the parent in them.
            drop(app.on_data(Data::Changed(conv.clone(), Ok(vec![reply.clone()]))));
            assert!(app.msg(&conv, reply.id).unwrap().reply_to.as_ref().unwrap().parent.is_none());
            assert!(settle(&app.exploded, &app.deleted, &conv, reply).reply_to.unwrap().parent.is_none());
        }
    }

    #[test]
    fn change_batch_order_cannot_reintroduce_a_gone_parents_quoted_plaintext() {
        for deleted in [true, false] {
            for parent_first in [true, false] {
                let (mut app, conv, _) = opened();
                let mut reply = text(8, "alice");
                reply.reply_to = Some(ReplyRef { id: 3, parent: Some(("me".into(), "parent plaintext".into())), warnings: vec![] });
                let mut gone = text(3, "me");
                gone.body = if deleted { Body::Deleted } else { Body::Exploded { by: None } };
                let messages = if parent_first { vec![gone, reply.clone()] } else { vec![reply.clone(), gone] };

                drop(app.on_data(Data::Changed(conv.clone(), Ok(messages))));

                let shown = app.msg(&conv, reply.id).unwrap();
                assert_eq!(shown.body, reply.body);
                assert_eq!(shown.reply_to.as_ref().unwrap().id, 3);
                assert!(shown.reply_to.as_ref().unwrap().parent.is_none(), "deleted={deleted}, parent_first={parent_first}");
            }
        }
    }

    /// Steps of a read-marker scenario on `opened()`.
    enum Step {
        MarkUnread(MsgId),
        /// The window gains focus (the open conversation is read if shown unread).
        Focus,
        /// The update in flight finishes.
        Done(ReadMarker, bool),
        /// An inbox fetch is requested now.
        Fetch,
        /// The fetch requested last returns `c` as (read_upto, max_id, unread, count).
        Snapshot(MsgId, MsgId, bool, u32),
        /// A pushed summary of `c`.
        Push(MsgId, MsgId, bool, u32),
        /// A new message from alice in `c` (with its count push).
        NewMsg(MsgId, u32),
        Select(&'static str),
        /// A pushed unread count of `c` alone.
        Count(u32),
        /// `c`'s loaded messages are dropped (a resync drops background threads).
        DropThread,
        /// Our send of this message completes.
        Sent(MsgId),
        /// Shown for `c`: (unread, count, read_upto), and whether an intent is kept.
        Expect(bool, u32, MsgId, bool),
        /// The update in flight and the one waiting.
        Queue(Option<ReadMarker>, Option<ReadMarker>),
    }

    fn run(name: &str, steps: Vec<Step>) {
        use Step::*;
        let (mut a, id, _) = opened();
        let srv = |r, m, u, n| {
            let mut s = summary(&ConvId("c".into()));
            (s.read_upto, s.max_id, s.unread, s.unread_count) = (r, m, u, n);
            s
        };
        let mut in_flight: Option<ReadMarker> = None;
        for (i, step) in steps.into_iter().enumerate() {
            let at = format!("{name}, step {i}");
            // The update the app sends next: what `Done` reports.
            let before = a.reads.get(&id).map(|s| (s.busy, s.next));
            match step {
                MarkUnread(from) => drop(a.update(Msg::MarkUnread(from))),
                Focus => drop(a.update(Msg::WindowFocus(true))),
                Done(op, ok) => {
                    assert_eq!(in_flight, Some(op), "{at}: in flight");
                    let r = if ok { Ok(()) } else { Err(BackendError("offline".into())) };
                    drop(a.on_data(Data::ReadMarker(id.clone(), op, r)));
                    in_flight = None;
                }
                Fetch => drop(a.load_inbox()),
                Snapshot(r, m, u, n) => {
                    let req = a.inbox.in_flight.expect("a fetch");
                    let other = a.conv(&ConvId("d".into())).cloned().unwrap();
                    drop(a.on_data(Data::Inbox(req, Ok(vec![srv(r, m, u, n), other]))));
                }
                Push(r, m, u, n) => drop(a.on_event(Event::ConvUpdated(srv(r, m, u, n)))),
                NewMsg(m, n) => {
                    drop(a.on_event(Event::NewMessage(id.clone(), text(m, "alice"))));
                    drop(a.on_event(Event::Unread(id.clone(), n)));
                }
                Select(c) => drop(a.update(Msg::Select(ConvId(c.into())))),
                Count(n) => drop(a.on_event(Event::Unread(id.clone(), n))),
                DropThread => drop(a.threads.remove(&id)),
                Sent(m) => drop(a.on_data(Data::Sent(id.clone(), OutboxId([m as u8; 16]), Ok(text(m, "me"))))),
                Expect(unread, count, read_upto, intent) => {
                    let c = a.conv(&id).unwrap();
                    assert_eq!((c.unread, c.unread_count, c.read_upto), (unread, count, read_upto), "{at}: shown");
                    assert_eq!(a.reads.get(&id).is_some_and(|s| s.intent.is_some()), intent, "{at}: intent");
                }
                Queue(current, next) => {
                    assert_eq!(in_flight, current, "{at}: in flight");
                    assert_eq!(a.reads.get(&id).and_then(|s| s.next), next, "{at}: waiting");
                }
            }
            // Track the update sent by this step (the mock never answers: `Done` does).
            let after = a.reads.get(&id).map(|s| (s.busy, s.next));
            if let Some((true, _)) = after
                && in_flight.is_none()
                && before.is_none_or(|(busy, _)| !busy)
            {
                in_flight = a.reads[&id].intent.map(|i| i.op);
            } else if let (Some((true, Some(n))), Some((true, None))) = (before, after) {
                // A finish sent the waiting one.
                in_flight = Some(n);
            }
        }
    }

    #[test]
    fn read_markers() {
        use ReadMarker::*;
        use Step::*;
        let cases: Vec<(&str, Vec<Step>)> = vec![
            ("mark unread, confirmed by a push", vec![
                MarkUnread(3), Expect(true, 3, 2, true), Queue(Some(Unread(3)), None),
                // Pushes and focus don't read it again while it stays open.
                Focus, Expect(true, 3, 2, true),
                Done(Unread(3), true), Expect(true, 3, 2, true),
                Push(2, 5, true, 3), Expect(true, 3, 2, false),
                Focus, Expect(true, 3, 2, false),
            ]),
            ("delayed older snapshot", vec![
                Fetch, MarkUnread(3), Done(Unread(3), true),
                // Requested before the update finished: it doesn't count.
                Snapshot(5, 5, false, 0), Expect(true, 3, 2, true),
                // Requested after: the server's view.
                Fetch, Snapshot(2, 5, true, 3), Expect(true, 3, 2, false),
            ]),
            ("delayed pre-write push", vec![
                MarkUnread(3), Push(5, 5, false, 0), Expect(true, 3, 2, true),
                Done(Unread(3), true),
                Push(5, 5, false, 0), Expect(true, 3, 2, true),
                Push(2, 5, true, 3), Expect(true, 3, 2, false),
            ]),
            ("new message during a pending read, server marker 2", vec![
                MarkUnread(3), Done(Unread(3), true), Push(2, 5, true, 3),
                Select("d"), Select("c"), Expect(false, 0, 5, true), Queue(Some(Read(5)), None),
                Select("d"),
                NewMsg(6, 4), Push(2, 6, true, 4), Expect(true, 1, 5, true),
                Done(Read(5), true), Expect(true, 1, 5, true),
                Push(5, 6, true, 1), Expect(true, 1, 5, false),
            ]),
            ("new message during a settled read, server marker 5", vec![
                MarkUnread(3), Done(Unread(3), true), Push(2, 5, true, 3),
                Select("d"), Select("c"), Done(Read(5), true), Expect(false, 0, 5, true),
                Select("d"),
                NewMsg(6, 1), Push(5, 6, true, 1), Expect(true, 1, 5, false),
            ]),
            ("new message during a pending unread", vec![
                MarkUnread(3), Select("d"),
                NewMsg(6, 1), Push(5, 6, true, 1), Expect(true, 4, 2, true),
                Done(Unread(3), true), Push(2, 6, true, 4), Expect(true, 4, 2, false),
            ]),
            ("a new message in the open conversation reads it", vec![
                MarkUnread(3), Done(Unread(3), true), Push(2, 5, true, 3),
                NewMsg(6, 4), Expect(false, 0, 6, true), Queue(Some(Read(6)), None),
            ]),
            ("failure", vec![
                MarkUnread(3), Done(Unread(3), false), Expect(false, 0, 5, false),
            ]),
            ("reselection while pending", vec![
                MarkUnread(3), Select("d"), Expect(true, 3, 2, true),
                Select("c"), Expect(false, 0, 5, true), Queue(Some(Unread(3)), Some(Read(5))),
                // Already the read's marker, but the unread is still to land: kept.
                Push(5, 5, false, 0), Expect(false, 0, 5, true),
                // The unread lands first: still shown read.
                Push(2, 5, true, 3), Expect(false, 0, 5, true),
                Done(Unread(3), true), Queue(Some(Read(5)), None), Expect(false, 0, 5, true),
                Done(Read(5), true), Push(5, 5, false, 0), Expect(false, 0, 5, false),
            ]),
            ("a failed read is dropped behind a later one", vec![
                MarkUnread(3), MarkUnread(4), Queue(Some(Unread(3)), Some(Unread(4))),
                Done(Unread(3), false), Queue(Some(Unread(4)), None), Expect(true, 2, 3, true),
            ]),
            ("confirmation needs an observation after the update finished", vec![
                Push(2, 5, true, 3), Focus, Queue(Some(Read(5)), None),
                // A fetch requested before the updates finish.
                Fetch,
                Done(Read(5), true), Expect(false, 0, 5, true),
                MarkUnread(3), Done(Unread(3), true), Expect(true, 3, 2, true),
                // The cached marker 2 (seen before) doesn't confirm; the old snapshot shows 5.
                Snapshot(5, 5, false, 0), Expect(true, 3, 2, true),
                Push(2, 5, true, 3), Expect(true, 3, 2, false),
            ]),
            ("unread past a read without loaded messages", vec![
                MarkUnread(3), Done(Unread(3), true), Push(2, 5, true, 3),
                Select("d"), Select("c"), Select("d"), Expect(false, 0, 5, true),
                DropThread, NewMsg(6, 4), Push(2, 6, true, 4), Expect(true, 1, 5, true),
            ]),
            ("a summary's count is not adjusted against its marker", vec![
                // Marker 5 with a count of 3 taken after an unread: not 3 + 3.
                MarkUnread(3), Push(5, 5, true, 3), Expect(true, 3, 2, true),
                Done(Unread(3), true), Push(5, 5, true, 3), Expect(true, 3, 2, true),
            ]),
            ("pushed counts don't mix with an older marker", vec![
                MarkUnread(3), Expect(true, 3, 2, true),
                Count(3), Expect(true, 3, 2, true),
                Done(Unread(3), true), Count(3), Expect(true, 3, 2, true),
                Push(2, 5, true, 3), Expect(true, 3, 2, false),
            ]),
            ("send completions", vec![
                MarkUnread(3),
                // Shown before marking: doesn't end it.
                Sent(5), Focus, Expect(true, 3, 2, true),
                // A newer one does: read again once it is pushed.
                Sent(6), NewMsg(6, 0), Expect(false, 0, 6, true),
            ]),
        ];
        for (name, steps) in cases {
            run(name, steps);
        }
    }

    #[test]
    fn marking_unread_moves_the_new_line_and_failure_undoes_it() {
        let (mut a, id, _) = opened();
        let _ = a.update(Msg::MarkUnread(3));
        let t = &a.threads[&id];
        assert_eq!((t.new_after, t.marked_unread), (Some(2), true));
        let _ = a.on_data(Data::ReadMarker(id.clone(), ReadMarker::Unread(3), Err(BackendError("offline".into()))));
        assert!(a.banner.as_deref().is_some_and(|b| b.contains("offline")));
        assert!(a.kept_unread.is_none());
        let t = &a.threads[&id];
        assert_eq!((t.new_after, t.marked_unread), (None, false));
    }

    #[test]
    fn shown_read_state() {
        use read::{ServerRead, shown};
        use ReadMarker::*;
        // Loaded messages 2..=6.
        let loaded = |lo: MsgId, hi: MsgId| (2..=6).filter(|m| *m > lo && *m <= hi).count() as u32;
        let s = |read_upto, max_id, unread, count| ServerRead { read_upto, max_id, unread, count, total: Some(count) };
        let cases = [
            (None, s(5, 6, true, 1), (5, true, 1)),
            (Some(Read(5)), s(5, 6, true, 1), (5, true, 1)),
            (Some(Read(5)), s(2, 6, true, 4), (5, true, 1)),
            (Some(Read(6)), s(2, 6, true, 4), (6, false, 0)),
            (Some(Read(4)), s(5, 6, true, 1), (5, true, 1)),
            (Some(Unread(3)), s(2, 6, true, 4), (2, true, 4)),
            (Some(Unread(3)), s(5, 6, true, 1), (2, true, 4)),
            (Some(Unread(3)), s(6, 6, false, 0), (2, true, 4)),
            (Some(Unread(6)), s(2, 6, true, 4), (5, true, 1)),
            // Nothing loaded: at least the message it was marked from.
            (Some(Unread(9)), s(9, 9, false, 0), (8, true, 1)),
        ];
        for (intent, server, want) in cases {
            assert_eq!(shown(intent, server, loaded), want, "{intent:?} over {server:?}");
        }
    }

    fn hit(u: &str) -> UserHit {
        UserHit { username: u.into(), full_name: None }
    }

    pub(crate) fn app() -> App {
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

    fn action_app() -> (App, std::sync::Arc<crate::mock::MockBackend>, ConvId, ConvId) {
        let (mut a, first, second) = opened();
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
        a.backend = Handle(backend.clone());
        drop(a.enter_main(Account { username: "me".into() }));
        a.new_chat = None;
        let mut t = Thread::default();
        t.msgs.data = Some(vec![text(3, "me")]);
        a.threads.insert(second.clone(), t);
        (a, backend, first, second)
    }

    #[test]
    fn leaving_the_viewed_chat_stops_typing_once_and_preserves_the_draft() {
        let (mut a, backend, first, second) = action_app();
        a.set_draft(&first, "unfinished first draft");
        drop(a.typing_update(&first, true));
        drop(a.typing_update(&first, true));
        assert_eq!(backend.typing_requests(), vec![(first.clone(), true)]);
        drop(a.update(Msg::Select(second.clone())));
        assert_eq!(backend.typing_requests(), vec![(first.clone(), true), (first.clone(), false)]);
        drop(a.update(Msg::Ignore));
        assert_eq!(backend.typing_requests().len(), 2);
        assert_eq!(a.drafts[&first].text(), "unfinished first draft");
        drop(a.typing_update(&second, true));
        assert_eq!(backend.typing_requests().last(), Some(&(second, true)));
    }

    #[test]
    fn losing_chat_visibility_stops_typing_and_hidden_chats_cannot_start_it() {
        for transition in [Msg::WindowFocus(false), Msg::ToggleAbout, Msg::People(PeopleMsg::SetTab(Tab::Settings))] {
            let (mut a, backend, first, _) = action_app();
            a.set_draft(&first, "draft retained");
            drop(a.typing_update(&first, true));
            drop(a.update(transition));
            assert_eq!(backend.typing_requests(), vec![(first.clone(), true), (first.clone(), false)]);
            drop(a.typing_update(&first, true));
            drop(a.update(Msg::Ignore));
            assert_eq!(backend.typing_requests().len(), 2);
            assert_eq!(a.drafts[&first].text(), "draft retained");
        }
        let (mut a, backend, first, _) = action_app();
        drop(a.typing_update(&first, true));
        drop(a.set_foreground(false, false));
        drop(a.typing_update(&first, true));
        assert_eq!(backend.typing_requests(), vec![(first.clone(), true), (first, false)]);
    }

    #[test]
    fn rendered_chat_actions_reject_another_conversation_and_session() {
        let (mut a, backend, first, second) = action_app();
        let old = a.conversation_context(&first);
        a.apply_summary(summary(&second));
        drop(a.update(Msg::Select(second.clone())));
        a.set_draft(&second, "a different conversation's draft");
        // Persist the test's direct model edit before measuring effects caused
        // by stale controls: routine recovery admission is legitimate work.
        drop(a.checkpoint_unsent());
        for event in [
            Msg::AskDelete(3), Msg::StartEdit(3), Msg::StartReply(3), Msg::MarkUnread(3),
            Msg::CopyText(3), Msg::CopyLink(3), Msg::JumpTo(3), Msg::Send,
            Msg::OpenPicker(first.clone(), 3), Msg::React(first.clone(), 3, ":tada:".into()),
        ] {
            assert_eq!(a.update(old.wrap(event)).units(), 0);
        }
        assert!(a.confirm_delete.is_none());
        assert!(a.compose.is_empty());
        assert!(a.outboxes.is_empty());
        assert!(backend.delete_requests().is_empty());
        assert!(backend.reaction_requests().is_empty());
        assert_eq!(a.drafts[&second].text().trim_end(), "a different conversation's draft");
        a.end_session();
        drop(a.enter_main(Account { username: "another_account".into() }));
        a.selected = Some(first.clone());
        assert_eq!(a.update(old.wrap(Msg::AskDelete(3))).units(), 0);
        assert!(a.confirm_delete.is_none());
        let current = a.conversation_context(&first);
        drop(a.update(current.wrap(Msg::StartReply(3))));
        assert_eq!(a.compose.get(&first), Some(&Compose::Reply(3)));
    }

    #[test]
    fn a_gone_message_retires_its_picker_and_queued_reaction_and_reply_actions() {
        for expired in [false, true] {
            let (mut a, backend, conv, other) = action_app();
            let origin = a.conversation_context(&conv);
            drop(a.update(origin.wrap(Msg::OpenPicker(conv.clone(), 3))));
            let picker = a.picker.clone().unwrap();
            drop(a.update(Msg::Reacji(picker.clone(), ReacjiMsg::Query("eyes".into()))));
            let recent = a.reacji.recent.clone();
            let gone = |id| {
                let mut m = text(id, "me");
                m.body = if expired { Body::Exploded { by: None } } else { Body::Deleted };
                m
            };
            for (chat, id) in [(other, 3), (conv.clone(), 2)] {
                drop(a.on_data(Data::Event(Event::Changed(chat, gone(id)))));
                assert_eq!(a.picker.as_ref(), Some(&picker));
            }
            drop(a.on_data(Data::Event(Event::Changed(conv.clone(), gone(3)))));
            assert!(a.picker.is_none(), "the target disappeared while the picker was open");
            drop(a.update(Msg::Reacji(picker.clone(), ReacjiMsg::Submit)));
            drop(a.update(Msg::Reacji(picker, ReacjiMsg::Pick(crate::emoji::by_name("eyes").unwrap()))));
            drop(a.update(origin.wrap(Msg::React(conv.clone(), 3, ":eyes:".into()))));
            drop(a.update(origin.wrap(Msg::OpenPicker(conv.clone(), 3))));
            drop(a.update(origin.wrap(Msg::StartReply(3))));
            assert!(a.picker.is_none() && !a.compose.contains_key(&conv));
            assert!(backend.reaction_requests().is_empty());
            assert_eq!(a.reacji.recent, recent);
            drop(a.update(origin.wrap(Msg::React(conv.clone(), 4, ":eyes:".into()))));
            assert_eq!(backend.reaction_requests(), [(conv, 4, ":eyes:".into())]);
        }
    }

    #[test]
    fn a_tombstone_from_an_obsolete_page_retires_only_the_matching_delete_confirmation() {
        let (mut a, backend, conv, other) = action_app();
        let origin = a.conversation_context(&conv);
        drop(a.update(origin.wrap(Msg::AskDelete(3))));
        let request = a.confirm_delete.as_ref().unwrap().request;
        for (chat, id) in [(other, 3), (conv.clone(), 2), (conv.clone(), 3)] {
            let mut gone = text(id, "me");
            gone.body = Body::Deleted;
            drop(a.on_data(Data::Older(chat, u64::MAX, Ok((vec![gone], None)))));
            if id == 2 { assert_eq!(a.confirm_delete.as_ref().unwrap().request, request); }
        }
        assert!(a.confirm_delete.is_none(), "the confirmed target has already been deleted");
        drop(a.update(Msg::ConfirmDelete(request)));
        drop(a.update(origin.wrap(Msg::AskDelete(3))));
        assert!(a.confirm_delete.is_none() && backend.delete_requests().is_empty());
    }

    #[test]
    fn deletion_confirmation_belongs_to_one_request_and_conversation() {
        let (mut a, backend, first, second) = action_app();
        let origin = a.conversation_context(&first);
        drop(a.update(origin.wrap(Msg::AskDelete(3))));
        let old = a.confirm_delete.as_ref().unwrap().request;
        drop(a.update(origin.wrap(Msg::AskDelete(5))));
        let current = a.confirm_delete.as_ref().unwrap().request;
        assert_ne!(old, current);
        assert_eq!(a.update(Msg::ConfirmDelete(old)).units(), 0);
        drop(a.update(Msg::CancelDelete(old)));
        assert_eq!(a.confirm_delete.as_ref().unwrap().request, current);
        assert!(backend.delete_requests().is_empty());
        drop(a.update(Msg::ConfirmDelete(current)));
        assert_eq!(backend.delete_requests(), [(first.clone(), 5)]);
        drop(a.update(origin.wrap(Msg::AskDelete(3))));
        let pending = a.confirm_delete.as_ref().unwrap().request;
        drop(a.update(Msg::Select(second)));
        assert!(a.confirm_delete.is_none());
        assert_eq!(a.update(Msg::ConfirmDelete(pending)).units(), 0);
        assert_eq!(backend.delete_requests(), [(first, 5)]);
    }

    #[test]
    fn rendered_team_permissions_reject_retargeted_panels_and_confirmations() {
        let (mut a, backend, first, second) = action_app();
        for (c, name) in a.inbox.data.iter_mut().flatten().zip(["alpha", "beta"]) {
            c.name = name.into();
            c.is_team = true;
            c.channel = Some("general".into());
        }
        drop(a.open_info(first, crate::teams::InfoTab::Members));
        let old = a.panel_context(a.info.as_ref().unwrap());
        let beta = a.conv(&second).unwrap().clone();
        a.apply_summary(beta);
        drop(a.update(Msg::Select(second.clone())));
        assert_eq!(a.update(old.wrap(Msg::Team(TeamMsg::SetRole("alice".into(), "admin".into())))).units(), 0);
        assert!(backend.team_role_requests().is_empty());
        let current = a.panel_context(a.info.as_ref().unwrap());
        drop(a.update(current.wrap(Msg::Team(TeamMsg::SetRole("alice".into(), "admin".into())))));
        assert_eq!(backend.team_role_requests(), [("beta".into(), "alice".into(), "admin".into())]);
        let operation = a.info.as_ref().unwrap().operation();
        drop(a.team_data(TeamData::Changed(operation, Ok(()))));
        let current = a.panel_context(a.info.as_ref().unwrap());
        drop(a.update(current.wrap(Msg::Team(TeamMsg::Ask(Some(crate::teams::Confirm::Remove("alice".into())))))));
        let first_confirmation = a.panel_context(a.info.as_ref().unwrap());
        drop(a.update(first_confirmation.wrap(Msg::Team(TeamMsg::Ask(Some(crate::teams::Confirm::Remove("bob".into())))))));
        assert_eq!(a.update(first_confirmation.wrap(Msg::Team(TeamMsg::Confirmed))).units(), 0);
        assert!(!a.info.as_ref().unwrap().busy);
        assert_eq!(a.info.as_ref().unwrap().confirm, Some(crate::teams::Confirm::Remove("bob".into())));
        let before_tab = a.panel_context(a.info.as_ref().unwrap());
        drop(a.update(before_tab.wrap(Msg::Team(TeamMsg::Tab(crate::teams::InfoTab::Settings)))));
        assert_eq!(a.update(before_tab.wrap(Msg::Team(TeamMsg::SetRole("alice".into(), "reader".into())))).units(), 0);
        assert_eq!(backend.team_role_requests().len(), 1);
        let old_session = a.panel_context(a.info.as_ref().unwrap());
        a.end_session();
        drop(a.enter_main(Account { username: "another_account".into() }));
        assert_eq!(a.update(old_session.wrap(Msg::Team(TeamMsg::SetRole("alice".into(), "owner".into())))).units(), 0);
        assert_eq!(backend.team_role_requests().len(), 1);
    }

    #[test]
    fn rendered_chat_panel_and_creation_actions_stop_during_orderly_quit() {
        let (mut a, backend, first, _) = action_app();
        let chat = a.conversation_context(&first);
        drop(a.update(chat.wrap(Msg::AskDelete(3))));
        let confirmation = a.confirm_delete.as_ref().unwrap().request;
        let c = a.inbox.data.as_mut().unwrap().first_mut().unwrap();
        c.name = "alpha".into();
        c.is_team = true;
        c.channel = Some("general".into());
        drop(a.open_info(first, crate::teams::InfoTab::Members));
        let panel = a.panel_context(a.info.as_ref().unwrap());
        drop(a.team_update(TeamMsg::Dialog(Some(crate::teams::DialogKind::Team))));
        let dialog = a.team_dialog_context(a.dialog.as_ref().unwrap());
        a.secret_clip.closing = true;
        assert_eq!(a.update(chat.wrap(Msg::AskDelete(5))).units(), 0);
        assert_eq!(a.update(Msg::ConfirmDelete(confirmation)).units(), 0);
        assert_eq!(a.update(panel.wrap(Msg::Team(TeamMsg::SetRole("alice".into(), "admin".into())))).units(), 0);
        assert_eq!(a.update(dialog.wrap(Msg::Team(TeamMsg::DialogName("too-late".into())))).units(), 0);
        assert_eq!(a.update(dialog.wrap(Msg::Team(TeamMsg::DialogSubmit))).units(), 0);
        assert_eq!(a.confirm_delete.as_ref().unwrap().request, confirmation);
        assert!(backend.delete_requests().is_empty() && backend.team_role_requests().is_empty());
        assert!(a.dialog.as_ref().unwrap().name.is_empty());
        assert!(!a.dialog.as_ref().unwrap().busy);
    }
}

#[cfg(test)]
mod focus_tests;
#[cfg(test)]
pub(crate) mod press_test_util;
