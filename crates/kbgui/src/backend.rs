//! The interface between the GUI and whatever does the actual work.
//!
//! The GUI only sees [`Backend`]: every call is an async future (run via
//! `iced::Task::perform`) and pushes arrive through [`Backend::events`]
//! (run as an `iced::Subscription`). `MockBackend` implements it with fake
//! data; the kbcore client will implement the same trait.

pub use kbcore::attachments::{FileVersion, SaveMode};
pub use kbcore::chat::notifications::{ChatNotifications, NotificationMode};
pub use kbcore::signup::Availability;
pub use kbcore::recovery::Snapshot as RecoverySnapshot;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::pin::Pin;
use std::sync::Arc;

use iced::futures::{Future, Stream};
use crate::scheduled::{ScheduleAction, ScheduleCommit, SchedulePoll, ScheduleSnapshot, ScheduledId};

/// Passwords and paper keys: wiped from memory when dropped.
pub type Secret = zeroize::Zeroizing<String>;
pub use kbcore::client::TeamJoinState;

/// Keep the acknowledgment tied to the exact phrase being displayed.
#[derive(Clone)]
pub struct CreatedPaperKey {
    pub id: String,
    pub phrase: Secret,
}

impl fmt::Debug for CreatedPaperKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedPaperKey").finish_non_exhaustive()
    }
}

/// Invitation metadata is advertised by Keybase; membership is verified separately.
#[derive(Clone, Debug)]
pub struct JoinPreview {
    pub name: String,
    pub inviter: Option<String>,
    pub invitation: bool,
    pub open: bool,
    pub already_member: bool,
    pub(crate) prepared: Option<kbcore::client::TeamJoinPreview>,
}

#[derive(Clone, Debug)]
pub struct JoinOutcome {
    pub name: String,
    pub state: TeamJoinState,
    pub conversation: Option<ConvSummary>,
    pub verification_error: Option<String>,
}

/// Acknowledged creation can have a failed metadata/description readback.
/// Keep that partial success separate from a request that never succeeded.
#[derive(Clone, Debug)]
pub struct CreationOutcome {
    pub id: ConvId,
    pub conversation: Option<ConvSummary>,
    pub warning: Option<String>,
}

impl From<ConvSummary> for CreationOutcome {
    fn from(conversation: ConvSummary) -> Self {
        Self { id: conversation.id.clone(), conversation: Some(conversation), warning: None }
    }
}

/// Definitive local refusals are distinct from ambiguous transport failures.
#[derive(Clone, Debug)]
pub enum SendOutcome {
    Sent(Box<ChatMessage>),
    TooLong,
    ReplyUnavailable,
    ExplodingBotUnsupported,
}

pub type BoxFuture<T, E = BackendError> = Pin<Box<dyn Future<Output = Result<T, E>> + Send>>;
pub type EventStream = Pin<Box<dyn Stream<Item = Event> + Send>>;
/// Replayed terminal identities, independent of the currently displayed account session.
pub type RevocationStream = Pin<Box<dyn Stream<Item = u64> + Send>>;

/// Opaque conversation id (hex conv id for the real backend).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConvId(pub String);

/// Message id within a conversation (server-assigned, increasing).
pub type MsgId = u64;

/// Client-generated id of an outgoing message, stable across retries so the
/// backend can dedupe (the real backend uses it as the chat outbox ID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OutboxId(pub [u8; 16]);

impl OutboxId {
    pub fn random() -> Self {
        let mut b = [0; 16];
        getrandom::fill(&mut b).expect("OS random number generator failed");
        Self(b)
    }
}

/// Unix time in milliseconds.
pub type Timestamp = i64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendError(pub String);

/// Preserve definitive account failures until startup retry admission is decided.
#[derive(Debug, Clone)]
pub struct InboxError {
    pub error: BackendError,
    pub retryable: bool,
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<E: std::error::Error> From<E> for BackendError {
    fn from(e: E) -> Self {
        Self(e.to_string())
    }
}

/// What exists on disk at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultState {
    /// First run: the user must choose a password.
    Missing,
    /// A vault exists and must be unlocked.
    Locked,
}

/// Result of unlocking: the account stored in the vault, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub username: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConvSummary {
    pub id: ConvId,
    /// Display name: team name, or comma-separated participants without self.
    pub name: String,
    pub snippet: String,
    /// The snippet's message has a verification warning (its content is left out).
    pub snippet_warning: Option<String>,
    pub unread: bool,
    /// Server-counted desktop-notifying unread messages; 0 if unknown. Separate from
    /// total unread, so mentions-only chats can be bold without orange attention.
    pub unread_count: u32,
    /// Total unread messages independent of desktop notification preferences; None unknown.
    pub unread_total: Option<u32>,
    /// Muted: no notifications.
    pub muted: bool,
    /// Per-device notification preferences synchronized by the Keybase chat server.
    pub notifications: ChatNotifications,
    /// Hidden from the inbox (until there is new activity); still found by the filter.
    pub hidden: bool,
    /// We left (or were removed from) this channel: it leaves the inbox.
    pub left: bool,
    /// Last message id the user has read (for the "new messages" line).
    pub read_upto: MsgId,
    /// The newest visible message id: the conversation is unread while it is past
    /// `read_upto`.
    pub max_id: MsgId,
    pub last_ts: Timestamp,
    pub is_team: bool,
    /// Channel name for big-team conversations.
    pub channel: Option<String>,
    /// The channel's description (team conversations).
    pub headline: Option<String>,
    /// Participants (including self) for 1:1 / group chats.
    pub participants: Vec<String>,
    /// Participants who reset their accounts and wait to be let back in.
    pub reset: Vec<String>,
    /// A public conversation.
    pub public: bool,
    /// Closed because this user reset (KBFS-era conversations); the conversation that replaced
    /// it, and the one it replaced.
    pub finalized_by: Option<String>,
    pub superseded_by: Option<ConvId>,
    pub supersedes: Option<ConvId>,
    /// The conversation's and its team's retention policies (server data).
    pub retention: Retention,
    /// Set when the conversation could not be verified/loaded; it is still listed.
    pub error: Option<String>,
}

pub use kbcore::chat::retention::{ConvKind, Policy, Retention};

impl ConvSummary {
    /// The exploding lifetime (seconds) the retention policy forces on what is sent here.
    pub fn forced_lifetime(&self) -> Option<u64> {
        self.retention.forced_lifetime()
    }

    /// Implicit-team chat, small team or big-team channel (for the retention notice).
    pub fn kind(&self) -> ConvKind {
        if self.channel.is_some() {
            ConvKind::BigTeam
        } else if self.is_team {
            ConvKind::SmallTeam
        } else {
            ConvKind::Adhoc
        }
    }
}

/// A file attached to a message (from its verified body; no keys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    pub filename: String,
    /// Caption; empty means "show the filename".
    pub title: String,
    /// Plaintext size in bytes.
    pub size: u64,
    pub mime_type: String,
    /// Image/video dimensions, if known.
    pub dims: Option<(u32, u32)>,
    /// There is a preview image, of these dimensions if known.
    pub preview: Option<Option<(u32, u32)>>,
    /// Uploaded (old clients posted a placeholder first).
    pub ready: bool,
}

/// A decoded image (RGBA, 8 bits per channel).
#[derive(Debug, Clone)]
pub struct Image {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Progress of a transfer (bytes done and total), then its result.
#[derive(Debug, Clone)]
pub enum Transfer<T> {
    Progress(u64, u64),
    Done(Result<T, BackendError>),
}

/// Dropping the stream cancels the transfer.
pub type TransferStream<T> = Pin<Box<dyn Stream<Item = Transfer<T>> + Send>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Text(String),
    Attachment(Attachment),
    /// Something we can't render (unsupported...), or why a message is unavailable.
    Placeholder(String),
    Deleted,
    /// An exploding message after its explosion; `by` exploded it early.
    Exploded { by: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verification {
    Verified,
    /// Shown, but with a warning (e.g. key revoked after the message was sent).
    Warning(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMessage {
    pub id: MsgId,
    /// Present only when the original message header was authenticated.
    pub outbox_id: Option<OutboxId>,
    pub sender: String,
    pub sender_device: String,
    pub ts: Timestamp,
    pub body: Body,
    pub edited: bool,
    pub verification: Verification,
    /// Emoji (shortcode such as `:+1:`) -> usernames who reacted.
    pub reactions: Vec<(String, Vec<String>)>,
    pub reply_to: Option<ReplyRef>,
    /// Exploding message: when it explodes (local clock).
    pub explode: Option<Timestamp>,
    /// The sender is a bot member of the team (the official "bot" icon next to the name).
    pub sender_is_bot: bool,
    /// The restricted bot this message was also encrypted for ("Encrypted for @bot").
    pub bot: Option<String>,
}

pub use kbcore::search::Query;

/// The local encrypted message cache.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheStatus {
    pub enabled: bool,
    /// Bytes on disk.
    pub bytes: u64,
    pub conversations: usize,
    pub messages: u64,
    /// The size cap (bytes).
    pub cap: u64,
    /// Full: history it would keep was evicted to stay under the cap, and it is still near
    /// it (`docs/protocol/cache.md` §5); since this time (ms).
    pub full: bool,
    pub full_since: Option<i64>,
    /// The vault file and the message cache's directory.
    pub vault: std::path::PathBuf,
    pub dir: std::path::PathBuf,
}

/// One page of a history search.
#[derive(Debug, Clone)]
pub struct SearchPage {
    /// The page's matching messages, oldest first.
    pub hits: Vec<ChatMessage>,
    /// Messages scanned in this page.
    pub scanned: usize,
    /// Time of the page's oldest message.
    pub oldest: Option<Timestamp>,
    /// Where the next page starts (`None`: the beginning was reached).
    pub next: Option<MsgId>,
}

pub type SearchStream = Pin<Box<dyn Stream<Item = Result<SearchPage, BackendError>> + Send>>;

pub use kbcore::search::all::{Cursor as AllCursor, Phase as AllPhase, Plan as AllPlan};
/// What the search across all conversations reports (its hits are messages as shown).
pub type AllEvent = kbcore::search::all::Event<ChatMessage>;
/// Dropping it stops the search at once.
pub type AllStream = Pin<Box<dyn Stream<Item = AllEvent> + Send>>;

/// Drive a search across all conversations as a stream: the search runs while the stream is
/// polled, and stops when it is dropped.
pub fn all_stream<S>(src: S, query: Query, plan: Option<AllPlan>, limit: usize) -> AllStream
where
    S: kbcore::search::all::Source<Msg = ChatMessage> + Send + 'static,
    S::Scan: 'static,
{
    use iced::futures::{StreamExt, stream};
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let run = async move {
        kbcore::search::all::run(&src, &query, plan, limit, &tx).await;
    };
    // The search yields nothing itself; it ends (dropping its sender) after its last event.
    let run = stream::once(run).filter_map(|_| async { None });
    let events = stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|e| (e, rx)) });
    Box::pin(stream::select(run, events))
}

/// The search's matching on shown messages: a text, or an attachment's caption or filename.
/// Exploding messages are never results (their text must not outlive them in a result list).
pub fn search_matches(q: &Query, m: &ChatMessage) -> bool {
    if m.explode.is_some() {
        return false;
    }
    let text = match &m.body {
        Body::Text(t) => t.as_str(),
        Body::Attachment(a) if a.title.is_empty() => a.filename.as_str(),
        Body::Attachment(a) => a.title.as_str(),
        _ => return false,
    };
    q.matches_text(&m.sender, m.ts, text)
}

/// A bot command advertised into a conversation (suggested after `!`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotCommand {
    /// The bot's username.
    pub bot: String,
    pub name: String,
    pub description: String,
    pub usage: String,
    /// Extended help: title and body (markdown).
    pub help: Option<(String, String)>,
    /// The bot may hear commands here (else: "Bot disabled from listening").
    pub listening: bool,
}

/// The bot commands of a conversation and the bots' display aliases.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BotCommands {
    pub commands: Vec<BotCommand>,
    /// Bot username -> alias (shown as "alias [username]").
    pub aliases: std::collections::BTreeMap<String, String>,
}

impl ChatMessage {
    /// An exploding message that has not exploded yet (its content stays in the thread view).
    pub fn live_exploding(&self) -> bool {
        self.explode.is_some() && !matches!(self.body, Body::Exploded { .. })
    }
}

/// The lifetimes the composer offers for exploding messages (seconds), as the official app.
pub const EXPLODE_LIFETIMES: [u64; 7] = kbcore::ephemeral::LIFETIMES;

/// The quoted parent of a reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyRef {
    pub id: MsgId,
    /// Sender and text; `None` if deleted or unavailable.
    pub parent: Option<(String, String)>,
    /// The parent's verification warnings.
    pub warnings: Vec<String>,
}

/// A user search result (server data: shown, and the username is verified when used).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserHit {
    pub username: String,
    pub full_name: Option<String>,
}

/// What desktop notifications may show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NotifyLevel {
    Full,
    #[default]
    SenderOnly,
    Off,
}

/// Team roles as the official client names them, most powerful first.
pub const ROLES: [&str; 4] = ["owner", "admin", "writer", "reader"];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TeamMember {
    pub username: String,
    /// `owner`, `admin`, `writer`, `reader` (or `bot`, `restricted_bot`). A channel
    /// list may also show `implicit_admin`, a verified admin of an ancestor team.
    pub role: String,
    /// The displayed incarnation and its last verified membership change.
    pub user_version: String,
    pub role_seqno: u64,
}

#[cfg(test)]
impl From<&str> for TeamMember {
    fn from(username: &str) -> Self {
        Self { username: username.into(), ..Default::default() }
    }
}

/// A team's members and description, as its info panel shows them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TeamInfo {
    pub name: String,
    pub description: String,
    /// Our role (`none` if we are not a member).
    pub my_role: String,
    pub members: Vec<TeamMember>,
    /// A membership change of ours did not apply; sending to the team is paused until it is
    /// redone or dismissed.
    pub failed_change: bool,
    /// A membership change of ours is not confirmed yet; sending to the team is paused.
    pub pending_change: bool,
    /// Subteams (full names).
    pub subteams: Vec<String>,
    /// We admin this subteam as an admin of a parent team.
    pub implicit_admin: bool,
    /// A failed team audit, to show on the team.
    pub warning: Option<String>,
}

impl TeamInfo {
    /// We may add, remove and change members.
    pub fn can_admin(&self) -> bool {
        self.implicit_admin || matches!(self.my_role.as_str(), "owner" | "admin")
    }

    /// Subteams have no owners.
    pub fn is_subteam(&self) -> bool {
        self.name.contains('.')
    }
}

/// A channel in the channel browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelInfo {
    pub conv: ConvId,
    pub name: String,
    pub headline: String,
    pub joined: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Connection {
    Connecting,
    Connected,
    Offline,
}

/// The device the app acts as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Our own device's name (empty in paper-key-only mode).
    pub name: String,
    /// Acting as the paper key, without a device of its own.
    pub paper_only: bool,
    /// A login or sign-up of this computer was interrupted: it is finished first.
    pub pending: bool,
}

/// A proof's state as the profile shows it (the official tracker's icons).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofStatus {
    Ok,
    /// Checked and failed (the reason).
    Failed(String),
    /// Not checked (why), e.g. a self-hosted proof in a background identify.
    Unchecked(String),
}

/// An identity proof of a user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofRow {
    /// `twitter`, `github`, `dns`, `https`, `mastodon.social`, ...
    pub service: String,
    /// Name on the service, or the domain.
    pub value: String,
    /// Where the proof can be seen.
    pub url: String,
    pub status: ProofStatus,
    /// How it differs from what we followed (e.g. "new", "CHANGED from ...").
    pub note: Option<String>,
    /// The difference breaks the follow (shown as a warning).
    pub breaks: bool,
}

/// A user's profile with their verified identity (sigchain, proofs, follow state).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Profile {
    pub username: String,
    /// Self-reported profile fields (not verified).
    pub full_name: String,
    pub bio: String,
    pub location: String,
    pub proofs: Vec<ProofRow>,
    /// Fingerprints of their PGP keys, formatted for display.
    pub pgp: Vec<String>,
    /// Cryptocurrency addresses (kind, address), Stellar included.
    pub crypto: Vec<(String, String)>,
    /// Their active devices (name, type).
    pub devices: Vec<(String, String)>,
    pub following: bool,
    pub following_since: Option<Timestamp>,
    /// We follow them and something changed for the worse since: what.
    pub problems: Vec<String>,
}

pub use kbcore::client::{FollowCounts, FollowDirection, FollowUser};

impl Profile {
    /// We follow them and their identity changed for the worse (the official warning).
    pub fn broken(&self) -> bool {
        self.following && !self.problems.is_empty()
    }
}

/// One of our devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRow {
    pub id: String,
    pub name: String,
    /// `desktop`, `mobile` or `backup` (paper key).
    pub typ: String,
    pub active: bool,
    pub unconfirmed: bool,
    pub revocation_pending: bool,
    pub added: Timestamp,
    pub revoked: Option<Timestamp>,
    pub last_used: Option<Timestamp>,
    /// The device this app is.
    pub current: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// A new message arrived.
    NewMessage(ConvId, ChatMessage),
    /// An existing message was edited, reacted to or deleted (same id).
    Changed(ConvId, ChatMessage),
    /// A verified administrator removed messages strictly below this ID.
    HistoryDeleted(ConvId, MsgId),
    /// Live delivery lost a message in this conversation.
    ThreadStale(ConvId),
    /// The unread badge count of a conversation changed.
    Unread(ConvId, u32),
    /// Total unread visible messages, including messages that do not notify on desktop.
    UnreadTotal(ConvId, Option<u32>),
    /// Someone started or stopped typing.
    Typing(ConvId, String, bool),
    /// Inbox metadata changed (new conversation, snippet, unread state).
    ConvUpdated(ConvSummary),
    /// A chat's current notification policy, sent before the pushed messages it decides.
    Policy { conv: ConvId, muted: bool, notifications: ChatNotifications },
    /// Preference/description or snippet updates cannot establish new membership.
    ConvMetadataUpdated(ConvSummary),
    Connection(Connection),
    /// Events were lost (the receiver lagged): refetch the inbox and threads.
    Resync,
    /// A team audit failed: a warning to show.
    TeamWarning(String),
    /// The exact team-audit warning that has recovered.
    TeamWarningCleared(String),
    DeviceRevoked(u64),
}

/// A device-to-device login in progress (kex2): this computer shows its secret phrase (and QR
/// code) for the other device, or takes the phrase the other device shows.
pub trait DeviceLoginOps: Send + Sync {
    /// This computer's secret phrase, for the other device (also what the QR code holds).
    fn phrase(&self) -> &str;
    /// The phrase shown by the other device.
    fn enter_phrase(&self, phrase: Secret) -> BoxFuture<()>;
    /// Runs until this computer is a device of the account, then logs in.
    fn finish(&self) -> BoxFuture<Account>;
    /// Stop: `finish` fails.
    fn cancel(&self);
}

#[derive(Clone)]
pub struct DeviceLogin(pub Arc<dyn DeviceLoginOps>);

impl fmt::Debug for DeviceLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceLogin(..)")
    }
}

pub use kbcore::devices::LogoutSafety;
#[cfg(test)]
pub use kbcore::devices::LogoutRecovery;

/// Whether this device can approve a new device ("Add a device").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddReadiness {
    Ready,
    /// The account's key-storage secret is missing (outdated if `changed`: the Keybase
    /// password changed since). The Keybase password gives it, unless the account has a
    /// random one (`random_password`): then this device was signed in by an older version and
    /// cannot add devices.
    /// `fetch_failed`: the login could not get it (else an older version never fetched it).
    NeedSecret { changed: bool, random_password: bool, fetch_failed: bool },
}

/// The device being added, as it introduced itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDevice {
    pub name: String,
    /// `desktop` or `mobile`.
    pub typ: String,
}

/// "Add a device" in progress (kex2, this device approving): show our phrase (and QR code)
/// for the new device or take the one it shows; `hello` waits for it, `finish` adds it once the
/// user confirmed.
pub trait AddDeviceOps: Send + Sync {
    fn phrase(&self) -> &str;
    /// The phrase shown by the new device.
    fn enter_phrase(&self, phrase: Secret) -> BoxFuture<()>;
    /// Waits for the new device; returns its name and type to confirm.
    fn hello(&self) -> BoxFuture<NewDevice>;
    /// Add it (`true`: counter-sign and wait for it on our sigchain) or turn it down.
    fn finish(&self, approve: bool) -> BoxFuture<NewDevice>;
    /// Stop waiting: `hello` fails.
    fn cancel(&self);
}

#[derive(Clone)]
pub struct AddDevice(pub Arc<dyn AddDeviceOps>);

impl fmt::Debug for AddDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AddDevice(..)")
    }
}

pub type OutgoingDeadline = (ConvId, OutboxId, std::time::Instant);

pub trait Backend: Send + Sync + 'static {
    /// Local encrypted unsent work. This never initializes a network session.
    fn recovered_work(&self) -> Result<RecoverySnapshot, BackendError> { Ok(RecoverySnapshot::default()) }
    /// Admission happens when called, before its future is polled. Account lock
    /// drains admitted work; completion confirms encryption and durable storage.
    fn checkpoint_recovery(&self, _snapshot: RecoverySnapshot) -> BoxFuture<()> { Box::pin(async { Ok(()) }) }
    fn recovery_write_failed(&self) -> bool { false }
    fn acknowledge_recovery_failure(&self) {}
    fn vault_state(&self) -> BoxFuture<VaultState>;
    /// First run: create the vault encrypted under `password`.
    fn create_vault(&self, password: Secret) -> BoxFuture<()>;
    /// Unlock the vault. `Ok(None)` means it holds no account yet (show login).
    fn unlock(&self, password: Secret) -> BoxFuture<Option<Account>>;
    /// Log in with a paper key: with `device_name`, provision this computer as a new device
    /// (the phrase is not kept); with `None`, act as the paper key itself (explicit choice).
    fn login(&self, username: String, paper_key: Secret, device_name: Option<String>) -> BoxFuture<Account>;
    /// Start logging in with another device of the account (a computer, or a phone if
    /// `phone`): this computer becomes a new device named `device_name`.
    fn device_login(&self, username: String, device_name: String, phone: bool) -> BoxFuture<DeviceLogin>;
    /// Sign-up: whether `username` can be had (`user/username_available`; local rules first).
    fn username_availability(&self, username: String) -> BoxFuture<Availability>;
    /// Create the account `username` with a random password and this computer as its first
    /// device `device_name` (docs/protocol/signup.md), then log in as it.
    fn signup(&self, username: String, device_name: String) -> BoxFuture<Account>;
    /// Make a paper key (signed by this device) and return its phrase, to be shown once.
    fn create_paper_key(&self) -> BoxFuture<CreatedPaperKey>;
    /// The account was created here and its paper key step is not done yet (kept in the vault,
    /// so it survives a restart).
    fn paper_key_prompt(&self) -> BoxFuture<bool>;
    /// Confirm this key was written down, or skip the sign-up step after the warning.
    fn paper_key_prompt_done(&self, saved: Option<String>) -> BoxFuture<()>;
    /// After unlocking: the account once usable. An interrupted provisioning is settled first;
    /// `Ok(None)` if it never added this computer (log in again). An error keeps it pending.
    fn finish_login(&self) -> BoxFuture<Option<Account>>;
    /// Local account after a failed login, including provisioning completed on disk.
    fn pending_login(&self) -> BoxFuture<Option<Account>> { Box::pin(async { Ok(None) }) }
    /// The device this app acts as.
    fn device(&self) -> BoxFuture<DeviceInfo>;
    /// Active recovery candidates; the user must select one they can still use.
    fn logout_safety(&self) -> BoxFuture<LogoutSafety>;
    /// Delete the vault (the device stays on the account, as with the official client), after
    /// rechecking the exact recovery method the user selected. Nothing is deleted
    /// without a still-active device or saved paper key selected explicitly.
    fn logout_checked(&self, recovery: Option<String>) -> BoxFuture<()>;
    /// Drop all secrets from memory and stop pushing events; `unlock` is needed
    /// again. The GUI waits for this before allowing a new unlock.
    fn lock(&self) -> BoxFuture<()>;
    /// The current unlocked account published a change whose durability is unknown.
    fn vault_write_failed(&self) -> bool { false }
    /// A known-revoked local vault, if any. Used to reject stale terminal UI messages.
    fn device_revocation(&self) -> Option<u64> { None }
    fn revocations(&self) -> RevocationStream { Box::pin(iced::futures::stream::empty()) }
    /// Wait for the core's exact terminal state; a late call must never lock a successor.
    fn wait_revoked_device(&self, _token: u64) -> BoxFuture<()> { Box::pin(async { Ok(()) }) }
    /// Remove only the confirmed revoked local vault, after an explicit UI confirmation.
    fn forget_revoked_device(&self, _token: u64) -> BoxFuture<()> {
        Box::pin(async { Err(BackendError("there is no revoked local vault to remove".into())) })
    }
    fn inbox(&self) -> BoxFuture<Vec<ConvSummary>, InboxError>;
    /// Complete desktop and total unread metadata, without fetching conversation history.
    fn unread_badges(&self) -> BoxFuture<Vec<kbcore::client::UnreadBadge>>;
    /// The most recent messages, oldest first, and the cursor for `older` (`None`: nothing
    /// older). The cursor is there even if no message of the page is shown.
    fn thread(&self, conv: ConvId) -> BoxFuture<(Vec<ChatMessage>, Option<MsgId>)>;
    /// The newest messages kept in the local encrypted message cache, without the network
    /// (`None`: nothing cached): shown while `thread` syncs.
    fn thread_cached(&self, conv: ConvId) -> BoxFuture<Option<(Vec<ChatMessage>, Option<MsgId>)>>;
    /// Whether the encrypted message cache is on, and its size.
    fn cache_status(&self) -> BoxFuture<CacheStatus>;
    /// Turn the message cache on or off (off deletes it at once).
    fn set_cache_enabled(&self, on: bool) -> BoxFuture<()>;
    /// Set the message cache's size cap (bytes); a lower one evicts at once.
    fn set_cache_cap(&self, cap: u64) -> BoxFuture<()>;
    /// Delete everything in the message cache.
    fn clear_cache(&self) -> BoxFuture<()>;
    /// Messages older than `before` (a message id or a cursor returned here), oldest first,
    /// and the cursor of the next page (`None`: the beginning was reached).
    fn older(&self, conv: ConvId, before: MsgId) -> BoxFuture<(Vec<ChatMessage>, Option<MsgId>)>;
    /// Messages newer than `after`, oldest first, and the cursor of the next newer page
    /// (`None`: the newest message was reached).
    fn newer(&self, conv: ConvId, after: MsgId) -> BoxFuture<(Vec<ChatMessage>, Option<MsgId>)>;
    /// The messages around message `id`, oldest first, with the cursors for `older` (`None`:
    /// the beginning) and `newer` (`None`: this reaches the newest message). It replaces what the
    /// backend holds of the conversation.
    fn around(&self, conv: ConvId, id: MsgId) -> BoxFuture<(Vec<ChatMessage>, Option<MsgId>, Option<MsgId>)>;
    /// Keep in memory only the messages with ids in `keep` (inclusive; `None`: forget the
    /// conversation's history). Pages load them again.
    fn trim(&self, conv: ConvId, keep: Option<(MsgId, MsgId)>) -> BoxFuture<()>;
    /// Search `conv`'s history back from `before` (`None`: from the newest message), a page at
    /// a time; the stream ends at the beginning. Dropping it stops the search at once.
    fn search(&self, conv: ConvId, query: Query, before: Option<MsgId>) -> SearchStream;
    /// Search every conversation (the inbox search's "Messages"): the message cache first,
    /// then the server, until `limit` hits; `plan` goes on with a stopped or paused search.
    fn search_all(&self, query: Query, plan: Option<AllPlan>, limit: usize) -> AllStream;
    /// Send `text` (a reply if `reply_to`); calling again with the same
    /// `outbox_id` is a retry and must not produce a second message.
    fn send(&self, conv: ConvId, outbox_id: OutboxId, text: String, reply_to: Option<MsgId>) -> BoxFuture<ChatMessage>;
    /// [`Backend::send`] as an exploding message that explodes `lifetime` seconds after it is
    /// sent.
    fn send_exploding(
        &self,
        conv: ConvId,
        outbox_id: OutboxId,
        text: String,
        reply_to: Option<MsgId>,
        lifetime: u64,
    ) -> BoxFuture<ChatMessage>;
    /// Preserve a typed local refusal while keeping ordinary backend errors unchanged.
    fn checked_send(&self, conv: ConvId, outbox_id: OutboxId, text: String,
        reply_to: Option<MsgId>, lifetime: Option<u64>) -> BoxFuture<SendOutcome> {
        let request = match lifetime {
            Some(seconds) => self.send_exploding(conv, outbox_id, text, reply_to, seconds),
            None => self.send(conv, outbox_id, text, reply_to),
        };
        Box::pin(async move { request.await.map(|message| SendOutcome::Sent(Box::new(message))) })
    }
    /// Effective local deadlines learned while preparing sends (including tighter retention
    /// first seen by the core). This reads an initialized session only, without networking.
    fn outgoing_deadlines(&self, requested: Vec<(ConvId, OutboxId)>, forget: Vec<(ConvId, OutboxId)>) -> BoxFuture<Vec<OutgoingDeadline>>;
    /// Local encrypted scheduled texts, overdue policy, and unread delivery receipts.
    fn schedule_snapshot(&self) -> BoxFuture<ScheduleSnapshot>;
    fn schedule_action(&self, action: ScheduleAction) -> BoxFuture<ScheduleCommit>;
    /// Deliver at most one due text through an already connected, unlocked account.
    fn schedule_poll(&self) -> BoxFuture<SchedulePoll>;
    fn schedule_notified(&self, id: ScheduledId) -> BoxFuture<()>;
    fn schedule_ack(&self, id: ScheduledId) -> BoxFuture<()>;
    /// Edit our message; returns its new state.
    fn edit(&self, conv: ConvId, id: MsgId, text: String) -> BoxFuture<Vec<ChatMessage>>;
    /// Delete our message; returns the messages that changed.
    fn delete(&self, conv: ConvId, id: MsgId) -> BoxFuture<Vec<ChatMessage>>;
    /// Toggle our reaction `emoji` (shortcode) on a message.
    fn react(&self, conv: ConvId, id: MsgId, emoji: String) -> BoxFuture<Vec<ChatMessage>>;
    fn typing(&self, conv: ConvId, typing: bool) -> BoxFuture<()>;
    fn notify_level(&self) -> BoxFuture<NotifyLevel>;
    /// Profile pictures of users (or teams), decoded and small: one entry per name, `None`
    /// for those without one (or whose picture failed).
    fn avatars(&self, teams: bool, names: Vec<String>) -> BoxFuture<Vec<(String, Option<Image>)>>;
    /// Settings → "Show profile pictures" (kept in the vault; on by default).
    fn avatars_shown(&self) -> BoxFuture<bool>;
    fn set_avatars_shown(&self, on: bool) -> BoxFuture<()>;
    /// The emoji most recently picked as reactions (short names, newest first; kept in the
    /// account's vault).
    fn recent_emoji(&self) -> BoxFuture<Vec<String>>;
    /// Emoji `name` (a short name) was just picked as a reaction.
    fn emoji_used(&self, name: String) -> BoxFuture<()>;
    fn set_notify_level(&self, level: NotifyLevel) -> BoxFuture<()>;
    fn mark_read(&self, conv: ConvId, upto: MsgId) -> BoxFuture<()>;
    /// "Mark as unread": message `from` becomes the first unread one.
    fn mark_unread(&self, conv: ConvId, from: MsgId) -> BoxFuture<()>;
    /// The bot commands advertised into a conversation.
    fn bot_commands(&self, conv: ConvId) -> BoxFuture<BotCommands>;
    /// Search Keybase users by name.
    fn search_users(&self, query: String) -> BoxFuture<Vec<UserHit>>;
    /// Self-reported display names for a bounded set of known usernames, without proof checks.
    fn user_display_names(&self, usernames: Vec<String>) -> BoxFuture<Vec<UserHit>>;
    /// Open the 1:1 or group chat with `usernames` (and us), creating it if needed.
    fn new_conversation(&self, usernames: Vec<String>) -> BoxFuture<ConvSummary>;
    /// Existing canonical private conversation, with no remote creation.
    fn find_conversation(&self, usernames: Vec<String>) -> BoxFuture<Option<ConvSummary>>;
    /// The decrypted and verified preview of an attachment, decoded. Memory only.
    fn attachment_preview(&self, conv: ConvId, id: MsgId) -> BoxFuture<Image>;
    /// Download, verify and decrypt an attachment to `dest`: replacing it (`Replace`, only with
    /// the user's consent), creating exactly it (`New`, fails if it exists), or never
    /// overwriting (`Unique`: `name (n).ext` if taken). `Replace` writes a temporary sibling, the others the reserved file itself; a
    /// failed or cancelled download removes only its own files. Yields the path written.
    fn download(&self, conv: ConvId, id: MsgId, dest: std::path::PathBuf, mode: SaveMode) -> TransferStream<std::path::PathBuf>;
    /// Upload `path` with caption `title` and post it (the same `outbox_id` is a retry).
    fn upload(&self, conv: ConvId, outbox_id: OutboxId, path: std::path::PathBuf, title: String, expected: FileVersion) -> TransferStream<ChatMessage>;
    /// Members, roles and description of named team `team`.
    fn team_info(&self, team: String) -> BoxFuture<TeamInfo>;
    /// Members of one channel; names and team roles are verified independently of the
    /// server's channel-membership list. Does not change any membership.
    fn channel_members(&self, conv: ConvId) -> BoxFuture<Vec<TeamMember>>;
    /// Create team `name` (we own it); returns its #general.
    fn create_team(&self, name: String) -> BoxFuture<ConvSummary>;
    fn prepare_team_join(&self, input: Secret) -> BoxFuture<JoinPreview>;
    fn accept_team_join(&self, preview: JoinPreview) -> BoxFuture<JoinOutcome>;
    fn add_member(&self, team: String, username: String, role: String) -> BoxFuture<()>;
    /// Remove a member (the team key is rotated).
    fn remove_member(&self, team: String, member: TeamMember) -> BoxFuture<()>;
    fn set_role(&self, team: String, member: TeamMember, role: String) -> BoxFuture<()>;
    fn leave_team(&self, team: String) -> BoxFuture<()>;
    /// Forget a membership change of ours that did not apply.
    fn dismiss_failed_change(&self, team: String) -> BoxFuture<()>;
    /// Rebuild our unconfirmed membership change (fresh boxes and lease, same chain point).
    fn retry_change(&self, team: String) -> BoxFuture<()>;
    fn set_team_description(&self, team: String, text: String) -> BoxFuture<()>;
    /// All channels of the team, joined or not.
    fn channels(&self, team: String) -> BoxFuture<Vec<ChannelInfo>>;
    fn create_channel(&self, team: String, name: String, description: String) -> BoxFuture<CreationOutcome>;
    fn join_channel(&self, conv: ConvId) -> BoxFuture<ConvSummary>;
    fn leave_channel(&self, conv: ConvId) -> BoxFuture<()>;
    fn set_headline(&self, conv: ConvId, text: String) -> BoxFuture<ConvSummary>;
    fn set_muted(&self, conv: ConvId, muted: bool) -> BoxFuture<ConvSummary>;
    /// Save desktop/mobile preferences without changing mute status.
    fn set_chat_notifications(&self, conv: ConvId, settings: ChatNotifications) -> BoxFuture<ConvSummary>;
    fn set_hidden(&self, conv: ConvId, hidden: bool) -> BoxFuture<ConvSummary>;
    /// Identify `username` and load their profile. `background`: a recent result may be reused
    /// and self-hosted proofs are not fetched unless we follow them. Never blocks chat.
    fn profile(&self, username: String, background: bool) -> BoxFuture<Profile>;
    fn follow_counts(&self, username: String) -> BoxFuture<FollowCounts>;
    fn follow_list(&self, username: String, direction: FollowDirection) -> BoxFuture<Vec<FollowUser>>;
    /// Active followed usernames from our own verified track statements.
    fn following_usernames(&self) -> BoxFuture<Vec<String>>;
    /// The current account's public real name; no username can select another account.
    fn own_full_name(&self) -> BoxFuture<String>;
    fn set_full_name(&self, name: String) -> BoxFuture<()>;
    /// Follow (true) or unfollow `username`: sign the statement with our device key. Returns
    /// the profile afterwards.
    fn follow(&self, username: String, follow: bool) -> BoxFuture<Profile>;
    /// Our devices, active first.
    fn devices(&self) -> BoxFuture<Vec<DeviceRow>>;
    /// Revoke one of our devices other than the one we are (that one is refused: log out and
    /// revoke it from another device).
    fn revoke_device(&self, id: String) -> BoxFuture<()>;
    /// Whether this device can add a new device now.
    fn add_device_readiness(&self) -> BoxFuture<AddReadiness>;
    /// Check the Keybase password with the server and keep only the key-storage secret it
    /// yields.
    fn enter_keybase_password(&self, password: Secret) -> BoxFuture<()>;
    /// Whether the account has a random password nobody knows (no password to sign in or
    /// recover with).
    fn has_random_password(&self) -> BoxFuture<bool>;
    /// Start adding a new computer (or phone, `phone`).
    fn add_device(&self, phone: bool) -> BoxFuture<AddDevice>;
    /// Push events. Called once after login; the stream should live forever.
    fn events(&self) -> EventStream;
}

/// Cheap clonable handle; hashable so it can key an `iced::Subscription`.
#[derive(Clone)]
pub struct Handle(pub Arc<dyn Backend>);

impl Hash for Handle {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (Arc::as_ptr(&self.0) as *const () as usize).hash(state);
    }
}

impl std::ops::Deref for Handle {
    type Target = dyn Backend;
    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}
