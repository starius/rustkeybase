//! Façade used by the GUI and `kbcli`.

use crate::api::{Api, Auth, SC_OK, Session};
use crate::crypto::{DeviceKeys, PaperKeys, derive_paper_keys};
use crate::error::{Error, Result};
use crate::merkle::{Merkle, RootPin, RootStore};
use crate::msgcache;
use crate::provision;
use crate::puk::{self, PukRing};
use crate::user::{self, User, UserRef};
use std::sync::Arc;

mod add_device;
mod attach;
mod cached;
mod follows;
pub use follows::{FollowCounts, FollowDirection, FollowUser};
mod kex2;
mod notifications;
mod unread;
pub use unread::UnreadBadge;
mod outbox;
mod recovery;
mod profile;
mod full_name;
mod display_names;
mod scan;
mod scheduled;
mod signup;
mod team_join;
pub use add_device::{
    AddDevice, AddDeviceReadiness, LKS_FETCH_FAILED, LksSource, NEED_SECRET, NO_PASSWORD, NewDeviceInfo,
};
pub use scan::{Scan, ScanPage};
pub use crate::scheduled::{OverduePolicy, ScheduledDraft, ScheduledId, ScheduledMessage, ScheduledPoll,
    ScheduledReceipt, ScheduledSent, ScheduledStatus};
pub use signup::{Availability, PaperKey};
pub use attach::SaveMode;
pub use outbox::OutgoingDeadline;
pub use cached::CacheStatus;
pub use kex2::{DeviceLogin, OtherDevice};
pub use profile::{IdentifyMode, LOGOUT_BLOCKED, LOGOUT_FAILED, LOGOUT_UNCHECKED};
pub use full_name::check_full_name;
pub use team_join::{TeamJoinInput, TeamJoinOutcome, TeamJoinPreview, TeamJoinState, team_join_input};

/// A logged-in device: our own provisioned device, or the paper key itself (paper-only mode).
pub struct LoggedIn {
    /// Authenticated API handle (NIST signed by the device's signing key).
    pub api: Api,
    pub user: User,
    pub device_id: String,
    pub device_name: String,
    pub keys: DeviceKeys,
    pub puks: PukRing,
    /// The Merkle client state the login verified against (keep using it: it holds the newest
    /// verified root).
    pub merkle: Arc<Merkle>,
}

/// Operate as the user's paper-key device, following `engine/login_oneshot.go`: derive the paper keys,
/// load and verify the user, find the paper device by its signing KID (a live sibkey of a `backup` device
/// whose live encryption subkey is the paper DH key), check the session with `sesscheck`, then fetch and
/// verify the per-user keys. Nothing is posted to the sigchain.
pub async fn login_paper_key(username: &str, phrase: &str) -> Result<LoggedIn> {
    login_paper_key_with(username, phrase, Arc::new(Merkle::new(None))).await
}

/// Derive the paper keys off the async threads (scrypt).
pub async fn paper_keys(phrase: &str) -> Result<PaperKeys> {
    let phrase = zeroize::Zeroizing::new(phrase.to_string());
    tokio::task::spawn_blocking(move || derive_paper_keys(&phrase))
        .await
        .map_err(|e| Error::Login(format!("key derivation task: {e}")))?
}

/// [`login_paper_key`] verifying against `merkle` (e.g. started from the vault's stored root).
pub async fn login_paper_key_with(
    username: &str,
    phrase: &str,
    merkle: Arc<Merkle>,
) -> Result<LoggedIn> {
    let paper = paper_keys(phrase).await?;
    let api = Api::new()?;
    let user = user::load_user(&api, &merkle, UserRef::Name(username), None).await?;

    let device = paper_device(&user, &paper)?;
    let (device_id, device_name) = (device.id.clone(), device.name.clone());
    session_as(api, user, device_id, device_name, paper, merkle).await
}

/// The active paper key (`backup` device) of `user` whose keys are `paper`: its signing key a
/// live sibkey and its encryption key a live subkey of that device.
pub(crate) fn paper_device<'a>(user: &'a User, paper: &PaperKeys) -> Result<&'a user::Device> {
    let sig_kid = paper.sig.kid();
    let enc_kid = paper.dh.kid();
    let device = user
        .device_of(&sig_kid)
        .ok_or_else(|| Error::Login("this paper key is not a device of this user".into()))?;
    if !user.is_active_sibkey(&sig_kid) {
        return Err(Error::DeviceRevoked);
    }
    if device.typ != "backup" {
        return Err(Error::Login(format!(
            "key belongs to a {:?} device, not a paper key",
            device.typ
        )));
    }
    if !user.is_active_subkey(&enc_kid) || user.kid_to_device.get(&enc_kid) != Some(&device.id) {
        return Err(Error::Login(
            "paper key encryption key is not a live subkey of the paper device".into(),
        ));
    }
    Ok(device)
}

/// Operate as our own provisioned device `device_id` of user `uid`: its signing key must be a live
/// sibkey and its encryption key a live subkey of that device in the Merkle-anchored sigchain
/// (so a revoked device stops working), then `sesscheck` and the per-user keys.
pub async fn login_device_with(
    uid: &str,
    device_id: &str,
    keys: DeviceKeys,
    merkle: Arc<Merkle>,
    pinned_eldest: Option<&Kid>,
) -> Result<LoggedIn> {
    let api = Api::new()?;
    let user = user::load_user(&api, &merkle, UserRef::Uid(uid), pinned_eldest).await?;
    if !provision::device_is_active(&user, device_id, &keys) {
        return Err(Error::DeviceRevoked);
    }
    let name = user
        .devices
        .get(device_id)
        .map(|d| d.name.clone())
        .unwrap_or_default();
    session_as(api, user, device_id.to_string(), name, keys, merkle).await
}

async fn session_as(
    api: Api,
    user: User,
    device_id: String,
    device_name: String,
    keys: DeviceKeys,
    merkle: Arc<Merkle>,
) -> Result<LoggedIn> {
    let session = Session::new(&user.uid, &device_id, keys.sig.clone())?;
    let api = api.with_session(Arc::new(session));
    api.get_json("sesscheck", &[], Auth::Required, &[SC_OK])
        .await?;
    let puks = puk::fetch(&api, &user, &device_id, &keys.dh).await?;
    Ok(LoggedIn {
        api,
        user,
        device_id,
        device_name,
        keys,
        puks,
        merkle,
    })
}

/// Provision `dev` with the paper-key session `paper` (see [`provision`]), wait until the
/// Merkle-anchored sigchain shows it, and log in as it.
pub async fn provision_with(paper: &LoggedIn, dev: &provision::NewDevice) -> Result<LoggedIn> {
    provision::post_device(
        &paper.api,
        &paper.merkle,
        &paper.user,
        &paper.puks,
        &paper.keys,
        dev,
    )
    .await?;
    finish_provisioning(&paper.user, dev, paper.merkle.clone(), PROVISION_POLLS).await
}

/// Polls of our sigchain (2 s apart) for a just-posted device.
const PROVISION_POLLS: usize = 20;

async fn finish_provisioning(
    me: &User,
    dev: &provision::NewDevice,
    merkle: Arc<Merkle>,
    polls: usize,
) -> Result<LoggedIn> {
    let api = Api::new()?;
    provision::wait_for_device(
        &api,
        &merkle,
        &me.uid,
        me.eldest.as_ref(),
        &dev.id,
        &dev.keys,
        polls,
    )
    .await?;
    login_device_with(
        &me.uid,
        &dev.id,
        dev.keys.clone(),
        merkle,
        me.eldest.as_ref(),
    )
    .await
}

// =============================================================================================
// `Client`: the GUI-facing façade

mod activity;
mod teams;
pub use teams::{ChannelCreationOutcome, ChannelInfo, TeamInfo, TeamMember};

use crate::chat::{self, Activity, Body, Conversation, Item};
use crate::conn::{ChatConn, ConnEvent, ConnState};
use crate::crypto::Kid;
use crate::msgpack::Value;
use crate::rpc::Rpc;
use crate::team::Team;
use crate::user::UserSource;
use crate::vault::{
    ChainTail, NotifyLevel, SecretString, StoredDevice, Vault, VaultLock, VaultState,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{OnceCell, broadcast, mpsc, watch};
use zeroize::Zeroizing;

/// Upper bound for every public operation.
const OP_TIMEOUT: Duration = Duration::from_secs(90);
/// Provisioning also waits for the new device to reach the Merkle tree.
const PROVISION_TIMEOUT: Duration = Duration::from_secs(240);
/// Bound for one conversation's inbox summary or push.
const CONV_TIMEOUT: Duration = Duration::from_secs(30);
/// How long an operation waits for the chat connection.
const CONNECT_WAIT: Duration = Duration::from_secs(30);
/// Verified users and teams are reloaded after this long.
const CACHE_TTL: Duration = Duration::from_secs(600);
/// Minimum spacing of refreshes of our own sigchain and per-user keys.
const SELF_REFRESH: Duration = Duration::from_secs(30);
/// The newest page, shown when a conversation is opened (small: the first paint waits for it).
const THREAD_PAGE: u32 = 50;
/// Older and newer pages (scrolling, jumps, search): fewer round trips.
const PAGE: u32 = 100;
/// A page is unboxed (signatures checked, bodies decrypted) on up to this many blocking
/// workers; smaller batches (pushes) are unboxed in place.
const UNBOX_WORKERS: usize = 4;
const UNBOX_PARALLEL_MIN: usize = 16;
/// User search results asked for (the official client asks for up to 100; the list shows ~10).
const SEARCH_RESULTS: usize = 20;
/// Advertised bot commands are refetched after this long (Go refreshes on every listing).
const BOT_COMMANDS_TTL: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultPresence {
    Missing,
    Locked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub username: String,
}

/// How [`Client::login`] uses the paper key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginMode {
    /// Provision this computer as a new device with this name (the normal login).
    Provision(String),
    /// Act as the paper key itself, keeping the phrase in the vault (explicit choice).
    PaperOnly,
}

/// The device a vault acts as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Our provisioned device's name (empty in paper-only mode).
    pub name: String,
    /// Acting as the paper key (no device of our own).
    pub paper_only: bool,
    /// Provisioning was interrupted; it is finished on the next start.
    pub pending: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConvSummary {
    /// Hex conversation id.
    pub id: String,
    /// Verified team name, or the other participants (comma-separated) of an implicit team.
    pub name: String,
    pub snippet: String,
    /// The snippet's message has a verification warning (signed by a since-revoked device, or
    /// with keys from before its sender's reset): its content is left out of `snippet`.
    pub snippet_warning: Option<String>,
    pub unread: bool,
    /// Server-counted desktop-notifying unread messages (the badge), 0 if unknown.
    pub unread_count: u32,
    /// Total unread visible messages, independent of notification preferences; unknown
    /// until a full server count is received. Never derived from message-id subtraction.
    pub unread_total: Option<u32>,
    /// Muted by us: no notifications.
    pub muted: bool,
    /// Per-device preferences synchronized by the chat server; mute takes precedence.
    pub notifications: chat::notifications::ChatNotifications,
    /// Hidden by us: not shown in the inbox until there is new activity.
    pub hidden: bool,
    /// We left (or were removed from) this channel: drop it from the inbox.
    pub left: bool,
    pub read_upto: u64,
    /// The newest visible message id: the conversation is unread while it is past `read_upto`.
    pub max_msgid: u64,
    /// Last activity (ms).
    pub last_ts: i64,
    pub is_team: bool,
    /// Channel (topic) name of team conversations.
    pub channel: Option<String>,
    /// The channel's description (newest headline) of team conversations.
    pub headline: Option<String>,
    /// Everyone (including us) in an implicit-team conversation.
    pub participants: Vec<String>,
    /// Participants of an implicit-team conversation who reset their accounts since they were
    /// added and wait to be let back in (from the verified team chain and their
    /// Merkle-anchored sigchains).
    pub reset: Vec<String>,
    /// A public conversation (anyone can read it).
    pub public: bool,
    /// A KBFS-era conversation closed because this user reset (server data), and the hex ids
    /// of the conversation that replaced it and of the one it replaced.
    pub finalized_by: Option<String>,
    pub superseded_by: Option<String>,
    pub supersedes: Option<String>,
    /// The conversation's and its team's retention policies (server data, as in Go): an
    /// ephemeral one makes everything sent here explode (see
    /// [`chat::retention::Retention::forced_lifetime`]).
    pub retention: chat::retention::Retention,
    /// Set when this conversation could not be verified; it is still listed.
    pub error: Option<String>,
}

impl ConvSummary {
    /// The exploding lifetime (seconds) the retention policy forces on what is sent here.
    pub fn forced_lifetime(&self) -> Option<u64> {
        self.retention.forced_lifetime()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MsgBody {
    Text(String),
    /// A file (`ready` once uploaded); fetch it with [`Client::download_attachment`].
    Attachment(crate::attachments::AttachmentMeta),
    /// A description such as "[joined]", or why the message cannot be shown.
    Placeholder(String),
    Deleted,
    /// An exploding message after its explosion (its content is gone); `by` exploded it early.
    Exploded {
        by: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verification {
    Verified,
    Warning(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatMessage {
    pub id: u64,
    /// The sender-authenticated outbox id, empty if the message could not be authenticated.
    pub outbox_id: Vec<u8>,
    pub sender: String,
    pub sender_device: String,
    /// Server time (ms).
    pub ts: i64,
    pub body: MsgBody,
    pub edited: bool,
    pub verification: Verification,
    /// emoji -> usernames.
    pub reactions: Vec<(String, Vec<String>)>,
    /// The parent of a reply.
    pub reply_to: Option<ReplyRef>,
    /// Exploding message: when it explodes (local clock, ms).
    pub explode: Option<i64>,
    /// The sender is a bot member of the team (the official "bot" label).
    pub sender_is_bot: bool,
    /// The restricted bot this message was also encrypted for ("Encrypted for @bot").
    pub bot: Option<String>,
}

impl ChatMessage {
    /// An exploding message that has not exploded yet: its content must not leave the
    /// conversation view (notifications, snippets).
    pub fn live_exploding(&self) -> bool {
        self.explode.is_some() && !matches!(self.body, MsgBody::Exploded { .. })
    }
}

/// The quoted parent of a reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplyRef {
    pub id: u64,
    /// Sender and current text; `None` if the parent is deleted or could not be verified.
    pub parent: Option<(String, String)>,
    /// The parent's verification warnings (e.g. signed by a later-revoked device).
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A new message.
    NewMessage(String, ChatMessage),
    /// The new state of an existing message (same id) after an edit, reaction or verified
    /// deletion (then `body` is [`MsgBody::Deleted`]).
    Changed(String, ChatMessage),
    /// A verified administrator removed messages strictly below this ID.
    HistoryDeleted(String, u64),
    /// A push could not be recovered. Reload this thread before appending later messages.
    ThreadStale(String),
    ConvUpdated(ConvSummary),
    /// The conversation's notification policy, fetched with pushed activity and sent before
    /// that activity's messages (its full summary, with the slower snippet, follows them).
    /// Never sent when a reconnect came between the fetch and the send.
    Policy {
        conv: String,
        muted: bool,
        notifications: chat::notifications::ChatNotifications,
    },
    /// A local preference/description readback or cached snippet refresh. This is not
    /// evidence of new membership and must not restore a conversation already removed.
    ConvMetadataUpdated(ConvSummary),
    Connection(ConnState),
    /// The server's unread badge count of a conversation.
    Unread(String, u32),
    /// All unread visible messages, including messages that do not notify on desktop.
    UnreadTotal(String, Option<u32>),
    /// `username` (verified sigchain name of the claimed uid) started/stopped typing.
    Typing {
        conv: String,
        username: String,
        typing: bool,
    },
    /// A team audit failed (S4): the message to show (team name, message).
    TeamWarning { team: String, message: String },
    /// A previously reported audit warning recovered. The old message identifies exactly
    /// which warning to remove; it must not dismiss a different error shown since then.
    TeamWarningCleared { team: String, message: String },
    /// This exact local vault state lost authorization. Replayed separately by the GUI.
    DeviceRevoked { store_id: u64 },
}

fn client_err(m: impl std::fmt::Display) -> Error {
    Error::Login(m.to_string())
}

fn locked() -> Error {
    client_err("the vault is locked")
}

type Elapsed = tokio::time::error::Elapsed;

/// The warning for a background operation of a session, if any: none once the session is
/// closed, since closing cancels what was running (as [`locked`]).
fn background_warning<T>(
    closed: bool,
    what: &str,
    r: &std::result::Result<Result<T>, Elapsed>,
) -> Option<String> {
    if closed { None } else { crate::log::outcome_message(what, r) }
}

async fn timed<T>(what: &str, f: impl Future<Output = Result<T>>) -> Result<T> {
    timed_for(what, OP_TIMEOUT, f).await
}

async fn timed_for<T>(what: &str, t: Duration, f: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(t, f)
        .await
        .map_err(|_| client_err(format!("{what} timed out")))?
}

/// Run slow synchronous work (Argon2, encryption, fsync) off the async threads.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f).await.map_err(client_err)?
}

/// In-memory cache with in-flight de-duplication: concurrent gets of a key share one load.
/// Failures are not cached.
struct Cache<T> {
    map: Mutex<HashMap<String, Entry<T>>>,
}

/// Load time and the (possibly in-flight) value.
type Entry<T> = (Instant, Arc<OnceCell<T>>);

impl<T: Clone> Cache<T> {
    fn new() -> Self {
        Cache {
            map: Default::default(),
        }
    }

    async fn get<F: Future<Output = Result<T>>>(
        &self,
        key: &str,
        load: impl FnOnce() -> F,
    ) -> Result<T> {
        let cell = {
            let mut m = self.map.lock().unwrap();
            match m.get(key) {
                Some((t, c)) if !c.initialized() || t.elapsed() < CACHE_TTL => c.clone(),
                _ => {
                    let c = Arc::new(OnceCell::new());
                    m.insert(key.into(), (Instant::now(), c.clone()));
                    c
                }
            }
        };
        cell.get_or_try_init(load).await.cloned()
    }

    fn invalidate(&self, key: &str) {
        self.map.lock().unwrap().remove(key);
    }

    /// The current entry's value, if it is loaded.
    fn peek(&self, key: &str) -> Option<T> {
        self.map.lock().unwrap().get(key).and_then(|(_, c)| c.get().cloned())
    }

    /// Replace the entry with a value just loaded.
    fn put(&self, key: &str, value: T) {
        let c = Arc::new(OnceCell::new_with(Some(value)));
        self.map.lock().unwrap().insert(key.into(), (Instant::now(), c));
    }

    fn clear(&self) {
        self.map.lock().unwrap().clear();
    }
}

/// The unlocked vault and its decrypted state. Updates are serialized and committed in memory
/// only after they are on disk. `cancel` belongs to this unlocked state: closing it cancels
/// everything started under it (including session start-up) and fences all writes.
struct Store {
    id: u64,
    owner: OnceLock<std::sync::Weak<Shared>>,
    revoked: std::sync::atomic::AtomicBool,
    /// A published write could not be made durable. Pause this state until it is reopened.
    write_failed: std::sync::atomic::AtomicBool,
    closed_once: OnceCell<()>,
    /// A cheap separately retained handle; only close releases it (terminal state keeps a clone).
    process_lock: Mutex<Option<VaultLock>>,
    vault: Arc<Mutex<Vault>>,
    data: Mutex<VaultState>,
    /// Serializes updates and password changes. Owned by the task doing the write (not by the
    /// possibly cancelled caller) until the write and its in-memory commit are done.
    writer: Arc<tokio::sync::Mutex<()>>,
    cancel: watch::Sender<bool>,
    /// The one Merkle client of this state (see [`Store::merkle`]).
    merkle: OnceLock<Arc<Merkle>>,
    /// Held while logging in, staging, posting or resuming a device provisioning: at most one
    /// per vault. Vault writes made under it keep it (see [`Store::update_holding`]).
    provisioning: Arc<tokio::sync::Mutex<()>>,
    /// The encrypted message cache, opened on first use (`docs/protocol/cache.md`).
    cache: Mutex<Option<Arc<msgcache::Cache>>>,
    /// Serializes every cache operation that opens, commits, clears or turns off the cache
    /// (each runs in its own task to completion, whatever happens to its caller).
    cache_op: Arc<tokio::sync::Mutex<()>>,
    /// A deletion of the cache failed entirely (neither its key nor its files could be
    /// removed): it must not be opened again, and every use retries the deletion.
    cache_invalid: std::sync::atomic::AtomicBool,
    /// Held (shared) by every blocking worker that has the cache key or its plaintext;
    /// `close` takes it exclusively, so none outlives the unlocked state.
    cache_fence: Arc<tokio::sync::RwLock<()>>,
    /// Bumped when a change of "Show profile pictures" starts and again once it is saved:
    /// picture work started before either stops.
    avatars_epoch: watch::Sender<u64>,
    /// Changes of that setting being saved: no picture work starts meanwhile.
    avatars_changing: std::sync::atomic::AtomicUsize,
    scheduled: scheduled::Runtime,
    recovery: recovery::Runtime,
    /// Tests: a cap below the smallest one a user may set, used when the cache is opened.
    #[cfg(test)]
    test_cap: Mutex<Option<u64>>,
}

impl Store {
    /// The Merkle client of this unlocked state, shared by every session started on it: it
    /// starts from the vault's root and saves every newer root through [`Store::update`] before
    /// using it (failing once the state is closed).
    fn merkle(self: &Arc<Self>) -> Arc<Merkle> {
        self.merkle
            .get_or_init(|| {
                Arc::new(Merkle::with_store(Arc::new(VaultRoots(Arc::downgrade(
                    self,
                )))))
            })
            .clone()
    }

    fn new(vault: Vault, data: VaultState) -> Arc<Store> {
        let process_lock = Mutex::new(vault.lock_handle());
        Arc::new(Store {
            id: revoked::next_store_id(),
            owner: OnceLock::new(),
            revoked: Default::default(),
            write_failed: Default::default(),
            closed_once: OnceCell::new(),
            process_lock,
            vault: Arc::new(Mutex::new(vault)),
            data: Mutex::new(data),
            writer: Default::default(),
            cancel: watch::channel(false).0,
            merkle: OnceLock::new(),
            provisioning: Default::default(),
            cache: Default::default(),
            cache_op: Default::default(),
            cache_invalid: Default::default(),
            cache_fence: Default::default(),
            avatars_epoch: watch::channel(0).0,
            avatars_changing: Default::default(),
            scheduled: scheduled::Runtime::new(),
            recovery: Default::default(),
            #[cfg(test)]
            test_cap: Default::default(),
        })
    }

    /// Permission to fetch profile pictures: the setting's epoch to watch (work must stop
    /// once it moves), or `None` if pictures are off or the setting is being changed. Taken
    /// in this order (epoch, then pending changes, then the setting), a batch either sees a
    /// change under way, or sees the saved setting, or is cancelled by the change's bumps.
    fn avatars_allowed(&self) -> Option<(watch::Receiver<u64>, u64)> {
        use std::sync::atomic::Ordering::SeqCst;
        let mut rx = self.avatars_epoch.subscribe();
        let start = *rx.borrow_and_update();
        if self.avatars_changing.load(SeqCst) > 0 || self.read(|d| d.hide_avatars) {
            return None;
        }
        Some((rx, start))
    }

    /// Save "Show profile pictures": picture work under way stops when the change starts, none
    /// starts while it is saved, and work that slipped in stops once it is saved. The change
    /// stays "being saved" until the vault write is committed, even if the caller is cancelled
    /// meanwhile (the write itself runs on: the guard goes with it).
    async fn set_avatars(self: &Arc<Self>, on: bool) -> Result<()> {
        use std::sync::atomic::Ordering::SeqCst;
        struct Changing(Arc<Store>);
        impl Drop for Changing {
            fn drop(&mut self) {
                self.0.avatars_epoch.send_modify(|e| *e += 1);
                self.0.avatars_changing.fetch_sub(1, SeqCst);
            }
        }
        self.avatars_changing.fetch_add(1, SeqCst);
        let changing = Changing(self.clone());
        self.avatars_epoch.send_modify(|e| *e += 1);
        self.update_holding(changing, |d| {
            let changed = d.hide_avatars == on;
            d.hide_avatars = !on;
            Ok(changed)
        })
        .await
    }

    fn closed(&self) -> bool {
        *self.cancel.borrow()
    }

    /// Apply `f` to a copy of the state; if it reports a change, write it, then commit it.
    async fn update(
        self: &Arc<Self>,
        f: impl FnOnce(&mut VaultState) -> Result<bool>,
    ) -> Result<()> {
        self.update_holding((), f).await
    }

    /// [`Store::update`] that also runs while the state is closing, for a cache operation that
    /// started before (`close` waits for it, then for the writer).
    async fn update_closing(
        self: &Arc<Self>,
        f: impl FnOnce(&mut VaultState) -> Result<bool>,
    ) -> Result<()> {
        self.write((), f, true).await
    }

    /// [`Store::update`], keeping `hold` (e.g. the [`Provisioning`] lock) alive until the write
    /// is done, even if the caller is cancelled.
    async fn update_holding<H: Send + 'static>(
        self: &Arc<Self>,
        hold: H,
        f: impl FnOnce(&mut VaultState) -> Result<bool>,
    ) -> Result<()> {
        self.write(hold, f, false).await
    }

    async fn write<H: Send + 'static>(
        self: &Arc<Self>,
        hold: H,
        f: impl FnOnce(&mut VaultState) -> Result<bool>,
        closing: bool,
    ) -> Result<()> {
        let w = self.writer.clone().lock_owned().await;
        if self.write_failed.load(SeqCst) || self.closed() && !closing {
            return Err(self.closed_error());
        }
        let mut next = self.read(Clone::clone);
        if !f(&mut next)? {
            return Ok(());
        }
        // From here on the write runs to completion even if the caller is cancelled, and
        // `close` waits for it.
        let s = self.clone();
        tokio::spawn(async move {
            let _w = w;
            let _hold = hold;
            let (vault, snapshot) = (s.vault.clone(), next.clone());
            let outcome = blocking(move || vault.lock().unwrap().save_outcome(&snapshot)).await?;
            *s.data.lock().unwrap() = next;
            s.finish_write(outcome)
        })
        .await
        .map_err(client_err)?
    }

    fn finish_write(&self, outcome: crate::vault::WriteOutcome) -> Result<()> {
        if let Err(error) = outcome.durability {
            // The renamed file is already authoritative. Retain its state and forbid
            // retries/closing writes from overwriting it with an older snapshot.
            self.write_durability_failed();
            crate::log::failed(module_path!(), "syncing a published account vault", &error);
            return Err(self.closed_error());
        }
        Ok(())
    }

    /// Take the vault's provisioning lock: logins (both modes), provisioning and resuming a
    /// pending device run under it, from their first read of the vault through installation.
    async fn provisioning(&self) -> Result<Provisioning> {
        let lock = self.provisioning.clone();
        let g = self.guard(async { Ok(lock.lock_owned().await) }).await?;
        Ok(Arc::new(g))
    }

    fn read<T>(&self, f: impl FnOnce(&VaultState) -> T) -> T {
        f(&self.data.lock().unwrap())
    }

    /// Run `f` unless/until this unlocked state is closed.
    async fn guard<T>(&self, f: impl Future<Output = Result<T>>) -> Result<T> {
        let mut cancel = self.cancel.subscribe();
        tokio::select! {
            biased;
            _ = cancel.wait_for(|c| *c) => Err(self.closed_error()),
            r = f => r,
        }
    }

    /// Cancel everything started under this state; returns once no write is in progress, and
    /// none can follow. Gives up the vault's process lock.
    async fn close(self: &Arc<Self>) {
        self.cancel.send_replace(true);
        // A terminal cleanup and a user lock may race. Run the destructive cleanup once,
        // before releasing this vault's process lock, never against a later vault's cache.
        self.closed_once.get_or_init(|| async {
            let _recovery = self.recovery.fence.write().await;
            let _op = self.cache_op.lock().await;
            if self.revoked.load(SeqCst) && let Err(e) = self.wipe_cache().await {
                crate::log::failed(module_path!(), "deleting a revoked device's cache", &e);
            }
            if let Some(c) = self.cache.lock().unwrap().take() {
                c.close();
            }
            let _fence = self.cache_fence.write().await;
            let _w = self.writer.lock().await;
            // Its durable encrypted copy remains on disk; retained closed Store
            // handles must not keep unsent plaintext after lock completion.
            self.data.lock().unwrap().recovery = Default::default();
            self.vault.lock().unwrap().release();
            self.process_lock.lock().unwrap().take();
        }).await;
    }

    fn cache_dir(&self) -> PathBuf {
        msgcache::dir_for(self.vault.lock().unwrap().path())
    }

    /// Run `f` on a blocking worker that may hold the cache key or plaintext: refused once the
    /// state is closing, and `close` waits for it.
    async fn fenced<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let fence = self.cache_fence.clone().read_owned().await;
        if self.closed() {
            return Err(locked());
        }
        tokio::task::spawn_blocking(move || {
            let _fence = fence;
            f()
        })
        .await
        .map_err(client_err)?
    }

    /// A share of the fence for work that spans several steps (see [`Store::fenced`]).
    async fn fence(&self) -> Result<tokio::sync::OwnedRwLockReadGuard<()>> {
        let fence = self.cache_fence.clone().read_owned().await;
        if self.closed() {
            return Err(locked());
        }
        Ok(fence)
    }

    /// Run a cache operation in its own task, after the ones before it, to completion even if
    /// the caller goes away. Refused once the state is closed.
    async fn cache_op<T, F>(self: &Arc<Self>, f: impl FnOnce(Arc<Store>) -> F + Send + 'static) -> Result<T>
    where
        T: Send + 'static,
        F: Future<Output = Result<T>> + Send + 'static,
    {
        let (s, lock) = (self.clone(), self.cache_op.clone());
        tokio::spawn(async move {
            let _op = lock.lock_owned().await;
            if s.closed() {
                return Err(locked());
            }
            f(s).await
        })
        .await
        .map_err(client_err)?
    }

    fn open_cache(&self) -> Option<Arc<msgcache::Cache>> {
        self.cache.lock().unwrap().as_ref().filter(|c| c.is_open()).cloned()
    }

    /// The open message cache, if it is on and an account is logged in (opened on first use,
    /// with a new key if there is none). `None` also when it cannot be opened (logged).
    async fn cache(self: &Arc<Self>) -> Option<Arc<msgcache::Cache>> {
        if self.closed() {
            return None;
        }
        if let Some(c) = self.open_cache() {
            return Some(c);
        }
        self.cache_op(|s| async move { Ok(s.open_cache_op().await) }).await.ok().flatten()
    }

    async fn open_cache_op(self: &Arc<Self>) -> Option<Arc<msgcache::Cache>> {
        if let Some(c) = self.open_cache() {
            return Some(c);
        }
        if self.cache_invalid.load(std::sync::atomic::Ordering::SeqCst) {
            // An earlier deletion failed: retry it, and use nothing until it succeeds.
            if let Err(e) = self.wipe_cache().await {
                crate::log::failed(module_path!(), "deleting the message cache", &e);
            }
            if self.cache_invalid.load(std::sync::atomic::Ordering::SeqCst) {
                return None;
            }
        }
        let (off, uid, generation, cap) =
            self.read(|d| (d.cache.off, d.uid.clone(), d.cache.generation, d.cache.cap()));
        #[cfg(test)]
        let cap = self.test_cap.lock().unwrap().unwrap_or(cap);
        let dir = self.cache_dir();
        if off {
            // Turned off: nothing may stay on disk (a deletion interrupted earlier).
            if dir.exists() {
                let _ = blocking(move || msgcache::remove_dir(&dir)).await;
            }
            return None;
        }
        if uid.is_empty() {
            return None;
        }
        let stored = self.read(|d| {
            Zeroizing::new(hex::decode(d.cache.key.expose()).unwrap_or_default())
        });
        let key: Zeroizing<[u8; 32]> = match <[u8; 32]>::try_from(stored.as_slice()) {
            Ok(k) => Zeroizing::new(k),
            Err(_) => {
                let k = Zeroizing::new(crate::crypto::random_bytes::<32>());
                let hexed = SecretString::new(hex::encode(*k));
                if let Err(e) = self
                    .update(move |d| {
                        d.cache.key = hexed;
                        Ok(true)
                    })
                    .await
                {
                    crate::log::failed(module_path!(), "creating the message cache key", &e);
                    return None;
                }
                k
            }
        };
        match self.fenced(move || msgcache::Engine::open_with_cap(&dir, &key, &uid, generation, cap)).await {
            Ok(e) => {
                let over = e.status().bytes > cap;
                let c = Arc::new(msgcache::Cache::new(e));
                // The cap saved in the vault holds before anyone uses the cache: a lower cap
                // saved just before a crash (or a cache from a larger cap) is enforced now.
                if over && self.commit_to(c.clone(), Vec::new(), true).await.is_err() {
                    return None;
                }
                *self.cache.lock().unwrap() = Some(c.clone());
                Some(c)
            }
            Err(e) => {
                if !self.closed() {
                    crate::log::failed(module_path!(), "opening the message cache", &e);
                }
                None
            }
        }
    }

    /// Commit changes to the message cache: chunks first, then the new generation in the vault,
    /// then the manifest. Runs to completion even if the caller is cancelled or the state is
    /// locked meanwhile. If it fails, the cache is deleted (fail closed: a change that could not
    /// be saved, such as a delete, must not be undone by what is on disk). Does nothing if the
    /// cache is off.
    async fn cache_commit(self: &Arc<Self>, changes: Vec<msgcache::Change>) -> Result<()> {
        self.cache_commit_with(changes, true).await
    }

    /// [`Store::cache_commit`]; without `evict`, changes that would grow the cache past its
    /// cap are not stored (what the search across all conversations fetches).
    async fn cache_commit_with(self: &Arc<Self>, changes: Vec<msgcache::Change>, evict: bool) -> Result<()> {
        if self.cache().await.is_none() {
            return Ok(());
        }
        self.cache_op(move |s| async move { s.commit_in_op(changes, evict).await }).await
    }

    /// [`Store::cache_commit`], run inside a cache operation.
    async fn commit_in_op(self: &Arc<Self>, changes: Vec<msgcache::Change>, evict: bool) -> Result<()> {
        let Some(c) = self.open_cache() else { return Ok(()) };
        self.commit_to(c, changes, evict).await
    }

    /// Commit `changes` to the cache `c` (inside a cache operation). A failure deletes the
    /// cache.
    async fn commit_to(self: &Arc<Self>, c: Arc<msgcache::Cache>, changes: Vec<msgcache::Change>, evict: bool) -> Result<()> {
        {
            let s = self;
            let c2 = c.clone();
            let r: Result<()> = async {
                // cache_op already admitted this transaction and close waits for it.
                // Keep one fence through both workers and the vault write. Rechecking
                // admission after close signaled cancellation would turn a normal lock
                // into a failed commit and wipe the cache.
                let fence = s.cache_fence.clone().read_owned().await;
                let (prepared, fence) = blocking(move || {
                    let prepared = c2.with(|e| e.prepare_with(changes, evict))?;
                    Ok((prepared, fence))
                }).await?;
                let Some(p) = prepared else { return Ok(()) };
                let generation = p.generation();
                let saved = s
                    .update_closing(move |d| {
                        d.cache.generation = generation;
                        Ok(true)
                    })
                    .await;
                blocking(move || {
                    let _fence = fence;
                    c.with(|e| match saved {
                        Ok(()) => e.finish(p),
                        Err(err) => {
                            e.abort(p);
                            Err(err)
                        }
                    })
                })
                .await
            }
            .await;
            if let Err(e) = &r {
                crate::log::failed(module_path!(), "updating the message cache", e);
                if let Err(e) = s.wipe_cache().await {
                    crate::log::failed(module_path!(), "deleting the message cache", &e);
                }
            }
            r
        }
    }

    /// Set the cache's size cap (saved in the vault, in force at once: a lower cap evicts
    /// down to it now, a higher one lets it grow, and may end its full state).
    async fn set_cache_cap(self: &Arc<Self>, cap: u64) -> Result<()> {
        if !msgcache::valid_cap(cap) {
            return Err(client_err(format!(
                "the cache size must be between {} MiB and {} GiB",
                msgcache::MIN_CAP >> 20,
                msgcache::MAX_CAP >> 30
            )));
        }
        self.cache_op(move |s| async move {
            s.update_closing(move |d| {
                let change = d.cache.cap != cap;
                d.cache.cap = cap;
                Ok(change)
            })
            .await?;
            let Some(c) = s.open_cache_op().await else {
                // Off (or no account): nothing to apply now; on, it must have opened.
                return if s.read(|d| d.cache.off || d.uid.is_empty()) {
                    Ok(())
                } else {
                    Err(client_err("the message cache could not be opened"))
                };
            };
            c.with(|e| {
                e.set_cap(cap);
                Ok(())
            })?;
            s.commit_in_op(Vec::new(), true).await
        })
        .await
    }

    /// Close the cache and delete its files; with `forget_key`, also its key (first: if the
    /// files cannot be deleted, they can no longer be read). Run inside a cache operation.
    ///
    /// Until the key is gone from the vault or the files are gone, the cache is unusable in
    /// this unlocked state ([`Store::cache_invalid`]): it is not opened again, and the next use
    /// retries the deletion.
    async fn wipe_cache(self: &Arc<Self>) -> Result<()> {
        self.cache_invalid.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(c) = self.cache.lock().unwrap().take() {
            c.close();
        }
        let key = self
            .update_closing(|d| {
                let had = !d.cache.key.expose().is_empty();
                d.cache.key = SecretString::default();
                Ok(had)
            })
            .await;
        let dir = self.cache_dir();
        let files = blocking(move || msgcache::remove_dir(&dir)).await;
        if key.is_ok() || files.is_ok() {
            self.cache_invalid.store(false, std::sync::atomic::Ordering::SeqCst);
        }
        files.and(key)
    }

    /// Delete the cache (files and key: a new one is made when it is used again).
    async fn remove_cache(self: &Arc<Self>) -> Result<()> {
        self.cache_op(|s| async move { s.wipe_cache().await }).await
    }

    /// Turn the cache on or off; off deletes it (the setting is saved first, so nothing is
    /// cached again even if the deletion fails; opening retries it).
    async fn set_cache(self: &Arc<Self>, on: bool) -> Result<()> {
        self.cache_op(move |s| async move {
            if let Some(c) = s.cache.lock().unwrap().take() {
                c.close();
            }
            s.update_closing(move |d| {
                let change = d.cache.off == on || (!on && !d.cache.key.expose().is_empty());
                d.cache.off = !on;
                if !on {
                    d.cache.key = SecretString::default();
                }
                Ok(change)
            })
            .await?;
            if !on {
                let dir = s.cache_dir();
                blocking(move || msgcache::remove_dir(&dir)).await?;
            }
            Ok(())
        })
        .await
    }
}

/// Advance a pinned chain tail to the end of `links` (the verified, signature-authenticated
/// prefix of a chain), but only if `links` still contains the pinned link: a rollback, or a fork
/// of any length, is refused.
fn advance_tail(
    tails: &mut BTreeMap<String, ChainTail>,
    key: String,
    links: &[LinkId],
) -> Result<bool> {
    if let Some(p) = tails.get(&key) {
        let have = (p.seqno as usize).checked_sub(1).and_then(|i| links.get(i));
        if have.map(hex::encode).as_deref() != Some(p.hash.as_str()) {
            return Err(Error::PinMismatch(format!(
                "{key}: chain does not contain the pinned link at seqno {} (rolled back or forked)",
                p.seqno
            )));
        }
        if links.len() as u64 == p.seqno {
            return Ok(false);
        }
    }
    let Some(last) = links.last() else {
        return Ok(false);
    };
    let now = ChainTail {
        seqno: links.len() as u64,
        hash: hex::encode(last),
    };
    tails.insert(key, now);
    Ok(true)
}

/// TOFU for a verified user: pin the eldest KID on first sight (`load_user` enforces it later)
/// and the chain tail.
fn pin_user(d: &mut VaultState, u: &User) -> Result<bool> {
    let mut changed = false;
    // A changed eldest key reached here only through a verified account reset.
    if let Some(e) = &u.eldest
        && d.user_pins.get(&u.uid) != Some(&e.to_hex())
    {
        d.user_pins.insert(u.uid.clone(), e.to_hex());
        changed = true;
    }
    changed |= advance_tail(&mut d.tails, format!("user:{}", u.uid), &u.link_ids)?;
    Ok(changed)
}

/// Store a newly verified Merkle root, so later roots (also after a restart) must link back to
/// it. Never moves backwards.
fn store_root(d: &mut VaultState, p: RootPin) -> bool {
    if d.merkle.as_ref().is_some_and(|o| o.seqno >= p.seqno) {
        return false;
    }
    d.merkle = Some(p);
    true
}

/// The vault as the Merkle client's durable root (weak: the store owns its client).
struct VaultRoots(Weak<Store>);

impl RootStore for VaultRoots {
    fn stored(&self) -> Option<RootPin> {
        self.0.upgrade().and_then(|s| s.read(|d| d.merkle.clone()))
    }

    fn save(&self, p: RootPin) -> futures_util::future::BoxFuture<'static, Result<()>> {
        let s = self.0.upgrade();
        Box::pin(async move {
            let s = s.ok_or_else(locked)?;
            s.update(move |d| Ok(store_root(d, p))).await
        })
    }
}

/// TOFU for a verified team: genesis pin, and visible/hidden tails (signed prefixes only).
fn pin_team(d: &mut VaultState, t: &Team) -> Result<bool> {
    t.check_pins(d.team_pins.get(&t.id).map(String::as_str), None, None)?;
    let mut changed = false;
    if let Some(g) = t.genesis()
        && !d.team_pins.contains_key(&t.id)
    {
        d.team_pins.insert(t.id.clone(), hex::encode(g));
        changed = true;
    }
    let signed = |tail: Option<ChainTail>| tail.map_or(0, |c| c.seqno as usize);
    let visible = &t.links[..signed(t.tail())];
    let hidden = &t.hidden_links[..signed(t.hidden_tail())];
    changed |= advance_tail(&mut d.tails, format!("team:{}", t.id), visible)?;
    changed |= advance_tail(&mut d.tails, format!("hidden:{}", t.id), hidden)?;
    Ok(changed)
}

/// Settle our pending team link (if any) against a fresh, Merkle-anchored load `t`: once the
/// chain reaches its seqno it is cleared if the link there is exactly ours, and marked failed
/// (our change did not apply) if another link holds that seqno. A shorter chain leaves it
/// pending.
fn reconcile_pending(d: &mut VaultState, t: &Team) -> bool {
    let Some(p) = d.pending_links.get_mut(&t.id) else {
        return false;
    };
    let Some(link) = (p.seqno as usize)
        .checked_sub(1)
        .and_then(|i| t.links.get(i))
    else {
        return false;
    };
    if p.is_ours(&hex::encode(link)) {
        d.pending_links.remove(&t.id);
        return true;
    }
    let changed = !p.failed;
    p.failed = true;
    changed
}

/// Record our link as pending before posting it. A first attempt never replaces an
/// unresolved one (a later rejection would erase its barrier; a failed one is replaced by the
/// user's redo). A retry (`retry`) is added as another attempt at the same seqno of the
/// unresolved one.
fn record_pending(
    d: &mut VaultState,
    team_id: &str,
    new: crate::vault::PendingLink,
    retry: bool,
) -> Result<bool> {
    let cur = d.pending_links.get_mut(team_id);
    match (cur, retry) {
        (Some(p), false) if !p.failed => Err(Error::Team(
            "an earlier change to this team is not confirmed yet".into(),
        )),
        (_, false) => {
            d.pending_links.insert(team_id.to_string(), new);
            Ok(true)
        }
        (Some(p), true) if !p.failed && p.seqno == new.seqno => {
            p.retries.push(crate::vault::RetryAttempt {
                hash: new.hash,
                payload: new.payload,
            });
            Ok(true)
        }
        (_, true) => Err(Error::Team(
            "nothing to retry: no unconfirmed change at this point of the team's chain".into(),
        )),
    }
}

/// The server refused attempt `hash` (hex): a first attempt is forgotten (nothing was done);
/// a refused retry is dropped and the original barrier stays.
fn forget_rejected(d: &mut VaultState, team_id: &str, hash: &str) -> bool {
    let Some(p) = d.pending_links.get_mut(team_id) else {
        return false;
    };
    if let Some(i) = p.retries.iter().position(|r| r.hash == hash) {
        p.retries.remove(i);
        return true;
    }
    if p.hash == hash && p.retries.is_empty() {
        d.pending_links.remove(team_id);
        return true;
    }
    false
}

/// May we send to team `t` with this (possibly cached) snapshot? Not while a link of ours is
/// pending that the snapshot does not hold, nor with a snapshot older than the team's newest
/// verified tail.
fn send_barrier(d: &VaultState, t: &Team) -> Result<()> {
    let holds = |seqno: u64, hash: &str| {
        (seqno as usize)
            .checked_sub(1)
            .and_then(|i| t.links.get(i))
            .is_some_and(|l| hex::encode(l) == hash)
    };
    if let Some(p) = d.pending_links.get(&t.id)
        && p.failed
    {
        return Err(Error::Team(format!(
            "your membership change of {} did not apply (another change landed first); not \
             sending until you redo it or dismiss it",
            t.name
        )));
    }
    let holds_ours = |p: &crate::vault::PendingLink| {
        (p.seqno as usize)
            .checked_sub(1)
            .and_then(|i| t.links.get(i))
            .is_some_and(|l| p.is_ours(&hex::encode(l)))
    };
    if let Some(p) = d.pending_links.get(&t.id)
        && !holds_ours(p)
    {
        return Err(Error::Team(format!(
            "a membership change of {} is not confirmed by the server yet; not sending with \
             the team's older keys (redo the change to re-send it, or retry it)",
            t.name
        )));
    }
    if let Some(tail) = d.tails.get(&format!("team:{}", t.id))
        && !holds(tail.seqno, &tail.hash)
    {
        return Err(Error::Team(format!(
            "{}: a newer version of the team was seen; reload before sending",
            t.name
        )));
    }
    Ok(())
}

use crate::user::LinkId;

mod audits;
mod ephemeral;
mod reload;
mod revoked;
mod rotate;
pub use audits::TeamAudits;
pub use ephemeral::PAPER_ONLY as EXPLODING_PAPER_ONLY;
/// How many recently picked emoji the vault keeps.
pub const MAX_RECENT_EMOJI: usize = 20;
/// The first warning of an exploding message this device could not open.
pub const NOT_OPENED_HERE: &str = "not verified: it could not be opened on this device";
pub use ephemeral::{FORCED_ATTACHMENT, PAPER_ONLY_FORCED as EXPLODING_PAPER_ONLY_FORCED};

/// Our own verified user and per-user key secrets (refreshed when a team needs newer ones).
struct Me {
    user: User,
    puks: PukRing,
}

/// A logged-in session. Closed on lock: its operations are cancelled, its connection stopped,
/// its events and vault writes fenced.
/// Bot commands of a conversation and when they were fetched.
type BotCommandsAt = (Instant, Arc<crate::bots::BotCommands>);

struct Online {
    api: Api,
    device_id: String,
    keys: DeviceKeys,
    merkle: Arc<Merkle>,
    me: Mutex<Arc<Me>>,
    me_refreshed: tokio::sync::Mutex<Option<Instant>>,
    store: Arc<Store>,
    conn: ChatConn,
    users: Cache<User>,
    teams: Cache<Arc<Team>>,
    convs: Mutex<HashMap<Vec<u8>, Conversation>>,
    /// The shortest exploding lifetime each pending send (by outbox id) was prepared with, so a
    /// retry never explodes later than an earlier attempt, even if the policy relaxed meanwhile.
    /// Removed once posted.
    send_lifetimes: Mutex<HashMap<Vec<u8>, u64>>,
    /// Effective preparation deadlines of GUI-style sends, without any message plaintext.
    pending_sends: Mutex<outbox::PendingSends>,
    /// Subteam ids by name (`team/get lookup_only`; server data, checked against the loaded
    /// team's computed name).
    subteam_ids: Mutex<HashMap<String, String>>,
    /// Background team audits.
    auditor: audits::Auditor,
    /// Key rotation requests (CLKR), handled one at a time.
    rotations: std::sync::OnceLock<mpsc::UnboundedSender<rotate::Job>>,
    /// Team ids of KBFS TLFs (`team/id`; server data, checked against the loaded team's chain).
    tlf_teams: Mutex<HashMap<Vec<u8>, String>>,
    /// Per-conversation verification state across pages and pushes.
    index: Mutex<HashMap<Vec<u8>, VerifiedHistory>>,
    /// Per conversation: the verified items of the history loaded so far (newest page, older
    /// pages, pushes), so an older page is rendered with the newer edits, deletes and
    /// reactions that target it. Reset when the thread is reloaded.
    loaded: Mutex<HashMap<Vec<u8>, Loaded>>,
    /// The raw older page fetched ahead while the thread is scrolled (one conversation at a
    /// time).
    prefetch: Mutex<Option<Prefetch>>,
    /// Server badge counts per conversation.
    unread: Mutex<HashMap<Vec<u8>, u32>>,
    unread_total: Mutex<unread::Totals>,
    /// Bumped by every (re)connection, under this lock while its event is sent: a policy
    /// or summary fetched before a reconnect is never sent after its event (the client
    /// refetches the inbox then).
    connection_epoch: Mutex<u64>,
    /// Per team: sends hold it shared while boxing and posting, membership changes exclusively
    /// while recording and posting their link (so no send straddles a key rotation).
    team_locks: Mutex<HashMap<String, Arc<tokio::sync::RwLock<()>>>>,
    /// Advertised bot commands per conversation (refetched after [`BOT_COMMANDS_TTL`]).
    bot_commands: Mutex<HashMap<Vec<u8>, BotCommandsAt>>,
    /// Teambot keys posted this session: (team, bot uid, generation).
    teambot_keys: Mutex<std::collections::HashSet<(String, String, u32)>>,
    events: broadcast::Sender<Event>,
    closed: watch::Sender<bool>,
    /// Acting as a paper key (no device of our own, hence no ephemeral keys).
    paper_only: bool,
    ephemeral: ephemeral::EkState,
    /// Identify results, kits and the proof cache (see [`profile`]).
    ident: profile::Ident,
    /// Users reloaded past the cache, and failed messages tried again (see [`reload`]).
    reloads: reload::Reloads,
}

impl UserSource for Online {
    async fn user(&self, uid: &str) -> Result<User> {
        let me = self.me();
        if uid == me.user.uid {
            return Ok(me.user.clone());
        }
        self.users
            .get(uid, || async {
                let pin = self.store.read(|d| d.user_pins.get(uid).cloned());
                let pin = pin.map(|k| Kid::from_hex(&k)).transpose()?;
                // Former teammates may have deleted their accounts since they signed.
                let u = user::load_user(&self.api, &self.merkle, UserRef::UidOrDeleted(uid), pin.as_ref())
                    .await?;
                self.pin_verified_user(&u).await?;
                if !self.user_loaded(&u, false) {
                    // A newer snapshot was published meanwhile: that one.
                    return self.users.peek(uid).ok_or_else(|| client_err("user load superseded"));
                }
                Ok(u)
            })
            .await
    }
}

impl crate::impteam::Directory for Online {
    /// Key box recipients are loaded fresh (never from the cache), checked against and added
    /// to the vault's pins.
    async fn fresh(&self, username: &str) -> Result<User> {
        let u = user::load_user(&self.api, &self.merkle, UserRef::Name(username), None).await?;
        let pin = self.store.read(|d| d.user_pins.get(&u.uid).cloned());
        crate::impteam::check_eldest_pin(&u, pin.as_deref())?;
        self.pin_verified_user(&u).await?;
        if !self.user_loaded(&u, true) {
            return Err(client_err("user changed while it was loading; try again"));
        }
        Ok(u)
    }
}

impl Online {
    fn me(&self) -> Arc<Me> {
        self.me.lock().unwrap().clone()
    }

    fn close(&self) {
        self.closed.send_replace(true);
        self.conn.stop();
        self.clear_user_snapshots();
    }

    /// Whether the session is closed (or its vault state locked).
    fn is_closed(&self) -> bool {
        *self.closed.borrow() || self.store.closed()
    }

    /// Log a background operation's outcome, except when closing the session (lock, logout,
    /// kbcli exiting) cancelled it: that is not a failure, and the work runs again in the next
    /// session.
    fn outcome<T>(&self, module: &str, what: &str, r: &std::result::Result<Result<T>, Elapsed>) {
        if crate::log::enabled(crate::log::Level::Warn)
            && let Some(m) = background_warning(self.is_closed(), what, r)
        {
            crate::log::write(crate::log::Level::Warn, module, format_args!("{m}"));
        }
    }

    fn emit(&self, ev: Event) {
        if !self.is_closed() {
            let _ = self.events.send(ev);
        }
    }

    /// Run `f` unless/until the session is closed.
    async fn guard<T>(&self, f: impl Future<Output = Result<T>>) -> Result<T> {
        let mut closed = self.closed.subscribe();
        tokio::select! {
            biased;
            _ = closed.wait_for(|c| *c) => Err(self.store.closed_error()),
            r = self.store.guard(f) => r,
        }
    }

    /// Reload our own sigchain and per-user keys (at most every [`SELF_REFRESH`] after one
    /// that succeeded: a failed or cancelled reload leaves the old snapshot stale, and the next
    /// call tries again). Returns whether it did.
    async fn refresh_me(&self) -> Result<bool> {
        let mut last = self.me_refreshed.lock().await;
        if last.is_some_and(|t| t.elapsed() < SELF_REFRESH) {
            return Ok(false);
        }
        let uid = self.me().user.uid.clone();
        let pin = self.store.read(|d| d.user_pins.get(&uid).cloned());
        let pin = pin.map(|k| Kid::from_hex(&k)).transpose()?;
        let user =
            user::load_user(&self.api, &self.merkle, UserRef::Uid(&uid), pin.as_ref()).await?;
        // Verification already establishes the loss of authorization: do not wait for a
        // disk writer, pin update, key fetch or cache operation before closing the session.
        self.pin_verified_user(&user).await?;
        let puks = puk::fetch(&self.api, &user, &self.device_id, &self.keys.dh).await?;
        // Not over a later state of our account taken meanwhile (a profile load of ourselves
        // that knows of a revocation or reset): that one is loaded again instead.
        let me = Arc::new(Me { user, puks });
        if !self.user_loaded_then(&me.user, false, || *self.me.lock().unwrap() = me.clone()) {
            self.queue_reload(reload::Job::Reload(uid));
            return Err(client_err("our account changed while it was loading; try again"));
        }
        *last = Some(Instant::now());
        Ok(true)
    }

    async fn load_team(&self, id: &str) -> Result<Team> {
        let me = self.me();
        crate::team::load(
            &self.api,
            &self.merkle,
            id,
            Some((&me.user, &me.puks)),
            self,
        )
        .await
    }

    async fn team(&self, id: &str) -> Result<Arc<Team>> {
        self.teams
            .get(id, || async {
                let t = match self.load_team(id).await {
                    Ok(t) => t,
                    // The team may be boxed for a per-user key newer than our snapshot.
                    Err(e) => {
                        if !self.refresh_me().await.unwrap_or(false) {
                            return Err(e);
                        }
                        self.load_team(id).await?
                    }
                };
                self.store
                    .update(|d| Ok(reconcile_pending(d, &t) | pin_team(d, &t)?))
                    .await?;
                let t = Arc::new(t);
                self.queue_audit(&t);
                Ok(t)
            })
            .await
    }

    fn team_lock(&self, id: &str) -> Arc<tokio::sync::RwLock<()>> {
        self.team_locks
            .lock()
            .unwrap()
            .entry(id.to_string())
            .or_default()
            .clone()
    }

    /// Drop a cached team and what was decided by it: its latest team EK choice (bound to
    /// the team's membership and key) and the team EK generations we found no box for.
    pub(super) fn invalidate_team(&self, id: &str) {
        self.teams.invalidate(id);
        self.ephemeral.forget_team(id);
    }

    fn team_changed(&self, ids: &[String]) {
        if ids.is_empty() {
            self.teams.clear();
            self.ephemeral.forget_teams();
        }
        for id in ids {
            self.invalidate_team(id);
        }
    }

    async fn rpc(&self) -> Result<Rpc> {
        self.conn.rpc(CONNECT_WAIT).await
    }

    async fn conversation(&self, id: &[u8]) -> Result<Conversation> {
        let cached = self.convs.lock().unwrap().get(id).cloned();
        match cached {
            Some(c) => Ok(c),
            None => self.refresh_conversation(id).await,
        }
    }

    /// Store a fetched conversation unless a newer version of it is stored (the server
    /// raises it with every change), as Go's inbox writes do: a response that finishes
    /// late cannot undo a mute or a stricter retention policy. Returns the stored copy.
    /// Policy admission is synchronous and never re-enters this map; it is ordered with
    /// installation, so a delayed relaxed snapshot cannot reopen plaintext admission.
    fn install_conversation(&self, known: &mut HashMap<Vec<u8>, Conversation>, c: Conversation) -> Conversation {
        if let Some(stored) = known.get(&c.id).filter(|stored| stored.version > c.version) {
            return stored.clone();
        }
        self.recovery_retention_policy(&c);
        known.insert(c.id.clone(), c.clone());
        c
    }

    async fn refresh_conversation(&self, id: &[u8]) -> Result<Conversation> {
        let c = chat::get_inbox(&self.rpc().await?, &[id.to_vec()])
            .await?
            .into_iter()
            .find(|c| c.id == id)
            .ok_or_else(|| client_err("no such conversation"))?;
        let mut known = self.convs.lock().unwrap();
        Ok(self.install_conversation(&mut known, c))
    }

    /// The conversation's team; reloaded once if it lacks the key generation `need`. A public
    /// conversation's team is loaded without keys (its messages use the zero key); a
    /// conversation upgraded from KBFS (`IMPTEAMUPGRADE`) has its TLF id signed into the
    /// implicit team's chain.
    async fn conv_team(&self, conv: &Conversation, need: u32) -> Result<Arc<Team>> {
        let id = match conv.members_type {
            chat::MEMBERS_TEAM | chat::MEMBERS_IMPTEAM => hex::encode(&conv.tlfid),
            chat::MEMBERS_IMPTEAMUPGRADE if !conv.public() => {
                let cached = self.tlf_teams.lock().unwrap().get(&conv.tlfid).cloned();
                match cached {
                    Some(id) => id,
                    None => {
                        let id = crate::team::team_id_of_tlf(&self.api, &conv.tlfid).await?;
                        self.tlf_teams
                            .lock()
                            .unwrap()
                            .insert(conv.tlfid.clone(), id.clone());
                        id
                    }
                }
            }
            chat::MEMBERS_KBFS => {
                return Err(client_err(
                    "KBFS conversations (not upgraded to a team) are not supported",
                ));
            }
            t => return Err(client_err(format!("unsupported conversation type {t}"))),
        };
        if conv.public() != crate::team::is_public_team_id(&id) {
            return Err(client_err(
                "conversation visibility does not match its team",
            ));
        }
        let check = |t: &Team| -> Result<()> {
            if conv.members_type == chat::MEMBERS_IMPTEAMUPGRADE
                && (!t.implicit || !t.kbfs_tlf_ids.contains(&hex::encode(&conv.tlfid)))
            {
                return Err(client_err(
                    "the conversation's TLF is not in its team's chain",
                ));
            }
            Ok(())
        };
        let t = self.team(&id).await?;
        if t.latest_generation() >= need && check(&t).is_ok() {
            return Ok(t);
        }
        self.invalidate_team(&id);
        let t = self.team(&id).await?;
        check(&t)?;
        Ok(t)
    }

    /// Verify and decrypt messages of one conversation. A sender that cannot be verified only
    /// fails that sender's messages.
    async fn unbox(&self, conv: &Conversation, boxed: &[Value]) -> Result<Unboxed> {
        self.unbox_with_parents(conv, boxed, None).await
    }

    async fn unbox_with_parents(
        &self, conv: &Conversation, boxed: &[Value], parents: Option<&mut ReactionParents>,
    ) -> Result<Unboxed> {
        let deadlines = receipt_deadlines(boxed, chat::now_ms());
        self.unbox_with_deadlines(conv, boxed, parents, deadlines).await
    }

    async fn unbox_with_deadlines(
        &self, conv: &Conversation, boxed: &[Value], parents: Option<&mut ReactionParents>,
        mut deadlines: BTreeMap<u64, i64>,
    ) -> Result<Unboxed> {
        if let Some(history) = self.index.lock().unwrap().get(&conv.id) {
            for (id, at) in &mut deadlines {
                if let Some(&earlier) = history.expiries.get(id) { *at = (*at).min(earlier); }
            }
        }
        let need = chat::team_generation_needed(conv, boxed);
        let team = self.conv_team(conv, need).await?;
        let me = self.me();
        let mut users = HashMap::from([(me.user.uid.clone(), me.user.clone())]);
        let uids: Vec<String> = chat::sender_uids(boxed)
            .into_iter()
            .filter(|u| !users.contains_key(u))
            .collect();
        let found = futures_util::future::join_all(uids.iter().map(|u| self.user(u))).await;
        for (uid, u) in uids.into_iter().zip(found) {
            if let Ok(u) = u {
                users.insert(uid, u);
            }
        }
        let mut ek = self.ek_keys(&team, boxed).await;
        ek.deadlines = deadlines.clone();
        let mut items: Vec<Item> = if boxed.len() < UNBOX_PARALLEL_MIN {
            let keys = chat::Keys::of(conv, &team);
            boxed
                .iter()
                .map(|b| {
                    ek.now = chat::now_ms();
                    chat::unbox_with(b, conv, &keys, &users, &ek)
                })
                .collect()
        } else {
            let (items, back) =
                chat::unbox_parallel(conv, &team, users, ek, boxed, UNBOX_WORKERS).await?;
            users = back;
            items
        };
        self.retry_unknown_senders(conv, &team, boxed, &mut items, &mut users, &deadlines)
            .await;
        // The checks across messages (replays, forks) run in order, after the parallel part.
        self.check_history(conv, &team, &mut items).await;
        // A cached delete can strip a freshly verified reaction. Remember
        // only its row ID for this delivery, never its body or other content.
        if let Some(parents) = parents {
            parents.extend(items.iter().filter_map(|item| Some((item.id, reaction_parent(item)?))));
        }
        // What the message cache saw deleted stays deleted, whatever the server sends again.
        self.cache_purge_known(conv, &mut items).await;
        Ok(Unboxed { items, team, users })
    }

    /// Only accepted messages can raise the session's deletion cutoff.
    /// Retire plaintext immediately, even if a later lookup fails or times out.
    async fn check_history(&self, conv: &Conversation, team: &Team, items: &mut [Item]) {
        // Reserve the cache writer before publishing a new cutoff. A lock
        // immediately after the event must wait for the purge. This first
        // look only decides whether to wait; claims can still reject a row.
        let may_advance = cached::history_cutoff(items, team).is_some_and(|upto| {
            self.index.lock().unwrap().get(&conv.id).is_none_or(|h| upto > h.cutoff)
        });
        let purge_op = if may_advance && self.store.cache().await.is_some() {
            Some(self.store.cache_op.clone().lock_owned().await)
        } else {
            None
        };
        let (upto, advanced) = {
            let mut index = self.index.lock().unwrap();
            let history = index.entry(conv.id.clone()).or_default();
            history.claims.check(items);
            // Only authenticated records establish deadlines for later deliveries.
            // Keep them alongside the session's authenticated header/body claims.
            for item in items.iter_mut().filter(|item| item.msg.is_ok()) {
                if let Some(explode) = &mut item.explode {
                    let at = history.expiries.entry(item.id).or_insert(explode.etime);
                    *at = (*at).min(explode.etime);
                    explode.etime = *at;
                    if *at <= chat::now_ms() {
                        ephemeral::wipe(&mut item.msg.as_mut().expect("verified message").body);
                    }
                }
            }
            let previous = history.cutoff;
            if may_advance && !self.store.closed() {
                history.cutoff = previous.max(cached::history_cutoff(items, team).unwrap_or_default());
            }
            (history.cutoff, history.cutoff > previous)
        };
        if upto == 0 { return; }
        if advanced {
            if let Some(loaded) = self.loaded.lock().unwrap().get_mut(&conv.id) {
                for (_, item) in loaded.items.range_mut(..upto) {
                    if !cached::purge_exempt(conv, item) { msgcache::purge_item(item); }
                }
            }
            self.emit(Event::HistoryDeleted(conv.id_hex(), upto));
        }
        for item in items.iter_mut().filter(|item| item.id < upto && !cached::purge_exempt(conv, item)) {
            msgcache::purge_item(item);
        }
        if advanced && let Some(op) = purge_op {
            // A lookup (e.g. scheduled reply preflight) may never ingest
            // this page. The purge must also outlive a cancelled lookup.
            let store = self.store.clone();
            let purge = msgcache::Change::Purge { conv: conv.id.clone(), upto, before_ms: None };
            let _ = tokio::spawn(async move {
                let _op = op;
                store.commit_in_op(vec![purge], false).await
            }).await;
        }
    }

    async fn recent(&self, conv_id: &[u8]) -> Result<(Conversation, Unboxed)> {
        let (conv, u, _) = self.recent_page(conv_id, None).await?;
        Ok((conv, u))
    }

    /// The newest page and the cursor before it (its oldest raw message id; `None` if there is
    /// nothing older).
    async fn recent_page(
        &self, conv_id: &[u8], parents: Option<&mut ReactionParents>,
    ) -> Result<(Conversation, Unboxed, Option<u64>)> {
        let conv = self.conversation(conv_id).await?;
        let (boxed, next) =
            chat::get_thread(&self.rpc().await?, conv_id, THREAD_PAGE, None).await?;
        let cursor = boxed
            .iter()
            .filter_map(msg_id)
            .min()
            .filter(|_| next.is_some());
        let u = self.unbox_with_parents(&conv, &boxed, parents).await?;
        Ok((conv, u, cursor))
    }

    /// Action targets can be far outside the posting page. Resolve them
    /// separately so sparse records never become prev pointers or claim
    /// contiguous cache coverage.
    async fn action_history(
        &self, conv: &Conversation, recent: &mut Unboxed, targets: &[u64], for_delete: bool,
    ) -> Result<Vec<Item>> {
        let mut budget = chat::ACTION_TARGET_CALLS;
        self.action_history_with_budget(conv, recent, targets, for_delete, &mut budget, None).await
    }

    async fn action_history_with_budget(
        &self, conv: &Conversation, recent: &mut Unboxed, targets: &[u64], for_delete: bool,
        budget: &mut usize, parents: Option<&mut ReactionParents>,
    ) -> Result<Vec<Item>> {
        let mut items = recent.items.clone();
        if targets.iter().any(|t| !items.iter().any(|it| it.id == *t)) {
            let rpc = self.rpc().await?;
            let boxed = chat::get_action_targets(&rpc, &conv.id, &items, targets, for_delete, budget).await?;
            let mut extra = self.unbox_with_parents(conv, &boxed, parents).await?;
            let known = self.cache_known(conv, &mut extra.items).await;
            self.cache_items(conv, &extra.team, &extra.items, &boxed, None).await;
            recent.users.extend(extra.users);
            recent.team = extra.team;
            items.extend(extra.items);
            items.extend(known.into_iter().filter(|i| !recent.items.iter().any(|r| r.id == i.id)));
        }
        items.sort_by_key(|i| i.id);
        Ok(items)
    }

    async fn thread(&self, conv_id: &[u8]) -> Result<(Vec<ChatMessage>, Option<u64>)> {
        let conv = self.conversation(conv_id).await?;
        if let Some(cache) = self.cache_for(&conv).await {
            let _ = cache.with(|e| {
                e.touch(conv_id, chat::now_ms());
                Ok(())
            });
            if self.sync_tail(&conv, &cache).await?
                && let Some((u, page)) = self
                    .cached_page_or_server(&conv, &cache, cached::Want::Newest, THREAD_PAGE as usize)
                    .await?
            {
                self.remember(conv_id, &u, true);
                let mut shown = self.shown(&conv, &u, &u.items).await?;
                shown.retain(|m| page.ids.contains(&m.id));
                return Ok((shown, page.older));
            }
        }
        let (conv, u, cursor) = self.recent_page(conv_id, None).await?;
        self.remember(conv_id, &u, true);
        Ok((self.shown(&conv, &u, &u.items).await?, cursor))
    }

    /// Add verified items to the loaded history of a conversation (`reset`: start it over;
    /// otherwise only kept for a conversation whose thread was loaded).
    fn remember(&self, conv_id: &[u8], u: &Unboxed, reset: bool) {
        let mut all = self.loaded.lock().unwrap();
        if reset {
            all.insert(conv_id.to_vec(), Loaded::default());
        }
        let Some(l) = all.get_mut(conv_id) else {
            return;
        };
        for it in &u.items {
            l.items.insert(it.id, it.clone());
        }
        l.users
            .extend(u.users.iter().map(|(k, v)| (k.clone(), v.clone())));
        // An exploding message deleted ("explode now") loses its plaintext (and its edits')
        // right away, not at its timer.
        ephemeral::wipe_exploded(l, Some(&u.team), chat::now_ms());
        // Pushes outside what the client holds (it pages them in again when it needs them)
        // are not kept.
        l.keep_window();
    }

    /// Messages older than `before`, oldest first, rendered with the newer edits, deletes and
    /// reactions that target them (loaded, or fetched as the server names them), and the cursor
    /// for the next page: the oldest message id of the raw page, `None` at the beginning. A page
    /// of only edits/reactions shows nothing but still moves the cursor. The next page is
    /// fetched ahead.
    async fn older(&self, conv_id: &[u8], before: u64) -> Result<(Vec<ChatMessage>, Option<u64>)> {
        let conv = self.conversation(conv_id).await?;
        if let Some(cache) = self.cache_for(&conv).await
            && let Some((u, page)) = self
                .cached_page_or_server(&conv, &cache, cached::Want::Below(before), PAGE as usize)
                .await?
        {
            let ids = page.ids.clone();
            let shown = self.show_ids(&conv, u, &[], ids).await?;
            return Ok((shown, page.older));
        }
        let rpc = self.rpc().await?;
        let (boxed, more, received) = self.raw_before(&rpc, conv_id, before).await?;
        let next = boxed.iter().filter_map(msg_id).min().filter(|_| more);
        if let Some(n) = next {
            self.prefetch_before(&rpc, conv_id, n);
        }
        let deadlines = receipt_deadlines(&boxed, received);
        let mut page = self.unbox_with_deadlines(&conv, &boxed, None, deadlines).await?;
        let ids: BTreeSet<u64> = page.items.iter().map(|i| i.id).collect();
        let known = self.cache_known(&conv, &mut page.items).await;
        let covered = cached::covered_below(&boxed, before, more);
        self.cache_items(&conv, &page.team, &page.items, &boxed, covered).await;
        page.items.extend(known);
        let shown = self.show_ids(&conv, page, &boxed, ids).await?;
        Ok((shown, next))
    }

    /// Up to [`PAGE`] messages newer than `after`, oldest first, and the cursor for the next
    /// newer page (`None`: this page reaches the newest message).
    async fn newer(&self, conv_id: &[u8], after: u64) -> Result<(Vec<ChatMessage>, Option<u64>)> {
        let conv = self.conversation(conv_id).await?;
        if let Some(cache) = self.cache_for(&conv).await
            && let Some((u, page)) = self
                .cached_page_or_server(&conv, &cache, cached::Want::Above(after), PAGE as usize)
                .await?
        {
            let next = self.cached_newer(&conv, page.top, page.hi).await?;
            let ids = page.ids.clone();
            let shown = self.show_ids(&conv, u, &[], ids).await?;
            return Ok((shown, next));
        }
        let rpc = self.rpc().await?;
        let end = after.saturating_add(u64::from(PAGE));
        // A message can arrive after an empty page but before its metadata refresh.
        // Refetch once; a persistently empty advertised range must not spin or skip.
        for _ in 0..2 {
            let (boxed, _) = chat::get_thread_before(&rpc, conv_id, PAGE, end.saturating_add(1)).await?;
            let deadlines = receipt_deadlines(&boxed, chat::now_ms());
            // Everything above `after` is in the page if it reaches down to it.
            let whole = boxed.len() < PAGE as usize
                || boxed.iter().filter_map(msg_id).min().is_some_and(|m| m <= after + 1);
            let boxed: Vec<Value> = boxed
                .into_iter()
                .filter(|b| msg_id(b).is_some_and(|id| id > after))
                .collect();
            let top = boxed.iter().filter_map(msg_id).max().unwrap_or(after);
            let next = self.newer_cursor(&conv, top, end).await?;
            if next == Some(after) {
                continue;
            }
            let mut page = self.unbox_with_deadlines(&conv, &boxed, None, deadlines).await?;
            let ids: BTreeSet<u64> = page.items.iter().map(|i| i.id).collect();
            let known = self.cache_known(&conv, &mut page.items).await;
            if whole && top > after {
                self.cache_items(&conv, &page.team, &page.items, &boxed, Some((after + 1, top, false)))
                    .await;
            }
            page.items.extend(known);
            let shown = self.show_ids(&conv, page, &boxed, ids).await?;
            return Ok((shown, next));
        }
        Err(client_err("Newer history did not advance. Retry or return to recent messages."))
    }

    /// The cursor after a newer page that went up to `top` of the ids up to `end`: `None` if
    /// nothing newer exists (the conversation is refreshed to know).
    async fn newer_cursor(&self, conv: &Conversation, top: u64, end: u64) -> Result<Option<u64>> {
        if top >= end {
            return Ok(Some(top));
        }
        let fresh = self.refresh_conversation(&conv.id).await?;
        Ok((fresh.max_msgid > top).then_some(top))
    }

    /// The page of history around message `id` (which replaces what is loaded), oldest first,
    /// with the cursors for older (as [`Self::older`]) and newer (as [`Self::newer`]) pages.
    async fn around(&self, conv_id: &[u8], id: u64) -> Result<Around> {
        let conv = self.conversation(conv_id).await?;
        let end = id.saturating_add(u64::from(PAGE) / 2);
        if let Some(cache) = self.cache_for(&conv).await
            && let Some((lo, hi, _)) = cache.with(|e| Ok(e.range(conv_id))).ok().flatten()
            && (lo..=hi).contains(&id)
        {
            self.forget(conv_id);
            self.loaded
                .lock()
                .unwrap()
                .insert(conv_id.to_vec(), Loaded::default());
            let want = cached::Want::Below(end.min(hi) + 1);
            if let Some((u, page)) = self.cached_page_or_server(&conv, &cache, want, PAGE as usize).await? {
                let newer = self.cached_newer(&conv, page.top, page.hi).await?;
                let (ids, older) = (page.ids.clone(), page.older);
                let shown = self.show_ids(&conv, u, &[], ids).await?;
                return Ok((shown, older, newer));
            }
        }
        let rpc = self.rpc().await?;
        let (boxed, more) =
            chat::get_thread_before(&rpc, conv_id, PAGE, end.saturating_add(1)).await?;
        let deadlines = receipt_deadlines(&boxed, chat::now_ms());
        let top = boxed.iter().filter_map(msg_id).max().unwrap_or(id);
        let older = boxed.iter().filter_map(msg_id).min().filter(|_| more);
        let newer = self.newer_cursor(&conv, top, end).await?;
        self.forget(conv_id);
        self.loaded
            .lock()
            .unwrap()
            .insert(conv_id.to_vec(), Loaded::default());
        let mut page = self.unbox_with_deadlines(&conv, &boxed, None, deadlines).await?;
        let ids: BTreeSet<u64> = page.items.iter().map(|i| i.id).collect();
        let known = self.cache_known(&conv, &mut page.items).await;
        if let Some((lo, _, start)) = cached::covered_below(&boxed, top.saturating_add(1), more) {
            self.cache_items(&conv, &page.team, &page.items, &boxed, Some((lo, top, start)))
                .await;
        }
        page.items.extend(known);
        let shown = self.show_ids(&conv, page, &boxed, ids).await?;
        Ok((shown, older, newer))
    }

    /// A raw page of up to [`PAGE`] messages older than `before`: the one fetched ahead if it
    /// is that one.
    async fn raw_before(&self, rpc: &Rpc, conv_id: &[u8], before: u64) -> Result<(Vec<Value>, bool, i64)> {
        let ahead = self.prefetch.lock().unwrap().take();
        if let Some(p) = ahead {
            if p.conv == conv_id && p.before == before {
                if let Ok(Ok(page)) = p.task.await {
                    return Ok(page);
                }
            } else {
                p.task.abort();
            }
        }
        chat::get_thread_before(rpc, conv_id, PAGE, before).await
            .map(|(boxed, more)| (boxed, more, chat::now_ms()))
    }

    /// Fetch the raw page before `before` in the background, for the next [`Self::older`].
    fn prefetch_before(&self, rpc: &Rpc, conv_id: &[u8], before: u64) {
        let (rpc, conv) = (rpc.clone(), conv_id.to_vec());
        let task = tokio::spawn(async move {
            chat::get_thread_before(&rpc, &conv, PAGE, before).await
                .map(|(boxed, more)| (boxed, more, chat::now_ms()))
        });
        let old = self.prefetch.lock().unwrap().replace(Prefetch {
            conv: conv_id.to_vec(),
            before,
            task,
        });
        if let Some(old) = old {
            old.task.abort();
        }
    }

    /// Keep a verified page with what is loaded of its conversation and render its messages
    /// `ids` (the rest of `page` are what they are rendered with): with the superseders of its
    /// messages that are loaded or that the server names (fetched and verified, as Go does),
    /// and the parents its replies quote. Only the messages `ids` are returned.
    async fn show_ids(
        &self,
        conv: &Conversation,
        page: Unboxed,
        boxed: &[Value],
        ids: BTreeSet<u64>,
    ) -> Result<Vec<ChatMessage>> {
        {
            let mut all = self.loaded.lock().unwrap();
            let l = all.entry(conv.id.clone()).or_default();
            // The client is about to hold this page.
            if let (Some(w), Some(&lo), Some(&hi)) = (l.window.clone(), ids.first(), ids.last()) {
                l.window = Some((*w.start()).min(lo)..=(*w.end()).max(hi));
            }
        }
        self.remember(&conv.id, &page, false);
        let missing: Vec<u64> = {
            let all = self.loaded.lock().unwrap();
            let have = all.get(&conv.id).map(|l| &l.items);
            chat::superseder_ids(boxed)
                .into_iter()
                .filter(|id| !have.is_some_and(|h| h.contains_key(id)))
                .collect()
        };
        if !missing.is_empty() {
            let rpc = self.rpc().await?;
            for chunk in missing.chunks(PAGE as usize) {
                let fetched = chat::get_messages(&rpc, &conv.id, chunk).await?;
                let u = self.unbox(conv, &fetched).await?;
                self.remember(&conv.id, &u, false);
            }
        }
        let u = {
            let all = self.loaded.lock().unwrap();
            match all.get(&conv.id) {
                Some(l) => Unboxed {
                    items: chat::related(&l.items, &ids),
                    team: page.team.clone(),
                    users: l.users.clone(),
                },
                None => page,
            }
        };
        let mut shown = self.shown(conv, &u, &u.items).await?;
        shown.retain(|m| ids.contains(&m.id));
        Ok(shown)
    }

    /// Keep only the loaded messages with ids in `keep` (none: forget the conversation's
    /// history), and what they depend on: the messages that change them (edits, reactions,
    /// deletes, attachment uploads, wherever they are) and history deletes. The plaintext of the
    /// others is wiped.
    fn trim(&self, conv_id: &[u8], keep: Option<std::ops::RangeInclusive<u64>>) {
        let Some(keep) = keep else {
            return self.forget(conv_id);
        };
        let mut all = self.loaded.lock().unwrap();
        if let Some(l) = all.get_mut(conv_id) {
            l.window = Some(keep);
            l.keep_window();
        }
    }

    /// Drop (and wipe) everything loaded of a conversation and the page fetched ahead for it.
    fn forget(&self, conv_id: &[u8]) {
        if let Some(mut l) = self.loaded.lock().unwrap().remove(conv_id) {
            for it in l.items.values_mut() {
                it.wipe();
            }
        }
        let mut p = self.prefetch.lock().unwrap();
        if p.as_ref().is_some_and(|p| p.conv == conv_id)
            && let Some(p) = p.take()
        {
            p.task.abort();
        }
    }

    /// Messages `ids` and all the messages the server names as superseding them (latest edit or
    /// delete, reactions, uploads), fetched in pages; an error if any of them cannot be fetched
    /// (so nothing is shown without what changed it).
    async fn with_superseders(&self, conv: &Conversation, ids: &[u64]) -> Result<Vec<Value>> {
        let rpc = self.rpc().await?;
        let mut boxed = Vec::new();
        for chunk in ids.chunks(PAGE as usize) {
            boxed.extend(chat::get_messages(&rpc, &conv.id, chunk).await?);
        }
        let have: BTreeSet<u64> = boxed.iter().filter_map(msg_id).collect();
        let supers: Vec<u64> = chat::superseder_ids(&boxed).into_iter().filter(|id| !have.contains(id)).collect();
        for chunk in supers.chunks(PAGE as usize) {
            boxed.extend(chat::get_messages(&rpc, &conv.id, chunk).await?);
        }
        Ok(boxed)
    }

    /// Render `items` and fill in the quoted parents of replies (fetched if not among them).
    async fn shown(
        &self,
        conv: &Conversation,
        u: &Unboxed,
        items: &[Item],
    ) -> Result<Vec<ChatMessage>> {
        let shown = chat::render(items, Some(&u.team), &u.users);
        let mut parents: HashMap<u64, Option<Parent>> =
            shown.iter().map(|m| (m.id, quote(m))).collect();
        let mut parent_times: HashMap<u64, i64> = shown.iter().map(|m| (m.id, m.ctime)).collect();
        let missing: Vec<u64> = shown
            .iter()
            .filter_map(|m| m.reply_to)
            .filter(|p| !parents.contains_key(p))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if !missing.is_empty() {
            // Best effort: a parent that cannot be fetched shows as unavailable. Checked against
            // the conversation's thread index like any page, so a replayed or forked message
            // cannot appear as a trusted quote.
            if let Ok(boxed) = self.with_superseders(conv, &missing).await {
                let keys = chat::Keys::of(conv, &u.team);
                let mut users = u.users.clone();
                for uid in chat::sender_uids(&boxed) {
                    if !users.contains_key(&uid)
                        && let Ok(user) = self.user(&uid).await
                    {
                        users.insert(uid, user);
                    }
                }
                let mut fetched: Vec<Item> = boxed
                    .iter()
                    .map(|b| chat::unbox_with(b, conv, &keys, &users, &chat::EkKeys::none()))
                    .collect();
                self.check_history(conv, &u.team, &mut fetched).await;
                self.apply_cached_retention(conv, &mut fetched);
                // Rendered with their edits, deletes and explosions, so a quote never shows
                // text its sender changed or took back.
                for m in chat::render(&fetched, Some(&u.team), &users) {
                    if let Some(q) = quote(&m).filter(|_| !m.placeholder && missing.contains(&m.id)) {
                        parent_times.insert(m.id, m.ctime);
                        parents.insert(m.id, Some(q));
                    }
                }
            }
        }
        // Parent fetches can be slow. Recheck both the selected messages and their
        // quotations against the latest metadata and time after the last await.
        let current = self.convs.lock().unwrap().get(&conv.id).cloned().unwrap_or_else(|| conv.clone());
        let now = chat::now_ms();
        parents.retain(|id, _| parent_times.get(id).is_some_and(|ctime| cached::retention_allows(&current, *id, *ctime, now)));
        Ok(shown
            .into_iter()
            .filter(|m| cached::retention_allows(&current, m.id, m.ctime, now))
            .map(|s| {
                let reply = s.reply_to.map(|id| {
                    let p = parents.get(&id).cloned().flatten();
                    ReplyRef {
                        id,
                        warnings: p.as_ref().map(|p| p.2.clone()).unwrap_or_default(),
                        parent: p.map(|(who, text, _)| (who, text)),
                    }
                });
                let mut m = to_chat_message(s);
                m.reply_to = reply;
                m
            })
            .collect())
    }

    /// One conversation's summary; failures and timeouts only set its `error`.
    async fn summary(&self, conv: &Conversation) -> ConvSummary {
        let mut s = ConvSummary {
            id: conv.id_hex(),
            name: conv.tlf_name_hint().to_string(),
            snippet: String::new(),
            snippet_warning: None,
            unread: conv.unread(),
            unread_count: self
                .unread
                .lock()
                .unwrap()
                .get(&conv.id)
                .copied()
                .unwrap_or(0),
            muted: conv.status == chat::CONV_STATUS_MUTED,
            unread_total: self.unread_total.lock().unwrap().get(&conv.id),
            notifications: conv.notifications,
            hidden: conv.status == crate::channels::STATUS_IGNORED,
            left: !matches!(
                conv.member_status,
                crate::channels::MEMBER_ACTIVE | crate::channels::MEMBER_PREVIEW | 4
            ),
            read_upto: conv.read_msgid,
            max_msgid: conv.max_visible_msgid(),
            last_ts: conv.mtime,
            is_team: conv.members_type == chat::MEMBERS_TEAM,
            channel: None,
            headline: None,
            participants: vec![],
            reset: vec![],
            public: conv.public(),
            finalized_by: conv.finalized_by.clone(),
            superseded_by: conv.superseded_by.first().map(hex::encode),
            supersedes: conv.supersedes.first().map(hex::encode),
            retention: if chat::retention::required_for(conv.topic_type) {
                conv.retention
            } else {
                Default::default()
            },
            error: None,
        };
        match tokio::time::timeout(CONV_TIMEOUT, self.fill_summary(conv, &mut s)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                crate::log::failed(module_path!(), "conversation summary", &e);
                s.error = Some(e.to_string());
            }
            Err(_) => {
                crate::log_warn!("conversation summary timed out");
                s.error = Some("timed out".into());
            }
        }
        s
    }

    /// Members of an implicit team whose user version in the chain is not their current
    /// incarnation (they reset since being added; Go's `resetList`), by verified username.
    /// Members that cannot be loaded are left out.
    async fn reset_members(&self, team: &Team) -> Vec<String> {
        let me = self.me().user.uid.clone();
        let mut out = Vec::new();
        for (uv, role) in &team.members {
            let Some((uid, seqno)) = uv.split_once('%') else {
                continue;
            };
            if uid == me || !matches!(role, crate::team::Role::Owner | crate::team::Role::Reader) {
                continue;
            }
            if let Ok(u) = self.user(uid).await
                && (u.eldest.is_none() || u.subchain_start.to_string() != seqno)
            {
                out.push(u.username.clone());
            }
        }
        out.sort();
        out
    }

    /// Whether an implicit team is a conflicted copy (server data, display only): from the
    /// vault if final, else asked (`team/conflict_info`). A failed lookup is an error.
    async fn conflict(&self, team: &Team) -> Result<Option<crate::team::ConflictInfo>> {
        if let Some(c) = self.store.read(|d| d.team_conflicts.get(&team.id).cloned()) {
            return Ok(c);
        }
        let c = crate::team::conflict_info(&self.api, team).await?;
        // Only final answers are kept (Go's cache): a conflict, or no conflict in a team
        // without pending invites (which could still resolve into a conflict).
        if c.is_some() || team.invites.is_empty() {
            let (id, v) = (team.id.clone(), c.clone());
            self.store
                .update(move |d| Ok(d.team_conflicts.insert(id, v.clone()) != Some(v)))
                .await?;
        }
        Ok(c)
    }

    /// Fetch only content-changing superseders for the few inbox fields. Reactions
    /// cannot change a snippet and must not turn a large channel into an inbox scan.
    async fn summary_messages(
        &self,
        conv: &Conversation,
        ids: &[u64],
    ) -> Result<(Unboxed, BTreeMap<u64, u64>)> {
        let rpc = self.rpc().await?;
        let mut next = ids.to_vec();
        let mut asked = BTreeSet::new();
        let mut have = BTreeSet::new();
        let mut content = BTreeMap::new();
        let mut boxed = Vec::new();
        let mut deadlines = BTreeMap::<u64, i64>::new();
        // Original fields, their edit/delete, then a delete of that change. A
        // deeper or omitted chain stays unavailable rather than showing old text.
        for _ in 0..3 {
            if next.is_empty() {
                break;
            }
            asked.extend(next.iter().copied());
            for chunk in next.chunks(PAGE as usize) {
                let messages = chat::get_messages(&rpc, &conv.id, chunk).await?;
                for (id, at) in receipt_deadlines(&messages, chat::now_ms()) {
                    deadlines.entry(id).and_modify(|old| *old = (*old).min(at)).or_insert(at);
                }
                for message in messages {
                    let Some(id) = msg_id(&message).filter(|id| chunk.contains(id)) else {
                        continue;
                    };
                    if !have.insert(id) {
                        return Err(client_err("the server returned duplicate inbox message IDs"));
                    }
                    if let Some(next) = crate::msgpack::get(&message, "serverHeader")
                        .and_then(|header| crate::msgpack::get(header, "supersededBy"))
                        .and_then(Value::as_u64)
                        .filter(|id| *id > 0)
                    {
                        content.insert(id, next);
                    }
                    boxed.push(message);
                }
            }
            next = content
                .iter()
                .filter(|(source, target)| target > source)
                .map(|(_, target)| *target)
                .filter(|id| !have.contains(id) && !asked.contains(id))
                .collect::<BTreeSet<_>>().into_iter().collect();
        }
        Ok((self.unbox_with_deadlines(conv, &boxed, None, deadlines).await?, content))
    }

    /// Verified name, participants, channel name and snippet.
    async fn fill_summary(&self, conv: &Conversation, s: &mut ConvSummary) -> Result<()> {
        let team = self.conv_team(conv, 0).await?;
        if team.implicit {
            let name = team.implicit_display_name()?;
            s.participants = name.split([',', '#']).map(String::from).collect();
            let me = self.me().user.username.clone();
            let others: Vec<&str> = s
                .participants
                .iter()
                .filter(|p| **p != me)
                .map(String::as_str)
                .collect();
            s.name = if others.is_empty() {
                me.clone()
            } else {
                others.join(",")
            };
            s.reset = self.reset_members(&team).await;
            if let Some(c) = self.conflict(&team).await? {
                s.name = format!("{} {}", s.name, c.suffix());
            }
        } else {
            s.name = team.name.clone();
        }
        let newest = |types: &[i64]| {
            conv.summaries
                .iter()
                .filter(|m| types.contains(&m.typ))
                .map(|m| m.msg_id)
                .max()
        };
        let snippet_types = [
            chat::MT_TEXT,
            chat::MT_ATTACHMENT,
            chat::MT_JOIN,
            chat::MT_LEAVE,
        ];
        let snippet = newest(&snippet_types);
        let metadata = newest(&[chat::MT_METADATA]).filter(|_| !team.implicit);
        let headline = newest(&[chat::MT_HEADLINE]).filter(|_| !team.implicit);
        let ids: Vec<u64> = [snippet, metadata, headline]
            .into_iter()
            .flatten()
            .collect();
        if ids.is_empty() {
            return Ok(());
        }
        let (u, content) = self.summary_messages(conv, &ids).await?;
        for item in &u.items {
            // Even unusual signed ephemeral metadata must not become a retained
            // channel name or headline after its lifetime.
            if item.explode.is_some() { continue; }
            match item.msg.as_ref().map(|message| &message.body) {
                Ok(Body::Metadata { title }) if Some(item.id) == metadata => {
                    s.channel = Some(title.clone());
                }
                Ok(Body::Headline { headline: text }) if Some(item.id) == headline => {
                    s.headline = Some(text.clone());
                }
                _ => {}
            }
        }
        if let Some(id) = snippet {
            let verified: BTreeSet<_> = u.items
                .iter()
                .filter(|item| item.msg.is_ok())
                .map(|item| item.id)
                .collect();
            if !verified.contains(&id) || !summary_superseders_valid(&u.items, &content) {
                s.snippet = UNDECRYPTABLE_SNIPPET.into();
            } else if let Some(shown) = chat::render(&u.items, Some(&u.team), &u.users)
                .into_iter()
                .find(|item| item.id == id)
            {
                if let Some(explode) = shown.explode {
                    let what = if explode.exploded { "[exploded]" } else { "[exploding message]" };
                    s.snippet = format!("{}: {what}", shown.sender);
                } else if let Ok(text) = shown.text {
                    let original = u.items
                        .iter()
                        .find(|item| item.id == id)
                        .and_then(|item| item.msg.as_ref().ok());
                    match original.map(|message| &message.body) {
                        Some(Body::Text { .. } | Body::Attachment(_)) => {
                            let warning = original.and_then(snippet_warning).or_else(|| {
                                (!shown.warnings.is_empty()).then(|| shown.warnings.join("; "))
                            });
                            if warning.is_some() {
                                s.snippet = format!("{}: {WARNED_SNIPPET}", shown.sender);
                                s.snippet_warning = warning;
                            } else {
                                s.snippet = format!("{}: {text}", shown.sender);
                            }
                        }
                        Some(Body::Join) => s.snippet = format!("{} joined", shown.sender),
                        Some(Body::Leave) => s.snippet = format!("{} left", shown.sender),
                        _ => {}
                    }
                } else {
                    s.snippet = UNDECRYPTABLE_SNIPPET.into();
                }
            }
            // A verified deletion makes render omit the selected message. Never
            // fall back to its original body, or to an unrelated fetched message.
        }
        // Tried again when a sender's sigchain moves (see `reload`).
        let mut failed = self.reloads.snippet_failed.lock().unwrap();
        if s.snippet == UNDECRYPTABLE_SNIPPET {
            failed.insert(conv.id.clone());
        } else {
            failed.remove(&conv.id);
        }
        Ok(())
    }

    /// Open (creating the implicit team and/or the conversation if needed) the chat with
    /// `names` and us.
    async fn start_conversation(&self, names: &[String]) -> Result<ConvSummary> {
        let o = match self.open_or_create(names).await {
            // Our per-user key snapshot may be older than the team's boxes.
            Err(e @ Error::Team(_)) => {
                if !self.refresh_me().await.unwrap_or(false) {
                    return Err(e);
                }
                self.open_or_create(names).await?
            }
            r => r?,
        };
        self.store.update(|d| pin_team(d, &o.team)).await?;
        let id = o.team.id.clone();
        let team = Arc::new(o.team);
        self.invalidate_team(&id);
        self.teams.get(&id, || async { Ok(team) }).await?;
        let conv = self.install_conversation(&mut self.convs.lock().unwrap(), o.conv);
        let s = self.summary(&conv).await;
        self.emit(Event::ConvUpdated(s.clone()));
        Ok(s)
    }

    async fn open_or_create(&self, names: &[String]) -> Result<crate::impteam::Opened> {
        // Creating an implicit team boxes its key for our per-user key.
        let _keys = self.publish_fence().await?;
        let me = self.me();
        let rpc = self.rpc().await?;
        let s = crate::impteam::Session {
            api: &self.api,
            merkle: &self.merkle,
            rpc: &rpc,
            me: &me.user,
            puks: &me.puks,
            device_id: &self.device_id,
            keys: &self.keys,
        };
        crate::impteam::open_or_create(&s, self, names).await
    }

    /// Send; refresh and retry once only when the server reports stale chat keys or
    /// retention state. Other refusals are returned to the caller. Reuse the outbox id.
    async fn send(
        &self,
        conv_id: &[u8],
        outbox_id: &[u8; 16],
        text: &str,
        reply_to: Option<u64>,
        lifetime: Option<u64>,
    ) -> Result<ChatMessage> {
        self.pending_sends.lock().unwrap().begin(conv_id, *outbox_id);
        let result = match self
            .send_once(conv_id, outbox_id, text, reply_to, lifetime)
            .await
        {
            Err(Error::Api { status, .. }) if status.chat_state_can_refresh() => {
                let conv = self.refresh_conversation(conv_id).await?;
                let team = self.conv_team(&conv, 0).await?;
                // (The policy may have just made it exploding.)
                if lifetime.is_some() || conv.forced_lifetime().is_some() {
                    self.ek_forget(&team);
                }
                self.invalidate_team(&team.id);
                self.send_once(conv_id, outbox_id, text, reply_to, lifetime)
                    .await
            }
            r => r,
        };
        if result.is_ok() {
            self.pending_sends.lock().unwrap().forget(conv_id, *outbox_id);
        }
        result
    }

    async fn send_once(
        &self,
        conv_id: &[u8],
        outbox_id: &[u8; 16],
        text: &str,
        reply_to: Option<u64>,
        lifetime: Option<u64>,
    ) -> Result<ChatMessage> {
        let (conv, mut u) = self.recent(conv_id).await?;
        let mut all = self.action_history(&conv, &mut u, reply_to.as_slice(), false).await?;
        let parent = match reply_to {
            Some(p) => Some((p, chat::target_sender(&all, p).map_err(|_| Error::ReplyUnavailable)?)),
            None => None,
        };
        let draft = chat::Draft::text(text, parent.as_ref().map(|(p, uid)| (*p, uid.as_str())))?;
        let item = self.post(&conv, &u, outbox_id, draft, lifetime).await?;
        all.push(item.clone());
        let mut shown = self.shown(&conv, &u, &all).await?;
        shown.retain(|m| m.id == item.id);
        shown
            .pop()
            .ok_or_else(|| client_err("the sent message cannot be shown"))
    }

    /// Box and post `draft` into `conv` (exploding after `lifetime` seconds if given); `u` holds
    /// the newest page (prev pointers).
    async fn post(
        &self,
        conv: &Conversation,
        u: &Unboxed,
        outbox_id: &[u8],
        draft: chat::Draft,
        lifetime: Option<u64>,
    ) -> Result<Item> {
        // An earlier attempt of this send may have been prepared with a shorter lifetime.
        let earlier = self.send_lifetimes.lock().unwrap().get(outbox_id).copied();
        let mut lifetime = shortest(lifetime, earlier);
        loop {
            let conv = self.latest(conv);
            match self
                .post_once(&conv, u, outbox_id, draft.clone(), lifetime)
                .await?
            {
                Ok(item) => {
                    self.send_lifetimes.lock().unwrap().remove(outbox_id);
                    return Ok(item);
                }
                // The policy tightened while the send was prepared: prepare it again.
                Err(tightened) => lifetime = tightened,
            }
        }
    }

    /// `conv` with the retention policy as last seen (it may have changed since `conv` was
    /// read).
    fn latest(&self, conv: &Conversation) -> Conversation {
        let mut c = conv.clone();
        if let Some(cur) = self.convs.lock().unwrap().get(&conv.id) {
            c.retention = cur.retention;
        }
        c
    }

    /// One preparation of [`Self::post`]: `Ok(Err(lifetime))` if, just before boxing, the
    /// policy known locally asked for a shorter lifetime than the one prepared (then nothing
    /// was posted; prepare again with `lifetime`).
    async fn post_once(
        &self,
        conv: &Conversation,
        u: &Unboxed,
        outbox_id: &[u8],
        mut draft: chat::Draft,
        lifetime: Option<u64>,
    ) -> Result<std::result::Result<Item, Option<u64>>> {
        // An ephemeral retention policy makes texts (and attachments) explode, sooner if the
        // user asked for a shorter lifetime (Go's sender and the official composer).
        let typ = draft.typ;
        let forced = conv
            .forced_lifetime()
            .filter(|_| chat::retention::applies_to(typ));
        let lifetime = chat::retention::send_lifetime(typ, lifetime, forced);
        if forced.is_some() && typ == chat::MT_ATTACHMENT {
            return Err(Error::Ephemeral(FORCED_ATTACHMENT.into()));
        }
        if lifetime.is_some() && self.paper_only {
            return Err(Error::Ephemeral(if forced.is_some() {
                EXPLODING_PAPER_ONLY_FORCED.into()
            } else {
                EXPLODING_PAPER_ONLY.into()
            }));
        }
        if lifetime.is_some() && conv.public() {
            return Err(Error::Ephemeral("Public conversations do not support exploding messages.".into()));
        }
        let me = self.me();
        let cx = chat::SendCtx {
            conv,
            team: Some(&u.team),
            me: &me.user,
            device_id: &self.device_id,
            signer: &self.keys.sig,
            users: &u.users,
            merkle: &self.merkle,
        };
        chat::resolve_mentions(&self.api, &cx, self, &mut draft).await;
        if draft.bot_uid.is_none() {
            draft.bot_uid = self.keyed_bot(conv, u, &draft).await?;
        }
        // A restricted bot must get it, but exploding messages for bots need teambot EKs,
        // which we do not derive: refuse rather than send it past the bot.
        if draft.bot_uid.is_some() && lifetime.is_some() {
            return Err(Error::ExplodingBotUnsupported);
        }
        if let Some(b) = &draft.bot_uid {
            self.ensure_teambot_key(&u.team, &hex::encode(b)).await?;
        }
        let lock = self.team_lock(&u.team.id);
        let _fence = lock.read().await;
        self.store.read(|d| send_barrier(d, &u.team))?;
        let rpc = self.rpc().await?;
        // Prev pointers come from the newest page only (Go's window), even when `u` reaches
        // further back.
        let newest: Vec<Item> = {
            let mut v = u.items.clone();
            v.sort_by_key(|i| std::cmp::Reverse(i.id));
            v.truncate(THREAD_PAGE as usize);
            v
        };
        let ek = match lifetime {
            Some(l) => Some(self.ek_send(&u.team, l).await?),
            None => None,
        };
        // `send_with` reads the policy known locally again right before boxing (after its
        // last await): a stricter one learned meanwhile (a push) means preparing it again.
        let read = || self.latest(conv).forced_lifetime();
        let check = || self.check_scheduled_deadline(&conv.id, outbox_id);
        let prepare = || -> futures_util::future::BoxFuture<'_, Result<()>> { Box::pin(async {
            if let Some(l) = lifetime {
                // The verified final send policy can differ from the GUI's
                // snapshot. Purge old ordinary copies durably before arming a
                // first scheduled deadline or handing anything to transport.
                self.clear_recovery_outgoing(&conv.id, outbox_id).await?;
                self.scheduled_prepared(&conv.id, outbox_id, l).await?;
                self.pending_sends.lock().unwrap().prepared(&conv.id, outbox_id, l, Instant::now());
                let mut m = self.send_lifetimes.lock().unwrap();
                let e = m.entry(outbox_id.to_vec()).or_insert(l);
                *e = (*e).min(l);
            }
            Ok(())
        }) };
        let started = || self.scheduled_post_started(&conv.id, outbox_id);
        let live = chat::LivePolicy::new(&read).with_send_check(&check)
            .with_post_hooks(&prepare, &started);
        match chat::send_with(&rpc, &self.api, &cx, &newest, outbox_id, draft, ek.as_ref(), Some(&live)).await {
            // Retried with the lifetime the refusal saw (not read again: it may relax).
            Err(Error::Ephemeral(m)) if m == chat::RETENTION_TIGHTENED => {
                // This first scheduled attempt has not reached transport. Return
                // it for review instead of spending its newly armed timer on a
                // second preparation. An earlier uncertain attempt keeps its
                // immutable payload and original deadline on the usual retry path.
                if self.store.first_scheduled_unposted(&conv.id, outbox_id) {
                    return Err(Error::Ephemeral(m));
                }
                Ok(Err(shortest(lifetime, live.refused_at())))
            }
            r => r.map(Ok),
        }
    }

    /// The restricted bot `draft` must be keyed for (Go's `applyTeamBotSettings`): a supersede
    /// (edit, delete, reaction) takes its target's; anything else is matched against the team's
    /// signed bot settings (mentions, triggers, advertised `!`commands).
    async fn keyed_bot(
        &self,
        conv: &Conversation,
        u: &Unboxed,
        draft: &chat::Draft,
    ) -> Result<Option<Vec<u8>>> {
        if u.team.bot_settings.is_empty() {
            return Ok(None);
        }
        let reply = draft.typ == chat::MT_TEXT;
        if draft.supersedes > 0 && !reply {
            return superseded_bot(&u.items, draft.supersedes);
        }
        let text = draft.searchable_text();
        let text = text.as_str();
        let wants_cmds = u.team.bot_settings.values().any(|s| s.cmds);
        let commands = if wants_cmds && text.starts_with('!') {
            Some(self.bot_commands(conv).await?)
        } else {
            None
        };
        let mentions: Vec<Vec<u8>> = draft.mentions.iter().map(|(_, uid)| uid.clone()).collect();
        let o = crate::bots::Outgoing {
            conv_hex: &conv.id_hex(),
            typ: draft.typ,
            text,
            mentions: &mentions,
        };
        crate::bots::keyed_bot(&u.team, &o, commands.as_deref())
            .map(|b| hex::decode(b).map_err(client_err))
            .transpose()
    }

    /// Post the teambot key of `bot` for the team's latest generation (once per session), so
    /// the restricted bot can read what we key for it (`GetOrCreateTeambotKey`). The key is
    /// boxed for the bot's per-user key from a fresh, Merkle-anchored load of its current
    /// incarnation, which must be a restricted bot member.
    async fn ensure_teambot_key(&self, team: &Team, bot: &str) -> Result<()> {
        let g = team.latest_generation();
        let id = (team.id.clone(), bot.to_string(), g);
        if self.teambot_keys.lock().unwrap().contains(&id) {
            return Ok(());
        }
        let uv = team
            .members
            .iter()
            .find(|(uv, r)| {
                uv.split('%').next() == Some(bot) && **r == crate::team::Role::RestrictedBot
            })
            .map(|(uv, _)| uv.clone())
            .ok_or_else(|| client_err("the bot is not a restricted bot of this team"))?;
        let cached = self.user(bot).await?;
        let fresh = crate::impteam::Directory::fresh(self, &cached.username).await?;
        if fresh.uid != bot {
            return Err(client_err("bot user mismatch"));
        }
        let puk = user::box_recipient(&fresh, &uv)?;
        let seed = team
            .seed(g)
            .ok_or_else(|| client_err("no team key to sign the teambot key"))?;
        let signer = crate::crypto::SigningKey::from_seed(&crate::crypto::team_derive(
            seed,
            crate::team::CTX_EDDSA,
        ));
        if team.ptks.get(&g).map(|p| &p.sig_kid) != Some(&signer.kid()) {
            return Err(client_err("team signing key does not match the chain"));
        }
        let (sig, boxed) = crate::bots::teambot_key_box(team.chat_key(g)?, g, bot, puk, &signer)?;
        crate::bots::post_teambot_key(&self.api, &team.id, &sig, &boxed).await?;
        self.teambot_keys.lock().unwrap().insert(id);
        Ok(())
    }

    /// The bot commands advertised into `conv` (cached for a while), with the bots that may
    /// not hear commands here marked (`disabled`).
    async fn bot_commands(&self, conv: &Conversation) -> Result<Arc<crate::bots::BotCommands>> {
        if let Some((at, c)) = self.bot_commands.lock().unwrap().get(&conv.id)
            && at.elapsed() < BOT_COMMANDS_TTL
        {
            return Ok(c.clone());
        }
        let rpc = self.rpc().await?;
        let convs = crate::bots::get_bot_info(&rpc, &conv.id).await?;
        let ads = futures_util::future::join_all(convs.iter().map(|cc| async move {
            tokio::time::timeout(CONV_TIMEOUT, self.advertisement(cc))
                .await
                .ok()
                .and_then(Result::ok)
                .flatten()
        }))
        .await;
        let mut cmds = crate::bots::merge(ads.into_iter().flatten().collect());
        if let Ok(team) = self.conv_team(conv, 0).await {
            let listening = crate::bots::listening(&team, &conv.id_hex());
            cmds.disabled = cmds
                .commands
                .iter()
                .filter(|c| listening.get(&c.bot_uid) == Some(&false))
                .map(|c| c.bot.clone())
                .collect();
        }
        let cmds = Arc::new(cmds);
        self.bot_commands
            .lock()
            .unwrap()
            .insert(conv.id.clone(), (Instant::now(), cmds.clone()));
        Ok(cmds)
    }

    /// The newest advertisement in command conversation `cc`, if it is a text signed by the bot
    /// the server named (`getConvAdvertisement`).
    async fn advertisement(
        &self,
        cc: &crate::bots::CommandConv,
    ) -> Result<Option<crate::bots::Advertisement>> {
        let rpc = self.rpc().await?;
        let conv = chat::get_inbox_topic(&rpc, std::slice::from_ref(&cc.conv_id), chat::TOPIC_DEV)
            .await?
            .into_iter()
            .find(|c| c.id == cc.conv_id)
            .ok_or_else(|| client_err("command conversation not found"))?;
        let boxed = chat::get_thread_typed(&rpc, &conv.id, 1, &[chat::MT_TEXT]).await?;
        let bot = self.user(&cc.uid).await?;
        let users = HashMap::from([(bot.uid.clone(), bot)]);
        let team;
        let keys = if conv.public() {
            chat::Keys::Public
        } else {
            team = self
                .conv_team(&conv, chat::team_generation_needed(&conv, &boxed))
                .await?;
            chat::Keys::Team(&team)
        };
        let newest = boxed
            .iter()
            .map(|b| chat::unbox(b, &conv, &keys, &users))
            .max_by_key(|i| i.id);
        Ok(match newest.map(|i| i.msg) {
            Some(Ok(chat::Message {
                sender_uid,
                sender_name,
                body: chat::Body::Text { body, .. },
                ..
            })) if sender_uid == cc.uid => Some(crate::bots::parse_advertisement(
                &sender_name,
                &cc.uid,
                cc.typ,
                &body,
            )?),
            _ => None,
        })
    }

    /// Edit, delete or react to message `target`: build the draft from the verified thread
    /// (reaching back to `target`), post it, and return the target's new state (the same
    /// thing pushes deliver).
    async fn supersede(
        &self,
        conv_id: &[u8],
        target: u64,
        for_delete: bool,
        make: impl FnOnce(&[Item], &str) -> Result<chat::Draft>,
    ) -> Result<Vec<ChatMessage>> {
        let (conv, mut u) = self.recent(conv_id).await?;
        let items = self.action_history(&conv, &mut u, &[target], for_delete).await?;
        let mut draft = make(&items, &self.me().user.uid)?;
        // The target (or a reaction being removed) may be outside the
        // recent page supplied to post. Inherit its restricted bot here.
        if !u.team.bot_settings.is_empty() && draft.supersedes > 0 {
            draft.bot_uid = superseded_bot(&items, draft.supersedes)?;
        }
        // Edits and reactions of an exploding message explode with it.
        let lifetime = if matches!(draft.typ, chat::MT_EDIT | chat::MT_REACTION) {
            chat::superseder_lifetime(&items, target, chat::now_ms())?
        } else {
            None
        };
        let outbox: [u8; 16] = crate::crypto::random_bytes();
        let item = self.post(&conv, &u, &outbox, draft, lifetime).await?;
        // A delete of an exploding message wipes what is loaded of it now.
        self.remember(
            conv_id,
            &Unboxed {
                items: vec![item.clone()],
                team: u.team.clone(),
                users: u.users.clone(),
            },
            false,
        );
        // A local delete lists the original first, followed by any edits
        // and reactions. A reaction toggle deletes just the hidden reaction.
        let row = match item.msg.as_ref().map(|m| &m.body) {
            Ok(Body::Delete { targets }) if targets.len() == 1 => {
                items.iter().find(|i| i.id == targets[0]).and_then(reaction_parent).unwrap_or(target)
            }
            _ => target,
        };
        let boxed = chat::get_messages(&self.rpc().await?, &conv.id, &[item.id]).await?;
        let pushed = boxed
            .into_iter()
            .next()
            .ok_or_else(|| client_err("posted message not found"))?;
        self.changed(&conv, std::slice::from_ref(&pushed), &[row], &mut ReactionParents::new()).await
    }

    /// The usernames typing into a conversation are only shown, never trusted: resolve the
    /// claimed uid through the verified user cache.
    async fn on_typing(&self, conv_id: Vec<u8>, uid: String, typing: bool) -> Result<()> {
        if uid == self.me().user.uid {
            return Ok(());
        }
        let user = self.user(&uid).await?;
        self.emit(Event::Typing {
            conv: hex::encode(conv_id),
            username: user.username,
            typing,
        });
        Ok(())
    }

    /// Keep the failed push at the head of its conversation, even if no more pushes arrive.
    /// No later message may make the GUI treat a gap as a synchronized tail.
    async fn deliver_activity(&self, conv_id: &[u8], batch: &activity::Batch) {
        // A delete of an exploding reaction can wipe the loaded body even
        // if a subsequent lookup fails. Preserve verified IDs across retries.
        let mut parents = ReactionParents::new();
        for delay in [0, 1, 3] {
            if delay != 0 {
                tokio::time::sleep(Duration::from_secs(delay)).await;
            }
            let epoch = *self.connection_epoch.lock().unwrap();
            let r = tokio::time::timeout(
                CONV_TIMEOUT,
                self.guard(self.on_activity(conv_id, batch, &mut parents)),
            ).await;
            self.outcome(module_path!(), "chat push", &r);
            if self.is_closed() { return; }
            if let Ok(Ok((conv, events))) = r {
                // By the server's version: a mute made here while this batch was verified
                // is newer than the batch's fetch, a bulk refresh started before it older.
                let latest = |conv: Conversation| match self.convs.lock().unwrap().get(&conv.id) {
                    Some(stored) if stored.version > conv.version => stored.clone(),
                    _ => conv,
                };
                let conv = latest(conv);
                // A mute or policy change from another device can reach us with the
                // message it should silence: the client decides alerts by this policy.
                {
                    let current = self.connection_epoch.lock().unwrap();
                    if *current == epoch {
                        self.emit(Event::Policy {
                            conv: conv.id_hex(),
                            muted: conv.status == chat::CONV_STATUS_MUTED,
                            notifications: conv.notifications,
                        });
                    }
                }
                for event in events { self.emit(event); }
                // The summary has its own timeout. A slow snippet cannot cause a second
                // delivery of a message that already reached the client.
                let conv = latest(conv);
                let mut summary = self.summary(&conv).await;
                // The policy may have changed while the snippet loaded.
                let now = latest(conv);
                summary.muted = now.status == chat::CONV_STATUS_MUTED;
                summary.hidden = now.status == crate::channels::STATUS_IGNORED;
                summary.notifications = now.notifications;
                // Fetched before a reconnect, it could restore an older policy over the
                // inbox the client refetches after it.
                let current = self.connection_epoch.lock().unwrap();
                if *current == epoch { self.emit(Event::ConvUpdated(summary)); }
                return;
            }
        }
        if batch.has_messages() {
            self.emit(Event::ThreadStale(hex::encode(conv_id)));
        }
    }

    /// Stage message deliveries so an interrupted attempt can be retried.
    async fn on_activity(
        &self, conv_id: &[u8], batch: &activity::Batch, parents: &mut ReactionParents,
    ) -> Result<(Conversation, Vec<Event>)> {
        let conv = self.refresh_conversation(conv_id).await?;
        let id = conv.id_hex();
        let mut events = Vec::new();
        if batch.refresh_cache() {
            // Membership, retention policy or expunge changes.
            self.cache_conv_changed(&conv).await;
        }
        if batch.reload() {
            events.push(Event::ThreadStale(id));
            return Ok((conv, events));
        }
        let boxed = batch.records(self, conv_id).await?;
        if !boxed.is_empty() {
            let u = self.unbox_with_deadlines(&conv, &boxed, Some(parents), batch.expiries()).await?;
            // Capture verified links before applying the delete. A reaction can
            // already have lost its body in both the cache and server history.
            let mut targets = BTreeSet::new();
            for m in u.items.iter().filter_map(|i| i.msg.as_ref().ok()) {
                if let Body::Delete { targets: ids } = &m.body {
                    let loaded = self.loaded.lock().unwrap();
                    targets.extend(ids.iter().map(|&id| {
                        if let Some(parent) = loaded.get(conv_id).and_then(|l| l.items.get(&id)).and_then(reaction_parent) {
                            parents.insert(id, parent);
                        }
                        parents.get(&id).copied().unwrap_or(id)
                    }));
                } else {
                    targets.extend(chat::targets(m));
                }
            }
            // Pushes and targeted lookups never establish contiguous cache coverage.
            self.cache_items(&conv, &u.team, &u.items, &boxed, None).await;
            self.remember(conv_id, &u, false);
            // Render the batch together. A text already edited or deleted by another
            // push in this batch must not first be delivered in its original form.
            for m in self.shown(&conv, &u, &u.items).await? {
                targets.remove(&m.id);
                events.push(Event::NewMessage(id.clone(), m));
            }
            if !targets.is_empty() {
                let targets: Vec<_> = targets.into_iter().collect();
                for m in self.changed(&conv, &boxed, &targets, parents).await? {
                    events.push(Event::Changed(id.clone(), m));
                }
            }
        }
        Ok((conv, events))
    }

    /// The new state of messages changed by the pushed edit/reaction/delete in `pushed`:
    /// rendered from the recent thread plus the actual targets (fetched and verified if older).
    /// A target shows as deleted only if it was verified and a verified delete removed it;
    /// targets that cannot be fetched or verified are not reported.
    async fn changed(
        &self,
        conv: &Conversation,
        pushed: &[Value],
        targets: &[u64],
        links: &mut ReactionParents,
    ) -> Result<Vec<ChatMessage>> {
        let (_, mut all, _) = self.recent_page(&conv.id, Some(links)).await?;
        let mut budget = chat::ACTION_TARGET_CALLS;
        all.items = self.action_history_with_budget(conv, &mut all, targets, false, &mut budget, Some(links)).await?;
        // A previously unloaded reaction may only be identified by that
        // lookup. Follow its signed target once, within the same RPC budget.
        let rows: BTreeSet<_> = targets.iter().map(|&id| {
            links.get(&id).copied().unwrap_or(id)
        }).collect();
        let parents: Vec<_> = rows.iter().copied().filter(|id| !targets.contains(id)).collect();
        if !parents.is_empty() {
            all.items = self.action_history_with_budget(conv, &mut all, &parents, false, &mut budget, None).await?;
        }
        let missing: Vec<_> = pushed.iter().filter(|b| {
            msg_id(b).is_some_and(|p| !all.items.iter().any(|i| i.id == p))
        }).cloned().collect();
        if !missing.is_empty() {
            let extra = self.unbox(conv, &missing).await?;
            all.users.extend(extra.users);
            all.items.extend(extra.items);
            all.items.sort_by_key(|i| i.id);
        }
        let shown = self.shown(conv, &all, &all.items).await?;
        Ok(rows
            .iter()
            .filter_map(|t| {
                if let Some(m) = shown.iter().find(|m| m.id == *t) {
                    return Some(m.clone());
                }
                let m = all.items.iter().find(|i| i.id == *t)?.msg.as_ref().ok()?;
                // Deleted edits/reactions were never shown on their own.
                let shown_types = [
                    chat::MT_TEXT,
                    chat::MT_ATTACHMENT,
                    chat::MT_HEADLINE,
                    chat::MT_JOIN,
                    chat::MT_LEAVE,
                    chat::MT_SYSTEM,
                ];
                if !shown_types.contains(&m.typ) {
                    return None;
                }
                Some(ChatMessage {
                    id: *t,
                    sender: m.sender_name.clone(),
                    sender_device: m.device_name.clone(),
                    outbox_id: Vec::new(),
                    ts: m.ctime,
                    body: MsgBody::Deleted,
                    edited: false,
                    verification: Verification::Verified,
                    reactions: vec![],
                    reply_to: None,
                    explode: None,
                    sender_is_bot: false,
                    bot: None,
                })
            })
            .collect())
    }
}

/// Reaction ID to displayed row, scoped to one bounded delivery.
type ReactionParents = HashMap<u64, u64>;

/// Only a verified reaction body identifies its parent. The unsigned
/// supersedes hint on a stripped message cannot stand in for the body.
fn reaction_parent(item: &Item) -> Option<u64> {
    match item.msg.as_ref().ok()?.body {
        Body::Reaction { target, .. } if target > 0 && target < item.id => Some(target),
        _ => None,
    }
}

fn superseded_bot(items: &[Item], target: u64) -> Result<Option<Vec<u8>>> {
    let target = items.iter().find(|i| i.id == target);
    let bot = target.and_then(|i| i.msg.as_ref().ok()?.bot_uid.as_ref());
    bot.map(|b| hex::decode(b).map_err(client_err)).transpose()
}

fn msg_id(b: &Value) -> Option<u64> {
    crate::msgpack::get(b, "serverHeader")
        .and_then(|h| crate::msgpack::get(h, "messageID"))
        .and_then(Value::as_u64)
}

/// Anchor expiry to receipt, before a cursor refresh or key lookup can wait.
fn receipt_deadlines(boxed: &[Value], received: i64) -> BTreeMap<u64, i64> {
    let mut deadlines = BTreeMap::<u64, i64>::new();
    for b in boxed {
        if let (Some(id), Some(explode)) = (msg_id(b), chat::explode_of(b, received)) {
            let at = deadlines.entry(id).or_insert(explode.etime);
            *at = (*at).min(explode.etime);
        }
    }
    deadlines
}

/// Forward connection events. Conversations take turns in a small worker pool,
/// with at most one page in flight and one bounded backlog per conversation.
fn spawn_dispatcher(o: &Arc<Online>, rx: mpsc::UnboundedReceiver<ConnEvent>) {
    drop(start_dispatcher(o, rx, #[cfg(test)] None));
}

fn start_dispatcher(
    o: &Arc<Online>,
    mut rx: mpsc::UnboundedReceiver<ConnEvent>,
    #[cfg(test)] task_count: Option<watch::Sender<usize>>,
) -> tokio::task::JoinHandle<()> {
    let weak = Arc::downgrade(o);
    let mut closed = o.closed.subscribe();
    tokio::spawn(async move {
        const CHAT_WORKERS: usize = 8;
        const TYPING_WORKERS: usize = 8;
        // A conversation in pending is either ready once or running once, never both.
        let mut pending = HashMap::<Vec<u8>, activity::Batch>::new();
        let mut ready = std::collections::VecDeque::<Vec<u8>>::new();
        let mut running = HashMap::new();
        let mut tasks = tokio::task::JoinSet::new(); // aborted when the dispatcher ends
        loop {
            while running.len() < CHAT_WORKERS && let Some(id) = ready.pop_front() {
                let Some(o) = weak.upgrade() else { return };
                let batch = pending.get_mut(&id).expect("queued conversation").take_page();
                let conv_id = id.clone();
                let job = tasks.spawn(async move { o.deliver_activity(&conv_id, &batch).await });
                running.insert(job.id(), id);
            }
            #[cfg(test)]
            if let Some(count) = &task_count { count.send_replace(tasks.len()); }
            let ev = tokio::select! {
                _ = closed.wait_for(|c| *c) => return,
                // Completed typing work still occupies a JoinSet entry until reaped.
                // Keep draining even when no further pushes arrive.
                Some(result) = tasks.join_next_with_id(), if !tasks.is_empty() => {
                    let job = match &result { Ok((id, ())) => *id, Err(e) => e.id() };
                    if let Some(id) = running.remove(&job) {
                        if result.is_err() && let Some(o) = weak.upgrade() {
                            o.emit(Event::ThreadStale(hex::encode(&id)));
                        }
                        if pending[&id].pending() { ready.push_back(id); }
                        else { pending.remove(&id); }
                    }
                    continue;
                }
                ev = rx.recv() => match ev {
                    Some(ev) => ev,
                    None => return,
                },
            };
            let Some(o) = weak.upgrade() else { return };
            let pushed = match ev {
                ConnEvent::State(s) => {
                    if s == ConnState::Connected {
                        o.queue_rotation(rotate::Job::Sync);
                    }
                    {
                        let mut epoch = o.connection_epoch.lock().unwrap();
                        if s == ConnState::Connected { *epoch += 1; }
                        o.emit(Event::Connection(s));
                    }
                    continue;
                }
                ConnEvent::Activity(Activity::RotateRequest(item)) => {
                    o.queue_rotation(rotate::Job::Item(item));
                    continue;
                }
                ConnEvent::Activity(Activity::KeyChanged) => {
                    // Coalesced and throttled; a moved chain updates the loaded threads.
                    o.key_changed();
                    continue;
                }
                ConnEvent::Activity(Activity::TeamChanged { team_ids }) => {
                    o.team_changed(&team_ids);
                    continue;
                }
                ConnEvent::Activity(Activity::Unread {
                    conv_id,
                    count,
                    total,
                    inbox_version,
                    diff,
                }) => {
                    let update = {
                        let mut desktop = o.unread.lock().unwrap();
                        let mut totals = o.unread_total.lock().unwrap();
                        unread::install_push(&mut desktop, &mut totals, &conv_id, count, total, diff, inbox_version)
                    };
                    let Some((count, total)) = update else { continue };
                    let conv_id = hex::encode(conv_id);
                    o.emit(Event::Unread(conv_id.clone(), count));
                    o.emit(Event::UnreadTotal(conv_id, total));
                    continue;
                }
                ConnEvent::Activity(Activity::Typing {
                    conv_id,
                    uid,
                    typing,
                    ..
                }) => {
                    // Typing indicators expire on their own. Never queue them behind messages.
                    if tasks.len() - running.len() >= TYPING_WORKERS { continue; }
                    let o = o.clone();
                    tasks.spawn(async move {
                        let r =
                            tokio::time::timeout(CONV_TIMEOUT, o.on_typing(conv_id, uid, typing))
                                .await;
                        o.outcome(module_path!(), "typing push", &r);
                    });
                    continue;
                }
                ConnEvent::Activity(Activity::NewMessage { conv_id, boxed }) => {
                    vec![(conv_id, Some(boxed))]
                }
                ConnEvent::Activity(Activity::ConvChanged { conv_id, .. }) => vec![(conv_id, None)],
                // Every known channel of the team is refetched (with its new policy).
                ConnEvent::Activity(Activity::TeamRetention { team_id }) => o
                    .convs
                    .lock()
                    .unwrap()
                    .values()
                    .filter(|c| {
                        c.members_type == chat::MEMBERS_TEAM && hex::encode(&c.tlfid) == team_id
                    })
                    .map(|c| (c.id.clone(), None))
                    .collect(),
            };
            for (conv_id, boxed) in pushed {
                pending.entry(conv_id.clone()).or_insert_with(|| {
                    ready.push_back(conv_id);
                    activity::Batch::default()
                }).push(boxed);
            }
        }
    })
}

/// The shorter of two optional lifetimes (`None` = not exploding, which is the longest).
fn shortest(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// A reply's quoted parent: sender, text and verification warnings.
type Parent = (String, String, Vec<String>);

/// How a rendered message is quoted by its replies. Exploding parents are not quoted: the quote
/// would outlive the explosion.
fn quote(m: &chat::Shown) -> Option<Parent> {
    let text = match &m.explode {
        Some(x) if x.exploded => return None,
        Some(_) => "[exploding message]".to_string(),
        None => m.text.clone().ok()?,
    };
    Some((m.sender.clone(), text, m.warnings.clone()))
}

/// Unboxed messages with what is needed to render them.
struct Unboxed {
    items: Vec<Item>,
    team: Arc<Team>,
    users: HashMap<String, User>,
}

/// The messages around a message and the cursors for older and newer pages.
type Around = (Vec<ChatMessage>, Option<u64>, Option<u64>);

/// A raw older page being fetched ahead.
struct Prefetch {
    conv: Vec<u8>,
    before: u64,
    task: tokio::task::JoinHandle<Result<(Vec<Value>, bool, i64)>>,
}

#[derive(Default)]
struct VerifiedHistory {
    claims: chat::ThreadIndex,
    /// Earliest authenticated absolute deadline; never relaxed by a fresh unbox.
    expiries: BTreeMap<u64, i64>,
    /// Only verified admin deletions, independent of cache or retention hints.
    cutoff: u64,
}

#[derive(Default)]
struct Loaded {
    items: BTreeMap<u64, Item>,
    users: HashMap<String, User>,
    /// The ids the client holds (set by [`Online::trim`], widened by the pages it loads): other
    /// messages are kept only as long as something in it depends on them, pushes included.
    window: Option<std::ops::RangeInclusive<u64>>,
}

impl Loaded {
    /// Keep only the messages in the window and what they depend on (the messages that change
    /// them, wherever they are, and history deletes), wiping the others.
    fn keep_window(&mut self) {
        let Some(w) = self.window.clone() else { return };
        let page: BTreeSet<u64> = self.items.keys().copied().filter(|id| w.contains(id)).collect();
        let kept: BTreeSet<u64> = chat::related(&self.items, &page).iter().map(|i| i.id).collect();
        let gone: Vec<u64> = self.items.keys().copied().filter(|id| !kept.contains(id)).collect();
        for id in gone {
            if let Some(mut it) = self.items.remove(&id) {
                it.wipe();
            }
        }
    }
}

/// The snippet of a conversation whose newest message could not be unboxed.
const UNDECRYPTABLE_SNIPPET: &str = "[unable to decrypt]";

/// What a snippet or notification shows instead of a warned message's content.
pub const WARNED_SNIPPET: &str = "[message with a verification warning]";

/// Server superseder pointers only select records to fetch. Before a snippet
/// can use any result, the verified change must really supersede that record.
/// A stripped, ephemeral, backwards, or unrelated change cannot vouch for the
/// current text, and must never expose an earlier body as the fallback.
fn summary_superseders_valid(items: &[Item], content: &BTreeMap<u64, u64>) -> bool {
    let by_id: BTreeMap<_, _> = items.iter().map(|item| (item.id, item)).collect();
    content.iter().all(|(source, target)| {
        if target <= source { return false; }
        let Some(original) = by_id.get(source).and_then(|item| item.msg.as_ref().ok()) else { return false };
        let Some(change) = by_id.get(target).filter(|item| item.explode.is_none())
            .and_then(|item| item.msg.as_ref().ok()) else { return false };
        match &change.body {
            Body::Edit { target, .. } => *target == *source
                && change.sender_uid == original.sender_uid
                && matches!(original.body, Body::Text { .. } | Body::Attachment(_)),
            Body::AttachmentUploaded { target, .. } => *target == *source
                && change.sender_uid == original.sender_uid
                && matches!(original.body, Body::Attachment(_)),
            Body::Delete { targets } => targets.contains(source) && match &original.body {
                // Deleting only the applied edit does not establish a safe
                // fallback: earlier edits are not part of this bounded fetch.
                Body::Edit { target, .. } | Body::AttachmentUploaded { target, .. } => targets.contains(target),
                _ => true,
            },
            _ => false,
        }
    })
}

/// Put emoji `name` first in `recent`, keeping at most [`MAX_RECENT_EMOJI`]; whether that
/// changed it.
fn emoji_first(recent: &mut Vec<String>, name: &str) -> bool {
    if recent.first().is_some_and(|n| n == name) {
        return false;
    }
    recent.retain(|n| n != name);
    recent.insert(0, name.to_string());
    recent.truncate(MAX_RECENT_EMOJI);
    true
}

/// The verification warning of a snippet's message, if any (as the thread words it).
fn snippet_warning(m: &chat::Message) -> Option<String> {
    let mut w = Vec::new();
    if m.revoked_later {
        w.push("sent from a device that has since been revoked".to_string());
    }
    if m.past_incarnation {
        w.push(format!(
            "sent with keys from before {} reset their account",
            m.sender_name
        ));
    }
    (!w.is_empty()).then(|| w.join("; "))
}

fn to_chat_message(s: chat::Shown) -> ChatMessage {
    let mut warnings = s.warnings;
    let body = match (s.text, &s.explode) {
        (_, Some(x)) if x.exploded => MsgBody::Exploded {
            by: x.exploded_by.clone(),
        },
        // An exploding message we have no key for: the reason is the message (and, as it was
        // not authenticated, a warning).
        (Err(e), Some(_)) if e.starts_with(crate::ephemeral::UNAVAILABLE) => {
            warnings.insert(0, NOT_OPENED_HERE.into());
            MsgBody::Placeholder(e)
        }
        (Ok(_), _) if s.attachment.is_some() => MsgBody::Attachment(s.attachment.expect("checked")),
        (Ok(t), _) if s.placeholder => MsgBody::Placeholder(t),
        (Ok(t), _) => MsgBody::Text(t),
        (Err(e), _) => {
            warnings.insert(0, e);
            MsgBody::Placeholder("[unable to decrypt or verify this message]".into())
        }
    };
    if !warnings.is_empty() {
        crate::log_warn!("message {} did not verify ({} warnings)", s.id, warnings.len());
    }
    ChatMessage {
        id: s.id,
        outbox_id: s.outbox_id,
        sender: s.sender,
        sender_device: s.device,
        ts: s.ctime,
        body,
        edited: s.edited,
        verification: if warnings.is_empty() {
            Verification::Verified
        } else {
            Verification::Warning(warnings.join("; "))
        },
        reactions: s.reactions.into_iter().collect(),
        reply_to: None,
        explode: s.explode.map(|x| x.etime),
        sender_is_bot: s.sender_is_bot,
        bot: s.bot,
    }
}

/// Refuse a login for another account than the vault's, or with a changed eldest key.
fn check_account(store: &Store, user: &User) -> Result<()> {
    let stored = store.read(|d| d.uid.clone());
    if !stored.is_empty() && stored != user.uid {
        return Err(client_err(
            "the vault belongs to another account; log out first",
        ));
    }
    // Our own account is pinned like everyone else.
    if let Some(pin) = store.read(|d| d.user_pins.get(&user.uid).cloned())
        && user.eldest.as_ref().map(Kid::to_hex) != Some(pin)
    {
        return Err(Error::PinMismatch(format!(
            "eldest key of {} changed",
            user.username
        )));
    }
    Ok(())
}

fn pinned_eldest(store: &Store, uid: &str) -> Result<Option<Kid>> {
    store
        .read(|d| d.user_pins.get(uid).cloned())
        .map(|k| Kid::from_hex(&k))
        .transpose()
}

/// Paper-only mode: act as the paper key itself (explicit choice at login).
async fn start_paper(
    events: broadcast::Sender<Event>,
    store: Arc<Store>,
    username: &str,
    phrase: &str,
) -> Result<Arc<Online>> {
    let li = login_paper_key_with(username, phrase, store.merkle()).await?;
    check_account(&store, &li.user)?;
    open_session(events, store, li).await
}

/// Provision this computer as a new device named `name`, with the paper key as provisioner,
/// and start a session as it. The device's keys are saved to the vault (pending) before they are
/// posted, so an interrupted provisioning is finished (or retried) on the next start; once the
/// device is on our Merkle-anchored sigchain the paper phrase is removed from the vault.
/// The held provisioning lock of a vault (shared with in-flight vault writes).
type Provisioning = Arc<tokio::sync::OwnedMutexGuard<()>>;

/// Make sure the vault's pending device is still `id` right before posting it.
async fn still_pending(store: &Arc<Store>, one: &Provisioning, id: &str) -> Result<()> {
    store
        .update_holding(one.clone(), |d| match &d.device {
            Some(x) if x.id == id && x.pending => Ok(false),
            _ => Err(client_err("the vault's pending device changed")),
        })
        .await
}

/// Resolve an interrupted login without touching the service, rejecting attempts
/// to reuse its vault for another username before any remote work can begin.
fn pending_provision_for(store: &Store, username: &str) -> Result<Option<StoredDevice>> {
    store.read(|data| {
        let Some(device) = data.device.as_ref() else { return Ok(None) };
        if !device.pending { return Err(client_err("this vault already has its own device")); }
        if !data.username.eq_ignore_ascii_case(username.trim()) {
            return Err(client_err("another account's login is already pending in this vault; finish that login first"));
        }
        Ok(Some(device.clone()))
    })
}

async fn start_provision(
    events: broadcast::Sender<Event>,
    store: Arc<Store>,
    one: &Provisioning,
    username: &str,
    phrase: &str,
    name: &str,
) -> Result<Arc<Online>> {
    // Resolve the staged account locally before any network login or resume.
    if let Some(dev) = pending_provision_for(&store, username)? {
        return resume_pending(events, store, one, dev).await;
    }
    let paper = login_paper_key_with(username, phrase, store.merkle()).await?;
    check_account(&store, &paper.user)?;
    store.update(|d| pin_user(d, &paper.user)).await?;
    let name = provision::check_new_device_name(&paper.api, &paper.user, name).await?;
    // Go's paper provisioning reads the account's key-storage secret (LKS client half) with the
    // paper key (`fetchLKS`): kept to add devices later; this device's own copy is posted once
    // it is on the chain (`pushLKS`). A paper key without one still signs this computer in.
    let lks = match crate::passphrase::recover_lks(&paper.api, &paper.keys.dh).await {
        Ok(l) => Some(add_device::to_stored(&l)),
        Err(e) => {
            crate::log::failed(module_path!(), "reading the key-storage secret", &e);
            None
        }
    };
    let dev = provision::NewDevice::generate(&name);
    let (mut stored, phrase) = (
        StoredDevice::new(&dev.id, &dev.name, &dev.keys),
        SecretString::new(phrase.trim().to_string()),
    );
    stored.lks_fetch_failed = lks.is_none();
    stored.lks = lks;
    let (username, uid) = (paper.user.username.clone(), paper.user.uid.clone());
    let mut before = None;
    store
        .update_holding(one.clone(), |d| {
            if d.device.is_some() {
                return Err(client_err(
                    "another provisioning of this vault is in progress",
                ));
            }
            before = Some(Account0::of(d));
            d.username = username;
            d.uid = uid;
            d.device_id = paper.device_id.clone();
            d.paper_phrase = phrase;
            d.device = Some(stored);
            Ok(true)
        })
        .await?;
    let before = before.expect("staged");
    let prepared = provision::prepare_device(
        &paper.api,
        &paper.merkle,
        &paper.user,
        &paper.puks,
        &paper.keys,
        &dev,
    )
    .await;
    let sent = match &prepared {
        Ok(p) => match still_pending(&store, one, &dev.id).await {
            Ok(()) => provision::send_device(&paper.api, p).await,
            Err(e) => return Err(e),
        },
        Err(_) => Ok(()),
    };
    match (prepared, sent) {
        // Nothing was sent.
        (Err(e), _) => {
            unstage(&store, one, &dev.id, before).await?;
            return Err(e);
        }
        (Ok(_), Ok(())) => {}
        // The request may have been committed (the server can also fail after committing):
        // look for the device on our Merkle-anchored chain before deciding.
        (Ok(_), Err(e)) => {
            match finish_provisioning(&paper.user, &dev, store.merkle(), RECONCILE_POLLS).await {
                Ok(li) => {
                    provisioned(&store, one, &li).await?;
                    add_device::post_stored_lks(&store, &li).await;
                    return open_session(events, store, li).await;
                }
                Err(_) if provision::is_rejection(&e) => {
                    unstage(&store, one, &dev.id, before).await?;
                    return Err(e);
                }
                Err(e2) => {
                    crate::log::failed(module_path!(), "provisioning reconciliation", &e2);
                    return Err(client_err(format!(
                        "provisioning may not have completed ({e}); the device keys are kept and it is finished on the next start"
                    )));
                }
            }
        }
    }
    let li = finish_provisioning(&paper.user, &dev, store.merkle(), PROVISION_POLLS).await?;
    provisioned(&store, one, &li).await?;
    add_device::post_stored_lks(&store, &li).await;
    open_session(events, store, li).await
}

/// Polls of our sigchain after an unclear `key/multi` failure.
const RECONCILE_POLLS: usize = 3;

/// The account part of the vault before a provisioning was staged.
struct Account0 {
    username: String,
    uid: String,
    device_id: String,
    paper_phrase: SecretString,
}

impl Account0 {
    /// A vault without an account (where a device login starts).
    fn empty() -> Account0 {
        Account0 {
            username: String::new(),
            uid: String::new(),
            device_id: String::new(),
            paper_phrase: SecretString::default(),
        }
    }

    fn of(d: &VaultState) -> Account0 {
        Account0 {
            username: d.username.clone(),
            uid: d.uid.clone(),
            device_id: d.device_id.clone(),
            paper_phrase: d.paper_phrase.clone(),
        }
    }
}

/// The server refused our staged device `id` (or it was never sent): put the vault back as it
/// was before staging (a fresh login leaves no account, so nothing turns into a paper-key
/// login). Leaves any other device alone.
async fn unstage(store: &Arc<Store>, one: &Provisioning, id: &str, before: Account0) -> Result<()> {
    store
        .update_holding(one.clone(), |d| {
            if d.device.as_ref().is_none_or(|x| x.id != id || !x.pending) {
                return Ok(false);
            }
            d.device = None;
            d.username = before.username;
            d.uid = before.uid;
            d.device_id = before.device_id;
            d.paper_phrase = before.paper_phrase;
            Ok(true)
        })
        .await
}

/// The device is on the chain and works: drop the pending flag and the paper phrase.
async fn provisioned(store: &Arc<Store>, one: &Provisioning, li: &LoggedIn) -> Result<()> {
    let id = li.device_id.clone();
    store
        .update_holding(one.clone(), |d| {
            pin_user(d, &li.user)?;
            let dev = d
                .device
                .as_mut()
                .filter(|s| s.id == id)
                .ok_or_else(|| client_err("the vault's device changed"))?;
            dev.pending = false;
            dev.kex2 = None;
            d.device_id = id;
            d.paper_phrase = SecretString::default();
            Ok(true)
        })
        .await
}

/// Start the vault's own device. A pending device (provisioning interrupted after its keys
/// were saved) is first looked for on the sigchain, and posted again with the stored paper key
/// if it is not there.
async fn start_device(
    events: broadcast::Sender<Event>,
    store: Arc<Store>,
    dev: StoredDevice,
) -> Result<Arc<Online>> {
    if !dev.pending {
        return login_stored(events, store, dev).await;
    }
    let one = store.provisioning().await?;
    match store.read(|d| d.device.clone()) {
        Some(d) if d.pending => resume_pending(events, store, &one, d).await,
        Some(d) => login_stored(events, store, d).await,
        None => Err(client_err("not logged in")),
    }
}

/// Log in as the vault's provisioned device.
async fn login_stored(
    events: broadcast::Sender<Event>,
    store: Arc<Store>,
    dev: StoredDevice,
) -> Result<Arc<Online>> {
    let uid = store.read(|d| d.uid.clone());
    let pin = pinned_eldest(&store, &uid)?;
    let li = login_device_with(&uid, &dev.id, dev.keys()?, store.merkle(), pin.as_ref()).await?;
    check_account(&store, &li.user)?;
    open_session(events, store, li).await
}

/// Finish a pending device (caller holds `store.provisioning`): if it is not on our chain yet,
/// post it (again) with the stored paper key. Failures keep it pending.
async fn resume_pending(
    events: broadcast::Sender<Event>,
    store: Arc<Store>,
    one: &Provisioning,
    dev: StoredDevice,
) -> Result<Arc<Online>> {
    let (uid, username, phrase) = store.read(|d| {
        let phrase = Zeroizing::new(d.paper_phrase.expose().to_string());
        (d.uid.clone(), d.username.clone(), phrase)
    });
    // Staged by a sign-up: finished with its own password stream.
    if dev.signup.is_some() {
        return signup::resume(events, store, one).await;
    }
    // Staged by a device login: settled with the sigchain only (no paper key to post it).
    if phrase.is_empty()
        && let Some(staged) = dev.kex2.clone()
    {
        return kex2::resume(events, store, one, dev, staged).await;
    }
    let pin = pinned_eldest(&store, &uid)?;
    let new = provision::NewDevice {
        id: dev.id.clone(),
        name: dev.name.clone(),
        keys: dev.keys()?,
    };
    let me = User {
        uid: uid.clone(),
        eldest: pin.clone(),
        ..Default::default()
    };
    let li = match finish_provisioning(&me, &new, store.merkle(), RECONCILE_POLLS).await {
        Ok(li) => li,
        Err(_) if !phrase.is_empty() => {
            let paper = login_paper_key_with(&username, &phrase, store.merkle()).await?;
            check_account(&store, &paper.user)?;
            if paper.user.keys.contains_key(&new.keys.sig.kid()) {
                finish_provisioning(&paper.user, &new, store.merkle(), PROVISION_POLLS).await?
            } else {
                still_pending(&store, one, &new.id).await?;
                provision_with(&paper, &new).await?
            }
        }
        Err(e) => return Err(e),
    };
    check_account(&store, &li.user)?;
    provisioned(&store, one, &li).await?;
    add_device::post_stored_lks(&store, &li).await;
    open_session(events, store, li).await
}

async fn open_session(
    events: broadcast::Sender<Event>,
    store: Arc<Store>,
    li: LoggedIn,
) -> Result<Arc<Online>> {
    store.update(|d| pin_user(d, &li.user)).await?;
    let session = li
        .api
        .session()
        .ok_or_else(|| client_err("no session"))?
        .clone();
    let (conn, rx) = ChatConn::spawn(session);
    let o = Arc::new(Online {
        api: li.api,
        device_id: li.device_id,
        keys: li.keys,
        merkle: li.merkle,
        me: Mutex::new(Arc::new(Me {
            user: li.user,
            puks: li.puks,
        })),
        me_refreshed: Default::default(),
        store: store.clone(),
        conn,
        users: Cache::new(),
        teams: Cache::new(),
        convs: Default::default(),
        send_lifetimes: Default::default(),
        pending_sends: Default::default(),
        tlf_teams: Default::default(),
        subteam_ids: Default::default(),
        auditor: Default::default(),
        rotations: Default::default(),
        team_locks: Default::default(),
        bot_commands: Default::default(),
        teambot_keys: Default::default(),
        index: Default::default(),
        loaded: Default::default(),
        prefetch: Default::default(),
        unread: Default::default(),
        unread_total: Default::default(),
        connection_epoch: Default::default(),
        events,
        closed: watch::channel(false).0,
        paper_only: store.read(|d| d.device.is_none()),
        ephemeral: Default::default(),
        ident: Default::default(),
        reloads: Default::default(),
    });
    spawn_dispatcher(&o, rx);
    reload::spawn_reloader(&o);
    ephemeral::spawn_ephemeral(&o);
    audits::spawn_auditor(&o);
    rotate::spawn_rotator(&o);
    Ok(o)
}

type SessionCell = Arc<OnceCell<Arc<Online>>>;

enum Lock {
    Locked,
    Unlocked {
        store: Arc<Store>,
        session: SessionCell,
    },
}

/// Stop a replaced state: close its session and fence its vault writes.
/// The vault lock of an unlocked state: shared, explicitly, only with this client's own
/// re-opens of the vault (password check, unlocking again) and its logout.
fn held_lock(st: &Lock) -> Option<VaultLock> {
    match st {
        Lock::Unlocked { store, .. } => store.vault.lock().unwrap().lock_handle(),
        _ => None,
    }
}

async fn retire(old: Lock) {
    if let Lock::Unlocked { store, session } = old {
        store.close().await;
        if let Some(o) = session.get() {
            o.close();
        }
    }
}

struct Shared {
    state: Arc<tokio::sync::Mutex<Lock>>,
    /// Bumped by every lifecycle change; results of operations started under an older epoch
    /// are discarded.
    epoch: AtomicU64,
    lifecycle: Mutex<revoked::Lifecycle>,
    recovery_failed: std::sync::atomic::AtomicBool,
}

/// The GUI-facing client: a password vault holding one device (ours, or a paper key), a self-reconnecting
/// chat connection and an event stream. Cheap to clone. Received messages reach disk only in the optional encrypted message cache.
/// Essential unsent work and scheduled messages use the encrypted account vault.
#[derive(Clone)]
pub struct Client {
    path: PathBuf,
    shared: Arc<Shared>,
    events: broadcast::Sender<Event>,
}

impl Client {
    pub fn new(vault_path: PathBuf) -> Client {
        Client {
            path: vault_path,
            shared: Arc::new(Shared {
                state: Arc::new(tokio::sync::Mutex::new(Lock::Locked)),
                epoch: AtomicU64::new(0),
                lifecycle: Default::default(),
                recovery_failed: Default::default(),
            }),
            events: broadcast::channel(1024).0,
        }
    }

    /// A client using the default vault location.
    pub fn with_default_vault() -> Result<Client> {
        let path = crate::vault::default_path().ok_or_else(|| client_err("no data directory"))?;
        Ok(Client::new(path))
    }

    /// New messages, conversation updates, connection state. A lagging receiver loses events
    /// (`RecvError::Lagged`) and should refetch.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    /// Admin history deletions seen this session. Subscribe first, then
    /// take this snapshot on startup or after missing broadcast events.
    pub async fn history_cutoffs(&self) -> Vec<(String, u64)> {
        let Ok((_, session, _)) = self.current().await else { return Vec::new() };
        let Some(o) = session.get().filter(|o| !o.is_closed()) else { return Vec::new() };
        o.index.lock().unwrap().iter()
            .filter(|(_, history)| history.cutoff > 0)
            .map(|(id, history)| (hex::encode(id), history.cutoff))
            .collect()
    }

    pub fn vault_state(&self) -> VaultPresence {
        if Vault::exists(&self.path) {
            VaultPresence::Locked
        } else {
            VaultPresence::Missing
        }
    }

    /// Fallible presence for GUI recovery decisions. Inaccessible paths, symlinks and
    /// missing or non-directory account paths are not proof that credentials were deleted.
    pub fn vault_state_checked(&self) -> Result<VaultPresence> {
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() =>
                Err(Error::Vault("The account vault is not a regular file.".into())),
            Ok(_) => Ok(VaultPresence::Locked),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let parent = self.path.parent().filter(|path| !path.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("."));
                let meta = std::fs::symlink_metadata(parent)?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(Error::Vault("The account storage directory is unavailable.".into()));
                }
                Ok(VaultPresence::Missing)
            }
            Err(error) => Err(error.into()),
        }
    }

    fn epoch(&self) -> u64 {
        self.shared.epoch.load(SeqCst)
    }

    /// Replace the state (caller holds the state lock), retiring the old one.
    async fn replace(&self, st: &mut Lock, new: Lock) {
        revoked::replacing(&self.shared, &new);
        self.shared.epoch.fetch_add(1, SeqCst);
        retire(std::mem::replace(st, new)).await;
    }

    /// First run: create an empty vault without replacing an existing one (unlocked afterwards).
    /// Holds the state lock, so a concurrent lock/logout happens strictly before or after.
    pub async fn create_vault(&self, password: &str) -> Result<()> {
        let mut st = self.shared.state.lock().await;
        if self.device_revocation().is_some() { return Err(Error::DeviceRevoked) }
        let (path, pw) = (self.path.clone(), Zeroizing::new(password.to_string()));
        let vault = blocking(move || Vault::create_new(&path, &pw, &VaultState::default())).await?;
        let new = Lock::Unlocked {
            store: Store::new(vault, VaultState::default()),
            session: Default::default(),
        };
        self.replace(&mut st, new).await;
        Ok(())
    }

    /// Unlock the vault; returns the stored account, if any. The session starts on first use.
    /// Refused while already unlocked (lock first): a snapshot taken while the current state
    /// can still write would lose its later writes.
    pub async fn unlock(&self, password: &str) -> Result<Option<Account>> {
        if self.device_revocation().is_some() {
            return Err(Error::DeviceRevoked);
        }
        let already = || client_err("the vault is already unlocked; lock it first");
        let epoch = {
            let st = self.shared.state.lock().await;
            if matches!(*st, Lock::Unlocked { .. }) {
                return Err(already());
            }
            self.epoch()
        };
        let (path, pw) = (self.path.clone(), Zeroizing::new(password.to_string()));
        let (vault, data) = blocking(move || Vault::open(&path, &pw)).await?;
        let mut st = self.shared.state.lock().await;
        if self.epoch() != epoch {
            return Err(client_err("unlock superseded by a later lock or unlock"));
        }
        if matches!(*st, Lock::Unlocked { .. }) {
            return Err(already());
        }
        let account = (!data.username.is_empty()).then(|| Account {
            username: data.username.clone(),
        });
        let store = Store::new(vault, data);
        // Ephemeral keys expire offline too (by the local clock): before anything else.
        store
            .update(|d| {
                let now = chat::now_ms();
                Ok(crate::ephemeral::prune(&mut d.ephemeral, None, None, now))
            })
            .await?;
        let new = Lock::Unlocked {
            store,
            session: Default::default(),
        };
        self.replace(&mut st, new).await;
        Ok(account)
    }

    /// The current store and session cell, and the epoch they belong to.
    async fn current(&self) -> Result<(Arc<Store>, SessionCell, u64)> {
        match &*self.shared.state.lock().await {
            Lock::Unlocked { store, session } if !store.closed() => Ok((store.clone(), session.clone(), self.epoch())),
            Lock::Unlocked { store, .. } => Err(store.closed_error()),
            Lock::Locked if self.device_revocation().is_some() => Err(Error::DeviceRevoked),
            Lock::Locked => Err(locked()),
        }
    }

    /// Fail if a lock, an unlock or another login came after `epoch` (e.g. while waiting for
    /// the provisioning lock): nothing should be created that could not be installed.
    fn still_current(&self, epoch: u64) -> Result<()> {
        if self.epoch() != epoch {
            return Err(client_err("login superseded by a lock or another login"));
        }
        Ok(())
    }

    /// Log in with a paper key. With [`LoginMode::Provision`] this computer becomes a new device
    /// of the account (the paper key signs it in) and the paper phrase is not kept; with
    /// [`LoginMode::PaperOnly`] the app acts as the paper key itself and keeps the phrase.
    pub async fn login(&self, username: &str, paper_key: &str, mode: LoginMode) -> Result<Account> {
        let (store, _, epoch) = self.current().await?;
        let ev = self.events.clone();
        // Both modes run under the provisioning lock until the account is installed.
        let one = store.provisioning().await?;
        self.still_current(epoch)?;
        // A vault that already holds a device (an interrupted provisioning, whose keys may
        // already be on the account) is resolved first, whatever the mode.
        let staged = store.read(|d| d.device.is_some());
        let o = match &mode {
            LoginMode::PaperOnly if !staged => {
                store
                    .guard(timed(
                        "login",
                        start_paper(ev, store.clone(), username, paper_key),
                    ))
                    .await?
            }
            _ => {
                let name = match &mode {
                    LoginMode::Provision(n) => n.as_str(),
                    LoginMode::PaperOnly => "",
                };
                let f = start_provision(ev, store.clone(), &one, username, paper_key, name);
                store
                    .guard(timed_for("provisioning", PROVISION_TIMEOUT, f))
                    .await?
            }
        };
        let phrase = SecretString::new(paper_key.trim().to_string());
        let paper_only = mode == LoginMode::PaperOnly && !staged;
        self.install(&store, epoch, &one, o, move |d, o| {
            if paper_only {
                if d.device.is_some() {
                    return Err(client_err("a device was provisioned meanwhile"));
                }
                d.username = o.me().user.username.clone();
                d.uid = o.me().user.uid.clone();
                d.device_id = o.device_id.clone();
                d.paper_phrase = phrase;
            }
            Ok(())
        })
        .await
    }

    /// Paper-only mode: provision this computer as a new device named `name` with the stored
    /// paper key, then switch to it (the paper phrase is removed from the vault). Also finishes
    /// an interrupted provisioning.
    pub async fn provision(&self, name: &str) -> Result<Account> {
        let (store, _, epoch) = self.current().await?;
        let one = store.provisioning().await?;
        self.still_current(epoch)?;
        let (username, phrase, has_device) = store.read(|d| {
            let phrase = Zeroizing::new(d.paper_phrase.expose().to_string());
            (d.username.clone(), phrase, d.device.is_some())
        });
        // (A pending device is resumed, a provisioned one refused, by `start_provision`.)
        if username.is_empty() || (phrase.is_empty() && !has_device) {
            return Err(client_err(
                "only a paper-key login can provision this computer",
            ));
        }
        let f = start_provision(
            self.events.clone(),
            store.clone(),
            &one,
            &username,
            &phrase,
            name,
        );
        let o = store
            .guard(timed_for("provisioning", PROVISION_TIMEOUT, f))
            .await?;
        self.install(&store, epoch, &one, o, |_, _| Ok(())).await
    }

    /// The account retained after an interrupted login, without contacting the service.
    /// Provisioning may already have completed on disk before its caller saw an error.
    pub async fn pending_login(&self) -> Result<Option<Account>> {
        let (store, _, _) = self.current().await?;
        Ok(store.read(|d| {
            (!d.username.is_empty())
                .then(|| Account { username: d.username.clone() })
        }))
    }

    /// The vault's account once usable: a device whose provisioning was interrupted (pending)
    /// is settled first. `Ok(None)`: no account (any more: an interrupted device login that
    /// never added this computer was discarded). An error keeps a pending device for a retry.
    pub async fn finish_pending(&self) -> Result<Option<Account>> {
        let (store, _, _) = self.current().await?;
        let (username, pending) = store.read(|d| {
            (d.username.clone(), d.device.as_ref().is_some_and(|x| x.pending))
        });
        if username.is_empty() {
            return Ok(None);
        }
        if !pending {
            return Ok(Some(Account { username }));
        }
        match self.online().await {
            Ok(o) => Ok(Some(Account {
                username: o.me().user.username.clone(),
            })),
            Err(_) if store.read(|d| d.username.is_empty()) => Ok(None),
            Err(e) => {
                crate::log::failed(module_path!(), "finishing an interrupted login", &e);
                Err(e)
            }
        }
    }

    /// The device this vault acts as.
    pub async fn device(&self) -> Result<DeviceInfo> {
        let (store, _, _) = self.current().await?;
        Ok(store.read(|d| match &d.device {
            Some(dev) => DeviceInfo {
                name: dev.name.clone(),
                paper_only: false,
                pending: dev.pending,
            },
            None => DeviceInfo {
                name: String::new(),
                paper_only: !d.paper_phrase.expose().is_empty(),
                pending: false,
            },
        }))
    }

    /// Make `o` the session (unless a lock or another login came first), after recording the
    /// account in the vault with `record`.
    async fn install(
        &self,
        store: &Arc<Store>,
        epoch: u64,
        one: &Provisioning,
        o: Arc<Online>,
        record: impl FnOnce(&mut VaultState, &Online) -> Result<()>,
    ) -> Result<Account> {
        let commit = async {
            let mut st = self.shared.state.lock().await;
            if self.epoch() != epoch {
                return Err(client_err("login superseded by a lock or another login"));
            }
            store
                .update_holding(one.clone(), |d| {
                    record(d, &o)?;
                    Ok(true)
                })
                .await?;
            let Lock::Unlocked { session, .. } = &mut *st else {
                return Err(locked());
            };
            self.shared.epoch.fetch_add(1, SeqCst);
            let old = std::mem::replace(session, Arc::new(OnceCell::new_with(Some(o.clone()))));
            if let Some(old) = old.get() {
                old.close();
            }
            Ok(Account {
                username: o.me().user.username.clone(),
            })
        };
        let r = commit.await;
        if r.is_err() {
            o.close();
        }
        r
    }

    /// The session, started from the vault's account if needed.
    async fn online(&self) -> Result<Arc<Online>> {
        let (store, cell, epoch) = self.current().await?;
        if let Some(o) = cell.get() {
            if o.is_closed() { return Err(o.store.closed_error()); }
            return Ok(o.clone());
        }
        let (username, phrase, device) = store.read(|d| {
            let phrase = Zeroizing::new(d.paper_phrase.expose().to_string());
            (d.username.clone(), phrase, d.device.clone())
        });
        if username.is_empty() {
            return Err(client_err("not logged in"));
        }
        let o = cell
            .get_or_try_init(|| {
                let ev = self.events.clone();
                store.guard(async {
                    match device {
                        Some(dev) => {
                            let t = if dev.pending {
                                PROVISION_TIMEOUT
                            } else {
                                OP_TIMEOUT
                            };
                            timed_for("login", t, start_device(ev, store.clone(), dev)).await
                        }
                        None => {
                            timed("login", start_paper(ev, store.clone(), &username, &phrase)).await
                        }
                    }
                })
            })
            .await;
        let o = match o {
            Ok(o) => o.clone(),
            Err(e) => {
                // Our device revoked, or our account reset: the cache of it goes.
                if matches!(e, Error::DeviceRevoked) {
                    store.own_device_revoked(&self.events);
                }
                if matches!(e, Error::PinMismatch(_))
                    && let Err(e) = store.remove_cache().await
                {
                    crate::log::failed(module_path!(), "deleting the message cache", &e);
                }
                return Err(e);
            }
        };
        if self.epoch() != epoch || store.closed() {
            o.close();
            return Err(locked());
        }
        Ok(o)
    }

    /// Drop all secrets, cancel all session work and stop the connection.
    pub async fn lock(&self) {
        let mut st = self.shared.state.lock().await;
        self.replace(&mut st, Lock::Locked).await;
        let _ = self.events.send(Event::Connection(ConnState::Offline));
    }

    /// Re-encrypt the vault under a new password. Advances the lifecycle epoch, so a pending
    /// `unlock` (with the old key) cannot be installed afterwards.
    pub async fn change_password(&self, new_password: &str) -> Result<()> {
        // The state lock is moved into the worker below: no unlock can run until it is done.
        let st = self.shared.state.clone().lock_owned().await;
        let Lock::Unlocked { store, .. } = &*st else {
            return Err(locked());
        };
        let w = store.writer.clone().lock_owned().await;
        if store.closed() {
            return Err(store.closed_error());
        }
        self.shared.epoch.fetch_add(1, SeqCst);
        let (vault, data) = (store.vault.clone(), store.read(Clone::clone));
        let store = store.clone();
        let pw = Zeroizing::new(new_password.to_string());
        let shared = self.shared.clone();
        // Runs to completion even if the caller is cancelled. The epoch advances again after
        // the rewrite, so an unlock that read the old file is discarded.
        tokio::spawn(async move {
            let (_st, _w) = (st, w);
            let r = blocking(move || vault.lock().unwrap().change_password_outcome(&pw, &data)).await
                .and_then(|outcome| store.finish_write(outcome).map_err(|error| match error {
                    Error::Vault(_) => Error::Vault("The new vault password is active on disk, but its durability could not be confirmed. This account is paused. Check your disk, then lock and unlock using the new password before continuing.".into()),
                    error => error,
                }));
            shared.epoch.fetch_add(1, SeqCst);
            r
        })
        .await
        .map_err(client_err)?
    }

    /// Log out: lock, then delete the vault once no write can follow.
    pub async fn logout(&self) -> Result<()> {
        let mut st = self.shared.state.lock().await;
        self.logout_locked(&mut st).await
    }

    async fn logout_locked(&self, st: &mut Lock) -> Result<()> {
        // Our lock is kept through the unlink: no other process can put its vault there in
        // between, and only the file we last read or wrote is removed.
        let held = held_lock(st);
        self.replace(st, Lock::Locked).await;
        let _ = self.events.send(Event::Connection(ConnState::Offline));
        match held {
            Some(lock) => lock.delete_vault()?,
            None if Vault::exists(&self.path) => Vault::delete(&self.path)?,
            None => {}
        }
        // The message cache goes with the vault (its key is gone already).
        let dir = msgcache::dir_for(&self.path);
        blocking(move || msgcache::remove_dir(&dir)).await
    }

    /// All conversations, most recent first. Each is verified independently with its own
    /// timeout: a failure only sets that summary's `error`.
    pub async fn inbox(&self) -> Result<Vec<ConvSummary>> {
        let o = self.online().await?;
        o.guard(async {
            let convs = timed("inbox", async {
                chat::get_inbox(&o.rpc().await?, &[]).await
            })
            .await?;
            // Channels we left or were removed from are not listed (Go's inbox: active,
            // preview and reset memberships).
            let convs: Vec<Conversation> = convs
                .into_iter()
                .filter(|c| matches!(c.member_status, 0 | 3 | 4))
                .collect();
            // A full replacement (left chats leave the map), but a newer stored copy stays.
            let convs: Vec<Conversation> = {
                let mut known = o.convs.lock().unwrap();
                let mut stored = std::mem::take(&mut *known);
                convs.into_iter().map(|c| {
                    if let Some(newer) = stored.remove(&c.id) { known.insert(newer.id.clone(), newer); }
                    o.install_conversation(&mut known, c)
                }).collect()
            };
            // Conversations we left or may no longer cache leave the message cache.
            let keep: BTreeSet<Vec<u8>> = convs
                .iter()
                .filter(|c| Online::cacheable(c))
                .map(|c| c.id.clone())
                .collect();
            let mut changes = vec![msgcache::Change::Retain(keep)];
            changes.extend(convs.iter().filter(|c| Online::cacheable(c)).filter_map(cached::retention_change));
            let bg = o.clone();
            tokio::spawn(async move { bg.cache_commit(changes).await });
            // Badge counts are best effort: without them only the unread flag shows.
            let session = o
                .api
                .session()
                .ok_or_else(|| client_err("no session"))?
                .clone();
            match chat::unread_counts_all(&o.rpc().await?, &session).await {
                Ok(counts) => {
                    let mut desktop = o.unread.lock().unwrap();
                    let mut total = o.unread_total.lock().unwrap();
                    unread::install_inbox_snapshot(&mut desktop, &mut total, counts);
                }
                Err(e) => {
                    // A previous desktop badge can describe an older notification policy.
                    // On failure retain the conversation unread flags, but no stale counts.
                    o.unread.lock().unwrap().clear();
                    o.unread_total.lock().unwrap().snapshot(Default::default());
                    crate::log::failed(module_path!(), "badge counts", &e);
                }
            }
            // Pull only a small window of summaries at once: large inboxes must not start
            // network verification work for every conversation simultaneously. Dropping
            // this stream cancels all of its outstanding summaries with the session.
            use futures_util::StreamExt;
            let mut out: Vec<_> = futures_util::stream::iter(convs)
                .map(|c| {
                    let o = o.clone();
                    async move { o.summary(&c).await }
                })
                .buffer_unordered(8)
                .collect()
                .await;
            out.sort_by_key(|s| std::cmp::Reverse(s.last_ts));
            Ok(out)
        })
        .await
    }

    /// The newest messages of a conversation, oldest first.
    pub async fn thread(&self, conv: &str) -> Result<Vec<ChatMessage>> {
        Ok(self.thread_page(conv).await?.0)
    }

    /// The newest messages of a conversation, oldest first, and the cursor for [`Self::older`]
    /// (`None`: nothing older). The cursor goes by raw messages, so it is there even if the page
    /// shows nothing (only edits or reactions).
    pub async fn thread_page(&self, conv: &str) -> Result<(Vec<ChatMessage>, Option<u64>)> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        o.guard(timed("thread", o.thread(&id))).await
    }

    /// Messages older than `before`, checked against everything verified in this conversation
    /// so far.
    /// Messages older than `before` (a message id or a returned cursor), oldest first, and the
    /// cursor of the next page (`None`: this is the beginning).
    pub async fn older(&self, conv: &str, before: u64) -> Result<(Vec<ChatMessage>, Option<u64>)> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        o.guard(timed("older messages", o.older(&id, before))).await
    }

    /// Messages newer than `after`, oldest first, and the cursor of the next newer page
    /// (`None`: the newest message was reached).
    pub async fn newer(&self, conv: &str, after: u64) -> Result<(Vec<ChatMessage>, Option<u64>)> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        o.guard(timed("newer messages", o.newer(&id, after))).await
    }

    /// The messages around message `msg` (for jumping to it), oldest first, and the cursors for
    /// [`Self::older`] and [`Self::newer`] (`None`: none older / this reaches the newest).
    /// What was loaded of the conversation is replaced by this page.
    pub async fn around(
        &self,
        conv: &str,
        msg: u64,
    ) -> Result<(Vec<ChatMessage>, Option<u64>, Option<u64>)> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        o.guard(timed("messages around", o.around(&id, msg))).await
    }

    /// Keep in memory only the loaded messages of `conv` with ids in `keep` (`None`: forget its
    /// history); the plaintext of the others is wiped. Older or newer pages load them again.
    pub async fn trim(&self, conv: &str, keep: Option<std::ops::RangeInclusive<u64>>) -> Result<()> {
        let id = hex::decode(conv).map_err(client_err)?;
        self.online().await?.trim(&id, keep);
        Ok(())
    }

    /// Send a text, optionally as a reply to message `reply_to`. Calling again with the same
    /// `outbox_id` is a retry: it never posts twice.
    pub async fn send(
        &self,
        conv: &str,
        outbox_id: [u8; 16],
        text: &str,
        reply_to: Option<u64>,
    ) -> Result<ChatMessage> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        o.guard(timed("send", o.send(&id, &outbox_id, text, reply_to, None)))
            .await
    }

    /// [`Client::send`] as an exploding message: it explodes `lifetime` seconds after it is
    /// sent (30 s to 7 days). Not available in paper-key-only mode.
    pub async fn send_exploding(
        &self,
        conv: &str,
        outbox_id: [u8; 16],
        text: &str,
        reply_to: Option<u64>,
        lifetime: u64,
    ) -> Result<ChatMessage> {
        use crate::ephemeral::{MAX_LIFETIME, MIN_LIFETIME};
        if !(MIN_LIFETIME..=MAX_LIFETIME).contains(&lifetime) {
            return Err(client_err(
                "an exploding message lives between 30 seconds and 7 days",
            ));
        }
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        // (Paper-key-only mode is refused when the send is prepared, with the reason that
        // applies there.)
        let send = o.send(&id, &outbox_id, text, reply_to, Some(lifetime));
        o.guard(timed("send", send)).await
    }

    /// Replace the text of our message `target`. Returns its new state.
    pub async fn edit(&self, conv: &str, target: u64, text: &str) -> Result<Vec<ChatMessage>> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        let make = |items: &[Item], me: &str| {
            chat::check_editable(items, target, me)?;
            Ok(chat::Draft::edit(target, text))
        };
        o.guard(timed("edit", o.supersede(&id, target, false, make))).await
    }

    /// Delete our message `target` with its edits, attachment uploads and reactions; then,
    /// as Go does, delete the deleted attachments' assets from S3 (best effort).
    pub async fn delete(&self, conv: &str, target: u64) -> Result<Vec<ChatMessage>> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        let assets = std::sync::Mutex::new(Vec::new());
        let make = |items: &[Item], me: &str| {
            let ids = chat::delete_ids(items, target, me)?;
            *assets.lock().unwrap() = chat::assets_of(items, &ids);
            Ok(chat::Draft::delete(ids))
        };
        let shown = o
            .guard(timed("delete", o.supersede(&id, target, true, make)))
            .await?;
        let assets = assets.into_inner().unwrap_or_default();
        if !assets.is_empty() {
            // Like Go, a failure here only strands the (encrypted) objects on S3.
            let _ = o
                .guard(timed("delete attachment", async {
                    crate::attachments::delete_assets(&o.rpc().await?, &id, &assets).await
                }))
                .await;
        }
        Ok(shown)
    }

    /// Toggle our reaction `emoji` (a shortcode such as `:+1:`) on `target`: add it, or remove
    /// it (delete our reaction message) if we already reacted with it, as Go does.
    pub async fn react(&self, conv: &str, target: u64, emoji: &str) -> Result<Vec<ChatMessage>> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        let make = |items: &[Item], me: &str| match chat::own_reaction(items, target, emoji, me) {
            Some(r) => Ok(chat::Draft::delete(vec![r])),
            None => chat::Draft::reaction(target, emoji, &chat::target_sender(items, target)?),
        };
        o.guard(timed("reaction", o.supersede(&id, target, false, make)))
            .await
    }

    /// Tell the conversation's members whether we are typing (best effort; throttle callers).
    pub async fn typing(&self, conv: &str, typing: bool) -> Result<()> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        let uid = o.me().user.uid.clone();
        o.guard(timed("typing", async {
            chat::update_typing(&o.rpc().await?, &uid, &o.device_id, &id, typing).await
        }))
        .await
    }

    /// The emoji most recently picked as reactions (short names, newest first; requires an
    /// unlocked vault).
    pub async fn recent_emoji(&self) -> Result<Vec<String>> {
        let (store, _, _) = self.current().await?;
        Ok(store.read(|d| d.recent_emoji.clone()))
    }

    /// Emoji `name` (a short name) was just picked: it goes first, and at most
    /// [`MAX_RECENT_EMOJI`] are kept.
    pub async fn emoji_used(&self, name: &str) -> Result<()> {
        let valid = (1..=64).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-'));
        if !valid {
            return Err(client_err("not an emoji short name"));
        }
        let (store, _, _) = self.current().await?;
        store.update(|d| Ok(emoji_first(&mut d.recent_emoji, name))).await
    }

    /// The notification privacy setting (requires an unlocked vault).
    pub async fn notify_level(&self) -> Result<NotifyLevel> {
        let (store, _, _) = self.current().await?;
        Ok(store.read(|d| d.notify))
    }

    pub async fn set_notify_level(&self, level: NotifyLevel) -> Result<()> {
        let (store, _, _) = self.current().await?;
        store
            .update(|d| {
                let changed = d.notify != level;
                d.notify = level;
                Ok(changed)
            })
            .await
    }

    /// Whether profile pictures are shown (Settings; requires an unlocked vault).
    pub async fn avatars_shown(&self) -> Result<bool> {
        let (store, _, _) = self.current().await?;
        Ok(store.read(|d| !d.hide_avatars))
    }

    pub async fn set_avatars_shown(&self, on: bool) -> Result<()> {
        let (store, _, _) = self.current().await?;
        store.set_avatars(on).await
    }

    /// The profile pictures of `names` (users, or teams if `teams`), decoded: one entry per
    /// name, `None` for those without a picture or whose picture failed (logged by kind only).
    /// Nothing is fetched while pictures are turned off. The whole batch (lookups and
    /// downloads) stops when the vault is locked or the session ends, and when the setting
    /// changes; downloads share one small concurrency limit across batches
    /// ([`crate::avatars::load`]).
    pub async fn avatars(&self, teams: bool, names: Vec<String>) -> Result<Vec<(String, Option<(u32, u32, Vec<u8>)>)>> {
        use futures_util::StreamExt;
        let (store, _, _) = self.current().await?;
        let Some((mut epoch, start)) = store.avatars_allowed() else {
            return Ok(names.into_iter().map(|n| (n, None)).collect());
        };
        let o = self.online().await?;
        let work = async {
            let mut urls = Vec::with_capacity(names.len());
            for chunk in names.chunks(crate::avatars::MAX_BATCH) {
                urls.extend(timed("avatar lookup", crate::avatars::lookup(&o.api, teams, chunk)).await?);
            }
            let pics: Vec<_> = futures_util::stream::iter(urls)
                .map(|u| async move {
                    let u = u?;
                    crate::avatars::load(&u)
                        .await
                        .inspect_err(|e| crate::log_info!("avatar fetch failed: {}", e.kind()))
                        .ok()
                })
                .buffered(crate::avatars::MAX_FETCHES)
                .collect()
                .await;
            Ok(pics)
        };
        let pics = o
            .guard(async {
                tokio::select! {
                    biased;
                    _ = epoch.wait_for(|e| *e != start) => Err(client_err("profile pictures turned off")),
                    r = work => r,
                }
            })
            .await?;
        Ok(names.into_iter().zip(pics).collect())
    }

    /// Search Keybase users by name (server results; unverified display data).
    pub async fn search_users(&self, query: &str) -> Result<Vec<user::SearchHit>> {
        let o = self.online().await?;
        o.guard(timed("search", user::search(&o.api, query, SEARCH_RESULTS)))
            .await
    }

    /// Open the 1:1 or group chat with `usernames` (we are added), creating the implicit team
    /// and/or its conversation if they do not exist yet. Returns the conversation's summary.
    pub async fn new_conversation(&self, usernames: &[String]) -> Result<ConvSummary> {
        let o = self.online().await?;
        o.guard(timed("new conversation", o.start_conversation(usernames)))
            .await
    }

    /// Look up the canonical existing private chat; never create a team or chat.
    pub async fn find_conversation(&self, usernames: &[String]) -> Result<Option<ConvSummary>> {
        let o = self.online().await?;
        o.guard(timed("find conversation", async {
            let me = o.me();
            let rpc = o.rpc().await?;
            let s = crate::impteam::Session {
                api: &o.api, merkle: &o.merkle, rpc: &rpc, me: &me.user,
                puks: &me.puks, device_id: &o.device_id, keys: &o.keys,
            };
            let Some(found) = crate::impteam::lookup_existing(&s, o.as_ref(), usernames).await?
                else { return Ok(None) };
            o.store.update(|d| pin_team(d, &found.team)).await?;
            let conv = o.install_conversation(&mut o.convs.lock().unwrap(), found.conv);
            Ok(Some(o.summary(&conv).await))
        })).await
    }

    /// The bot commands advertised into a conversation (for `!` autocomplete), and the bots'
    /// aliases.
    pub async fn bot_commands(&self, conv: &str) -> Result<crate::bots::BotCommands> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        o.guard(timed("bot commands", async {
            let conv = o.conversation(&id).await?;
            Ok((*o.bot_commands(&conv).await?).clone())
        }))
        .await
    }

    pub async fn mark_read(&self, conv: &str, upto: u64) -> Result<()> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        o.guard(timed("mark read", async {
            chat::mark_as_read(&o.rpc().await?, &id, upto, false).await
        }))
        .await
    }

    /// "Mark as unread" from message `from` on: it becomes the first unread message. The read
    /// marker moves back to just before it (`forceUnread`). The official client sends the
    /// previous visible message; the ids between that and `from` are only non-visible messages
    /// (edits, reactions, deletions), which the server does not count as unread, so the badge
    /// and the unread line are the same.
    pub async fn mark_unread(&self, conv: &str, from: u64) -> Result<()> {
        let id = hex::decode(conv).map_err(client_err)?;
        let upto = unread_marker(from)?;
        let o = self.online().await?;
        o.guard(timed("mark unread", async {
            chat::mark_as_read(&o.rpc().await?, &id, upto, true).await
        }))
        .await
    }
}

/// The read marker that makes `from` the first unread message (message 1 is the conversation's
/// first, non-visible one).
pub fn unread_marker(from: u64) -> Result<u64> {
    from.checked_sub(1)
        .filter(|&upto| upto > 0)
        .ok_or_else(|| client_err(format!("can't mark unread from message #{from}")))
}

#[cfg(test)]
mod activity_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn inbox_snippets_never_apply_ephemeral_changes_to_ordinary_text() {
        let fixture = chat::tests::fixture();
        let boxed = [
            chat::tests::boxed(&fixture, 80, chat::tests::text("original"), chat::MT_TEXT),
            chat::tests::boxed(&fixture, 81, chat::Draft::edit(80, "temporary edit").body, chat::MT_EDIT),
        ];
        let mut items: Vec<_> = boxed.iter().map(|message| {
            chat::unbox(message, &fixture.conv, &chat::Keys::Public, &fixture.users)
        }).collect();
        assert!(items.iter().all(|item| item.msg.is_ok()));
        let content = BTreeMap::from([(80, 81)]);
        assert!(summary_superseders_valid(&items, &content));
        // Model the verified expiry metadata: the ordinary root must never
        // retain an ephemeral edit's text in its non-expiring inbox snippet.
        items[1].explode = Some(chat::Explode { lifetime: 30, generation: 1, etime: chat::now_ms() + 30_000 });
        assert!(!summary_superseders_valid(&items, &content));
    }

    #[tokio::test]
    async fn a_published_password_change_pauses_the_store_until_reopened_with_the_new_password() {
        let directory = std::env::temp_dir().join(format!("kb-password-sync-{}", hex::encode(crate::crypto::random_bytes::<8>())));
        let path = directory.join("vault.bin");
        drop(Vault::create_with(&path, "password1", &VaultState::default(),
            crate::vault::KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }).unwrap());
        let client = Client::new(path);
        client.unlock("password1").await.unwrap();
        let store = client.current().await.unwrap().0;
        store.vault.lock().unwrap().fail_directory_sync_once();

        let error = client.change_password("password2").await.unwrap_err();

        assert!(error.to_string().contains("lock and unlock"), "{error}");
        assert!(error.to_string().contains("new vault password is active"), "{error}");
        assert!(client.vault_write_failed() && store.closed());
        assert!(client.current().await.is_err());
        client.lock().await;
        assert!(!client.vault_write_failed());
        assert!(matches!(client.unlock("password1").await, Err(Error::VaultAuth)));
        client.unlock("password2").await.unwrap();
        assert!(client.current().await.is_ok());
        client.lock().await;
        std::fs::remove_dir_all(directory).unwrap();
    }

    pub(super) fn dispatcher_session(conn: ChatConn) -> (PathBuf, Arc<Online>, broadcast::Receiver<Event>) {
        let directory = std::env::temp_dir().join(format!("kb-dispatcher-{}", hex::encode(crate::crypto::random_bytes::<8>())));
        let state = VaultState::default();
        let vault = Vault::create_with(&directory.join("vault.bin"), "synthetic dispatcher password", &state,
            crate::vault::KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }).unwrap();
        let (events, received) = broadcast::channel(256);
        let online = Arc::new(Online {
            api: Api::for_test("http://127.0.0.1:9/".into()), device_id: "synthetic-device".into(), keys: DeviceKeys::generate(),
            merkle: Arc::new(Merkle::new(None)),
            me: Mutex::new(Arc::new(Me { user: User { uid: "synthetic-own-user".into(), ..Default::default() }, puks: PukRing::default() })),
            me_refreshed: Default::default(), store: Store::new(vault, state), conn,
            users: Cache::new(), teams: Cache::new(), convs: Default::default(), send_lifetimes: Default::default(),
            pending_sends: Default::default(), subteam_ids: Default::default(), auditor: Default::default(),
            rotations: Default::default(), tlf_teams: Default::default(), index: Default::default(), loaded: Default::default(),
            prefetch: Default::default(), unread: Default::default(), unread_total: Default::default(), connection_epoch: Default::default(),
            team_locks: Default::default(), bot_commands: Default::default(), teambot_keys: Default::default(),
            events, closed: watch::channel(false).0, paper_only: false, ephemeral: Default::default(),
            ident: Default::default(), reloads: Default::default(),
        });
        (directory, online, received)
    }

    #[tokio::test]
    async fn dispatcher_reaps_completed_typing_tasks_while_idle_and_stops_its_workers() {
        let (directory, online, mut received) = dispatcher_session(ChatConn::disconnected_for_test());
        let (pushes, incoming) = mpsc::unbounded_channel();
        let (count, mut observed) = watch::channel(usize::MAX);
        let dispatcher = start_dispatcher(&online, incoming, Some(count));
        for _ in 0..64 {
            // Our own typing is ignored before any user lookup or network operation.
            pushes.send(ConnEvent::Activity(Activity::Typing {
                conv_id: vec![1; 32], uid: "synthetic-own-user".into(), device_id: "synthetic-device".into(), typing: true,
            })).unwrap();
        }
        pushes.send(ConnEvent::State(ConnState::Offline)).unwrap();
        assert!(matches!(tokio::time::timeout(Duration::from_secs(5), received.recv()).await.unwrap().unwrap(),
            Event::Connection(ConnState::Offline)));
        // The trailing state event proves all pushes were admitted. Keep the sender open
        // and send nothing else: finished tasks must be reaped without another push.
        tokio::time::timeout(Duration::from_secs(5), async {
            while *observed.borrow_and_update() != 0 { observed.changed().await.unwrap(); }
        }).await.expect("idle dispatcher must release completed task entries");

        // This disconnected connection cannot make RPC/HTTP calls. The conversation
        // worker remains alive waiting for more pushes until dispatcher shutdown.
        pushes.send(ConnEvent::Activity(Activity::ConvChanged { conv_id: vec![1; 32], action: String::new() })).unwrap();
        pushes.send(ConnEvent::State(ConnState::Offline)).unwrap();
        assert!(matches!(tokio::time::timeout(Duration::from_secs(5), received.recv()).await.unwrap().unwrap(),
            Event::Connection(ConnState::Offline)));
        tokio::time::timeout(Duration::from_secs(5), async {
            while *observed.borrow_and_update() != 1 { observed.changed().await.unwrap(); }
        }).await.expect("conversation worker must stay registered until shutdown");
        online.close();
        tokio::time::timeout(Duration::from_secs(5), dispatcher).await.unwrap().unwrap();
        assert!(pushes.send(ConnEvent::State(ConnState::Offline)).is_err());
        assert!(observed.has_changed().is_err());
        drop(online);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn checked_vault_presence_never_treats_unsafe_or_unavailable_paths_as_deleted() {
        use std::os::unix::fs::symlink;
        let directory = std::env::temp_dir().join(format!("rkb-presence-{}", hex::encode(crate::crypto::random_bytes::<8>())));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("vault.bin");
        let client = Client::new(path.clone());
        assert!(matches!(client.vault_state_checked(), Ok(VaultPresence::Missing)));
        std::fs::write(&path, b"synthetic existing credentials").unwrap();
        assert!(matches!(client.vault_state_checked(), Ok(VaultPresence::Locked)));
        let backup = directory.join("backup");
        std::fs::rename(&path, &backup).unwrap();
        for target in [&backup, &directory.join("missing")] {
            symlink(target, &path).unwrap();
            assert!(client.vault_state_checked().is_err());
            std::fs::remove_file(&path).unwrap();
        }
        std::fs::create_dir(&path).unwrap();
        assert!(client.vault_state_checked().is_err());
        std::fs::remove_dir(&path).unwrap();
        let looped = directory.join("loop");
        symlink("loop", &looped).unwrap();
        assert!(Client::new(looped.join("vault.bin")).vault_state_checked().is_err());
        assert!(Client::new(directory.join("missing-directory/vault.bin")).vault_state_checked().is_err());
        assert_eq!(std::fs::read(backup).unwrap(), b"synthetic existing credentials");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn stale_setup_never_replaces_an_existing_account_vault() {
        let dir = std::env::temp_dir().join(format!("rkb-review-create-{}", hex::encode(crate::crypto::random_bytes::<8>())));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.bin");
        let stale_setup = Client::new(path.clone());
        assert!(matches!(stale_setup.vault_state(), VaultPresence::Missing));
        // Another GUI creates an account vault and exits while the first stays on Setup.
        let original = VaultState {
            username: "review_fake_account".into(),
            uid: "aa".repeat(16),
            device: Some(StoredDevice { id: "fake-device".into(), name: "review-only".into(),
                sig_seed: SecretString::new("11".repeat(32)), dh_secret: SecretString::new("22".repeat(32)),
                ..Default::default() }),
            ..Default::default()
        };
        let vault = Vault::create_with(&path, "original local password", &original,
            crate::vault::KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }).unwrap();
        drop(vault);
        assert!(matches!(stale_setup.vault_state(), VaultPresence::Locked));
        let before = std::fs::read(&path).unwrap();
        // A stale first-run request cannot replace the account or its local password.
        assert!(stale_setup.create_vault("replacement local password").await.is_err());
        assert_eq!(before, std::fs::read(&path).unwrap());
        let (vault, restored) = Vault::open(&path, "original local password").unwrap();
        assert_eq!(restored, original);
        drop(vault);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Closing a session cancels its background work with `locked()` (kind "login"): that is
    /// not logged as a failure, while the same error in an open session, other errors and
    /// timeouts are.
    #[tokio::test]
    async fn background_work_cancelled_by_closing_is_not_a_failure() {
        let what = "ephemeral key generation";
        let cancelled: std::result::Result<Result<()>, Elapsed> = Ok(Err(locked()));
        assert_eq!(background_warning(true, what, &cancelled), None);
        assert_eq!(
            background_warning(false, what, &cancelled).as_deref(),
            Some("ephemeral key generation failed: login")
        );
        let other: std::result::Result<Result<()>, Elapsed> = Ok(Err(Error::Team("x".into())));
        assert_eq!(background_warning(false, "team audit", &other).as_deref(), Some("team audit failed: team"));
        assert_eq!(background_warning(false, what, &Ok(Ok(()))), None);
        let elapsed = tokio::time::timeout(Duration::ZERO, std::future::pending::<Result<()>>()).await;
        assert_eq!(background_warning(false, what, &elapsed).as_deref(), Some("ephemeral key generation timed out"));
        assert_eq!(background_warning(true, what, &elapsed), None);
    }

    #[test]
    fn unread_marker_is_just_before_the_first_unread_message() {
        assert_eq!(unread_marker(7).unwrap(), 6);
        assert_eq!(unread_marker(2).unwrap(), 1);
        assert!(unread_marker(1).is_err() && unread_marker(0).is_err());
    }

    #[tokio::test]
    async fn cache_dedups_in_flight_loads_and_retries_failures() {
        let cache = Arc::new(Cache::<u32>::new());
        let loads = Arc::new(AtomicUsize::new(0));
        let get = |fail: bool| {
            let (cache, loads) = (cache.clone(), loads.clone());
            async move {
                cache
                    .get("k", || async move {
                        loads.fetch_add(1, SeqCst);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        if fail { Err(client_err("boom")) } else { Ok(7) }
                    })
                    .await
            }
        };
        assert!(get(true).await.is_err());
        let (a, b) = tokio::join!(get(false), get(false));
        assert_eq!((a.unwrap(), b.unwrap()), (7, 7));
        assert_eq!(loads.load(SeqCst), 2);
    }

    #[test]
    fn tails_need_the_pinned_link() {
        let chain: Vec<LinkId> = (1..=5u8).map(|i| [i; 32]).collect();
        let mut forked = chain.clone();
        forked[2] = [9; 32];
        let mut t = BTreeMap::new();
        let k = || "user:x".to_string();
        assert!(advance_tail(&mut t, k(), &chain[..3]).unwrap());
        assert!(!advance_tail(&mut t, k(), &chain[..3]).unwrap());
        assert!(advance_tail(&mut t, k(), &chain[..2]).is_err()); // rollback
        assert!(advance_tail(&mut t, k(), &forked[..3]).is_err()); // fork, same length
        assert!(advance_tail(&mut t, k(), &forked).is_err()); // longer fork
        assert!(advance_tail(&mut t, k(), &chain).unwrap());
        assert_eq!(t[&k()].seqno, 5);
        assert_eq!(t[&k()].hash, hex::encode([5u8; 32]));
    }

    #[test]
    fn pending_links_block_sends_until_the_chain_shows_them() {
        let mut t = Team::default();
        t.id = "t".into();
        t.links = vec![[1; 32], [2; 32]];
        let mut d = VaultState::default();
        assert!(send_barrier(&d, &t).is_ok());
        d.pending_links.insert(
            "t".into(),
            crate::vault::PendingLink {
                seqno: 3,
                hash: hex::encode([3u8; 32]),
                at: 0,
                failed: false,
                payload: String::new(),
                ..Default::default()
            },
        );
        // A chain without it: still pending, no sending.
        assert!(!reconcile_pending(&mut d, &t));
        assert!(send_barrier(&d, &t).is_err());
        // A snapshot holding it may send.
        let mut newer = Team::default();
        newer.id = "t".into();
        newer.links = vec![[1; 32], [2; 32], [3; 32]];
        assert!(send_barrier(&d, &newer).is_ok());
        assert!(reconcile_pending(&mut d, &newer));
        pin_team(&mut d, &newer).unwrap_or_default();
        // The old snapshot may not send once the newer tail is known.
        d.tails.insert(
            "team:t".into(),
            ChainTail {
                seqno: 3,
                hash: hex::encode([3u8; 32]),
            },
        );
        assert!(send_barrier(&d, &t).is_err());
        assert!(send_barrier(&d, &newer).is_ok());
        // Another link took the seqno: our change did not apply. Marked failed, and sends
        // stay blocked (also with the newer snapshot) until the user redoes or dismisses it.
        d.tails.clear();
        d.pending_links.insert(
            "t".into(),
            crate::vault::PendingLink {
                seqno: 3,
                hash: hex::encode([9u8; 32]),
                at: 0,
                failed: false,
                payload: String::new(),
                ..Default::default()
            },
        );
        assert!(send_barrier(&d, &newer).is_err());
        assert!(reconcile_pending(&mut d, &newer));
        assert!(d.pending_links["t"].failed);
        assert!(send_barrier(&d, &newer).is_err());
        assert!(!reconcile_pending(&mut d, &newer));
    }

    #[test]
    fn merkle_root_pin_only_moves_forward() {
        let mut d = VaultState::default();
        let ck = RootPin::checkpoint();
        assert!(store_root(&mut d, ck.clone()));
        assert!(!store_root(&mut d, ck.clone()));
        let mut later = ck.clone();
        later.seqno += 10;
        assert!(store_root(&mut d, later.clone()));
        assert!(!store_root(&mut d, ck));
        assert_eq!(d.merkle, Some(later.clone()));
        // A session starts from the stored root.
        assert_eq!(Merkle::new(Some(later.clone())).pin(), later);
    }

    fn cache_store(tag: &str) -> (Arc<Store>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kbcore-cstore-{tag}-{}", hex::encode(crate::crypto::random_bytes::<6>())));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v.bin");
        let fast = crate::vault::KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        let st = VaultState {
            uid: "aa".repeat(15) + "19",
            ..Default::default()
        };
        let vault = Vault::create_with(&path, "password1", &st, fast).unwrap();
        (Store::new(vault, st), dir)
    }

    fn one_page(conv: &[u8]) -> msgcache::Change {
        let items = (1..=3)
            .map(|id| chat::Item {
                id,
                ctime: 1,
                msg: Err("x".into()),
                explode: None,
                sender: None,
                cached_edit: None,
            })
            .collect();
        msgcache::Change::Ingest(msgcache::Ingest {
            conv: conv.to_vec(),
            items,
            covered: Some((1, 3, true)),
            ..Default::default()
        })
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cache_off_wins_over_racing_opens() {
        for round in 0..20 {
            let (store, dir) = cache_store("race");
            store.cache_commit(vec![one_page(&[1; 32])]).await.unwrap();
            assert!(store.cache_dir().join("manifest").exists());
            let opens: Vec<_> = (0..8)
                .map(|_| {
                    let s = store.clone();
                    tokio::spawn(async move { s.cache().await.is_some() })
                })
                .collect();
            if round % 2 == 0 {
                tokio::task::yield_now().await;
            }
            store.set_cache(false).await.unwrap();
            for o in opens {
                o.await.unwrap();
            }
            assert!(store.open_cache().is_none(), "no engine stays open");
            assert!(store.cache().await.is_none());
            assert!(!store.cache_dir().exists(), "files gone");
            assert!(store.read(|d| d.cache.off && d.cache.key.expose().is_empty()));
            store.close().await;
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn failed_commit_fails_closed() {
        use std::os::unix::fs::PermissionsExt;
        let (store, dir) = cache_store("fail");
        store.cache_commit(vec![one_page(&[1; 32])]).await.unwrap();
        let cdir = store.cache_dir();
        // New chunks cannot be written (nor the old ones deleted): the key goes, so what is on
        // disk can never be read again.
        std::fs::set_permissions(&cdir, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(store.cache_commit(vec![one_page(&[2; 32])]).await.is_err());
        assert!(store.open_cache().is_none());
        assert!(store.read(|d| d.cache.key.expose().is_empty()));
        std::fs::set_permissions(&cdir, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Used again: a fresh cache under a new key, without the old conversation.
        let c = store.cache().await.unwrap();
        assert!(c.with(|e| Ok(e.range(&[1; 32]))).unwrap().is_none());
        store.close().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_deletion_keeps_the_cache_unusable() {
        use std::os::unix::fs::PermissionsExt;
        let (store, dir) = cache_store("invalid");
        store.cache_commit(vec![one_page(&[1; 32])]).await.unwrap();
        // Neither the vault (its key) nor the cache directory can be written.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        std::fs::set_permissions(store.cache_dir(), std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(store.remove_cache().await.is_err());
        assert!(store.read(|d| !d.cache.key.expose().is_empty()), "the key could not go");
        assert!(store.cache_dir().join("manifest").exists(), "nor the files");
        assert!(store.cache().await.is_none(), "but the old cache is not used again");
        assert!(store.cache_commit(vec![one_page(&[2; 32])]).await.is_ok());
        assert!(store.open_cache().is_none());
        // Once it can be deleted, the next use does, and starts afresh.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(store.cache_dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let c = store.cache().await.unwrap();
        assert!(c.with(|e| Ok(e.range(&[1; 32]))).unwrap().is_none());
        store.close().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn locking_during_a_cache_commit_preserves_the_saved_history() {
        let (store, dir) = cache_store("lock-commit");
        store.cache_commit(vec![one_page(&[1; 32])]).await.unwrap();
        let cache_dir = store.cache_dir();
        let files = || std::fs::read_dir(&cache_dir).unwrap().count();
        let before = files();

        // Hold the generation write until the new chunk exists and the lock has begun.
        let writer = store.writer.lock().await;
        let saving = tokio::spawn({
            let s = store.clone();
            async move { s.cache_commit(vec![one_page(&[2; 32])]).await }
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while files() <= before {
                tokio::task::yield_now().await;
            }
        }).await.expect("the second commit should have written a chunk");
        let mut cancel = store.cancel.subscribe();
        let closing = tokio::spawn({
            let s = store.clone();
            async move { s.close().await }
        });
        cancel.wait_for(|closed| *closed).await.unwrap();
        assert!(!closing.is_finished());
        drop(writer);
        closing.await.unwrap();
        saving.await.unwrap().unwrap();

        // Reopening with the generation from disk also catches a skipped manifest write.
        let (vault, state) = Vault::open(&dir.join("v.bin"), "password1").unwrap();
        let reopened = Store::new(vault, state);
        let cache = reopened.cache().await.unwrap();
        for id in [1, 2] {
            assert_eq!(cache.with(|e| Ok(e.read(&[id; 32], 1, 3).len())).unwrap(), 3);
        }
        reopened.close().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn close_waits_for_key_holding_workers() {
        let (store, dir) = cache_store("fence");
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let d = done.clone();
        let s = store.clone();
        let worker = tokio::spawn(async move {
            s.fenced(move || {
                std::thread::sleep(Duration::from_millis(200));
                d.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        // The caller gives up; the worker still runs, and the lock waits for it.
        worker.abort();
        store.close().await;
        assert!(done.load(std::sync::atomic::Ordering::SeqCst));
        assert!(store.fenced(|| Ok(())).await.is_err(), "no worker after close");
        assert!(store.cache().await.is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Turning pictures off: work started before the change is cancelled when it starts and
    /// again once it is saved; none starts while it is saved, nor after.
    #[tokio::test]
    async fn avatar_work_follows_the_setting_change() {
        let (store, dir) = cache_store("avatars");
        let (before, start) = store.avatars_allowed().expect("on by default");
        assert_eq!(*before.borrow(), start);
        // A change under way (as while its vault write runs): nothing may start.
        store.avatars_changing.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        store.avatars_epoch.send_modify(|e| *e += 1);
        assert!(before.has_changed().unwrap(), "work from before stops");
        assert!(store.avatars_allowed().is_none(), "no launch while saving");
        store.avatars_epoch.send_modify(|e| *e += 1);
        store.avatars_changing.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        // The real change: off, saved; then nothing is allowed; on again, allowed.
        let (slipped, _) = store.avatars_allowed().unwrap();
        store.set_avatars(false).await.unwrap();
        assert!(slipped.has_changed().unwrap(), "work that slipped in stops after the save");
        assert!(store.avatars_allowed().is_none());
        assert_eq!(store.avatars_changing.load(std::sync::atomic::Ordering::SeqCst), 0);
        store.set_avatars(true).await.unwrap();
        assert!(store.avatars_allowed().is_some());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn recent_emoji_are_kept_in_the_vault_newest_first_up_to_twenty() {
        let (store, dir) = cache_store("emoji");
        for name in ["joy", "tada", "joy"] {
            store.update(|d| Ok(emoji_first(&mut d.recent_emoji, name))).await.unwrap();
        }
        let mut recent = store.read(|d| d.recent_emoji.clone());
        assert_eq!(recent, ["joy", "tada"]);
        assert!(!emoji_first(&mut recent, "joy"), "already first: no vault write");
        for i in 0..30 {
            assert!(emoji_first(&mut recent, &format!("e{i}")));
        }
        assert_eq!(recent.len(), MAX_RECENT_EMOJI);
        assert_eq!((recent[0].as_str(), recent[19].as_str()), ("e29", "e10"));
        // A restart: the list comes back from the vault file.
        store.close().await;
        let (_, state) = Vault::open(&dir.join("v.bin"), "password1").unwrap();
        assert_eq!(state.recent_emoji, ["joy", "tada"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Turning pictures off, with the caller cancelled while the vault write runs: the change
    /// counts as under way (nothing may start) until the write is committed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn avatar_change_outlives_a_cancelled_caller() {
        use std::sync::atomic::Ordering::SeqCst;
        let (store, dir) = cache_store("avatars-cancel");
        // Hold the vault so its write (on a blocking thread) waits.
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (held, is_held) = std::sync::mpsc::channel::<()>();
        let vault = store.vault.clone();
        let holder = std::thread::spawn(move || {
            let _v = vault.lock().unwrap();
            held.send(()).unwrap();
            wait.recv().unwrap();
        });
        is_held.recv().unwrap();
        let s = store.clone();
        let caller = tokio::spawn(async move { s.set_avatars(false).await });
        // Wait until the write is detached (it holds the writer), then cancel the caller.
        while store.writer.try_lock().is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert_eq!(store.avatars_changing.load(SeqCst), 1, "still being saved");
        assert!(store.avatars_allowed().is_none(), "nothing starts before the commit");
        // The write completes: committed, and only then no longer under way.
        release.send(()).unwrap();
        holder.join().unwrap();
        while store.avatars_changing.load(SeqCst) > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(store.read(|d| d.hide_avatars));
        assert!(store.avatars_allowed().is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn closed_store_refuses_writes() {
        let dir = std::env::temp_dir().join(format!("kbcore-store-{}", std::process::id()));
        let path = dir.join("v.bin");
        let fast = crate::vault::KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        let vault = Vault::create_with(&path, "password1", &VaultState::default(), fast).unwrap();
        let store = Store::new(vault, VaultState::default());
        store
            .update(|d| {
                d.username = "a".into();
                Ok(true)
            })
            .await
            .unwrap();
        // A failed write commits nothing: the same change is attempted (and written) again.
        let set_c = |d: &mut VaultState| {
            let changed = d.username != "c";
            d.username = "c".into();
            Ok(changed)
        };
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::write(&dir, b"not a directory").unwrap();
        assert!(store.update(set_c).await.is_err());
        assert_eq!(store.read(|d| d.username.clone()), "a");
        std::fs::remove_file(&dir).unwrap();
        store.update(set_c).await.unwrap();
        assert_eq!(Vault::open(&path, "password1").unwrap().1.username, "c");
        store.close().await;
        assert!(
            store
                .update(|d| {
                    d.username = "b".into();
                    Ok(true)
                })
                .await
                .is_err()
        );
        let (_, data) = Vault::open(&path, "password1").unwrap();
        assert_eq!(data.username, "c");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn no_second_unlock_while_unlocked() {
        let dir = std::env::temp_dir().join(format!("kbcore-reunlock-{}", std::process::id()));
        let path = dir.join("v.bin");
        let fast = crate::vault::KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        drop(Vault::create_with(&path, "password1", &VaultState::default(), fast).unwrap());
        let c = Client::new(path.clone());
        c.unlock("password1").await.unwrap();
        let store = || match &*c.shared.state.try_lock().unwrap() {
            Lock::Unlocked { store, .. } => store.clone(),
            Lock::Locked => panic!("locked"),
        };
        let first = store();
        let err = c.unlock("password1").await.unwrap_err();
        assert!(err.to_string().contains("already unlocked"), "{err}");
        // The state in use stays, and keeps writing.
        assert!(Arc::ptr_eq(&first, &store()));
        first
            .update(|d| {
                d.username = "kept".into();
                Ok(true)
            })
            .await
            .unwrap();
        // Another client of the same vault in this process is refused too.
        let other = Client::new(path.clone());
        assert!(matches!(
            other.unlock("password1").await,
            Err(Error::VaultInUse)
        ));
        c.lock().await;
        let acct = c.unlock("password1").await.unwrap();
        assert_eq!(acct.map(|a| a.username).as_deref(), Some("kept"));
        drop(first);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cache_status_answers_and_leaves_the_vault_usable() {
        let dir = std::env::temp_dir().join(format!("kbcore-cstatus-{}", std::process::id()));
        let path = dir.join("v.bin");
        let fast = crate::vault::KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        drop(Vault::create_with(&path, "password1", &VaultState::default(), fast).unwrap());
        let c = Client::new(path.clone());
        c.unlock("password1").await.unwrap();
        // Each call on a thread of its own: one that deadlocks is left behind (and does not
        // hold up the runtime's shutdown), and the test fails.
        fn within<T: Send + 'static>(f: impl Future<Output = Result<T>> + Send + 'static) -> T {
            let (tx, rx) = std::sync::mpsc::channel();
            let rt = tokio::runtime::Handle::current();
            std::thread::spawn(move || tx.send(rt.block_on(f)));
            rx.recv_timeout(std::time::Duration::from_secs(10)).expect("answers").unwrap()
        }
        let status = || {
            let c = c.clone();
            async move { c.cache_status().await }
        };
        let set = |on| {
            let c = c.clone();
            async move { c.set_cache_enabled(on).await }
        };
        let s = within(status());
        assert!(s.enabled);
        assert_eq!(s.vault, path);
        assert_eq!(s.dir, msgcache::dir_for(&path));
        // Turning it off and on again writes the vault, which must not stay held.
        within(set(false));
        assert!(!within(status()).enabled);
        within(set(true));
        assert!(within(status()).enabled);
        c.lock().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cache_status_and_size_cap() {
        let dir = std::env::temp_dir().join(format!("kbcore-cachecap-{}", std::process::id()));
        let path = dir.join("v.bin");
        let fast = crate::vault::KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        let st = VaultState {
            uid: "00112233445566778899aabbccddee19".into(),
            ..Default::default()
        };
        drop(Vault::create_with(&path, "password1", &st, fast).unwrap());
        let c = Client::new(path.clone());
        c.unlock("password1").await.unwrap();
        let s = c.cache_status().await.unwrap();
        assert!(s.enabled && !s.full && s.full_since.is_none());
        assert_eq!(s.cap, msgcache::DEFAULT_CAP);
        // The cap: validated, saved in the vault, in force at once.
        assert!(c.set_cache_cap(1 << 20).await.is_err());
        assert!(c.set_cache_cap(msgcache::MAX_CAP + 1).await.is_err());
        c.set_cache_cap(256 << 20).await.unwrap();
        assert_eq!(c.cache_status().await.unwrap().cap, 256 << 20);
        c.lock().await;
        c.unlock("password1").await.unwrap();
        assert_eq!(c.cache_status().await.unwrap().cap, 256 << 20);
        c.lock().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cap_change_fails_if_the_cache_cannot_open() {
        let dir = std::env::temp_dir().join(format!("kbcore-capfail-{}", std::process::id()));
        let path = dir.join("v.bin");
        let fast = crate::vault::KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        let st = VaultState {
            uid: "00112233445566778899aabbccddee19".into(),
            ..Default::default()
        };
        drop(Vault::create_with(&path, "password1", &st, fast).unwrap());
        // A file where the cache's directory goes: the cache cannot open.
        std::fs::write(msgcache::dir_for(&path), b"x").unwrap();
        let c = Client::new(path.clone());
        c.unlock("password1").await.unwrap();
        assert!(c.set_cache_cap(256 << 20).await.is_err());
        // Off, there is nothing to open: the setting is just saved.
        c.set_cache_enabled(false).await.ok();
        std::fs::write(msgcache::dir_for(&path), b"x").unwrap();
        c.set_cache_cap(512 << 20).await.unwrap();
        c.lock().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn closing_the_store_releases_the_vault_lock() {
        let dir = std::env::temp_dir().join(format!("kbcore-vlock-{}", std::process::id()));
        let path = dir.join("v.bin");
        let fast = crate::vault::KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        let vault = Vault::create_with(&path, "password1", &VaultState::default(), fast).unwrap();
        let store = Store::new(vault, VaultState::default());
        // Another process's view of the lock file (flock is per open file description).
        let other = || std::fs::File::open(dir.join("v.bin.lock")).unwrap();
        assert!(other().try_lock().is_err());
        // The Store outlives the lock (background tasks may still hold it): closing releases.
        let keep = store.clone();
        store.close().await;
        other().try_lock().unwrap();
        drop(keep);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn provisioning_lock_outlives_a_cancelled_write() {
        let dir = std::env::temp_dir().join(format!("kbcore-prov-{}", std::process::id()));
        let path = dir.join("v.bin");
        let fast = crate::vault::KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        let vault = Vault::create_with(&path, "password1", &VaultState::default(), fast).unwrap();
        let store = Store::new(vault, VaultState::default());
        let one = store.provisioning().await.unwrap();
        // Hold the writer so the write below is still in flight when its caller is dropped.
        let w = store.writer.clone().lock_owned().await;
        let write = store.update_holding(one.clone(), |d| {
            d.username = "a".into();
            Ok(true)
        });
        drop(one);
        let started = tokio::time::timeout(Duration::from_millis(50), write).await;
        assert!(started.is_err(), "the write waits for the writer");
        // The write was cancelled before it began: the lock is free again.
        assert!(store.provisioning.try_lock().is_ok());
        drop(w);

        // Once the write has begun, cancelling its caller keeps the lock until it is saved.
        let one = store.provisioning().await.unwrap();
        let s = store.clone();
        let h = tokio::spawn(async move {
            s.update_holding(one, |d| {
                d.username = "b".into();
                Ok(true)
            })
            .await
        });
        tokio::task::yield_now().await;
        h.abort();
        let _g = store.provisioning().await.unwrap();
        assert_eq!(store.read(|d| d.username.clone()), "b");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn pending_paper_provisioning_never_switches_a_different_login_into_its_account() {
        let dir = std::env::temp_dir().join(format!("kbcore-pending-user-{}", hex::encode(crate::crypto::random_bytes::<8>())));
        let path = dir.join("v.bin");
        let fast = crate::vault::KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
        let state = VaultState {
            username: "alice".into(), uid: "alice-uid".into(),
            device: Some(StoredDevice { id: "pending-alice".into(), pending: true, ..Default::default() }),
            ..Default::default()
        };
        drop(Vault::create_with(&path, "password1", &state, fast).unwrap());
        let client = Client::new(path.clone());
        client.unlock("password1").await.unwrap();
        let before = std::fs::read(&path).unwrap();
        let store = client.current().await.unwrap().0;
        // Exercise the same pre-network admission used by start_provision. A regression
        // must never attempt a real login, even when the mismatch check is broken.
        let error = pending_provision_for(&store, "bob").unwrap_err();
        assert!(error.to_string().contains("another account's login is already pending"));
        assert_eq!(pending_provision_for(&store, " ALICE ").unwrap().unwrap().id, "pending-alice");
        assert_eq!(client.pending_login().await.unwrap().unwrap().username, "alice");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        client.lock().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn login_recovery_keeps_a_device_that_completed_provisioning_on_disk() {
        let dir = std::env::temp_dir().join(format!("kbcore-completed-login-{}", hex::encode(crate::crypto::random_bytes::<8>())));
        let path = dir.join("v.bin");
        let fast = crate::vault::KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
        let state = VaultState {
            username: "alice".into(), uid: "alice-uid".into(),
            paper_phrase: crate::vault::SecretString::new("public synthetic paper phrase".into()),
            device: Some(StoredDevice { id: "alice-device".into(), pending: true, ..Default::default() }),
            ..Default::default()
        };
        drop(Vault::create_with(&path, "password1", &state, fast).unwrap());
        let client = Client::new(path.clone());
        client.unlock("password1").await.unwrap();
        assert_eq!(client.pending_login().await.unwrap().unwrap().username, "alice");
        let store = client.current().await.unwrap().0;
        // The provisioning commit can finish before the outer login reports a timeout
        // or a final installation failure. Recovery must still leave the login form.
        store.update(|d| {
            d.device.as_mut().unwrap().pending = false;
            d.paper_phrase = Default::default();
            Ok(true)
        }).await.unwrap();
        let completed = std::fs::read(&path).unwrap();
        assert_eq!(client.pending_login().await.unwrap().unwrap().username, "alice");
        assert_eq!(client.finish_pending().await.unwrap().unwrap().username, "alice");
        assert_eq!(std::fs::read(&path).unwrap(), completed, "local recovery does not rewrite the account");
        client.lock().await;
        client.unlock("password1").await.unwrap();
        assert_eq!(client.pending_login().await.unwrap().unwrap().username, "alice");
        client.lock().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn two_independent_vaults_require_access_confirmation_before_either_is_deleted() {
        use crate::devices::{DeviceEntry, logout_safety};
        let dir = std::env::temp_dir().join(format!("kbcore-two-signouts-{}", hex::encode(crate::crypto::random_bytes::<8>())));
        let fast = crate::vault::KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
        let mut clients = Vec::new();
        for id in ["computer-a", "computer-b"] {
            let path = dir.join(format!("{id}.bin"));
            let data = VaultState { username: "same-account".into(), uid: "synthetic-uid".into(), device_id: id.into(),
                device: Some(StoredDevice { id: id.into(), pending: false, ..Default::default() }), ..Default::default() };
            drop(Vault::create_with(&path, "password1", &data, fast).unwrap());
            let client = Client::new(path);
            client.unlock("password1").await.unwrap();
            clients.push(client);
        }
        let candidates = |current: &str, a_active: bool| {
            let list = ["computer-a", "computer-b"].into_iter().map(|id| DeviceEntry {
                id: id.into(), name: id.into(), typ: "desktop".into(), active: id != "computer-a" || a_active,
                current: id == current, unconfirmed: false, added: 0, revoked: None, last_used: None,
                revocation_pending: false,
            }).collect::<Vec<_>>();
            logout_safety(&list, None)
        };
        let a = clients[0].current().await.unwrap().0;
        let b = clients[1].current().await.unwrap().0;
        let first = candidates("computer-a", true);
        assert!(!first.allows(None));
        assert!(clients[0].finish_recovery_logout(&a, &first, None).await.is_err());
        assert!(dir.join("computer-a.bin").exists());
        clients[0].finish_recovery_logout(&a, &first, Some("computer-b")).await.unwrap();
        assert!(!dir.join("computer-a.bin").exists());
        assert!(dir.join("computer-b.bin").exists());
        // A remains active on the service after deleting its local vault. Its mere
        // presence must not authorize B's sign-out, and no choice is made for the user.
        let stale_active = candidates("computer-b", true);
        assert!(!stale_active.allows(None));
        assert!(clients[1].logout_checked(None).await.is_err());
        assert!(clients[1].finish_recovery_logout(&b, &stale_active, None).await.is_err());
        assert!(dir.join("computer-b.bin").exists());
        // Final revalidation refuses the exact selected device if it was revoked.
        assert!(clients[1].finish_recovery_logout(&b, &candidates("computer-b", false), Some("computer-a")).await.is_err());
        assert!(dir.join("computer-b.bin").exists());
        clients[1].lock().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn an_unpolled_checked_logout_cannot_target_a_reopened_session() {
        let dir = std::env::temp_dir().join(format!("kbcore-stale-logout-{}", hex::encode(crate::crypto::random_bytes::<8>())));
        let path = dir.join("v.bin");
        let fast = crate::vault::KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
        let state = VaultState::default();
        drop(Vault::create_with(&path, "password1", &state, fast).unwrap());
        let client = Client::new(path.clone());
        client.unlock("password1").await.unwrap();
        let pending = client.logout_checked(Some("surviving-device".into()));
        client.lock().await;
        client.unlock("password1").await.unwrap();
        let before = std::fs::read(&path).unwrap();
        let error = pending.await.unwrap_err().to_string();
        assert!(error.contains("unlocked session changed"), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(client.vault_state_checked().unwrap(), VaultPresence::Locked);
        assert!(client.current().await.is_ok());
        client.lock().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

}
