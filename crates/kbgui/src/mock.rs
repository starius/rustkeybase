//! In-memory fake backend so the GUI is fully clickable without a network.
//!
//! `RUSTKEYBASE_MOCK=locked` starts with an existing vault (password
//! `password123`, user `you`) instead of the first-run flow.
//! `RUSTKEYBASE_MOCK_BIG=10000` adds a long mixed-content conversation, `alice,bob,carol`.
//! `RUSTKEYBASE_MOCK_CACHE_FULL=1` starts with a full message cache (as if filled up to its
//! 1 GiB cap); raising the size in Settings ends it, lowering it evicts.
//! `RUSTKEYBASE_MOCK_RANDOM_PW=1`: the account has a random password (no password exists).
//! `RUSTKEYBASE_MOCK_OLD_DEVICE=1`: this device lacks the key-storage secret (signed in by an
//! older version; `=fetch`: its login could not fetch it); otherwise a random-password
//! account's device has it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iced::futures::{StreamExt, stream};

use crate::backend::*;
use crate::scheduled::*;

mod scheduled;
mod history;

/// Simulated network latency of every call (`RUSTKEYBASE_MOCK_LATENCY_MS` overrides it, e.g.
/// for benchmarks).
fn latency() -> Duration {
    static L: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *L.get_or_init(|| {
        let ms = std::env::var("RUSTKEYBASE_MOCK_LATENCY_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(400);
        Duration::from_millis(ms)
    })
}
/// The long conversation (`RUSTKEYBASE_MOCK_BIG=<messages>`, for performance work).
const BIG_CONV: &str = "big";
const BROKEN_CONV: &str = "c5";
/// Users the mock search knows (username, full name). `oldie` has no per-user key.
const MOCK_USERS: &[(&str, &str)] = &[
    ("alice", "Alice Liddell"),
    ("bob", "Bob Builder"),
    ("carol", "Carol Danvers"),
    ("dave", ""),
    ("erin", "Erin Example"),
    ("oldie", "Account from 2015"),
];

struct Conv {
    summary: ConvSummary,
    msgs: Vec<ChatMessage>,
}

impl Conv {
    fn refresh_attention(&mut self, me: &str) {
        self.summary.unread_count = self.msgs.iter().filter(|message| {
            message.id > self.summary.read_upto && !message.sender.eq_ignore_ascii_case(me)
                && crate::app::desktop_allowed(&self.summary, message, me)
        }).count().min(u32::MAX as usize) as u32;
    }

    /// The summary with the newest message id.
    fn summary(&self) -> ConvSummary {
        let max_id = self.msgs.iter().map(|m| m.id).max().unwrap_or(0).max(self.summary.max_id);
        ConvSummary { max_id, ..self.summary.clone() }
    }
}

/// Captured before any send future is polled; only synthetic GUI tests use this.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SendRequest {
    pub conv: ConvId,
    pub out: OutboxId,
    pub text: String,
    pub reply_to: Option<MsgId>,
    pub lifetime: Option<u64>,
}

#[derive(Default)]
struct MockTeam {
    description: String,
    /// (username, role)
    members: Vec<(String, String)>,
}

#[derive(Default)]
struct State {
    recovery: RecoverySnapshot,
    recovery_failed: bool,
    #[cfg(test)]
    recovery_gate: Option<tokio::sync::watch::Receiver<bool>>,
    scheduled: scheduled::MockSchedule,
    #[cfg(test)]
    notification_requests: Vec<(ConvId, ChatNotifications)>,
    #[cfg(test)]
    following_requests: u64,
    #[cfg(test)]
    team_join_requests: Vec<String>,
    terminal_revocation: Option<u64>,
    #[cfg(test)]
    vault_write_failed: bool,
    #[cfg(test)]
    lock_polls: u64,
    /// Calls initiated by GUI actions, before polling their futures.
    #[cfg(test)]
    reaction_requests: Vec<(ConvId, MsgId, String)>,
    #[cfg(test)]
    team_role_requests: Vec<(String, String, String)>,
    #[cfg(test)]
    team_read_requests: (u64, u64, u64),
    #[cfg(test)]
    unread_badge_requests: u64,
    #[cfg(test)]
    delete_requests: Vec<(ConvId, MsgId)>,
    #[cfg(test)]
    send_requests: Vec<SendRequest>,
    #[cfg(test)]
    schedule_ack_requests: Vec<ScheduledId>,
    #[cfg(test)]
    typing_requests: Vec<(ConvId, bool)>,
    #[cfg(test)]
    download_requests: Vec<(ConvId, MsgId, std::path::PathBuf, SaveMode)>,
    password: Option<String>,
    /// Settings → "Show profile pictures" turned off, and how many picture requests were made.
    hide_avatars: bool,
    avatar_requests: u64,
    /// Recently picked reaction emoji (short names, newest first).
    recent_emoji: Vec<String>,
    account: Option<Account>,
    full_name: Option<String>,
    /// `None`: paper-key-only mode.
    device: Option<String>,
    /// Signed up here and the paper key step is not done.
    paper_prompt: bool,
    unconfirmed_paper_keys: HashSet<String>,
    convs: BTreeMap<String, Conv>,
    /// Outbox ids already sent, so retries are idempotent.
    sent: HashMap<OutboxId, ChatMessage>,
    failed_once: HashSet<OutboxId>,
    next_id: MsgId,
    notify: NotifyLevel,
    /// The message cache (on by default) and the conversations it holds.
    cache_on: bool,
    cached: HashSet<String>,
    /// Its size cap, bytes pretended to be stored besides the cached conversations (to fill
    /// it), and since when it is full (ms).
    cache_cap: u64,
    cache_filler: u64,
    cache_full_since: Option<i64>,
    teams: BTreeMap<String, MockTeam>,
    /// Explicit synthetic membership of non-default channels.
    channel_members: BTreeMap<String, HashSet<String>>,
    /// Users we follow (`bob` from the start; his twitter proof broke since).
    following: HashSet<String>,
    /// Device ids revoked in this session.
    revoked: HashSet<String>,
    /// The Keybase password was entered (the key-storage secret is in the vault).
    lks: bool,
    /// The account has a random password (`RUSTKEYBASE_MOCK_RANDOM_PW=1`).
    random_pw: bool,
    /// The login could not fetch the key-storage secret (`RUSTKEYBASE_MOCK_OLD_DEVICE=fetch`).
    lks_fetch_failed: bool,
    /// Devices added from here: (name, type).
    added: Vec<(String, String)>,
}

impl State {
    fn me(&self) -> String {
        self.account.as_ref().map(|a| a.username.clone()).unwrap_or_default()
    }

    fn team(&mut self, name: &str) -> Result<&mut MockTeam, BackendError> {
        self.teams.get_mut(name).ok_or_else(|| BackendError(format!("team {name} not found")))
    }

    /// The team, if we may administer it.
    fn admin_team(&mut self, name: &str) -> Result<&mut MockTeam, BackendError> {
        let me = self.me();
        let t = self.team(name)?;
        match t.members.iter().find(|m| m.0 == me) {
            Some((_, r)) if r == "owner" || r == "admin" => Ok(t),
            _ => fail("only admins and owners can change the members of a team"),
        }
    }

    fn conv(&mut self, id: &ConvId) -> Result<&mut Conv, BackendError> {
        self.convs.get_mut(&id.0).ok_or_else(|| BackendError("no such conversation".into()))
    }

    /// A new channel of `team` (joined by us).
    fn add_channel(&mut self, team: &str, name: &str, headline: &str) -> ConvSummary {
        self.next_id += 1;
        let id = format!("ch{}", self.next_id);
        let summary = ConvSummary {
            id: ConvId(id.clone()),
            name: team.into(),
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
            last_ts: now(),
            is_team: true,
            channel: Some(name.into()),
            headline: (!headline.is_empty()).then(|| headline.into()),
            participants: vec![],
            reset: vec![],
            public: false,
            finalized_by: None,
            superseded_by: None,
            supersedes: None,
            retention: Default::default(),
            error: None,
        };
        let me = self.me();
        self.channel_members.insert(id.clone(), [me].into());
        self.convs.insert(id, Conv { summary: summary.clone(), msgs: Vec::new() });
        summary
    }
}

/// Messages of the newest page, and of older/newer pages, as the real backend.
const FIRST_PAGE: usize = 50;
const PAGE: usize = 100;

#[derive(Clone)]
pub struct MockBackend {
    st: Arc<Mutex<State>>,
}

fn now() -> Timestamp {
    crate::view::now_ms()
}

/// The mock's devices as the core decides on them (paper-key-only mode: the vault holds the
/// paper key "paper").
fn mock_logout_safety(st: &State, list: Vec<DeviceRow>) -> LogoutSafety {
    let list: Vec<kbcore::devices::DeviceEntry> = list
        .into_iter()
        .map(|d| kbcore::devices::DeviceEntry {
            id: d.id,
            name: d.name,
            typ: d.typ,
            active: d.active,
            unconfirmed: d.unconfirmed,
            revocation_pending: d.revocation_pending,
            added: 0,
            revoked: None,
            last_used: None,
            current: d.current,
        })
        .collect();
    kbcore::devices::logout_safety(&list, st.device.is_none().then_some("paper"))
}

fn fail<T>(msg: &str) -> Result<T, BackendError> {
    Err(BackendError(msg.into()))
}

impl MockBackend {
    #[cfg(test)]
    pub(crate) fn following_requests(&self) -> u64 { self.st.lock().unwrap().following_requests }

    #[cfg(test)]
    pub(crate) fn team_join_requests(&self) -> Vec<String> { self.st.lock().unwrap().team_join_requests.clone() }
    #[cfg(test)]
    pub(crate) fn revoke_for_test(&self, token: u64) { self.st.lock().unwrap().terminal_revocation = Some(token); }

    #[cfg(test)]
    pub(crate) fn fail_vault_write_for_test(&self) { self.st.lock().unwrap().vault_write_failed = true; }

    #[cfg(test)]
    pub(crate) fn lock_polls(&self) -> u64 { self.st.lock().unwrap().lock_polls }
    #[cfg(test)]
    pub(crate) fn fail_recovery_for_test(&self) { self.st.lock().unwrap().recovery_failed = true; }
    #[cfg(test)]
    pub(crate) fn gate_recovery_for_test(&self, gate: tokio::sync::watch::Receiver<bool>) { self.st.lock().unwrap().recovery_gate = Some(gate); }

    #[cfg(test)]
    pub(crate) fn typing_requests(&self) -> Vec<(ConvId, bool)> {
        self.st.lock().unwrap().typing_requests.clone()
    }

    #[cfg(test)]
    pub(crate) fn send_requests(&self) -> Vec<SendRequest> {
        self.st.lock().unwrap().send_requests.clone()
    }

    #[cfg(test)]
    pub(crate) fn schedule_ack_requests(&self) -> Vec<ScheduledId> {
        self.st.lock().unwrap().schedule_ack_requests.clone()
    }

    #[cfg(test)]
    pub(crate) fn download_requests(&self) -> Vec<(ConvId, MsgId, std::path::PathBuf, SaveMode)> {
        self.st.lock().unwrap().download_requests.clone()
    }

    #[cfg(test)]
    pub(crate) fn reaction_requests(&self) -> Vec<(ConvId, MsgId, String)> {
        self.st.lock().unwrap().reaction_requests.clone()
    }

    #[cfg(test)]
    pub(crate) fn team_role_requests(&self) -> Vec<(String, String, String)> {
        self.st.lock().unwrap().team_role_requests.clone()
    }

    #[cfg(test)]
    pub(crate) fn team_read_requests(&self) -> (u64, u64, u64) {
        self.st.lock().unwrap().team_read_requests
    }

    #[cfg(test)]
    pub(crate) fn unread_badge_requests(&self) -> u64 {
        self.st.lock().unwrap().unread_badge_requests
    }

    #[cfg(test)]
    pub(crate) fn delete_requests(&self) -> Vec<(ConvId, MsgId)> {
        self.st.lock().unwrap().delete_requests.clone()
    }

    #[cfg(test)]
    pub(crate) fn notification_requests(&self) -> Vec<(ConvId, ChatNotifications)> {
        self.st.lock().unwrap().notification_requests.clone()
    }

    pub fn new() -> Self {
        let mut st = State { next_id: 1000, cache_on: true, cache_cap: kbcore::msgcache::DEFAULT_CAP, ..Default::default() };
        st.random_pw = std::env::var_os("RUSTKEYBASE_MOCK_RANDOM_PW").is_some();
        st.lks = st.random_pw && std::env::var_os("RUSTKEYBASE_MOCK_OLD_DEVICE").is_none();
        st.lks_fetch_failed = std::env::var("RUSTKEYBASE_MOCK_OLD_DEVICE").as_deref() == Ok("fetch");
        if std::env::var_os("RUSTKEYBASE_MOCK_CACHE_FULL").is_some() {
            st.cache_filler = st.cache_cap / 100 * 92;
            st.cache_full_since = Some(now());
        }
        if std::env::var("RUSTKEYBASE_MOCK").as_deref() == Ok("locked") {
            st.password = Some("password123".into());
            st.account = Some(Account { username: "you".into() });
            st.device = Some("Linux Device".into());
            seed(&mut st);
            if let Some(n) = std::env::var("RUSTKEYBASE_MOCK_BIG").ok().and_then(|v| v.parse().ok()) {
                seed_big(&mut st, n);
            }
        }
        Self { st: Arc::new(Mutex::new(st)) }
    }

    /// A newly added account starts empty even when the mock's first slot is locked.
    pub fn new_account() -> Self {
        let st = State { next_id: 1000, cache_on: true, cache_cap: kbcore::msgcache::DEFAULT_CAP, ..Default::default() };
        Self { st: Arc::new(Mutex::new(st)) }
    }

    pub fn for_global_app(initial: bool) -> Self {
        let backend = if initial { Self::new() } else { Self::new_account() };
        backend.st.lock().unwrap().password = None;
        backend
    }

    /// Apply `f` to message `id` (our own only if `own`) and return its new state.
    fn change(
        &self,
        conv: ConvId,
        id: MsgId,
        own: bool,
        f: impl FnOnce(&mut ChatMessage) + Send + 'static,
    ) -> BoxFuture<Vec<ChatMessage>> {
        self.call(move |st| {
            let me = st.account.as_ref().map(|a| a.username.clone()).unwrap_or_default();
            let c = st.convs.get_mut(&conv.0).ok_or(BackendError("unknown conversation".into()))?;
            let m = c.msgs.iter_mut().find(|m| m.id == id).ok_or(BackendError("no such message".into()))?;
            if own && m.sender != me {
                return fail("only your own messages can be changed");
            }
            f(m);
            Ok(vec![m.clone()])
        })
    }

    /// Run `f` on the state after simulated latency.
    fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T, BackendError> + Send + 'static,
    ) -> BoxFuture<T> {
        let st = self.st.clone();
        Box::pin(async move {
            tokio::time::sleep(latency()).await;
            f(&mut st.lock().unwrap())
        })
    }
}

impl Backend for MockBackend {
    fn recovery_write_failed(&self) -> bool { self.st.lock().unwrap().recovery_failed }
    fn acknowledge_recovery_failure(&self) { self.st.lock().unwrap().recovery_failed = false; }
    fn recovered_work(&self) -> Result<RecoverySnapshot, BackendError> { Ok(self.st.lock().unwrap().recovery.clone()) }
    fn checkpoint_recovery(&self, snapshot: RecoverySnapshot) -> BoxFuture<()> {
        self.st.lock().unwrap().recovery = snapshot;
        #[cfg(test)]
        let gate = self.st.lock().unwrap().recovery_gate.clone();
        Box::pin(async move {
            #[cfg(test)]
            if let Some(mut gate) = gate { gate.wait_for(|ready| *ready).await.map_err(|_| BackendError("synthetic checkpoint cancelled".into()))?; }
            Ok(())
        })
    }
    fn schedule_snapshot(&self) -> BoxFuture<ScheduleSnapshot> { self.call(scheduled::snapshot) }
    fn schedule_action(&self, action: ScheduleAction) -> BoxFuture<ScheduleCommit> {
        self.call(move |st| scheduled::action(st, action).map(|snapshot| ScheduleCommit { snapshot: Some(snapshot) }))
    }
    fn schedule_poll(&self) -> BoxFuture<SchedulePoll> { self.call(scheduled::poll) }
    fn schedule_notified(&self, id: ScheduledId) -> BoxFuture<()> {
        self.call(move |st| scheduled::notified(st, id))
    }
    fn schedule_ack(&self, id: ScheduledId) -> BoxFuture<()> {
        #[cfg(test)]
        self.st.lock().unwrap().schedule_ack_requests.push(id);
        self.call(move |st| scheduled::ack(st, id))
    }

    fn prepare_team_join(&self, input: Secret) -> BoxFuture<JoinPreview> {
        self.call(move |st| {
            let (name, invitation) = match kbcore::client::team_join_input(&input).map_err(BackendError::from)? {
                kbcore::client::TeamJoinInput::Name(n) => (n, false),
                kbcore::client::TeamJoinInput::InviteLink => ("invited_demo_team".into(), true),
            };
            let me = st.me();
            let already_member = st.teams.get(&name).is_some_and(|t| t.members.iter().any(|(u, _)| *u == me));
            Ok(JoinPreview { already_member, open: name.starts_with("open_"), name, invitation, inviter: invitation.then(|| "alice".into()), prepared: None })
        })
    }

    fn accept_team_join(&self, preview: JoinPreview) -> BoxFuture<JoinOutcome> {
        #[cfg(test)]
        self.st.lock().unwrap().team_join_requests.push(preview.name.clone());
        self.call(move |st| {
            let mut out = JoinOutcome { name: preview.name.clone(), state: TeamJoinState::Requested, conversation: None, verification_error: None };
            if preview.invitation || preview.open || preview.already_member {
                let me = st.me();
                let team = st.teams.entry(preview.name.clone()).or_default();
                if !team.members.iter().any(|(name, _)| *name == me) { team.members.push((me, "writer".into())); }
                out.conversation = Some(st.convs.values().find(|c| c.summary.is_team && c.summary.name == preview.name && c.summary.channel.as_deref() == Some("general"))
                    .map(Conv::summary).unwrap_or_else(|| st.add_channel(&preview.name, "general", "")));
                out.state = TeamJoinState::Joined;
            }
            Ok(out)
        })
    }

    fn vault_state(&self) -> BoxFuture<VaultState> {
        let st = self.st.clone();
        Box::pin(async move {
            Ok(if st.lock().unwrap().password.is_some() { VaultState::Locked } else { VaultState::Missing })
        })
    }

    fn create_vault(&self, password: Secret) -> BoxFuture<()> {
        self.call(move |st| {
            if password.chars().count() < 8 {
                return fail("password must be at least 8 characters");
            }
            st.password = Some(password.to_string());
            st.scheduled_unlock();
            Ok(())
        })
    }

    fn unlock(&self, password: Secret) -> BoxFuture<Option<Account>> {
        self.call(move |st| match &st.password {
            Some(p) if *p == *password => { st.scheduled_unlock(); Ok(st.account.clone()) }
            _ => fail("Incorrect password."),
        })
    }

    fn finish_login(&self) -> BoxFuture<Option<Account>> {
        self.call(|st| Ok(st.account.clone()))
    }

    fn login(&self, username: String, paper_key: Secret, device_name: Option<String>) -> BoxFuture<Account> {
        self.call(move |st| {
            if let Some(n) = &device_name
                && let Err(e) = kbcore::provision::check_device_name(n)
            {
                return Err(BackendError(e.to_string()));
            }
            st.device = device_name;
            let username = username.trim().to_lowercase();
            if username.is_empty() {
                return fail("Please enter a username.");
            }
            if paper_key.split_whitespace().count() < 12 {
                return fail("A paper key has at least 12 words.");
            }
            let acct = Account { username };
            st.account = Some(acct.clone());
            st.scheduled_unlock();
            seed(st);
            Ok(acct)
        })
    }

    /// Taken in the mock: `alice`, `bob` and `carol`; `keybase` is reserved.
    fn username_availability(&self, username: String) -> BoxFuture<Availability> {
        self.call(move |_| {
            let name = username.trim().to_lowercase();
            kbcore::signup::check_username(&name).map_err(|e| BackendError(e.to_string()))?;
            Ok(match name.as_str() {
                "alice" | "bob" | "carol" => Availability::Taken,
                "keybase" => Availability::Unavailable("This username is reserved by the Keybase team, possibly for your organization. Contact reservations@keybase.io to claim it.".into()),
                _ => Availability::Available,
            })
        })
    }

    fn signup(&self, username: String, device_name: String) -> BoxFuture<Account> {
        self.call(move |st| {
            let name = kbcore::provision::check_device_name(&device_name).map_err(|e| BackendError(e.to_string()))?;
            let username = username.trim().to_lowercase();
            kbcore::signup::check_username(&username).map_err(|e| BackendError(e.to_string()))?;
            if matches!(username.as_str(), "alice" | "bob" | "carol" | "keybase") {
                return fail(kbcore::signup::USERNAME_TAKEN);
            }
            st.device = Some(name);
            st.lks = true;
            st.paper_prompt = true;
            let acct = Account { username };
            st.account = Some(acct.clone());
            st.scheduled_unlock();
            seed(st);
            Ok(acct)
        })
    }

    fn paper_key_prompt(&self) -> BoxFuture<bool> {
        self.call(|st| Ok(st.paper_prompt))
    }

    fn paper_key_prompt_done(&self, saved: Option<String>) -> BoxFuture<()> {
        self.call(move |st| {
            if let Some(id) = saved
                && !st.unconfirmed_paper_keys.remove(&id)
            {
                return fail("this paper key is not awaiting confirmation");
            }
            st.paper_prompt = false;
            Ok(())
        })
    }

    fn create_paper_key(&self) -> BoxFuture<CreatedPaperKey> {
        self.call(|st| {
            if st.device.is_none() {
                return fail("this app acts as your paper key: log out and log in again to sign this computer in as a device");
            }
            if !st.lks {
                return fail(kbcore::client::NEED_SECRET);
            }
            let phrase = kbcore::signup::paper_phrase();
            let words: Vec<&str> = phrase.split(' ').take(2).collect();
            let id = format!("Paper key ({}...)", words.join(" "));
            st.added.push((id.clone(), "backup".into()));
            st.unconfirmed_paper_keys.insert(id.clone());
            Ok(CreatedPaperKey { id, phrase })
        })
    }

    fn device_login(&self, username: String, device_name: String, phone: bool) -> BoxFuture<DeviceLogin> {
        let st = self.st.clone();
        self.call(move |_| {
            let name = kbcore::provision::check_device_name(&device_name).map_err(|e| BackendError(e.to_string()))?;
            let username = username.trim().to_lowercase();
            if username.is_empty() {
                return fail("Please enter a username.");
            }
            let t = kbcore::kex2::SecretType::for_devices(phone);
            let (done, _) = tokio::sync::watch::channel(None);
            Ok(DeviceLogin(Arc::new(MockDeviceLogin {
                st,
                username,
                name,
                phrase: kbcore::kex2::generate_phrase(t),
                done,
            })))
        })
    }

    fn device(&self) -> BoxFuture<DeviceInfo> {
        self.call(|st| {
            Ok(DeviceInfo { name: st.device.clone().unwrap_or_default(), paper_only: st.device.is_none(), pending: false })
        })
    }

    fn logout_safety(&self) -> BoxFuture<LogoutSafety> {
        let st = self.st.clone();
        let devices = self.devices();
        Box::pin(async move {
            let list = devices.await?;
            Ok(mock_logout_safety(&st.lock().unwrap(), list))
        })
    }

    fn logout_checked(&self, recovery: Option<String>) -> BoxFuture<()> {
        let st = self.st.clone();
        let devices = self.devices();
        Box::pin(async move {
            let list = devices.await?;
            let mut s = st.lock().unwrap();
            if !mock_logout_safety(&s, list).allows(recovery.as_deref()) {
                return fail("Select a surviving device or paper key you can still use.");
            }
            *s = State { next_id: 1000, cache_on: true, cache_cap: kbcore::msgcache::DEFAULT_CAP, ..Default::default() };
            Ok(())
        })
    }

    fn lock(&self) -> BoxFuture<()> {
        let state = self.st.clone();
        Box::pin(async move {
            state.lock().unwrap().scheduled.lock();
            #[cfg(test)]
            {
                let mut state = state.lock().unwrap();
                state.lock_polls += 1;
                state.vault_write_failed = false;
            }
            Ok(())
        })
    }

    fn team_info(&self, team: String) -> BoxFuture<TeamInfo> {
        #[cfg(test)]
        { self.st.lock().unwrap().team_read_requests.0 += 1; }
        self.call(move |st| {
            let me = st.me();
            let t = st.team(&team)?;
            let my_role = t.members.iter().find(|m| m.0 == me).map_or("none".into(), |m| m.1.clone());
            let mut members: Vec<TeamMember> =
                t.members.iter().map(|(u, r)| TeamMember { username: u.clone(), role: r.clone(), ..Default::default() }).collect();
            let rank = |r: &str| ROLES.iter().position(|x| *x == r).unwrap_or(9);
            members.sort_by(|a, b| rank(&a.role).cmp(&rank(&b.role)).then(a.username.cmp(&b.username)));
            Ok(TeamInfo { name: team, description: t.description.clone(), my_role, members, ..Default::default() })
        })
    }

    fn channel_members(&self, conv: ConvId) -> BoxFuture<Vec<TeamMember>> {
        #[cfg(test)]
        { self.st.lock().unwrap().team_read_requests.2 += 1; }
        self.call(move |st| {
            let summary = st.convs.get(&conv.0).ok_or_else(|| BackendError("no such conversation".into()))?.summary.clone();
            if !summary.is_team || summary.channel.is_none() {
                return fail("only team channels have a channel member list");
            }
            let selected = st.channel_members.get(&conv.0).cloned().unwrap_or_default();
            let team = st.team(&summary.name)?;
            let mut members: Vec<_> = team.members.iter()
                .filter(|(username, _)| summary.channel.as_deref() == Some("general") || selected.contains(username))
                .map(|(username, role)| TeamMember { username: username.clone(), role: role.clone(), ..Default::default() }).collect();
            let rank = |role: &str| ROLES.iter().position(|known| *known == role).unwrap_or(9);
            members.sort_by(|a, b| rank(&a.role).cmp(&rank(&b.role)).then(a.username.cmp(&b.username)));
            Ok(members)
        })
    }

    fn create_team(&self, name: String) -> BoxFuture<ConvSummary> {
        self.call(move |st| {
            let name = name.trim().to_lowercase();
            if name.len() < 2 || name.len() > 16 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return fail("team names are 2 to 16 letters, digits or underscores");
            }
            if st.teams.contains_key(&name) {
                return fail("a team with this name already exists");
            }
            let me = st.me();
            st.teams.insert(name.clone(), MockTeam { description: String::new(), members: vec![(me, "owner".into())] });
            Ok(st.add_channel(&name, "general", ""))
        })
    }

    fn add_member(&self, team: String, username: String, role: String) -> BoxFuture<()> {
        self.call(move |st| {
            let t = st.admin_team(&team)?;
            if !MOCK_USERS.iter().any(|(u, _)| *u == username) {
                return fail(&format!("user {username} not found"));
            }
            if t.members.iter().any(|m| m.0 == username) {
                return fail(&format!("{username} is already a member of {team}"));
            }
            t.members.push((username, role));
            Ok(())
        })
    }

    fn remove_member(&self, team: String, member: TeamMember) -> BoxFuture<()> {
        self.call(move |st| {
            let t = st.admin_team(&team)?;
            if !t.members.iter().any(|m| m.0 == member.username && m.1 == member.role) {
                return fail("membership changed; refresh the members and try again");
            }
            t.members.retain(|m| m.0 != member.username);
            Ok(())
        })
    }

    fn set_role(&self, team: String, member: TeamMember, role: String) -> BoxFuture<()> {
        #[cfg(test)]
        self.st.lock().unwrap().team_role_requests.push((team.clone(), member.username.clone(), role.clone()));
        self.call(move |st| {
            let t = st.admin_team(&team)?;
            let Some(m) = t.members.iter_mut().find(|m| m.0 == member.username && m.1 == member.role) else {
                return fail("membership changed; refresh the members and try again");
            };
            m.1 = role;
            Ok(())
        })
    }

    fn leave_team(&self, team: String) -> BoxFuture<()> {
        self.call(move |st| {
            let me = st.me();
            st.team(&team)?.members.retain(|m| m.0 != me);
            st.convs.retain(|_, c| c.summary.name != team || !c.summary.is_team);
            Ok(())
        })
    }

    fn dismiss_failed_change(&self, _team: String) -> BoxFuture<()> {
        self.call(|_| Ok(()))
    }

    fn retry_change(&self, _team: String) -> BoxFuture<()> {
        self.call(|_| Ok(()))
    }

    fn set_team_description(&self, team: String, text: String) -> BoxFuture<()> {
        self.call(move |st| {
            st.admin_team(&team)?.description = text;
            Ok(())
        })
    }

    fn channels(&self, team: String) -> BoxFuture<Vec<ChannelInfo>> {
        #[cfg(test)]
        { self.st.lock().unwrap().team_read_requests.1 += 1; }
        self.call(move |st| {
            st.team(&team)?;
            let mut v: Vec<ChannelInfo> = st
                .convs
                .values()
                .filter(|c| c.summary.is_team && c.summary.name == team)
                .filter_map(|c| {
                    Some(ChannelInfo {
                        conv: c.summary.id.clone(),
                        name: c.summary.channel.clone()?,
                        headline: c.summary.headline.clone().unwrap_or_default(),
                        joined: !c.summary.left,
                    })
                })
                .collect();
            v.sort_by(|a, b| (a.name != "general", &a.name).cmp(&(b.name != "general", &b.name)));
            Ok(v)
        })
    }

    fn create_channel(&self, team: String, name: String, description: String) -> BoxFuture<CreationOutcome> {
        self.call(move |st| {
            st.team(&team)?;
            let name = name.trim().trim_start_matches('#').to_string();
            if name.is_empty() || name.len() > 20 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                return fail("channel names are 1 to 20 letters, digits, dashes or underscores");
            }
            if st.convs.values().any(|c| c.summary.name == team && c.summary.channel.as_deref() == Some(&name)) {
                return fail(&format!("#{name} already exists"));
            }
            Ok(st.add_channel(&team, &name, description.trim()).into())
        })
    }

    fn join_channel(&self, conv: ConvId) -> BoxFuture<ConvSummary> {
        self.call(move |st| {
            let c = st.conv(&conv)?;
            c.summary.left = false;
            let summary = c.summary();
            let me = st.me();
            st.channel_members.entry(conv.0).or_default().insert(me);
            Ok(summary)
        })
    }

    fn leave_channel(&self, conv: ConvId) -> BoxFuture<()> {
        self.call(move |st| {
            let c = st.conv(&conv)?;
            if c.summary.channel.as_deref() == Some("general") {
                return fail("you can't leave #general; leave the team instead");
            }
            c.summary.left = true;
            let me = st.me();
            if let Some(members) = st.channel_members.get_mut(&conv.0) { members.remove(&me); }
            Ok(())
        })
    }

    fn set_headline(&self, conv: ConvId, text: String) -> BoxFuture<ConvSummary> {
        self.call(move |st| {
            let c = st.conv(&conv)?;
            c.summary.headline = Some(text);
            Ok(c.summary())
        })
    }

    fn set_muted(&self, conv: ConvId, muted: bool) -> BoxFuture<ConvSummary> {
        self.call(move |st| {
            let c = st.conv(&conv)?;
            c.summary.muted = muted;
            Ok(c.summary())
        })
    }

    fn set_chat_notifications(&self, conv: ConvId, settings: ChatNotifications) -> BoxFuture<ConvSummary> {
        #[cfg(test)]
        self.st.lock().unwrap().notification_requests.push((conv.clone(), settings));
        self.call(move |st| {
            let me = st.me();
            let c = st.conv(&conv)?;
            c.summary.notifications = settings;
            c.refresh_attention(&me);
            Ok(c.summary())
        })
    }

    fn set_hidden(&self, conv: ConvId, hidden: bool) -> BoxFuture<ConvSummary> {
        self.call(move |st| {
            let c = st.conv(&conv)?;
            c.summary.hidden = hidden;
            Ok(c.summary())
        })
    }

    #[cfg(test)]
    fn vault_write_failed(&self) -> bool { self.st.lock().unwrap().vault_write_failed }

    fn device_revocation(&self) -> Option<u64> { self.st.lock().unwrap().terminal_revocation }

    fn revocations(&self) -> RevocationStream { Box::pin(stream::iter(self.device_revocation())) }

    fn forget_revoked_device(&self, token: u64) -> BoxFuture<()> {
        self.call(move |s| {
            if s.terminal_revocation != Some(token) { return Err(BackendError("the revoked vault changed".into())); }
            s.terminal_revocation = None;
            s.password = None;
            s.account = None;
            s.device = None;
            s.scheduled = Default::default();
            Ok(())
        })
    }

    fn unread_badges(&self) -> BoxFuture<Vec<kbcore::client::UnreadBadge>> {
        #[cfg(test)]
        { self.st.lock().unwrap().unread_badge_requests += 1; }
        self.call(|state| Ok(state.convs.values().filter(|chat| !chat.summary.left).map(|chat| {
            let summary = chat.summary();
            kbcore::client::UnreadBadge { conv: summary.id.0, desktop: summary.unread_count, total: summary.unread_total }
        }).collect()))
    }

    fn inbox(&self) -> BoxFuture<Vec<ConvSummary>, InboxError> {
        let request = self.call(|st| Ok(st.convs.values().filter(|c| !c.summary.left).map(Conv::summary).collect()));
        Box::pin(async move { request.await.map_err(|error| InboxError { error, retryable: true }) })
    }

    fn thread(&self, conv: ConvId) -> BoxFuture<(Vec<ChatMessage>, Option<MsgId>)> {
        let st = self.st.clone();
        Box::pin(async move {
            if conv.0 == BROKEN_CONV {
                tokio::time::sleep(latency() * 5).await;
                return fail("failed to load team keys: hidden chain verification failed (timeout)");
            }
            tokio::time::sleep(latency()).await;
            let mut st = st.lock().unwrap();
            if st.cache_on {
                st.cached.insert(conv.0.clone());
            }
            let c = st.convs.get(&conv.0).ok_or(BackendError("unknown conversation".into()))?;
            let start = c.msgs.len().saturating_sub(FIRST_PAGE);
            let page = c.msgs[start..].to_vec();
            let cursor = page.first().map(|m| m.id).filter(|_| start > 0);
            Ok((page, cursor))
        })
    }

    fn thread_cached(&self, conv: ConvId) -> BoxFuture<Option<(Vec<ChatMessage>, Option<MsgId>)>> {
        // As if the conversations opened before were in the cache: no latency.
        let st = self.st.clone();
        Box::pin(async move {
            let st = st.lock().unwrap();
            if !st.cache_on || !st.cached.contains(&conv.0) {
                return Ok(None);
            }
            let Some(c) = st.convs.get(&conv.0) else { return Ok(None) };
            let start = c.msgs.len().saturating_sub(FIRST_PAGE);
            let page = c.msgs[start..].to_vec();
            let cursor = page.first().map(|m| m.id).filter(|_| start > 0);
            Ok(Some((page, cursor)))
        })
    }

    fn cache_status(&self) -> BoxFuture<CacheStatus> {
        self.call(|st| {
            let messages: u64 = st.cached.iter().filter_map(|c| st.convs.get(c)).map(|c| c.msgs.len() as u64).sum();
            Ok(CacheStatus {
                enabled: st.cache_on,
                bytes: messages * 160 + st.cache_filler,
                conversations: st.cached.len(),
                messages,
                cap: st.cache_cap,
                full: st.cache_full_since.is_some(),
                full_since: st.cache_full_since,
                vault: "/home/you/.local/share/rustkeybase/vault".into(),
                dir: "/home/you/.local/share/rustkeybase/vault.cache".into(),
            })
        })
    }

    fn set_cache_enabled(&self, on: bool) -> BoxFuture<()> {
        self.call(move |st| {
            st.cache_on = on;
            if !on {
                st.cached.clear();
                (st.cache_filler, st.cache_full_since) = (0, None);
            }
            Ok(())
        })
    }

    fn set_cache_cap(&self, cap: u64) -> BoxFuture<()> {
        self.call(move |st| {
            if !kbcore::msgcache::valid_cap(cap) {
                return fail("the cache size must be between 128 MiB and 64 GiB");
            }
            st.cache_cap = cap;
            // As the core (cache.md §5): a lower cap evicts down to 90% and is full; one that
            // leaves less than 75% in use ends it.
            if st.cache_filler > cap {
                st.cache_filler = cap / 100 * 90;
                st.cache_full_since.get_or_insert_with(now);
            } else if st.cache_filler < cap / 100 * 75 {
                st.cache_full_since = None;
            }
            Ok(())
        })
    }

    fn clear_cache(&self) -> BoxFuture<()> {
        self.call(|st| {
            st.cached.clear();
            (st.cache_filler, st.cache_full_since) = (0, None);
            Ok(())
        })
    }

    fn older(&self, conv: ConvId, before: MsgId) -> BoxFuture<(Vec<ChatMessage>, Option<MsgId>)> {
        self.call(move |st| {
            let c = st.convs.get(&conv.0).ok_or(BackendError("unknown conversation".into()))?;
            let end = c.msgs.iter().position(|m| m.id >= before).unwrap_or(c.msgs.len());
            let start = end.saturating_sub(PAGE);
            let page = c.msgs[start..end].to_vec();
            let next = page.first().map(|m| m.id).filter(|_| start > 0);
            Ok((page, next))
        })
    }

    fn newer(&self, conv: ConvId, after: MsgId) -> BoxFuture<(Vec<ChatMessage>, Option<MsgId>)> {
        self.call(move |st| {
            let c = st.convs.get(&conv.0).ok_or(BackendError("unknown conversation".into()))?;
            let start = c.msgs.partition_point(|m| m.id <= after);
            let end = (start + PAGE).min(c.msgs.len());
            let page = c.msgs[start..end].to_vec();
            let next = page.last().map(|m| m.id).filter(|_| end < c.msgs.len());
            Ok((page, next))
        })
    }

    fn around(&self, conv: ConvId, id: MsgId) -> BoxFuture<(Vec<ChatMessage>, Option<MsgId>, Option<MsgId>)> {
        self.call(move |st| {
            let c = st.convs.get(&conv.0).ok_or(BackendError("unknown conversation".into()))?;
            let at = c.msgs.partition_point(|m| m.id < id);
            let start = at.saturating_sub(PAGE / 2);
            let end = (start + PAGE).min(c.msgs.len());
            let page = c.msgs[start..end].to_vec();
            let older = page.first().map(|m| m.id).filter(|_| start > 0);
            let newer = page.last().map(|m| m.id).filter(|_| end < c.msgs.len());
            Ok((page, older, newer))
        })
    }

    fn trim(&self, _conv: ConvId, _keep: Option<(MsgId, MsgId)>) -> BoxFuture<()> {
        Box::pin(async { Ok(()) })
    }

    fn search(&self, conv: ConvId, query: Query, before: Option<MsgId>) -> SearchStream {
        let st = self.st.clone();
        Box::pin(stream::unfold(Some(before), move |cursor| {
            let (st, conv, query) = (st.clone(), conv.clone(), query.clone());
            async move {
                let cursor = cursor?;
                tokio::time::sleep(latency()).await;
                let st = st.lock().unwrap();
                let Some(c) = st.convs.get(&conv.0) else {
                    return Some((Err(BackendError("unknown conversation".into())), None));
                };
                let end = cursor.map_or(c.msgs.len(), |b| c.msgs.partition_point(|m| m.id < b));
                let start = end.saturating_sub(PAGE);
                let page = &c.msgs[start..end];
                if page.is_empty() {
                    return None;
                }
                let next = page.first().map(|m| m.id).filter(|_| start > 0);
                let out = SearchPage {
                    hits: page.iter().filter(|m| search_matches(&query, m)).cloned().collect(),
                    scanned: page.len(),
                    oldest: page.first().map(|m| m.ts),
                    next,
                };
                Some((Ok(out), next.map(Some)))
            }
        }))
    }

    fn search_all(&self, query: Query, plan: Option<AllPlan>, limit: usize) -> AllStream {
        all_stream(MockAll(self.st.clone()), query, plan, limit)
    }

    fn outgoing_deadlines(&self, _requested: Vec<(ConvId, OutboxId)>, _forget: Vec<(ConvId, OutboxId)>) -> BoxFuture<Vec<OutgoingDeadline>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn edit(&self, conv: ConvId, id: MsgId, text: String) -> BoxFuture<Vec<ChatMessage>> {
        // Lets the failed-edit path be exercised by hand.
        if text.starts_with("/fail") {
            return Box::pin(async { fail("simulated edit failure") });
        }
        self.change(conv, id, true, move |m| {
            m.body = Body::Text(text);
            m.edited = true;
        })
    }

    fn delete(&self, conv: ConvId, id: MsgId) -> BoxFuture<Vec<ChatMessage>> {
        #[cfg(test)]
        self.st.lock().unwrap().delete_requests.push((conv.clone(), id));
        self.change(conv, id, true, |m| m.body = Body::Deleted)
    }

    fn react(&self, conv: ConvId, id: MsgId, emoji: String) -> BoxFuture<Vec<ChatMessage>> {
        #[cfg(test)]
        self.st.lock().unwrap().reaction_requests.push((conv.clone(), id, emoji.clone()));
        let me = self.st.lock().unwrap().account.as_ref().map(|a| a.username.clone()).unwrap_or_default();
        self.change(conv, id, false, move |m| {
            match m.reactions.iter_mut().position(|(e, _)| *e == emoji) {
                Some(i) => {
                    let users = &mut m.reactions[i].1;
                    match users.iter().position(|u| *u == me) {
                        Some(j) => {
                            users.remove(j);
                        }
                        None => users.push(me),
                    }
                    if users.is_empty() {
                        m.reactions.remove(i);
                    }
                }
                None => m.reactions.push((emoji, vec![me])),
            }
        })
    }

    fn typing(&self, _conv: ConvId, _typing: bool) -> BoxFuture<()> {
        #[cfg(test)]
        self.st.lock().unwrap().typing_requests.push((_conv, _typing));
        Box::pin(async { Ok(()) })
    }

    fn notify_level(&self) -> BoxFuture<NotifyLevel> {
        self.call(|st| Ok(st.notify))
    }

    fn avatars(&self, teams: bool, names: Vec<String>) -> BoxFuture<Vec<(String, Option<Image>)>> {
        self.call(move |st| {
            st.avatar_requests += 1;
            kbcore::log_debug!("mock: avatar request {} ({} names)", st.avatar_requests, names.len());
            Ok(names.into_iter().map(|n| {
                let img = mock_avatar(teams, &n);
                (n, img)
            }).collect())
        })
    }

    fn avatars_shown(&self) -> BoxFuture<bool> {
        self.call(|st| Ok(!st.hide_avatars))
    }

    fn set_avatars_shown(&self, on: bool) -> BoxFuture<()> {
        self.call(move |st| {
            st.hide_avatars = !on;
            Ok(())
        })
    }

    fn recent_emoji(&self) -> BoxFuture<Vec<String>> {
        self.call(|st| Ok(st.recent_emoji.clone()))
    }

    fn emoji_used(&self, name: String) -> BoxFuture<()> {
        self.call(move |st| {
            st.recent_emoji.retain(|n| *n != name);
            st.recent_emoji.insert(0, name);
            st.recent_emoji.truncate(kbcore::client::MAX_RECENT_EMOJI);
            Ok(())
        })
    }

    fn set_notify_level(&self, level: NotifyLevel) -> BoxFuture<()> {
        self.call(move |st| {
            st.notify = level;
            Ok(())
        })
    }

    fn send(&self, conv: ConvId, outbox_id: OutboxId, text: String, reply_to: Option<MsgId>) -> BoxFuture<ChatMessage> {
        #[cfg(test)]
        self.st.lock().unwrap().send_requests.push(SendRequest { conv: conv.clone(), out: outbox_id, text: text.clone(), reply_to, lifetime: None });
        self.send_inner(conv, outbox_id, text, reply_to, None)
    }

    fn send_exploding(
        &self,
        conv: ConvId,
        outbox_id: OutboxId,
        text: String,
        reply_to: Option<MsgId>,
        lifetime: u64,
    ) -> BoxFuture<ChatMessage> {
        #[cfg(test)]
        self.st.lock().unwrap().send_requests.push(SendRequest { conv: conv.clone(), out: outbox_id, text: text.clone(), reply_to, lifetime: Some(lifetime) });
        self.send_inner(conv, outbox_id, text, reply_to, Some(lifetime))
    }

    fn bot_commands(&self, conv: ConvId) -> BoxFuture<BotCommands> {
        self.call(move |st| {
            let c = st.conv(&conv)?;
            if !c.summary.is_team {
                return Ok(BotCommands::default());
            }
            let cmd = |bot: &str, name: &str, usage: &str, description: &str, listening| BotCommand {
                bot: bot.into(),
                name: name.into(),
                description: description.into(),
                usage: usage.into(),
                help: None,
                listening,
            };
            Ok(BotCommands {
                commands: vec![
                    cmd("helperbot", "help", "", "What I can do", true),
                    cmd("helperbot", "remind", "<when> <what>", "Set a reminder", true),
                    cmd("helperbot", "weather", "[city]", "Today's weather", true),
                    cmd("pollbot", "poll", "<question> <options...>", "Start a poll", false),
                ],
                aliases: [("helperbot".to_string(), "Helper".to_string())].into(),
            })
        })
    }

    fn mark_read(&self, conv: ConvId, upto: MsgId) -> BoxFuture<()> {
        self.call(move |st| {
            if let Some(c) = st.convs.get_mut(&conv.0) {
                c.summary.unread = false;
                c.summary.unread_count = 0;
                c.summary.unread_total = Some(0);
                c.summary.read_upto = upto;
            }
            Ok(())
        })
    }

    fn mark_unread(&self, conv: ConvId, from: MsgId) -> BoxFuture<()> {
        self.call(move |st| {
            let me = st.me();
            if let Some(c) = st.convs.get_mut(&conv.0) {
                let n = c.msgs.iter().filter(|m| m.id >= from).count();
                c.summary.unread = true;
                c.summary.unread_count = n as u32;
                c.summary.unread_total = Some(n as u32);
                c.summary.read_upto = from.saturating_sub(1);
                c.refresh_attention(&me);
            }
            Ok(())
        })
    }

    fn search_users(&self, query: String) -> BoxFuture<Vec<UserHit>> {
        self.call(move |_| {
            let q = query.trim().to_lowercase();
            if q == "fail" {
                return fail("search failed (mock)");
            }
            Ok(MOCK_USERS
                .iter()
                .filter(|(u, n)| !q.is_empty() && (u.contains(&q) || n.to_lowercase().contains(&q)))
                .map(|(u, n)| UserHit { username: u.to_string(), full_name: (!n.is_empty()).then(|| n.to_string()) })
                .collect())
        })
    }

    fn user_display_names(&self, usernames: Vec<String>) -> BoxFuture<Vec<UserHit>> {
        self.call(move |state| {
            Ok(usernames.into_iter().filter_map(|username| mock_profile(state, &username).ok().map(|profile| UserHit {
                username, full_name: (!profile.full_name.is_empty()).then_some(profile.full_name),
            })).collect())
        })
    }

    fn find_conversation(&self, usernames: Vec<String>) -> BoxFuture<Option<ConvSummary>> {
        self.call(move |st| {
            let me = st.account.as_ref().map(|a| a.username.clone()).unwrap_or_default();
            let mut parts: Vec<_> = usernames.into_iter().chain([me]).collect();
            parts.sort(); parts.dedup();
            Ok(st.convs.values().find(|c| !c.summary.is_team && !c.summary.public
                && !c.summary.left && c.summary.participants == parts
                && !c.summary.name.contains("(conflicted copy")
                && c.summary.finalized_by.is_none() && c.summary.superseded_by.is_none())
                .map(Conv::summary))
        })
    }

    fn new_conversation(&self, usernames: Vec<String>) -> BoxFuture<ConvSummary> {
        self.call(move |st| {
            let me = st.account.as_ref().map(|a| a.username.clone()).unwrap_or_default();
            if let Some(u) = usernames.iter().find(|u| u.as_str() == "oldie") {
                return fail(&format!("team: {u} has no per-user key (an old account): starting a chat with them is not supported"));
            }
            let mut parts: Vec<String> = usernames.into_iter().chain([me.clone()]).collect();
            parts.sort();
            parts.dedup();
            let others: Vec<&str> = parts.iter().filter(|p| **p != me).map(String::as_str).collect();
            let name = if others.is_empty() { me.clone() } else { others.join(",") };
            if let Some(c) = st.convs.values().find(|c| !c.summary.is_team && c.summary.participants == parts) {
                return Ok(c.summary());
            }
            st.next_id += 1;
            let id = format!("new{}", st.next_id);
            let summary = ConvSummary {
                id: ConvId(id.clone()),
                name,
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
                last_ts: now(),
                is_team: false,
                channel: None,
                headline: None,
                participants: parts,
                reset: vec![],
                public: false,
                finalized_by: None,
                superseded_by: None,
                supersedes: None,
                retention: Default::default(),
                error: None,
            };
            st.convs.insert(id, Conv { summary: summary.clone(), msgs: Vec::new() });
            Ok(summary)
        })
    }

    fn attachment_preview(&self, _conv: ConvId, _id: MsgId) -> BoxFuture<Image> {
        self.call(|_| {
            let (width, height) = (640u32, 400u32);
            let mut rgba = Vec::with_capacity((width * height * 4) as usize);
            for y in 0..height {
                for x in 0..width {
                    rgba.extend_from_slice(&[(x * 255 / width) as u8, (y * 255 / height) as u8, 160, 255]);
                }
            }
            Ok(Image { width, height, rgba })
        })
    }

    fn download(&self, _conv: ConvId, _id: MsgId, dest: std::path::PathBuf, mode: SaveMode) -> TransferStream<std::path::PathBuf> {
        #[cfg(test)]
        self.st.lock().unwrap().download_requests.push((_conv, _id, dest.clone(), mode));
        const TOTAL: u64 = 1_000_000;
        let steps = stream::iter(0..=10u64).then(|i| async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            Transfer::Progress(i * TOTAL / 10, TOTAL)
        });
        let done = stream::once(async move {
            let data = b"mock attachment\n";
            let result = async {
                let mut output = kbcore::attachments::OutputFile::create(&dest, mode).await?;
                tokio::io::AsyncWriteExt::write_all(output.file(), data).await?;
                output.commit().await
            }.await;
            Transfer::Done(result.map_err(BackendError::from))
        });
        Box::pin(steps.chain(done))
    }

    fn upload(&self, conv: ConvId, outbox_id: OutboxId, path: std::path::PathBuf, title: String, expected: FileVersion) -> TransferStream<ChatMessage> {
        let size = expected.size();
        let steps = stream::iter(0..=10u64).then(move |i| async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Transfer::Progress(i * size / 10, size)
        });
        let st = self.st.clone();
        let done = stream::once(async move {
            let mut st = st.lock().unwrap();
            if let Some(m) = st.sent.get(&outbox_id) {
                return Transfer::Done(Ok(m.clone()));
            }
            if let Err(error) = std::fs::metadata(&path).map_err(BackendError::from)
                .and_then(|metadata| expected.check(&metadata).map_err(BackendError::from)) {
                return Transfer::Done(Err(error));
            }
            let me = st.account.as_ref().map(|a| a.username.clone()).unwrap_or_default();
            st.next_id += 1;
            let filename = path.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
            let image = ["png", "jpg", "jpeg", "gif"].iter().any(|e| filename.to_lowercase().ends_with(e));
            let msg = ChatMessage {
                id: st.next_id,
                sender: me,
                sender_device: "paperkey".into(),
                outbox_id: Some(outbox_id),
                ts: now(),
                body: Body::Attachment(Attachment {
                    filename,
                    title,
                    size,
                    mime_type: if image { "image/png".into() } else { "application/octet-stream".into() },
                    dims: None,
                    preview: image.then_some(None),
                    ready: true,
                }),
                edited: false,
                verification: Verification::Verified,
                reactions: Vec::new(),
                reply_to: None,
                explode: None,
                sender_is_bot: false,
                bot: None,
            };
            let Some(c) = st.convs.get_mut(&conv.0) else {
                return Transfer::Done(fail("unknown conversation"));
            };
            c.msgs.push(msg.clone());
            st.sent.insert(outbox_id, msg.clone());
            Transfer::Done(Ok(msg))
        });
        Box::pin(steps.chain(done))
    }

    fn profile(&self, username: String, _background: bool) -> BoxFuture<Profile> {
        self.call(move |st| mock_profile(st, &username))
    }

    fn follow_counts(&self, username: String) -> BoxFuture<FollowCounts> {
        self.call(move |state| Ok(FollowCounts {
            followers: mock_follow_list(state, &username, FollowDirection::Followers).len() as u32,
            following: mock_follow_list(state, &username, FollowDirection::Following).len() as u32,
        }))
    }

    fn follow_list(&self, username: String, direction: FollowDirection) -> BoxFuture<Vec<FollowUser>> {
        self.call(move |state| Ok(mock_follow_list(state, &username, direction)))
    }

    fn following_usernames(&self) -> BoxFuture<Vec<String>> {
        #[cfg(test)]
        { self.st.lock().unwrap().following_requests += 1; }
        self.call(|state| Ok(state.following.iter().cloned().collect()))
    }

    fn own_full_name(&self) -> BoxFuture<String> {
        self.call(|st| {
            if st.terminal_revocation.is_some() { return fail("This account is no longer authorized."); }
            let account = st.account.as_ref().ok_or_else(|| BackendError("Unlock this account to load its real name.".into()))?;
            Ok(mock_profile(st, &account.username)?.full_name)
        })
    }

    fn set_full_name(&self, name: String) -> BoxFuture<()> {
        self.call(move |st| {
            kbcore::client::check_full_name(&name).map_err(BackendError::from)?;
            if st.account.is_none() || st.terminal_revocation.is_some() {
                return fail("This account is no longer authorized.");
            }
            st.full_name = Some(name);
            Ok(())
        })
    }

    fn follow(&self, username: String, follow: bool) -> BoxFuture<Profile> {
        self.call(move |st| {
            if follow {
                st.following.insert(username.clone());
            } else if !st.following.remove(&username) {
                return fail("you do not follow this user");
            }
            mock_profile(st, &username)
        })
    }

    fn devices(&self) -> BoxFuture<Vec<DeviceRow>> {
        self.call(|st| {
            let day = 86_400_000;
            let me = st.device.clone().unwrap_or_else(|| "Paper key".into());
            let mut v = vec![
                (st.device.as_deref().map_or("paper", |_| "linux"), me.as_str(), "desktop", 3 * day),
                ("phone", "Pixel", "mobile", 200 * day),
                ("laptop", "Old laptop", "desktop", 400 * day),
                ("paper", "Paper key (visit clever...)", "backup", 500 * day),
            ];
            v.dedup_by_key(|d| d.0);
            let added: Vec<(String, String)> = st.added.clone();
            for (name, typ) in &added {
                v.insert(1, (name.as_str(), name.as_str(), typ.as_str(), 0));
            }
            Ok(v.into_iter()
                .enumerate()
                .map(|(i, (id, name, typ, age))| {
                    let revoked = st.revoked.contains(id);
                    DeviceRow {
                        id: id.into(),
                        name: name.into(),
                        typ: typ.into(),
                        active: !revoked,
                        unconfirmed: st.unconfirmed_paper_keys.contains(id),
                        revocation_pending: false,
                        added: now() - age,
                        revoked: revoked.then(now),
                        last_used: (!revoked).then(|| now() - (i as i64) * day / 3),
                        current: i == 0,
                    }
                })
                .collect())
        })
    }

    fn revoke_device(&self, id: String) -> BoxFuture<()> {
        self.call(move |st| {
            let current = st.device.as_deref().map_or("paper", |_| "linux");
            if id == current {
                return fail(kbcore::devices::NOT_THIS_DEVICE);
            }
            st.revoked.insert(id);
            Ok(())
        })
    }

    fn add_device_readiness(&self) -> BoxFuture<AddReadiness> {
        self.call(|st| {
            if st.device.is_none() {
                return fail("this app acts as your paper key: log out and log in again to sign this computer in as a device");
            }
            Ok(if st.lks {
                AddReadiness::Ready
            } else {
                AddReadiness::NeedSecret { changed: false, random_password: st.random_pw, fetch_failed: st.lks_fetch_failed }
            })
        })
    }

    fn has_random_password(&self) -> BoxFuture<bool> {
        self.call(|st| Ok(st.random_pw))
    }

    /// The mock's Keybase password is `keybase123`.
    fn enter_keybase_password(&self, password: Secret) -> BoxFuture<()> {
        self.call(move |st| {
            if st.random_pw {
                return fail(kbcore::client::NO_PASSWORD);
            }
            if password.as_str() != "keybase123" {
                return fail(kbcore::passphrase::BAD_PASSWORD);
            }
            st.lks = true;
            Ok(())
        })
    }

    fn add_device(&self, phone: bool) -> BoxFuture<AddDevice> {
        let st = self.st.clone();
        self.call(move |s| {
            if !s.lks {
                return fail(kbcore::client::NEED_SECRET);
            }
            let t = kbcore::kex2::SecretType::for_devices(phone);
            let (state, _) = tokio::sync::watch::channel(None);
            Ok(AddDevice(Arc::new(MockAddDevice { st, phone, phrase: kbcore::kex2::generate_phrase(t), state })))
        })
    }

    fn events(&self) -> EventStream {
        let st = self.st.clone();
        let start = stream::iter([Event::Connection(Connection::Connecting)]);
        let connected = stream::once(async {
            tokio::time::sleep(Duration::from_millis(1200)).await;
            Event::Connection(Connection::Connected)
        });
        // Every 25 s (RUSTKEYBASE_MOCK_INCOMING_S), alice says something new.
        let every = std::env::var("RUSTKEYBASE_MOCK_INCOMING_S").ok().and_then(|s| s.parse().ok()).unwrap_or(25u64).max(1);
        let typed = every.min(4);
        let incoming = stream::unfold((st, 0usize), move |(st, n)| async move {
            tokio::time::sleep(Duration::from_secs(every - typed)).await;
            let typing = Event::Typing(ConvId("c1".into()), "alice".into(), true);
            let st2 = st.clone();
            let rest = stream::once(async move {
                tokio::time::sleep(Duration::from_secs(typed)).await;
                (st2, n)
            });
            Some((stream::iter([typing]).chain(rest.map(|(st, n)| alice_says(&st, n)).flatten()), (st, n + 1)))
        })
        .flatten();
        fn alice_says(st: &Arc<Mutex<State>>, n: usize) -> impl iced::futures::Stream<Item = Event> + use<> {
            let lines = ["are you there?", "ping", "ok, talk later 👋 see https://keybase.io and `code`"];
            let ev = {
                let mut s = st.lock().unwrap();
                s.next_id += 1;
                let msg = text_msg(s.next_id, "alice", now(), lines[n % lines.len()]);
                // With the long conversation, alice talks there.
                let conv = if s.convs.contains_key(BIG_CONV) { BIG_CONV } else { "c1" };
                let me = s.me();
                let Some(c) = s.convs.get_mut(conv) else { return stream::iter(vec![]) };
                c.msgs.push(msg.clone());
                c.summary.snippet = format!("alice: {}", lines[n % lines.len()]);
                c.summary.last_ts = msg.ts;
                if !c.summary.unread {
                    c.summary.read_upto = msg.id - 1;
                }
                c.summary.unread = true;
                c.refresh_attention(&me);
                c.summary.unread_total = c.summary.unread_total.map(|n| n.saturating_add(1));
                vec![
                    Event::Typing(ConvId(conv.into()), "alice".into(), false),
                    Event::NewMessage(ConvId(conv.into()), msg),
                    Event::Unread(ConvId(conv.into()), c.summary.unread_count),
                    Event::ConvUpdated(c.summary()),
                ]
            };
            stream::iter(ev)
        }
        // Every 60 s, the connection drops for 5 s.
        let flaky = stream::unfold((), |()| async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let back = stream::once(async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Event::Connection(Connection::Connected)
            });
            Some((stream::iter([Event::Connection(Connection::Offline)]).chain(back), ()))
        })
        .flatten();
        Box::pin(start.chain(connected).chain(stream::select(incoming, flaky)))
    }
}

fn mock_follow_list(st: &State, username: &str, direction: FollowDirection) -> Vec<FollowUser> {
    let me = st.me();
    let mut names: Vec<String> = match direction {
        FollowDirection::Following if username == me => st.following.iter().cloned().collect(),
        FollowDirection::Following => vec!["alice".into(), "bob".into()],
        FollowDirection::Followers if username == me => vec!["alice".into(), "carol".into()],
        FollowDirection::Followers => {
            let mut names = vec!["carol".into()];
            if st.following.contains(username) { names.push(me); }
            names
        }
    };
    names.retain(|name| name != username);
    names.sort(); names.dedup();
    names.into_iter().map(|username| FollowUser {
        full_name: MOCK_USERS.iter().find(|(name,_)| *name == username).map_or("",|(_,name)|*name).into(),
        username,
    }).collect()
}

fn mock_profile(st: &State, username: &str) -> Result<Profile, BackendError> {
    let (_, full_name) = MOCK_USERS
        .iter()
        .find(|(u, _)| *u == username)
        .copied()
        .unwrap_or((username, ""));
    let following = st.following.contains(username);
    let proof = |service: &str, value: &str, url: &str, status: ProofStatus| ProofRow {
        service: service.into(),
        value: value.into(),
        url: url.into(),
        status,
        note: None,
        breaks: false,
    };
    let mut p = Profile {
        username: username.into(),
        full_name: st.full_name.as_ref().filter(|_| st.account.as_ref().is_some_and(|a| a.username == username))
            .cloned().unwrap_or_else(|| full_name.into()),
        following,
        following_since: following.then(|| now() - 90 * 86_400_000),
        devices: vec![("laptop".into(), "desktop".into()), ("Paper key".into(), "backup".into())],
        ..Default::default()
    };
    match username {
        "alice" => {
            p.bio = "Down the rabbit hole.".into();
            p.location = "Oxford".into();
            p.proofs = vec![
                proof("twitter", "alice", "https://twitter.com/alice/status/1", ProofStatus::Ok),
                proof("github", "alice", "https://gist.github.com/alice/1", ProofStatus::Ok),
                proof("dns", "wonderland.example", "dns://wonderland.example", ProofStatus::Ok),
                proof("reddit", "alice", "https://www.reddit.com/r/KeybaseProofs/1", ProofStatus::Failed("403 Forbidden".into())),
            ];
            p.pgp = vec!["94AA 3A5B DBD4 0EA5 49CA BAF9 FBC0 7D6A 9701 6CB3".into()];
            p.crypto = vec![("bitcoin".into(), "1BYzrCvfbn81dfiksmD1Bdgt8pgLi1SD7Z".into())];
        }
        "bob" => {
            let mut tw = proof("twitter", "bob_builds", "https://twitter.com/bob_builds/status/2", ProofStatus::Failed("tweet not found".into()));
            if following {
                tw.note = Some("remote failed".into());
                tw.breaks = true;
                p.problems = vec!["twitter bob_builds: remote failed".into()];
            }
            p.proofs = vec![tw, proof("https", "bob.example", "https://bob.example/keybase.txt", ProofStatus::Unchecked("Proof unchecked due to privacy concerns".into()))];
        }
        _ => {}
    }
    Ok(p)
}

fn text_msg(id: MsgId, sender: &str, ts: Timestamp, text: &str) -> ChatMessage {
    ChatMessage {
        id,
        sender: sender.into(),
        sender_device: format!("{sender}-laptop"),
        outbox_id: None,
        ts,
        body: Body::Text(text.into()),
        edited: false,
        verification: Verification::Verified,
        reactions: Vec::new(),
        reply_to: None,
        explode: None,
        sender_is_bot: false,
        bot: None,
    }
}

fn seed(st: &mut State) {
    st.following.insert("bob".into());
    let me = st.account.as_ref().map(|a| a.username.clone()).unwrap_or_default();
    let t = now();
    let (min, hour, day) = (60_000, 3_600_000, 86_400_000);
    let mut id = 0;
    let mut m = |sender: &str, ts: Timestamp, text: &str| {
        id += 1;
        text_msg(id, sender, ts, text)
    };

    // Older history to page through.
    let mut alice: Vec<ChatMessage> = (0..70)
        .map(|k| {
            let who = if k % 3 == 0 { me.as_str() } else { "alice" };
            m(who, t - 9 * day + k * 30 * min, &format!("older message {k}"))
        })
        .collect();
    alice.extend([
        m("alice", t - 2 * day, "hey! did you get the new laptop set up?"),
        m(&me, t - 2 * day + 3 * min, "mostly. still moving my keys over"),
        m(&me, t - 2 * day + 4 * min, "paper key works great though"),
        m("alice", t - day - 2 * hour, "nice. send me the doc when you can"),
        m("alice", t - day - 2 * hour + min, "spec.pdf"),
        m(&me, t - day - hour, "here's the earlier draft, ignore the typos"),
        m("alice", t - day - hour + min, "thanks"),
        m(&me, t - 40 * min, "lunch tomorrow?"),
        m("alice", t - 12 * min, "sure! 12:30 at the usual place? 🍜☕ 👩🏽‍💻 🇺🇦 :eyes:"),
        m("alice", t - 11 * min, "also, I rotated my devices yesterday, so if you see a warning that's why"),
        m(&me, t - 10 * min, "*bold* _italic_ ~strike~ `code`, @alice @you #general :tada: https://keybase.io/docs\n> a quote\n```\nfn main() {\n    println!(\"hi\");\n}\n```"),
        m("alice", t - 9 * min, ":+1: :joy:"),
    ]);
    let o = 70;
    alice[o + 4].body = Body::Attachment(Attachment {
        filename: "spec.pdf".into(),
        title: String::new(),
        size: 184_320,
        mime_type: "application/pdf".into(),
        dims: None,
        preview: None,
        ready: true,
    });
    alice[o + 3].body = Body::Attachment(Attachment {
        filename: "laptop.jpg".into(),
        title: "the new laptop".into(),
        size: 2_400_000,
        mime_type: "image/jpeg".into(),
        dims: Some((1600, 1000)),
        preview: Some(Some((640, 400))),
        ready: true,
    });
    alice[o + 5].edited = true;
    alice[o + 6].body = Body::Deleted;
    alice[o + 8].reactions = vec![
        (":+1:".into(), vec![me.clone()]),
        (":tada:".into(), vec!["bob".into(), "carol".into()]),
        // As the official clients send them: a skin tone, an emoji newer than most lists.
        (":eyes:".into(), vec!["bob".into()]),
        (":+1::skin-tone-4:".into(), vec!["carol".into()]),
        (":face_with_bags_under_eyes:".into(), vec!["bob".into()]),
        (":flag-de:".into(), vec!["carol".into()]),
    ];
    alice[o + 9].verification = Verification::Warning("signed by device alice-phone, revoked after this message was sent".into());
    alice[o + 11].reply_to = Some(ReplyRef { id: alice[o + 10].id, parent: Some((me.clone(), "*bold* _italic_ ~strike~ …".into())), warnings: vec![] });

    // Exploding messages: one exploded early by its sender, one counting down (from the
    // mock's start, so it explodes while the app runs).
    let mut gone = m("alice", t - 8 * min, "");
    gone.body = Body::Exploded { by: Some("alice".into()) };
    gone.explode = Some(t + 52 * min);
    let mut ticking = m("alice", t - 7 * min, "this one explodes in two minutes :bomb:");
    ticking.explode = Some(now() + 2 * min);
    alice.extend([gone, ticking]);

    let group = vec![
        m("bob", t - 5 * hour, "who's bringing the projector?"),
        m("carol", t - 5 * hour + 2 * min, "I can"),
        m("carol", t - 5 * hour + 3 * min, "but I need someone to carry the cables\nthere are a lot of them"),
        m("carol", t - 5 * hour + 4 * min, "HDMI and USB-C"),
        m("carol", t - 5 * hour + 4 * min, "and the long power strip"),
        m("carol", t - 5 * hour + 5 * min, "see https://keybase.io/docs for the *room* booking"),
        m(&me, t - 4 * hour, "I'll help 🙂"),
    ];
    let general = vec![
        m("max", t - 3 * day, "welcome to the team chat everyone"),
        m("chris", t - 3 * day + 10 * min, "👋"),
        m("max", t - 3 * hour, "reminder: release freeze starts Friday"),
        m("chris", t - 2 * hour, "noted. I'll get the changelog in before then"),
        m("max", t - 25 * min, "standup moved to 10:30 today"),
        m(&me, t - 22 * min, "!weather berlin"),
        m("helperbot", t - 21 * min, "Berlin: 3°C, light snow"),
    ];
    let general = {
        let mut g = general;
        let n = g.len();
        g[n - 2].bot = Some("helperbot".into());
        g[n - 1].bot = Some("helperbot".into());
        g[n - 1].sender_is_bot = true;
        g
    };
    let random = vec![m("chris", t - 6 * day, "anyone tried the new coffee place downstairs?")];
    let dave = vec![m("dave", t - 30 * day, "see you at the conference!")];

    let mut add = |id: &str, name: &str, team: bool, channel: Option<&str>, parts: &[&str], unread: usize, msgs: Vec<ChatMessage>| {
        let last = msgs.last().unwrap();
        let snippet = match &last.body {
            Body::Text(s) if parts.len() > 2 || team => format!("{}: {s}", last.sender),
            Body::Text(s) => s.clone(),
            Body::Placeholder(s) => s.clone(),
            Body::Attachment(a) => format!("[attachment: {}]", a.filename),
            Body::Deleted => "message deleted".into(),
            Body::Exploded { .. } => "[exploded]".into(),
        };
        let snippet = if last.live_exploding() { format!("{}: [exploding message]", last.sender) } else { snippet };
        let snippet_warning = match &last.verification {
            Verification::Warning(w) => Some(w.clone()),
            Verification::Verified => None,
        };
        let snippet = if snippet_warning.is_some() { format!("{}: {}", last.sender, kbcore::client::WARNED_SNIPPET) } else { snippet };
        let summary = ConvSummary {
            id: ConvId(id.into()),
            name: name.into(),
            snippet,
            snippet_warning,
            unread: unread > 0,
            unread_count: unread as u32,
            unread_total: Some(unread as u32),
            muted: false,
            notifications: ChatNotifications { desktop: NotificationMode::AnyActivity, mobile: NotificationMode::AnyActivity, channel_wide: true },
            hidden: false,
            left: false,
            read_upto: msgs.len().checked_sub(unread + 1).map_or(0, |i| msgs[i].id),
            max_id: last.id,
            last_ts: last.ts,
            is_team: team,
            channel: channel.map(Into::into),
            headline: None,
            participants: parts.iter().map(|s| s.to_string()).collect(),
            reset: vec![],
            public: false,
            finalized_by: None,
            superseded_by: None,
            supersedes: None,
            // #random has an exploding channel policy (`keybase chat retention-policy`).
            retention: if channel == Some("random") {
                kbcore::chat::retention::Retention { conv: Some(kbcore::chat::retention::Policy::Ephemeral(86_400)), team: None }
            } else {
                Default::default()
            },
            error: None,
        };
        st.convs.insert(id.into(), Conv { summary, msgs });
    };
    add("c1", "alice", false, None, &[&me, "alice"], 2, alice);
    add("c2", "bob,carol", false, None, &[&me, "bob", "carol"], 0, group);
    add("c3", "keybasefriends", true, Some("general"), &[], 1, general);
    add("c4", "keybasefriends", true, Some("random"), &[], 0, random);
    let broken = vec![m("eve", t - 7 * hour, "(this conversation fails to load in the mock)")];
    add(BROKEN_CONV, "secretproject", true, None, &[], 1, broken);
    add("c6", "dave", false, None, &[&me, "dave"], 0, dave);
    let mallory = vec![m("mallory", t - 3 * day, "hi")];
    add("c7", "mallory", false, None, &[&me, "mallory"], 0, mallory);
    let ops = vec![m("max", t - 8 * day, "ops talk goes here")];
    add("c8", "keybasefriends", true, Some("ops"), &[], 0, ops);
    st.channel_members.insert("c4".into(), [me.clone(), "alice".into()].into());
    st.channel_members.insert("c8".into(), ["max".into()].into());
    if let Some(c) = st.convs.get_mut("c6") {
        c.summary.reset = vec!["dave".into()];
    }
    if let Some(c) = st.convs.get_mut("c7") {
        c.summary.error = Some("user mallory: sigchain verification failed (bad signature at seqno 12)".into());
    }
    if let Some(c) = st.convs.get_mut("c3") {
        c.summary.headline = Some("Company-wide announcements and chatter".into());
    }
    if let Some(c) = st.convs.get_mut("c8") {
        c.summary.left = true;
    }
    st.teams.insert(
        "keybasefriends".into(),
        MockTeam {
            description: "Friends of Keybase".into(),
            members: vec![
                ("max".into(), "owner".into()),
                (me.clone(), "admin".into()),
                ("chris".into(), "writer".into()),
                ("alice".into(), "reader".into()),
                ("helperbot".into(), "restricted_bot".into()),
            ],
        },
    );
    st.next_id = 1000;
}

/// Generated pictures for a few users and a team (the rest keep their letters): concentric
/// rings for alice, diagonal stripes for bob, a checkerboard for the team keybasefriends.
fn mock_avatar(team: bool, name: &str) -> Option<Image> {
    const S: u32 = 96;
    let pattern: fn(u32, u32) -> bool = match (team, name) {
        (false, "alice") => |x, y| {
            let (dx, dy) = (x as i32 - 48, y as i32 - 48);
            (((dx * dx + dy * dy) as f32).sqrt() as u32 / 8).is_multiple_of(2)
        },
        (false, "bob") => |x, y| ((x + y) / 12).is_multiple_of(2),
        // Only found by "New chat" (not in the inbox).
        (false, "erin") => |x, y| (x / 16).is_multiple_of(2) ^ (y / 16).is_multiple_of(2),
        (true, "keybasefriends") => |x, y| (x / 24 + y / 24).is_multiple_of(2),
        _ => return None,
    };
    let (a, b): ([u8; 3], [u8; 3]) = match (team, name) {
        (false, "alice") => ([0xe9, 0x1e, 0x63], [0xff, 0xc1, 0x07]),
        (false, "bob") => ([0x21, 0x96, 0xf3], [0xff, 0xff, 0xff]),
        (false, "erin") => ([0x67, 0x3a, 0xb7], [0xff, 0xeb, 0x3b]),
        _ => ([0x4c, 0xaf, 0x50], [0x1b, 0x5e, 0x20]),
    };
    let mut rgba = Vec::with_capacity((S * S * 4) as usize);
    for y in 0..S {
        for x in 0..S {
            let c = if pattern(x, y) { a } else { b };
            rgba.extend_from_slice(&[c[0], c[1], c[2], 0xff]);
        }
    }
    Some(Image { width: S, height: S, rgba })
}

/// Opt-in scrolling/search playground. Mixed random lengths plus a repeating set of
/// message kinds keep every page useful, including the newest page.
fn seed_big(st: &mut State, n: u64) {
    let me = st.me();
    let t = now();
    let mut rng: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    const WORDS: &[&str] = &[
        "the", "build", "keys", "merkle", "tree", "is", "green", "again", "lunch", "release", "chat", "device",
        "paper", "sigchain", "team", "ok", "maybe", "tomorrow", "server", "verify", "fast", "slow", "scroll",
    ];
    let people = [me.as_str(), "alice", "bob", "carol"];
    let mut msgs: Vec<ChatMessage> = Vec::with_capacity(n as usize);
    for id in 1..=n {
        let r = next();
        let sender = people[(r % 4) as usize];
        // About one message every 12 minutes, ending an hour ago.
        let ts = t - 3_600_000 - (n - id) as i64 * 12 * 60_000 + (r % 600_000) as i64 / 10;
        let words = match r >> 8 & 15 {
            0..=7 => 1 + (r >> 12) % 8,
            8..=12 => 10 + (r >> 12) % 40,
            _ => 60 + (r >> 12) % 200,
        };
        let mut text: String = (0..words)
            .map(|k| WORDS[((r >> 20).wrapping_add(k * 7) % WORDS.len() as u64) as usize])
            .collect::<Vec<_>>()
            .join(" ");
        if id % 400 == 0 {
            text.push_str(" needle");
        }
        if r >> 30 & 31 == 0 {
            text.push_str("\n```\nfn main() {\n    println!(\"hi\");\n}\n```");
        }
        if r >> 36 & 15 == 0 {
            text = format!("*{text}*\n> quoted line\nand a second paragraph");
        }
        let mut m = text_msg(id, sender, ts, &text);
        m.edited = r >> 40 & 31 == 0;
        if r >> 46 & 7 == 0 {
            m.reactions = vec![(":+1:".into(), vec!["alice".into()]), (":tada:".into(), vec![me.clone(), "bob".into()])];
        }
        if r >> 50 & 63 == 0 {
            let image = r >> 56 & 1 == 0;
            m.body = Body::Attachment(Attachment {
                filename: if image { format!("photo{id}.jpg") } else { format!("notes{id}.pdf") },
                title: String::new(),
                size: 100_000 + (r >> 20) % 3_000_000,
                mime_type: if image { "image/jpeg".into() } else { "application/pdf".into() },
                dims: image.then_some((1600, 1000)),
                preview: image.then_some(Some((640, 400))),
                ready: true,
            });
        }
        if id > 10 && r >> 58 & 15 == 0 {
            let p = id - 1 - (r >> 4) % 9;
            m.reply_to = Some(ReplyRef { id: p, parent: Some(("alice".into(), "an earlier message".into())), warnings: vec![] });
        }
        history::vary(&mut m, &me, t);
        if let Some(reply) = &mut m.reply_to
            && let Some(parent) = msgs.get(reply.id.saturating_sub(1) as usize)
        {
            reply.parent = if parent.explode.is_some() {
                None
            } else {
                match &parent.body {
                    Body::Text(text) => Some((parent.sender.clone(), text.chars().take(160).collect())),
                    Body::Attachment(attachment) => Some((parent.sender.clone(), attachment.filename.clone())),
                    _ => None,
                }
            };
            reply.warnings = match &parent.verification {
                Verification::Verified => vec![],
                Verification::Warning(warning) => vec![warning.clone()],
            };
        }
        msgs.push(m);
    }
    let last = msgs.last().cloned();
    let summary = ConvSummary {
        id: ConvId(BIG_CONV.into()),
        name: "alice,bob,carol".into(),
        snippet: format!("Scrolling/search playground: {n} synthetic messages"),
        snippet_warning: None,
        unread: true,
        unread_count: 30,
        unread_total: Some(30),
        muted: false,
        notifications: ChatNotifications { desktop: NotificationMode::AnyActivity, mobile: NotificationMode::AnyActivity, channel_wide: true },
        hidden: false,
        left: false,
        read_upto: n.saturating_sub(30),
        max_id: n,
        last_ts: last.map_or(t, |m| m.ts),
        is_team: false,
        channel: None,
        headline: None,
        participants: vec![me.clone(), "alice".into(), "bob".into(), "carol".into()],
        reset: vec![],
        public: false,
        finalized_by: None,
        superseded_by: None,
        supersedes: None,
        retention: Default::default(),
        error: None,
    };
    st.convs.insert(BIG_CONV.into(), Conv { summary, msgs });
    st.next_id = st.next_id.max(n + 10);
}

impl MockBackend {
    fn send_inner(
        &self,
        conv: ConvId,
        outbox_id: OutboxId,
        text: String,
        reply_to: Option<MsgId>,
        lifetime: Option<u64>,
    ) -> BoxFuture<ChatMessage> {
        self.call(move |st| st.send_text(conv, outbox_id, text, reply_to, lifetime))
    }
}

/// The other device "types" our phrase after a while, or we type its phrase.
struct MockDeviceLogin {
    st: Arc<Mutex<State>>,
    username: String,
    name: String,
    phrase: Secret,
    /// `Some(true)` done, `Some(false)` cancelled.
    done: tokio::sync::watch::Sender<Option<bool>>,
}

impl DeviceLoginOps for MockDeviceLogin {
    fn phrase(&self) -> &str {
        &self.phrase
    }

    fn enter_phrase(&self, phrase: Secret) -> BoxFuture<()> {
        let done = self.done.clone();
        Box::pin(async move {
            tokio::time::sleep(latency()).await;
            let p = kbcore::kex2::normalize_phrase(&phrase);
            kbcore::kex2::phrase_type(&p).map_err(|_| BackendError(kbcore::kex2::BAD_PHRASE.into()))?;
            done.send_replace(Some(true));
            Ok(())
        })
    }

    fn finish(&self) -> BoxFuture<Account> {
        let (st, done, username, name) = (self.st.clone(), self.done.clone(), self.username.clone(), self.name.clone());
        Box::pin(async move {
            let mut rx = done.subscribe();
            let r = tokio::time::timeout(Duration::from_secs(20), rx.wait_for(|d| d.is_some())).await;
            if let Some(Some(false)) = r.ok().and_then(|r| r.ok().map(|d| *d)) {
                return fail("cancelled");
            }
            let mut st = st.lock().unwrap();
            st.device = Some(name);
            let acct = Account { username };
            st.account = Some(acct.clone());
            st.scheduled_unlock();
            seed(&mut st);
            Ok(acct)
        })
    }

    fn cancel(&self) {
        self.done.send_replace(Some(false));
    }
}

/// "Add a device" in the mock: the new device "connects" when a phrase is typed here, or after
/// a few seconds (as if it typed ours).
struct MockAddDevice {
    st: Arc<Mutex<State>>,
    phone: bool,
    phrase: Secret,
    /// `Some(true)` connected, `Some(false)` cancelled.
    state: tokio::sync::watch::Sender<Option<bool>>,
}

impl MockAddDevice {
    fn device(&self) -> NewDevice {
        if self.phone {
            NewDevice { name: "Pixel 9".into(), typ: "mobile".into() }
        } else {
            NewDevice { name: "Work laptop".into(), typ: "desktop".into() }
        }
    }
}

impl AddDeviceOps for MockAddDevice {
    fn phrase(&self) -> &str {
        &self.phrase
    }

    fn enter_phrase(&self, phrase: Secret) -> BoxFuture<()> {
        let state = self.state.clone();
        Box::pin(async move {
            tokio::time::sleep(latency()).await;
            let p = kbcore::kex2::normalize_phrase(&phrase);
            kbcore::kex2::phrase_type(&p).map_err(|_| BackendError(kbcore::kex2::BAD_PHRASE.into()))?;
            state.send_replace(Some(true));
            Ok(())
        })
    }

    fn hello(&self) -> BoxFuture<NewDevice> {
        let (state, dev) = (self.state.clone(), self.device());
        Box::pin(async move {
            let mut rx = state.subscribe();
            let r = tokio::time::timeout(Duration::from_secs(8), rx.wait_for(|d| d.is_some())).await;
            if let Some(Some(false)) = r.ok().and_then(|r| r.ok().map(|d| *d)) {
                return fail("cancelled");
            }
            Ok(dev)
        })
    }

    fn finish(&self, approve: bool) -> BoxFuture<NewDevice> {
        let (st, dev) = (self.st.clone(), self.device());
        Box::pin(async move {
            if !approve {
                return fail("cancelled");
            }
            tokio::time::sleep(latency() * 3).await;
            st.lock().unwrap().added.push((dev.name.clone(), dev.typ.clone()));
            Ok(dev)
        })
    }

    fn cancel(&self) {
        self.state.send_replace(Some(false));
    }
}

/// The newest messages of a conversation the mock's cache holds (the rest comes "from the
/// server", with the simulated latency).
const MOCK_CACHED: usize = 2000;
/// Messages per cached page, as the client reads 1,024 ids at a time.
const CACHED_PAGE: usize = 1024;

/// The mock as the source of the search across all conversations: a cached conversation's
/// newest [`MOCK_CACHED`] messages without latency, then pages of [`PAGE`] with it.
struct MockAll(Arc<Mutex<State>>);

struct MockScan {
    conv: String,
    started: bool,
    /// Next page below this id.
    cursor: Option<MsgId>,
    done: bool,
}

impl MockAll {
    /// A page of `conv` below `before` (`None`: the newest), at most `n` messages, from the
    /// cached part only if `cached`.
    fn page(&self, s: &mut MockScan, q: &Query, n: usize, cached: bool) -> Option<kbcore::search::all::Page<ChatMessage>> {
        let st = self.0.lock().unwrap();
        let c = st.convs.get(&s.conv)?;
        let end = s.cursor.map_or(c.msgs.len(), |b| c.msgs.partition_point(|m| m.id < b));
        let lo = if st.cache_on && st.cached.contains(&s.conv) { c.msgs.len().saturating_sub(MOCK_CACHED) } else { c.msgs.len() };
        let floor = if cached { lo } else { 0 };
        if end <= floor {
            return None;
        }
        let start = end.saturating_sub(n).max(floor);
        let page = &c.msgs[start..end];
        let next = (start > 0).then(|| c.msgs[start].id);
        s.cursor = next;
        s.done = next.is_none();
        Some(kbcore::search::all::Page {
            hits: page.iter().filter(|m| search_matches(q, m)).cloned().collect(),
            scanned: page.len(),
            oldest: page.first().map(|m| m.ts),
            next,
        })
    }
}

impl kbcore::search::all::Source for MockAll {
    type Msg = ChatMessage;
    type Scan = MockScan;

    async fn targets(&self) -> kbcore::Result<Vec<kbcore::search::all::Target>> {
        tokio::time::sleep(latency()).await;
        let st = self.0.lock().unwrap();
        let now = now();
        Ok(st
            .convs
            .values()
            .map(|c| c.summary())
            .filter(|c| !c.left)
            .map(|c| kbcore::search::all::Target {
                conv: c.id.0.clone(),
                priority: kbcore::search::all::priority(now, c.last_ts, c.max_id, c.read_upto),
            })
            .collect())
    }

    /// The mock's messages are stored as rendered: nothing to carry.
    fn carry(&self, _: &MockScan) -> Vec<kbcore::search::all::Carried> {
        Vec::new()
    }

    fn open(&self, conv: &str, cursor: AllCursor, _: &[kbcore::search::all::Carried]) -> kbcore::Result<MockScan> {
        Ok(match cursor {
            AllCursor::Start => MockScan { conv: conv.into(), started: false, cursor: None, done: false },
            AllCursor::Below(c) => MockScan { conv: conv.into(), started: true, cursor: Some(c), done: false },
            AllCursor::Done => MockScan { conv: conv.into(), started: true, cursor: None, done: true },
        })
    }

    async fn cached(&self, s: &mut MockScan, q: &Query) -> kbcore::Result<kbcore::search::all::Step<ChatMessage>> {
        use kbcore::search::all::Step;
        if s.done {
            return Ok(Step::Server);
        }
        // Decrypting a chunk takes a moment.
        tokio::time::sleep(Duration::from_millis(2)).await;
        s.started = true;
        Ok(match self.page(s, q, CACHED_PAGE, true) {
            Some(p) => Step::Page(p),
            None => Step::Server,
        })
    }

    async fn online(&self, s: &mut MockScan, q: &Query) -> kbcore::Result<Option<kbcore::search::all::Page<ChatMessage>>> {
        if s.done {
            return Ok(None);
        }
        if !s.started {
            s.started = true;
        } else if let Some(p) = self.page(s, q, CACHED_PAGE, true) {
            return Ok(Some(p));
        }
        tokio::time::sleep(latency()).await;
        if s.conv == BROKEN_CONV {
            return Err(kbcore::Error::Decode("simulated failure".into()));
        }
        let p = self.page(s, q, PAGE, false);
        // What was fetched joins the cache (it holds the newest part).
        let mut st = self.0.lock().unwrap();
        if st.cache_on {
            st.cached.insert(s.conv.clone());
        }
        Ok(p)
    }
}

#[cfg(test)]
mod full_name_tests {
    use super::*;

    #[tokio::test]
    async fn editing_real_name_changes_only_that_mock_account_and_preserves_other_profile_fields() {
        let first = MockBackend::new_account();
        let second = MockBackend::new_account();
        first.st.lock().unwrap().account = Some(Account { username: "alice".into() });
        second.st.lock().unwrap().account = Some(Account { username: "bob".into() });
        let before = mock_profile(&first.st.lock().unwrap(), "alice").unwrap();
        first.set_full_name("New Public Name".into()).await.unwrap();
        assert_eq!(first.own_full_name().await.unwrap(), "New Public Name");
        assert_eq!(second.own_full_name().await.unwrap(), "Bob Builder");
        let after = mock_profile(&first.st.lock().unwrap(), "alice").unwrap();
        assert_eq!((after.bio, after.location), (before.bio, before.location));
        first.revoke_for_test(8);
        assert!(first.set_full_name("Must not save".into()).await.is_err());
        assert_eq!(first.st.lock().unwrap().full_name.as_deref(), Some("New Public Name"));
    }
}

#[tokio::test]
async fn losing_the_result_of_a_published_paper_key_cannot_enable_signout() {
    let backend = MockBackend::new_account();
    {
        let mut st = backend.st.lock().unwrap();
        st.device = Some("only desktop".into());
        st.lks = true;
        st.revoked = ["phone".into(), "laptop".into(), "paper".into()].into();
    }
    assert_eq!(backend.logout_safety().await.unwrap(), LogoutSafety::Blocked);
    // Simulate cancellation after the backup became active and before its display.
    drop(backend.create_paper_key().await.unwrap());
    assert_eq!(backend.logout_safety().await.unwrap(), LogoutSafety::Blocked);
    assert!(backend.logout_checked(Some("paper".into())).await.is_err());
}

#[tokio::test]
async fn looking_up_an_unknown_direct_chat_never_creates_it() {
    let backend = MockBackend::new_account();
    assert!(backend.find_conversation(vec!["newperson".into()]).await.unwrap().is_none());
    assert!(backend.find_conversation(vec!["newperson".into()]).await.unwrap().is_none());
    let created = backend.new_conversation(vec!["newperson".into()]).await.unwrap();
    assert_eq!(backend.find_conversation(vec!["newperson".into()]).await.unwrap().unwrap().id, created.id);
}
