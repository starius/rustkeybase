//! Façade used by the GUI and `kbcli`.

use crate::api::{Api, Auth, SC_OK, Session};
use crate::crypto::{PaperKeys, derive_paper_keys};
use crate::error::{Error, Result};
use crate::puk::{self, PukRing};
use crate::user::{self, User, UserRef};
use std::sync::Arc;

/// A logged-in paper-key device.
pub struct LoggedIn {
    /// Authenticated API handle (NIST signed by the paper key).
    pub api: Api,
    pub user: User,
    pub device_id: String,
    pub device_name: String,
    pub paper: PaperKeys,
    pub puks: PukRing,
}

/// Operate as the user's paper-key device, following `engine/login_oneshot.go`: derive the paper keys,
/// load and verify the user, find the paper device by its signing KID (a live sibkey of a `backup` device
/// whose live encryption subkey is the paper DH key), check the session with `sesscheck`, then fetch and
/// verify the per-user keys. Nothing is posted to the sigchain.
pub async fn login_paper_key(username: &str, phrase: &str) -> Result<LoggedIn> {
    let phrase = zeroize::Zeroizing::new(phrase.to_string());
    let paper = tokio::task::spawn_blocking(move || derive_paper_keys(&phrase))
        .await
        .map_err(|e| Error::Login(format!("key derivation task: {e}")))??;
    let api = Api::new()?;
    let user = user::load_user(&api, UserRef::Name(username), None).await?;

    let sig_kid = paper.sig.kid();
    let enc_kid = paper.dh.kid();
    let device = user
        .device_of(&sig_kid)
        .ok_or_else(|| Error::Login("this paper key is not a device of this user".into()))?;
    if !user.is_active_sibkey(&sig_kid) {
        return Err(Error::Login("this paper key has been revoked".into()));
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
    let (device_id, device_name) = (device.id.clone(), device.name.clone());

    let session = Session::new(&user.uid, &device_id, paper.sig.clone())?;
    let api = api.with_session(Arc::new(session));
    api.get_json("sesscheck", &[], Auth::Required, &[SC_OK])
        .await?;

    let puks = puk::fetch(&api, &user, &device_id, &paper.dh).await?;
    Ok(LoggedIn {
        api,
        user,
        device_id,
        device_name,
        paper,
        puks,
    })
}

// =============================================================================================
// `Client`: the GUI-facing façade

use crate::chat::{self, Body, Conversation, Item};
use crate::conn::{ChatConn, ConnEvent, ConnState};
use crate::crypto::Kid;
use crate::msgpack::Value;
use crate::rpc::Rpc;
use crate::team::Team;
use crate::user::UserSource;
use crate::vault::{ChainTail, SecretString, Vault, VaultState};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::{OnceCell, broadcast};
use zeroize::Zeroizing;

/// Upper bound for every public operation.
const OP_TIMEOUT: Duration = Duration::from_secs(90);
/// How long an operation waits for the chat connection.
const CONNECT_WAIT: Duration = Duration::from_secs(30);
/// Verified users and teams are reloaded after this long.
const CACHE_TTL: Duration = Duration::from_secs(600);
const THREAD_PAGE: u32 = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultPresence {
    Missing,
    Locked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub username: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConvSummary {
    /// Hex conversation id.
    pub id: String,
    /// Verified team name, or the other participants (comma-separated) of an implicit team.
    pub name: String,
    pub snippet: String,
    pub unread: bool,
    pub read_upto: u64,
    /// Last activity (ms).
    pub last_ts: i64,
    pub is_team: bool,
    /// Channel (topic) name of team conversations.
    pub channel: Option<String>,
    /// Everyone (including us) in an implicit-team conversation.
    pub participants: Vec<String>,
    /// Set when this conversation could not be verified; it is still listed.
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MsgBody {
    Text(String),
    /// A description such as "[joined]", or why the message cannot be shown.
    Placeholder(String),
    Deleted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verification {
    Verified,
    Warning(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatMessage {
    pub id: u64,
    pub sender: String,
    pub sender_device: String,
    /// Server time (ms).
    pub ts: i64,
    pub body: MsgBody,
    pub edited: bool,
    pub verification: Verification,
    /// emoji -> usernames.
    pub reactions: Vec<(String, Vec<String>)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A new message, or the new state of an existing one (same id) after an edit, reaction or
    /// deletion (then `body` is [`MsgBody::Deleted`]).
    NewMessage(String, ChatMessage),
    ConvUpdated(ConvSummary),
    Connection(ConnState),
}

fn client_err(m: impl std::fmt::Display) -> Error {
    Error::Login(m.to_string())
}

async fn timed<T>(what: &str, f: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(OP_TIMEOUT, f)
        .await
        .map_err(|_| client_err(format!("{what} timed out")))?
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
}

/// The unlocked vault and its decrypted state.
struct Store {
    vault: Mutex<Vault>,
    data: Mutex<VaultState>,
}

impl Store {
    /// Apply `f` to a copy of the state; if it reports a change, save it, then commit.
    fn update(&self, f: impl FnOnce(&mut VaultState) -> Result<bool>) -> Result<()> {
        let mut data = self.data.lock().unwrap();
        let mut next = data.clone();
        if f(&mut next)? {
            self.vault.lock().unwrap().save(&next)?;
            *data = next;
        }
        Ok(())
    }

    fn read<T>(&self, f: impl FnOnce(&VaultState) -> T) -> T {
        f(&self.data.lock().unwrap())
    }
}

/// Refuse a chain tail older than (or forked from) the pinned one; advance the pin otherwise.
fn advance_tail(
    tails: &mut BTreeMap<String, ChainTail>,
    key: String,
    now: ChainTail,
) -> Result<bool> {
    match tails.get(&key) {
        Some(p) if p.seqno > now.seqno => Err(Error::PinMismatch(format!(
            "{key}: chain rolled back from seqno {} to {}",
            p.seqno, now.seqno
        ))),
        Some(p) if p.seqno == now.seqno && p.hash != now.hash => Err(Error::PinMismatch(format!(
            "{key}: chain forked at seqno {}",
            p.seqno
        ))),
        Some(p) if *p == now => Ok(false),
        _ => {
            tails.insert(key, now);
            Ok(true)
        }
    }
}

/// TOFU for a verified user: pin the eldest KID on first sight (`load_user` enforces it later),
/// and never accept an older chain than seen before.
fn pin_user(d: &mut VaultState, u: &User) -> Result<bool> {
    let mut changed = false;
    if let Some(e) = &u.eldest
        && !d.user_pins.contains_key(&u.uid)
    {
        d.user_pins.insert(u.uid.clone(), e.to_hex());
        changed = true;
    }
    if let Some((seqno, id)) = &u.tail {
        let now = ChainTail {
            seqno: *seqno,
            hash: hex::encode(id),
        };
        changed |= advance_tail(&mut d.tails, format!("user:{}", u.uid), now)?;
    }
    Ok(changed)
}

/// TOFU for a verified team: genesis pin, and visible/hidden tails only move forward. (Tails
/// that are behind the pin were already refused by `check_pins`.)
fn pin_team(d: &mut VaultState, t: &Team) -> Result<bool> {
    t.check_pins(
        d.team_pins.get(&t.id).map(String::as_str),
        d.tails.get(&format!("team:{}", t.id)),
        d.tails.get(&format!("hidden:{}", t.id)),
    )?;
    let mut changed = false;
    if let Some(g) = t.genesis()
        && !d.team_pins.contains_key(&t.id)
    {
        d.team_pins.insert(t.id.clone(), hex::encode(g));
        changed = true;
    }
    for (k, now) in [("team", t.tail()), ("hidden", t.hidden_tail())] {
        if let Some(now) = now {
            changed |= advance_tail(&mut d.tails, format!("{k}:{}", t.id), now)?;
        }
    }
    Ok(changed)
}

/// A logged-in session: keys, chat connection, caches. Dropped on lock.
struct Online {
    li: LoggedIn,
    store: Arc<Store>,
    conn: ChatConn,
    users: Cache<User>,
    teams: Cache<Arc<Team>>,
    convs: Mutex<HashMap<Vec<u8>, Conversation>>,
    events: broadcast::Sender<Event>,
}

impl UserSource for Online {
    async fn user(&self, uid: &str) -> Result<User> {
        if uid == self.li.user.uid {
            return Ok(self.li.user.clone());
        }
        self.users
            .get(uid, || async {
                let pin = self.store.read(|d| d.user_pins.get(uid).cloned());
                let pin = pin.map(|k| Kid::from_hex(&k)).transpose()?;
                let u = user::load_user(&self.li.api, UserRef::Uid(uid), pin.as_ref()).await?;
                self.store.update(|d| pin_user(d, &u))?;
                Ok(u)
            })
            .await
    }
}

impl Online {
    async fn team(&self, id: &str) -> Result<Arc<Team>> {
        self.teams
            .get(id, || async {
                let me = Some((&self.li.user, &self.li.puks));
                let t = crate::team::load(&self.li.api, id, me, self).await?;
                self.store.update(|d| pin_team(d, &t))?;
                Ok(Arc::new(t))
            })
            .await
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

    async fn refresh_conversation(&self, id: &[u8]) -> Result<Conversation> {
        let c = chat::get_inbox(&self.rpc().await?, &[id.to_vec()])
            .await?
            .into_iter()
            .find(|c| c.id == id)
            .ok_or_else(|| client_err("no such conversation"))?;
        self.convs.lock().unwrap().insert(id.to_vec(), c.clone());
        Ok(c)
    }

    /// The conversation's team; reloaded once if it lacks the key generation `need`.
    async fn conv_team(&self, conv: &Conversation, need: u32) -> Result<Arc<Team>> {
        if conv.public() {
            return Err(client_err("public conversations are not supported"));
        }
        if !matches!(
            conv.members_type,
            chat::MEMBERS_TEAM | chat::MEMBERS_IMPTEAM
        ) {
            return Err(client_err(format!(
                "unsupported conversation type {}",
                conv.members_type
            )));
        }
        let id = hex::encode(&conv.tlfid);
        let t = self.team(&id).await?;
        if t.latest_generation() >= need {
            return Ok(t);
        }
        self.teams.invalidate(&id);
        self.team(&id).await
    }

    /// Verify and decrypt messages of one conversation. A sender that cannot be verified only
    /// fails that sender's messages.
    async fn unbox(&self, conv: &Conversation, boxed: &[Value]) -> Result<Unboxed> {
        let need = boxed
            .iter()
            .filter_map(|b| crate::msgpack::get(b, "keyGeneration").and_then(Value::as_u64))
            .max()
            .unwrap_or(0);
        let team = self.conv_team(conv, need as u32).await?;
        let mut users = HashMap::from([(self.li.user.uid.clone(), self.li.user.clone())]);
        for uid in chat::sender_uids(boxed) {
            if let Ok(u) = self.user(&uid).await {
                users.insert(uid, u);
            }
        }
        let keys = chat::Keys::Team(&team);
        let mut items: Vec<Item> = boxed
            .iter()
            .map(|b| chat::unbox(b, conv, &keys, &users))
            .collect();
        chat::check_thread(&mut items);
        Ok(Unboxed { items, team, users })
    }

    async fn recent(&self, conv_id: &[u8]) -> Result<(Conversation, Unboxed)> {
        let conv = self.conversation(conv_id).await?;
        let (boxed, _) = chat::get_thread(&self.rpc().await?, conv_id, THREAD_PAGE, None).await?;
        let u = self.unbox(&conv, &boxed).await?;
        Ok((conv, u))
    }

    async fn thread(&self, conv_id: &[u8]) -> Result<Vec<ChatMessage>> {
        let (_, u) = self.recent(conv_id).await?;
        Ok(u.render(&u.items))
    }

    async fn summary(&self, conv: &Conversation) -> ConvSummary {
        let mut s = ConvSummary {
            id: conv.id_hex(),
            name: conv.tlf_name_hint().to_string(),
            snippet: String::new(),
            unread: conv.unread(),
            read_upto: conv.read_msgid,
            last_ts: conv.mtime,
            is_team: conv.members_type == chat::MEMBERS_TEAM,
            channel: None,
            participants: vec![],
            error: None,
        };
        if let Err(e) = self.fill_summary(conv, &mut s).await {
            s.error = Some(e.to_string());
        }
        s
    }

    /// Verified name, participants, channel name and snippet.
    async fn fill_summary(&self, conv: &Conversation, s: &mut ConvSummary) -> Result<()> {
        let team = self.conv_team(conv, 0).await?;
        if team.implicit {
            let name = team.implicit_display_name()?;
            s.participants = name.split([',', '#']).map(String::from).collect();
            let me = &self.li.user.username;
            let others: Vec<&str> = s
                .participants
                .iter()
                .filter(|p| *p != me)
                .map(String::as_str)
                .collect();
            s.name = if others.is_empty() {
                me.clone()
            } else {
                others.join(",")
            };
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
        let ids: Vec<u64> = [
            newest(&snippet_types),
            newest(&[chat::MT_METADATA]).filter(|_| !team.implicit),
        ]
        .into_iter()
        .flatten()
        .collect();
        if ids.is_empty() {
            return Ok(());
        }
        let boxed = chat::get_messages(&self.rpc().await?, &conv.id, &ids).await?;
        for it in self.unbox(conv, &boxed).await?.items {
            match it.msg {
                Ok(m) => match m.body {
                    Body::Metadata { title } => s.channel = Some(title),
                    Body::Text { body, .. } => s.snippet = format!("{}: {body}", m.sender_name),
                    Body::Attachment { filename } => {
                        s.snippet = format!("{}: [attachment: {filename}]", m.sender_name)
                    }
                    Body::Join => s.snippet = format!("{} joined", m.sender_name),
                    Body::Leave => s.snippet = format!("{} left", m.sender_name),
                    _ => {}
                },
                Err(_) if it.id == ids[0] => s.snippet = "[unable to decrypt]".into(),
                Err(_) => {}
            }
        }
        Ok(())
    }

    async fn send(&self, conv_id: &[u8], outbox_id: &[u8; 16], text: &str) -> Result<ChatMessage> {
        let (conv, u) = self.recent(conv_id).await?;
        let cx = chat::SendCtx {
            conv: &conv,
            team: Some(&u.team),
            me: &self.li.user,
            device_id: &self.li.device_id,
            signer: &self.li.paper.sig,
            users: &u.users,
        };
        let body = chat::text_body(text);
        let rpc = self.rpc().await?;
        let item = chat::send(
            &rpc,
            &self.li.api,
            &cx,
            &u.items,
            outbox_id,
            chat::MT_TEXT,
            body,
        )
        .await?;
        u.render(std::slice::from_ref(&item))
            .pop()
            .ok_or_else(|| client_err("the sent message cannot be shown"))
    }

    /// A pushed activity: emit the new message (or the messages it changes) and the
    /// conversation's new summary.
    async fn on_activity(&self, a: chat::Activity) -> Result<()> {
        let (conv_id, boxed) = match a {
            chat::Activity::NewMessage { conv_id, boxed } => (conv_id, Some(boxed)),
            chat::Activity::ConvChanged { conv_id, .. } => (conv_id, None),
        };
        let conv = self.refresh_conversation(&conv_id).await?;
        let id = conv.id_hex();
        if let Some(boxed) = boxed {
            let u = self.unbox(&conv, std::slice::from_ref(&boxed)).await?;
            let targets = match u.items.first().map(|i| i.msg.as_ref().map(|m| &m.body)) {
                Some(Ok(Body::Edit { target, .. } | Body::Reaction { target, .. })) => {
                    vec![*target]
                }
                Some(Ok(Body::Delete { targets })) => targets.clone(),
                Some(Ok(Body::DeleteHistory { .. })) => vec![], // the GUI refetches on ConvUpdated
                _ => {
                    for m in u.render(&u.items) {
                        let _ = self.events.send(Event::NewMessage(id.clone(), m));
                    }
                    vec![]
                }
            };
            if !targets.is_empty() {
                let shown = self.thread(&conv_id).await?;
                for t in targets {
                    let m = shown.iter().find(|m| m.id == t).cloned();
                    let m = m.unwrap_or_else(|| ChatMessage {
                        id: t,
                        sender: String::new(),
                        sender_device: String::new(),
                        ts: 0,
                        body: MsgBody::Deleted,
                        edited: false,
                        verification: Verification::Verified,
                        reactions: vec![],
                    });
                    let _ = self.events.send(Event::NewMessage(id.clone(), m));
                }
            }
        }
        let _ = self
            .events
            .send(Event::ConvUpdated(self.summary(&conv).await));
        Ok(())
    }
}

/// Unboxed messages with what is needed to render them.
struct Unboxed {
    items: Vec<Item>,
    team: Arc<Team>,
    users: HashMap<String, User>,
}

impl Unboxed {
    fn render(&self, items: &[Item]) -> Vec<ChatMessage> {
        chat::render(items, Some(&self.team), &self.users)
            .into_iter()
            .map(to_chat_message)
            .collect()
    }
}

fn to_chat_message(s: chat::Shown) -> ChatMessage {
    let mut warnings = s.warnings;
    let body = match s.text {
        Ok(t) if s.placeholder => MsgBody::Placeholder(t),
        Ok(t) => MsgBody::Text(t),
        Err(e) => {
            warnings.insert(0, e);
            MsgBody::Placeholder("[unable to decrypt or verify this message]".into())
        }
    };
    ChatMessage {
        id: s.id,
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
    }
}

enum Lock {
    Locked,
    Unlocked {
        store: Arc<Store>,
        online: Option<Arc<Online>>,
    },
}

/// The GUI-facing client: a password vault holding one paper-key device, a self-reconnecting
/// chat connection and an event stream. Cheap to clone. Messages never touch the disk.
#[derive(Clone)]
pub struct Client {
    path: PathBuf,
    state: Arc<tokio::sync::Mutex<Lock>>,
    events: broadcast::Sender<Event>,
}

impl Client {
    pub fn new(vault_path: PathBuf) -> Client {
        Client {
            path: vault_path,
            state: Arc::new(tokio::sync::Mutex::new(Lock::Locked)),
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

    pub fn vault_state(&self) -> VaultPresence {
        if Vault::exists(&self.path) {
            VaultPresence::Locked
        } else {
            VaultPresence::Missing
        }
    }

    /// First run: create an empty vault (it is unlocked afterwards).
    pub async fn create_vault(&self, password: &str) -> Result<()> {
        let (path, pw) = (self.path.clone(), Zeroizing::new(password.to_string()));
        let vault = blocking(move || Vault::create(&path, &pw, &VaultState::default())).await?;
        self.set_unlocked(vault, VaultState::default()).await;
        Ok(())
    }

    /// Unlock the vault; returns the stored account, if any. The session starts on first use.
    pub async fn unlock(&self, password: &str) -> Result<Option<Account>> {
        let (path, pw) = (self.path.clone(), Zeroizing::new(password.to_string()));
        let (vault, data) = blocking(move || Vault::open(&path, &pw)).await?;
        let account = (!data.username.is_empty()).then(|| Account {
            username: data.username.clone(),
        });
        self.set_unlocked(vault, data).await;
        Ok(account)
    }

    async fn set_unlocked(&self, vault: Vault, data: VaultState) {
        let store = Arc::new(Store {
            vault: Mutex::new(vault),
            data: Mutex::new(data),
        });
        *self.state.lock().await = Lock::Unlocked {
            store,
            online: None,
        };
    }

    /// Log in with a paper key and remember the device in the vault.
    pub async fn login(&self, username: &str, paper_key: &str) -> Result<Account> {
        let mut st = self.state.lock().await;
        let Lock::Unlocked { store, online } = &mut *st else {
            return Err(client_err("the vault is locked"));
        };
        *online = None;
        let o = timed("login", self.start(store.clone(), username, paper_key)).await?;
        let phrase = SecretString::new(paper_key.trim().to_string());
        store.update(|d| {
            d.username = o.li.user.username.clone();
            d.uid = o.li.user.uid.clone();
            d.device_id = o.li.device_id.clone();
            d.paper_phrase = phrase;
            Ok(true)
        })?;
        let account = Account {
            username: o.li.user.username.clone(),
        };
        *online = Some(o);
        Ok(account)
    }

    async fn start(&self, store: Arc<Store>, username: &str, phrase: &str) -> Result<Arc<Online>> {
        let li = login_paper_key(username, phrase).await?;
        let stored = store.read(|d| d.uid.clone());
        if !stored.is_empty() && stored != li.user.uid {
            return Err(client_err(
                "the vault belongs to another account; log out first",
            ));
        }
        // Our own account is pinned like everyone else.
        if let Some(pin) = store.read(|d| d.user_pins.get(&li.user.uid).cloned())
            && li.user.eldest.as_ref().map(Kid::to_hex) != Some(pin)
        {
            return Err(Error::PinMismatch(format!(
                "eldest key of {} changed",
                li.user.username
            )));
        }
        store.update(|d| pin_user(d, &li.user))?;
        let session = li
            .api
            .session()
            .ok_or_else(|| client_err("no session"))?
            .clone();
        let (conn, mut rx) = ChatConn::spawn(session);
        let o = Arc::new(Online {
            li,
            store,
            conn,
            users: Cache::new(),
            teams: Cache::new(),
            convs: Default::default(),
            events: self.events.clone(),
        });
        // Ends when the connection (owned by `Online`) is dropped.
        let weak = Arc::downgrade(&o);
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                let Some(o) = weak.upgrade() else { return };
                match ev {
                    ConnEvent::State(s) => {
                        let _ = o.events.send(Event::Connection(s));
                    }
                    // A failure only loses this push; the GUI refetches on demand.
                    ConnEvent::Activity(a) => {
                        let _ = timed("push", o.on_activity(a)).await;
                    }
                }
            }
        });
        Ok(o)
    }

    /// The session, started from the vault's account if needed.
    async fn online(&self) -> Result<Arc<Online>> {
        let mut st = self.state.lock().await;
        let Lock::Unlocked { store, online } = &mut *st else {
            return Err(client_err("the vault is locked"));
        };
        if let Some(o) = online {
            return Ok(o.clone());
        }
        let (username, phrase) = store.read(|d| {
            let phrase = Zeroizing::new(d.paper_phrase.expose().to_string());
            (d.username.clone(), phrase)
        });
        if username.is_empty() {
            return Err(client_err("not logged in"));
        }
        let o = timed("login", self.start(store.clone(), &username, &phrase)).await?;
        *online = Some(o.clone());
        Ok(o)
    }

    /// Drop all secrets and the connection; `unlock` is needed again.
    pub async fn lock(&self) {
        *self.state.lock().await = Lock::Locked;
        let _ = self.events.send(Event::Connection(ConnState::Offline));
    }

    pub async fn change_password(&self, new_password: &str) -> Result<()> {
        let st = self.state.lock().await;
        let Lock::Unlocked { store, .. } = &*st else {
            return Err(client_err("the vault is locked"));
        };
        let (store, pw) = (store.clone(), Zeroizing::new(new_password.to_string()));
        blocking(move || {
            let data = store.data.lock().unwrap();
            store.vault.lock().unwrap().change_password(&pw, &data)
        })
        .await
    }

    /// Log out: lock and delete the vault (the paper key stays a device of the account).
    pub async fn logout(&self) -> Result<()> {
        self.lock().await;
        if Vault::exists(&self.path) {
            Vault::delete(&self.path)?;
        }
        Ok(())
    }

    /// All conversations, most recent first. Each is verified independently: a failure only
    /// sets that summary's `error`.
    pub async fn inbox(&self) -> Result<Vec<ConvSummary>> {
        let o = self.online().await?;
        timed("inbox", async {
            let convs = chat::get_inbox(&o.rpc().await?, &[]).await?;
            *o.convs.lock().unwrap() = convs.iter().map(|c| (c.id.clone(), c.clone())).collect();
            let mut tasks = tokio::task::JoinSet::new();
            for c in convs {
                let o = o.clone();
                tasks.spawn(async move { o.summary(&c).await });
            }
            let mut out = tasks.join_all().await;
            out.sort_by_key(|s| std::cmp::Reverse(s.last_ts));
            Ok(out)
        })
        .await
    }

    /// The newest messages of a conversation, oldest first.
    pub async fn thread(&self, conv: &str) -> Result<Vec<ChatMessage>> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        timed("thread", o.thread(&id)).await
    }

    /// Send a text. Calling again with the same `outbox_id` is a retry: it never posts twice.
    pub async fn send(&self, conv: &str, outbox_id: [u8; 16], text: &str) -> Result<ChatMessage> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        timed("send", o.send(&id, &outbox_id, text)).await
    }

    pub async fn mark_read(&self, conv: &str, upto: u64) -> Result<()> {
        let id = hex::decode(conv).map_err(client_err)?;
        let o = self.online().await?;
        timed("mark read", async {
            chat::mark_as_read(&o.rpc().await?, &id, upto).await
        })
        .await
    }
}

/// Run slow synchronous work (Argon2, file I/O) off the async threads.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f).await.map_err(client_err)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn cache_dedups_in_flight_loads_and_retries_failures() {
        let cache = Arc::new(Cache::<u32>::new());
        let loads = Arc::new(AtomicUsize::new(0));
        let get = |fail: bool| {
            let (cache, loads) = (cache.clone(), loads.clone());
            async move {
                cache
                    .get("k", || async move {
                        loads.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        if fail { Err(client_err("boom")) } else { Ok(7) }
                    })
                    .await
            }
        };
        assert!(get(true).await.is_err());
        let (a, b) = tokio::join!(get(false), get(false));
        assert_eq!((a.unwrap(), b.unwrap()), (7, 7));
        assert_eq!(loads.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn tails_only_move_forward() {
        let tail = |seqno, h: &str| ChainTail {
            seqno,
            hash: h.into(),
        };
        let mut t = BTreeMap::new();
        assert!(advance_tail(&mut t, "user:x".into(), tail(3, "c")).unwrap());
        assert!(!advance_tail(&mut t, "user:x".into(), tail(3, "c")).unwrap());
        assert!(advance_tail(&mut t, "user:x".into(), tail(2, "b")).is_err());
        assert!(advance_tail(&mut t, "user:x".into(), tail(3, "x")).is_err());
        assert!(advance_tail(&mut t, "user:x".into(), tail(4, "d")).unwrap());
        assert_eq!(t["user:x"], tail(4, "d"));
    }
}
