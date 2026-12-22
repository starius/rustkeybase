//! Chat read path (docs/protocol/chat.md): remote inbox/thread RPCs, V2 unboxing, bodies, and
//! applying edits/deletes/reactions for display.

use crate::api::Session;
use crate::crypto::{
    DhKey, KID_TYPE_DH, KID_TYPE_ED25519, Kid, SigningKey, derive_symmetric_key, dummy_signing_key,
    secretbox_open, sha256,
};
use crate::error::{Error, Result, decode_err};
use crate::msgpack::{self, Value};
use crate::rpc::{CALL_TIMEOUT, Rpc};
use crate::team::{Role, Team};
use crate::user::{KeyStatus, User, UserSource};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;
use zeroize::Zeroizing;

pub const TOPIC_CHAT: i64 = 1;
/// `TopicType_DEV`: bot command advertisements live in such conversations.
pub const TOPIC_DEV: i64 = 2;
/// A KBFS TLF conversation (keys from KBFS; not supported).
pub const MEMBERS_KBFS: i64 = 0;
pub const MEMBERS_TEAM: i64 = 1;
pub const MEMBERS_IMPTEAM: i64 = 2;
/// An implicit team upgraded from a KBFS TLF: older messages use the TLF's KBFS keys.
pub const MEMBERS_IMPTEAMUPGRADE: i64 = 3;
pub const VISIBILITY_PUBLIC: i64 = 1;
pub const VISIBILITY_PRIVATE: i64 = 2;
const HEADER_KEY_REASON: &str = "Keybase-Chat-Message-1";
const SIGNENCRYPT_PREFIX: &[u8] = b"Keybase-Chat-2";
pub(crate) const CHUNK: usize = 1 << 20;
pub(crate) const PACKET: usize = CHUNK + 16 + 64;
/// `keybase1.TeamApplication_CHAT`.
pub(crate) const TEAM_APP_CHAT: u8 = 2;
const INBOX_TIMEOUT: Duration = Duration::from_secs(120);

pub mod notifications;
pub mod retention;
mod system;
mod v1;

pub const MT_TEXT: i64 = 1;
pub const MT_ATTACHMENT: i64 = 2;
pub const MT_EDIT: i64 = 3;
pub const MT_DELETE: i64 = 4;
pub const MT_METADATA: i64 = 5;
pub const MT_TLFNAME: i64 = 6;
pub const MT_HEADLINE: i64 = 7;
pub const MT_ATTACHMENTUPLOADED: i64 = 8;
pub const MT_JOIN: i64 = 9;
pub const MT_LEAVE: i64 = 10;
pub const MT_SYSTEM: i64 = 11;
pub const MT_DELETEHISTORY: i64 = 12;
pub const MT_REACTION: i64 = 13;
/// A link preview of an earlier message (Go's `MessageType_UNFURL`).
pub const MT_UNFURL: i64 = 16;

fn chat_err(m: impl std::fmt::Display) -> Error {
    decode_err(format!("chat: {m}"))
}

// ---------------------------------------------------------------------------------------------
/// Gregor category of changes of our own keys.
pub const KEY_CHANGE_CATEGORY: &str = "user.key_change";
/// Gregor category of key rotation requests (`team.clkr`).
pub const CLKR_CATEGORY: &str = "team.clkr";

/// A gregor state item (server data).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GregorItem {
    pub msg_id: Vec<u8>,
    pub category: String,
    pub body: Vec<u8>,
}

/// A `team.clkr` body (`TeamCLKRMsg`, JSON): the team and the generation to rotate past.
pub fn parse_clkr(body: &[u8]) -> Option<(String, u32)> {
    let j: serde_json::Value = serde_json::from_slice(body).ok()?;
    let id = j["team_id"].as_str()?.to_lowercase();
    if id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let g = u32::try_from(j["generation"].as_u64()?).ok()?;
    Some((id, g))
}

/// The user's gregor items in categories starting with `prefix`
/// (`gregor.1.incoming.stateByCategoryPrefix`).
pub async fn gregor_state(
    rpc: &Rpc,
    uid: &str,
    device_id: &str,
    prefix: &str,
) -> Result<Vec<GregorItem>> {
    let arg = msgpack::map([
        ("uid", msgpack::bin(hex::decode(uid).map_err(chat_err)?)),
        (
            "deviceid",
            msgpack::bin(hex::decode(device_id).map_err(chat_err)?),
        ),
        (
            "timeOrOffset",
            msgpack::map([("time", Value::from(0)), ("offset", Value::from(0))]),
        ),
        ("categoryPrefix", Value::from(prefix)),
    ]);
    let res = rpc
        .call("gregor.1.incoming.stateByCategoryPrefix", arg, CALL_TIMEOUT)
        .await?;
    Ok(list(&res, "items")
        .iter()
        .filter_map(|im| {
            let item = field(im, "item")?;
            Some(GregorItem {
                msg_id: field(im, "md").map(|md| bytes(md, "msgID")).unwrap_or_default(),
                category: string(item, "category"),
                body: bytes(item, "body"),
            })
        })
        .collect())
}

/// Dismiss a gregor item (`FormMessageForDismissItem` + `gregor.1.incoming.consumeMessage`).
pub async fn gregor_dismiss(rpc: &Rpc, uid: &str, msg_id: &[u8]) -> Result<()> {
    let md = msgpack::map([
        ("uid", msgpack::bin(hex::decode(uid).map_err(chat_err)?)),
        (
            "msgID",
            msgpack::bin(crate::crypto::random_bytes::<16>().to_vec()),
        ),
        ("ctime", Value::from(0)),
        ("deviceID", Value::Nil),
        ("inBandMsgType", Value::from(0)),
    ]);
    let dismissal = msgpack::map([
        ("msgIDs", Value::Array(vec![msgpack::bin(msg_id.to_vec())])),
        ("ranges", Value::Array(vec![])),
    ]);
    let m = msgpack::map([(
        "ibm",
        msgpack::map([(
            "stateUpdate",
            msgpack::map([("md", md), ("dismissal", dismissal)]),
        )]),
    )]);
    rpc.call(
        "gregor.1.incoming.consumeMessage",
        msgpack::map([("m", m)]),
        CALL_TIMEOUT,
    )
    .await
    .map(drop)
}

// Value helpers (go-codec: missing and nil are the same; bytes may arrive as bin or str)

fn field<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    msgpack::get(v, k).filter(|v| !v.is_nil())
}
fn bytes(v: &Value, k: &str) -> Vec<u8> {
    match field(v, k) {
        Some(Value::Binary(b)) => b.clone(),
        Some(Value::String(s)) => s.as_bytes().to_vec(),
        _ => Vec::new(),
    }
}
fn uint(v: &Value, k: &str) -> u64 {
    field(v, k).and_then(Value::as_u64).unwrap_or(0)
}
fn int(v: &Value, k: &str) -> i64 {
    field(v, k).and_then(Value::as_i64).unwrap_or(0)
}
fn string(v: &Value, k: &str) -> String {
    field(v, k)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}
fn list<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    field(v, k)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}
fn uints(v: &Value, k: &str) -> Vec<u64> {
    list(v, k).iter().filter_map(Value::as_u64).collect()
}

/// Canonical form for comparing the unsigned and the signed header: nil, empty arrays and empty
/// bytes are "absent", strings compare as bytes, map keys are sorted.
fn norm(v: Option<&Value>) -> Value {
    match v {
        None | Some(Value::Nil) => Value::Nil,
        Some(Value::Array(a)) if a.is_empty() => Value::Nil,
        Some(Value::Binary(b)) if b.is_empty() => Value::Nil,
        Some(Value::String(s)) => Value::Binary(s.as_bytes().to_vec()),
        Some(Value::Array(a)) => Value::Array(a.iter().map(|x| norm(Some(x))).collect()),
        Some(Value::Map(m)) => {
            let mut m: Vec<_> = m
                .iter()
                .map(|(k, v)| (k.clone(), norm(Some(v))))
                .filter(|(_, v)| !v.is_nil())
                .collect();
            m.sort_by(|a, b| a.0.as_str().cmp(&b.0.as_str()));
            Value::Map(m)
        }
        Some(v) => v.clone(),
    }
}

// ---------------------------------------------------------------------------------------------
// Remote calls

/// `gregor.1.auth.authenticateSessionToken` with a NIST; the server must say we are `session.uid`.
pub async fn authenticate(rpc: &Rpc, session: &Session) -> Result<String> {
    let arg = msgpack::map([("session", Value::from(session.nist().as_str()))]);
    let res = match rpc
        .call(
            "gregor.1.auth.authenticateSessionToken",
            arg.clone(),
            CALL_TIMEOUT,
        )
        .await
    {
        Err(Error::Api { status, .. }) if status.code == crate::api::SC_BAD_SESSION => {
            session.reset_nist();
            rpc.call("gregor.1.auth.authenticateSessionToken", arg, CALL_TIMEOUT)
                .await?
        }
        r => r?,
    };
    if hex::encode(bytes(&res, "uid")) != session.uid {
        return Err(chat_err("chat server authenticated us as another user"));
    }
    Ok(string(&res, "username"))
}

/// One entry of `maxMsgSummaries` (server data, unverified).
#[derive(Clone, Debug)]
pub struct Summary {
    pub msg_id: u64,
    pub typ: i64,
    pub tlf_name: String,
    pub ctime: i64,
}

/// `ConversationStatus_MUTED`.
pub const CONV_STATUS_MUTED: i64 = 4;

#[derive(Clone, Debug)]
pub struct Conversation {
    pub id: Vec<u8>,
    pub tlfid: Vec<u8>,
    pub topic_type: i64,
    pub topic_id: Vec<u8>,
    pub members_type: i64,
    pub visibility: i64,
    pub status: i64,
    /// Per-device notification preferences (server metadata, synchronized across devices).
    pub notifications: notifications::ChatNotifications,
    /// Our membership status (0 active, 1 removed, 2 left, 3 preview, ...).
    pub member_status: i64,
    pub read_msgid: u64,
    pub max_msgid: u64,
    pub mtime: i64,
    /// The server's version of this conversation (`metadata.version`), raised by every
    /// change to it, its status (mute) and its notification settings included.
    pub version: u64,
    pub summaries: Vec<Summary>,
    /// Members who reset their accounts and wait to be let back in (`metadata.resetList`, hex
    /// uids; server data, unverified).
    pub reset_uids: Vec<String>,
    /// A KBFS-era conversation finalized because this user reset (`finalizeInfo.resetUser`;
    /// server data).
    pub finalized_by: Option<String>,
    /// The conversations this one replaced after a reset, and those that replaced it
    /// (`supersedes`, `supersededBy`; server data).
    pub supersedes: Vec<Vec<u8>>,
    pub superseded_by: Vec<Vec<u8>>,
    /// The conversation's and its team's retention policies (`convRetention`,
    /// `teamRetention`; server data, unsigned as in Go).
    pub retention: retention::Retention,
    /// Messages below this id were deleted by the retention policy (`expunge.upto`; server
    /// data: it only ever removes what the message cache holds).
    pub expunge_upto: u64,
}

impl Conversation {
    pub(crate) fn from_value(c: &Value) -> Result<Conversation> {
        let md = field(c, "metadata").ok_or_else(|| chat_err("conversation without metadata"))?;
        let triple =
            field(md, "idTriple").ok_or_else(|| chat_err("conversation without idTriple"))?;
        let ri = field(c, "readerInfo").cloned().unwrap_or(Value::Nil);
        let conv = Conversation {
            id: bytes(md, "conversationID"),
            tlfid: bytes(triple, "tlfid"),
            topic_type: int(triple, "topicType"),
            topic_id: bytes(triple, "topicID"),
            members_type: int(md, "membersType"),
            visibility: int(md, "visibility"),
            status: int(md, "status"),
            notifications: field(c, "notifications")
                .map(notifications::ChatNotifications::from_value)
                .unwrap_or_default(),
            member_status: int(&ri, "status"),
            read_msgid: uint(&ri, "readMsgid"),
            max_msgid: uint(&ri, "maxMsgid"),
            mtime: int(&ri, "mtime"),
            version: uint(md, "version"),
            summaries: list(c, "maxMsgSummaries")
                .iter()
                .map(|s| Summary {
                    msg_id: uint(s, "msgID"),
                    typ: int(s, "messageType"),
                    tlf_name: string(s, "tlfName"),
                    ctime: int(s, "ctime"),
                })
                .collect(),
            reset_uids: list(md, "resetList")
                .iter()
                .filter_map(|u| msgpack::as_bytes(u).ok())
                .filter(|u| u.len() == 16)
                .map(hex::encode)
                .collect(),
            finalized_by: field(md, "finalizeInfo")
                .map(|f| string(f, "resetUser"))
                .filter(|u| !u.is_empty()),
            supersedes: list(md, "supersedes")
                .iter()
                .map(|m| bytes(m, "conversationID"))
                .collect(),
            superseded_by: list(md, "supersededBy")
                .iter()
                .map(|m| bytes(m, "conversationID"))
                .collect(),
            retention: retention::Retention::from_conversation(c),
            expunge_upto: field(c, "expunge").map_or(0, |x| uint(x, "upto")),
        };
        if !derivable(&conv.tlfid, conv.topic_type, &conv.topic_id, &conv.id) {
            return Err(chat_err(format!(
                "conversation {} is not derived from its triple",
                hex::encode(&conv.id)
            )));
        }
        Ok(conv)
    }
    pub fn id_hex(&self) -> String {
        hex::encode(&self.id)
    }
    pub fn public(&self) -> bool {
        self.visibility == VISIBILITY_PUBLIC
    }
    /// Unread: a visible message past the read marker (Go's `IsUnread`; edits, reactions,
    /// deletions, ... don't count).
    pub fn unread(&self) -> bool {
        self.max_visible_msgid() > self.read_msgid
    }
    /// The newest visible message (Go's `MaxVisibleMsgID`, from the per-type newest-message
    /// summaries); `max_msgid` if the server sent none.
    pub fn max_visible_msgid(&self) -> u64 {
        const VISIBLE: [i64; 10] = [MT_TEXT, MT_ATTACHMENT, MT_JOIN, MT_LEAVE, MT_SYSTEM, 14, 15, 17, MT_HEADLINE, 18];
        if self.summaries.is_empty() {
            return self.max_msgid;
        }
        self.summaries
            .iter()
            .filter(|s| VISIBLE.contains(&s.typ))
            .map(|s| s.msg_id)
            .max()
            .unwrap_or(0)
    }
    /// The exploding lifetime (seconds) the retention policy forces on new messages here.
    pub fn forced_lifetime(&self) -> Option<u64> {
        self.retention
            .forced_lifetime()
            .filter(|_| retention::required_for(self.topic_type))
    }
    /// Server-claimed TLF name from the newest summary (display hint only).
    pub fn tlf_name_hint(&self) -> &str {
        self.summaries
            .iter()
            .max_by_key(|s| s.msg_id)
            .map_or("", |s| s.tlf_name.as_str())
    }
}

/// `ConversationIDTriple.Derivable`: sha256(tlfid || topicID || decimal topicType)[2..] == convID[2..].
pub(crate) fn derivable(tlfid: &[u8], topic_type: i64, topic_id: &[u8], conv_id: &[u8]) -> bool {
    let h = sha256(&[tlfid, topic_id, topic_type.to_string().as_bytes()].concat());
    conv_id.len() == 32 && h[2..] == conv_id[2..]
}

/// All chat conversations (`getInboxRemote`, paged), or only `conv_ids` if not empty.
pub async fn get_inbox(rpc: &Rpc, conv_ids: &[Vec<u8>]) -> Result<Vec<Conversation>> {
    let ids = (!conv_ids.is_empty()).then(|| {
        (
            "convIDs",
            Value::Array(conv_ids.iter().map(|c| msgpack::bin(c.clone())).collect()),
        )
    });
    query_inbox(rpc, TOPIC_CHAT, ids.into_iter().collect()).await
}

/// Conversations `conv_ids` of topic type `topic` (e.g. [`TOPIC_DEV`]), any membership status.
pub async fn get_inbox_topic(
    rpc: &Rpc,
    conv_ids: &[Vec<u8>],
    topic: i64,
) -> Result<Vec<Conversation>> {
    let ids = Value::Array(conv_ids.iter().map(|c| msgpack::bin(c.clone())).collect());
    let statuses = Value::Array((0..=5).map(Value::from).collect());
    query_inbox(
        rpc,
        topic,
        vec![("convIDs", ids), ("memberStatus", statuses)],
    )
    .await
}

/// Private implicit chats for a native team ID or an upgraded KBFS TLF ID, any status.
/// The caller binds the returned membership type and TLF to the verified team's chain.
pub async fn find_conversations(rpc: &Rpc, tlfid: &[u8]) -> Result<Vec<Conversation>> {
    let convs = query_inbox(
        rpc,
        TOPIC_CHAT,
        vec![
            ("tlfID", msgpack::bin(tlfid.to_vec())),
            ("tlfVisibility", Value::from(VISIBILITY_PRIVATE)),
            ("membersTypes", Value::Array(vec![MEMBERS_IMPTEAM.into(), MEMBERS_IMPTEAMUPGRADE.into()])),
            // An omitted/empty status only finds unfiled and favorite chats. Canonical
            // lookup must also find hidden, muted, blocked and reported conversations.
            ("status", Value::Array((0..=5).map(Value::from).collect())),
            (
                "memberStatus",
                Value::Array((0..=5).map(Value::from).collect()),
            ),
        ],
    )
    .await?;
    Ok(convs
        .into_iter()
        .filter(|c| {
            c.tlfid == tlfid
                && matches!(c.members_type, MEMBERS_IMPTEAM | MEMBERS_IMPTEAMUPGRADE)
                && c.topic_type == TOPIC_CHAT
                && c.visibility == VISIBILITY_PRIVATE
        })
        .collect())
}

/// `getInboxRemote` (paged) for chat conversations with extra query fields.
async fn query_inbox(
    rpc: &Rpc,
    topic: i64,
    mut extra: Vec<(&str, Value)>,
) -> Result<Vec<Conversation>> {
    // The documented remote default only returns unfiled/favorite chats. Keep muted and
    // hidden memberships in the local inbox too; the GUI filters hidden rows.
    // Canonical lookup deliberately supplies its own all-status selection.
    if !extra.iter().any(|(key, _)| *key == "status") {
        extra.push(("status", Value::Array([0, 1, 2, 4].into_iter().map(Value::from).collect())));
    }
    let mut out = Vec::new();
    let mut next: Option<Vec<u8>> = None;
    loop {
        let mut pag = vec![("num", Value::from(100))];
        if let Some(n) = &next {
            pag.push(("next", msgpack::bin(n.clone())));
        }
        let arg = msgpack::map([
            ("vers", Value::from(0)),
            (
                "query",
                msgpack::map(
                    [
                        ("topicType", Value::from(topic)),
                        ("computeActiveList", true.into()),
                        ("summarizeMaxMsgs", true.into()),
                    ]
                    .into_iter()
                    .chain(extra.iter().cloned()),
                ),
            ),
            ("pagination", msgpack::map(pag)),
        ]);
        let res = rpc
            .call("chat.1.remote.getInboxRemote", arg, INBOX_TIMEOUT)
            .await?;
        let full = field(&res, "inbox")
            .and_then(|i| field(i, "full"))
            .ok_or_else(|| chat_err("inbox reply without a full view"))?;
        for c in list(full, "conversations") {
            out.push(Conversation::from_value(c)?);
        }
        let pag = field(full, "pagination");
        match pag.map(|p| {
            (
                bytes(p, "next"),
                field(p, "last").and_then(Value::as_bool).unwrap_or(false),
            )
        }) {
            Some((n, false)) if !n.is_empty() && list(full, "conversations").len() == 100 => {
                next = Some(n)
            }
            _ => return Ok(out),
        }
    }
}

/// The newest `num` boxed messages of a conversation (newest first), and the cursor for older ones.
pub async fn get_thread(
    rpc: &Rpc,
    conv_id: &[u8],
    num: u32,
    next: Option<&[u8]>,
) -> Result<(Vec<Value>, Option<Vec<u8>>)> {
    get_thread_page(rpc, conv_id, num, next, None).await
}

async fn get_thread_page(
    rpc: &Rpc,
    conv_id: &[u8],
    num: u32,
    next: Option<&[u8]>,
    query: Option<Value>,
) -> Result<(Vec<Value>, Option<Vec<u8>>)> {
    let mut pag = vec![("num", Value::from(num))];
    if let Some(n) = next {
        pag.push(("next", msgpack::bin(n.to_vec())));
    }
    let mut args = vec![
        ("conversationID", msgpack::bin(conv_id.to_vec())),
        ("reason", Value::from(0)),
        ("pagination", msgpack::map(pag)),
    ];
    if let Some(query) = query {
        args.push(("query", query));
    }
    let arg = msgpack::map(args);
    let res = rpc
        .call("chat.1.remote.getThreadRemote", arg, CALL_TIMEOUT)
        .await?;
    let thread = field(&res, "thread").ok_or_else(|| chat_err("no thread in reply"))?;
    let more = field(thread, "pagination")
        .filter(|p| !field(p, "last").and_then(Value::as_bool).unwrap_or(false))
        .map(|p| bytes(p, "next"))
        .filter(|n| !n.is_empty());
    Ok((list(thread, "messages").to_vec(), more))
}

/// The newest `num` messages of the given types (`GetThreadQuery.messageTypes`), newest first.
pub async fn get_thread_typed(
    rpc: &Rpc,
    conv_id: &[u8],
    num: u32,
    types: &[i64],
) -> Result<Vec<Value>> {
    let query = msgpack::map([(
        "messageTypes",
        Value::Array(types.iter().map(|&t| Value::from(t)).collect()),
    )]);
    Ok(get_thread_page(rpc, conv_id, num, None, Some(query)).await?.0)
}

/// Up to `num` messages older than `before` (`ThreadPager`: the cursor is the msgpack-encoded id of
/// the oldest message held), newest first, and whether older ones may exist.
pub async fn get_thread_before(
    rpc: &Rpc,
    conv_id: &[u8],
    num: u32,
    before: u64,
) -> Result<(Vec<Value>, bool)> {
    let next = msgpack::encode(&Value::from(before));
    let (page, more) = get_thread(rpc, conv_id, num, Some(&next)).await?;
    // The server pages by id; anything not older is not ours to show here.
    let page: Vec<Value> = page
        .into_iter()
        .filter(|b| field(b, "serverHeader").is_some_and(|h| uint(h, "messageID") < before))
        .collect();
    let more = more.is_some() && !page.is_empty();
    Ok((page, more))
}

/// `updateTypingRemote`: tell the other members whether we are typing.
pub async fn update_typing(
    rpc: &Rpc,
    uid: &str,
    device_id: &str,
    conv_id: &[u8],
    typing: bool,
) -> Result<()> {
    let arg = msgpack::map([
        ("uid", msgpack::bin(hex::decode(uid).map_err(chat_err)?)),
        (
            "deviceID",
            msgpack::bin(hex::decode(device_id).map_err(chat_err)?),
        ),
        ("convID", msgpack::bin(conv_id.to_vec())),
        ("typing", Value::from(typing)),
    ]);
    rpc.call("chat.1.remote.updateTypingRemote", arg, CALL_TIMEOUT)
        .await
        .map(drop)
}

/// Badge counts per conversation: the `badge` (`UnreadUpdateFull`) of `syncAll`, as Go's gregor
/// client fetches on connect. Server-counted unread messages of visible types (no edits,
/// reactions, ...). With inbox version 0 the chat part of the reply is only a "clear".
pub async fn unread_counts(rpc: &Rpc, session: &Session) -> Result<HashMap<Vec<u8>, u32>> {
    Ok(unread_counts_all(rpc, session).await?.desktop)
}

/// Separate desktop-notifying badges and total unread visible messages. Notification
/// preferences can suppress the former while the latter remains nonzero.
#[derive(Clone, Debug, Default)]
pub struct UnreadCounts {
    pub desktop: HashMap<Vec<u8>, u32>,
    /// A complete modern per-device counter map was present for every update.
    pub(crate) desktop_complete: bool,
    pub(crate) total: UnreadTotalSnapshot,
}

/// Inbox ordering follows Go badges/badgestate.go at client commit
/// c0489b55f880fc64bf59108a996a359071d57b8b. Only CLEAR makes absent totals zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnreadSync { Current, Incremental, Clear }

#[derive(Clone, Debug, Default)]
pub(crate) struct UnreadTotalSnapshot {
    pub version: Option<u64>,
    pub sync: Option<UnreadSync>,
    pub ignore: Option<bool>,
    pub updates: Vec<UnreadTotalUpdate>,
}

#[derive(Clone, Debug)]
pub(crate) struct UnreadTotalUpdate {
    pub conv: Vec<u8>,
    pub total: Option<i64>,
    pub diff: bool,
}

pub async fn unread_counts_all(rpc: &Rpc, session: &Session) -> Result<UnreadCounts> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);
    let arg = msgpack::map([
        (
            "uid",
            msgpack::bin(hex::decode(&session.uid).map_err(chat_err)?),
        ),
        (
            "deviceID",
            msgpack::bin(hex::decode(&session.device_id).map_err(chat_err)?),
        ),
        ("session", Value::from(session.nist().as_str())),
        ("inboxVers", Value::from(0)),
        ("ctime", Value::from(now)),
        ("fresh", Value::from(false)),
        ("protVers", Value::from(1)),
        ("hostName", Value::from("")),
        ("summarizeMaxMsgs", Value::from(false)),
        ("participantsMode", Value::from(1)),
    ]);
    let res = rpc
        .call("chat.1.remote.syncAll", arg, INBOX_TIMEOUT)
        .await?;
    let badge = field(&res, "badge").ok_or_else(|| chat_err("syncAll without badge"))?;
    Ok(unread_snapshot(badge))
}

/// Request a full badge snapshot on the authenticated connection. syncAll can
/// return incremental badges even at inbox version zero. The caller checks coverage.
pub(crate) async fn unread_badge_snapshot(rpc: &Rpc) -> Result<UnreadCounts> {
    let badge = rpc.call(
        "chat.1.remote.GetUnreadUpdateFull",
        msgpack::map([("inboxVers", Value::from(0))]),
        INBOX_TIMEOUT,
    ).await?;
    Ok(unread_snapshot(&badge))
}

fn unread_snapshot(badge: &Value) -> UnreadCounts {
    let updates_valid = matches!(field(badge, "updates"), Some(Value::Array(_) | Value::Nil));
    let mut counts = UnreadCounts {
        desktop_complete: updates_valid && list(badge, "updates").iter().all(|update| matches!(field(update, "unreadNotifyingMessages"), Some(Value::Map(_)))),
        total: UnreadTotalSnapshot {
            version: field(badge, "inboxVers").and_then(Value::as_u64),
            sync: match field(badge, "inboxSyncStatus").and_then(Value::as_i64) {
                Some(0) if updates_valid => Some(UnreadSync::Current),
                Some(1) if updates_valid => Some(UnreadSync::Incremental),
                Some(2) if updates_valid => Some(UnreadSync::Clear),
                _ => None,
            },
            ignore: field(badge, "ignore").and_then(Value::as_bool),
            updates: Vec::new(),
        },
        ..UnreadCounts::default()
    };
    for update in list(badge, "updates") {
        if let Some((id, n, diff)) = unread_update(update) {
            counts.desktop.insert(id.clone(), n.clamp(0, u32::MAX as i64) as u32);
            counts.total.updates.push(UnreadTotalUpdate { conv: id, total: unread_total(update), diff });
        }
    }
    counts
}

fn unread_total(u: &Value) -> Option<i64> {
    field(u, "unreadMessages")
        .or_else(|| field(u, "UnreadMessages"))
        .and_then(Value::as_i64)
}

/// `(convID, badge count, diff)` of an `UnreadUpdate`. The badge counts the messages that notify
/// on desktop (`unreadNotifyingMessages[DESKTOP]`, as Go's badger); with `diff` it is a signed
/// delta (reads decrement it).
fn unread_update(u: &Value) -> Option<(Vec<u8>, i64, bool)> {
    let id = bytes(u, "convID");
    const DESKTOP: u64 = 0;
    let notifying = match field(u, "unreadNotifyingMessages") {
        Some(Value::Map(m)) => m
            .iter()
            .find(|(k, _)| k.as_u64() == Some(DESKTOP))
            .and_then(|(_, v)| v.as_i64())
            .or(Some(0)),
        _ => None,
    };
    let n = notifying.or_else(|| unread_total(u))?;
    let diff = field(u, "diff").and_then(Value::as_bool).unwrap_or(false);
    (!id.is_empty()).then_some((id, n, diff))
}

/// Specific messages by id (`getMessagesRemote`).
pub async fn get_messages(rpc: &Rpc, conv_id: &[u8], ids: &[u64]) -> Result<Vec<Value>> {
    let arg = msgpack::map([
        ("conversationID", msgpack::bin(conv_id.to_vec())),
        (
            "messageIDs",
            Value::Array(ids.iter().map(|&i| i.into()).collect()),
        ),
    ]);
    let res = rpc
        .call("chat.1.remote.getMessagesRemote", arg, CALL_TIMEOUT)
        .await?;
    Ok(list(&res, "msgs").to_vec())
}

/// At most ten history calls including the recent posting page. An older
/// reaction and its parent share this allowance.
pub(crate) const ACTION_TARGET_CALLS: usize = 9;

/// Fetch only the missing action targets, then their superseders and any
/// deletes of those superseders. Server hints select IDs, never authorize
/// changes. The caller verifies the returned records like any history page.
pub(crate) async fn get_action_targets(
    rpc: &Rpc, conv_id: &[u8], recent: &[Item], targets: &[u64], for_delete: bool,
    budget: &mut usize,
) -> Result<Vec<Value>> {
    let mut have: BTreeSet<u64> = recent.iter().map(|i| i.id).collect();
    let mut want: BTreeSet<u64> = targets.iter().copied().collect();
    let mut boxed = Vec::new();
    for depth in 0..=2 {
        let missing: Vec<_> = want.difference(&have).copied().collect();
        if missing.is_empty() { break; }
        let calls = missing.len().div_ceil(100);
        if calls > *budget { return Err(chat_err("too many related messages to verify")); }
        *budget -= calls;
        let start = boxed.len();
        for chunk in missing.chunks(100) {
            for b in get_messages(rpc, conv_id, chunk).await? {
                let id = field(&b, "serverHeader").map_or(0, |h| uint(h, "messageID"));
                if !chunk.contains(&id) || !have.insert(id) {
                    return Err(chat_err("unexpected message in history response"));
                }
                boxed.push(b);
            }
        }
        // An absent original is reported by the normal unavailable-target
        // checks. Do not act on an original missing a named change.
        if depth > 0 && missing.iter().any(|id| !have.contains(id)) {
            return Err(chat_err("a related message could not be fetched"));
        }
        want = superseder_ids(&boxed[start..]);
    }

    // supersededBy names only the latest edit. Like getAllDeletedEdits,
    // a delete also needs earlier edits and attachment uploads since just
    // before the original. Keep this filtered query within the same budget.
    if for_delete && let [target] = targets
        && let Some(h) = boxed.iter().filter_map(|b| field(b, "serverHeader"))
            .find(|h| uint(h, "messageID") == *target)
    {
        let query = msgpack::map([
            ("markAsRead", false.into()),
            ("messageTypes", Value::Array(vec![MT_EDIT.into(), MT_ATTACHMENTUPLOADED.into()])),
            ("after", int(h, "ctime").saturating_sub(2000).into()),
        ]);
        let mut next = None;
        loop {
            if *budget == 0 { return Err(chat_err("too many related messages to verify")); }
            *budget -= 1;
            let (page, more) = get_thread_page(rpc, conv_id, 100, next.as_deref(), Some(query.clone())).await?;
            if page.len() > 100 { return Err(chat_err("oversized history response")); }
            let mut reached_target = false;
            for b in page {
                let id = field(&b, "serverHeader").map_or(0, |h| uint(h, "messageID"));
                if id == 0 { return Err(chat_err("missing message ID in history response")); }
                if id <= *target {
                    reached_target = true;
                } else if have.insert(id) {
                    boxed.push(b);
                }
            }
            if reached_target || more.is_none() { break; }
            next = more;
        }
    }
    Ok(boxed)
}

/// Uids of the (claimed) senders of boxed messages: the users to load before unboxing.
/// The uids to load for unboxing and showing `boxed`: senders, and the restricted bots messages
/// were keyed for (shown as "encrypted for @bot").
pub fn sender_uids(boxed: &[Value]) -> BTreeSet<String> {
    boxed
        .iter()
        .filter_map(|m| field(m, "clientHeader"))
        .flat_map(|h| [bytes(h, "sender"), bytes(h, "b")])
        .map(hex::encode)
        .filter(|u| u.len() == 32)
        .collect()
}

/// The claimed (unverified) sender uid of a boxed message.
pub fn claimed_sender(boxed: &Value) -> Option<String> {
    let uid = hex::encode(bytes(field(boxed, "clientHeader")?, "sender"));
    (uid.len() == 32).then_some(uid)
}

/// The claimed sender of `boxed` if it is in `users` but none of its incarnations has the
/// claimed device, or the key that signed the header (unless it is the dummy key of pairwise
/// MACs): the sender may have added that device since it was loaded. Then the sender is
/// reloaded past the cache and the message tried again, as Go's `CheckKIDForUID` does.
pub fn unknown_sender_key(boxed: &Value, users: &HashMap<String, User>) -> Option<String> {
    let ch = field(boxed, "clientHeader")?;
    let uid = claimed_sender(boxed)?;
    let device = hex::encode(bytes(ch, "senderDevice"));
    let user = users.get(&uid)?;
    let incarnations = || std::iter::once(user).chain(user.past.iter());
    let known_device = incarnations().any(|u| u.devices.contains_key(&device));
    let known_key = match Kid::from_bytes(bytes(boxed, "verifyKey")) {
        Ok(k) if k != dummy_signing_key().kid() => incarnations().any(|u| u.keys.contains_key(&k)),
        _ => true,
    };
    (!known_device || !known_key).then_some(uid)
}

/// The failed items of `boxed` whose cached sender lacks their device or key
/// ([`unknown_sender_key`]): each such sender is reloaded once with `reload` (past the cache),
/// and if its chain moved, it replaces the copy in `users`. Returns the indices of the items
/// to unbox again: all of those senders' items, the verified ones too (their revocation and
/// reset decisions were made against the old snapshot).
pub async fn reload_unknown_senders<F: std::future::Future<Output = Option<User>>>(
    items: &[Item],
    boxed: &[Value],
    users: &mut HashMap<String, User>,
    reload: impl Fn(String) -> F,
) -> Vec<usize> {
    let stale: BTreeSet<String> = items
        .iter()
        .zip(boxed)
        .filter(|(it, _)| it.msg.is_err())
        .filter_map(|(_, b)| unknown_sender_key(b, users))
        .collect();
    let mut moved = BTreeSet::new();
    for uid in stale {
        if let Some(u) = reload(uid.clone()).await
            && u.uid == uid
            && users.get(&uid).is_none_or(|old| old.version() != u.version() && u.not_older_than(&old.version()))
        {
            users.insert(uid.clone(), u);
            moved.insert(uid);
        }
    }
    items
        .iter()
        .zip(boxed)
        .enumerate()
        .filter(|(_, (_, b))| claimed_sender(b).is_some_and(|u| moved.contains(&u)))
        .map(|(i, _)| i)
        .collect()
}

// ---------------------------------------------------------------------------------------------
// signencrypt (chat/signencrypt/codec.go)

/// Contains the encryption key, hence zeroizing.
pub(crate) fn signencrypt_input(
    prefix: &[u8],
    key: &[u8; 32],
    nonce: &[u8; 24],
    chunk: &[u8],
) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([prefix, b"\0", key, nonce, &Sha512::digest(chunk)].concat())
}

pub(crate) fn chunk_nonce(nonce: &[u8; 16], i: u64) -> [u8; 24] {
    let mut n = [0; 24];
    n[..16].copy_from_slice(nonce);
    n[16..].copy_from_slice(&i.to_be_bytes());
    n
}

/// `OpenWhole`: full packets of exactly `C+80` bytes, then exactly one terminal packet shorter
/// than that (possibly an empty chunk, 80 bytes). Every chunk's signature binds key, nonce and
/// the chunk's SHA-512.
pub fn signencrypt_open(
    sealed: &[u8],
    key: &[u8; 32],
    verify: &Kid,
    prefix: &[u8],
    nonce: &[u8; 16],
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = sealed;
    for i in 0.. {
        let n = rest.len().min(PACKET);
        let terminal = rest.len() < PACKET;
        let cn = chunk_nonce(nonce, i);
        let signed = secretbox_open(key, &cn, &rest[..n])
            .map_err(|_| chat_err("signencrypt: bad secretbox"))?;
        if signed.len() < 64 {
            return Err(chat_err("signencrypt: short packet"));
        }
        let (sig, chunk) = signed.split_at(64);
        verify.verify(
            &signencrypt_input(prefix, key, &cn, chunk),
            sig.try_into().unwrap(),
        )?;
        out.extend_from_slice(chunk);
        rest = &rest[n..];
        if terminal {
            return Ok(out);
        }
    }
    unreachable!()
}

/// The sealing side, for tests and (later) sending.
pub fn signencrypt_seal(
    msg: &[u8],
    key: &[u8; 32],
    signer: &SigningKey,
    prefix: &[u8],
    nonce: &[u8; 16],
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunks: Vec<&[u8]> = msg.chunks(CHUNK).collect();
    if msg.len().is_multiple_of(CHUNK) {
        chunks.push(&[]);
    }
    for (i, chunk) in chunks.into_iter().enumerate() {
        let cn = chunk_nonce(nonce, i as u64);
        let sig = signer.sign(&signencrypt_input(prefix, key, &cn, chunk));
        out.extend(crate::crypto::secretbox_seal(
            key,
            &cn,
            &[&sig[..], chunk].concat(),
        ));
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Unboxing (chat/boxer.go unboxV2orV3orV4)

/// Message content after unboxing (signed body).
#[derive(Clone, Debug, PartialEq)]
pub enum Body {
    Text {
        body: String,
        reply_to: Option<u64>,
    },
    Attachment(Box<crate::attachments::Attachment>),
    /// Legacy second phase of an upload: replaces the assets of attachment `target`.
    AttachmentUploaded {
        target: u64,
        attachment: Box<crate::attachments::Attachment>,
    },
    Edit {
        target: u64,
        body: String,
    },
    Delete {
        targets: Vec<u64>,
    },
    Reaction {
        target: u64,
        emoji: String,
    },
    Metadata {
        title: String,
    },
    Headline {
        headline: String,
    },
    Join,
    Leave,
    DeleteHistory {
        upto: u64,
    },
    /// Body removed by the server (deleted/expunged).
    Deleted,
    /// An exploding message past its explosion time: not decrypted (or its body purged).
    Exploded,
    /// A nil body (e.g. the TLFNAME message that starts a conversation).
    Empty,
    /// A system message (team created, new channel, member added, ...) as display text.
    System {
        text: String,
    },
    /// A type we do not render (unfurl, payments, ...).
    Unsupported {
        typ: i64,
    },
}

#[derive(Clone, Debug)]
pub struct Message {
    pub id: u64,
    /// Server time (ms), unsigned.
    pub ctime: i64,
    pub typ: i64,
    pub sender_uid: String,
    pub sender_device: String,
    /// From the sender's verified sigchain.
    pub sender_name: String,
    pub device_name: String,
    /// The signing device key was revoked after this message was sent.
    pub revoked_later: bool,
    /// Sent with a key of the sender's account from before it was reset (Go accepts it as
    /// "deleted", revoked since the beginning of time).
    pub past_incarnation: bool,
    /// First seqno of the sender's incarnation whose key signed the message: with the uid, the
    /// user version (`uid%seqno`) that team roles are checked against.
    pub sender_eldest_seqno: u64,
    pub body: Body,
    pub header_hash: [u8; 32],
    pub body_hash: Option<[u8; 32]>,
    pub prev: Vec<(u64, [u8; 32])>,
    /// Client-chosen outbox id (signed), used to recognise our own retried sends.
    pub outbox_id: Vec<u8>,
    /// Hex uid of the restricted bot this message was also encrypted for (signed `botUID`).
    pub bot_uid: Option<String>,
}

/// A thread entry: a verified message or the reason it could not be unboxed.
#[derive(Clone, Debug)]
pub struct Item {
    pub id: u64,
    pub ctime: i64,
    pub msg: std::result::Result<Message, String>,
    /// Set for exploding messages (from the header: signed, and verified if `msg` is `Ok`).
    pub explode: Option<Explode>,
    /// For an `Err` whose header was authenticated (signature or pairwise MAC checked, sender
    /// key valid) but whose exploding body has no key here: (username, device name).
    pub sender: Option<(String, String)>,
    /// Cache provenance: the body contains this applied edit's text, or a failure still
    /// requires that edit before a fetched original is safe to show. Set from trusted cache
    /// metadata, never from a network message's claims about what it changes.
    pub cached_edit: Option<u64>,
}

impl Item {
    /// Wipe the plaintext this item holds (texts, edits, captions), for an item that is dropped
    /// from memory.
    pub fn wipe(&mut self) {
        if let Ok(m) = &mut self.msg {
            m.wipe_body(Body::Empty);
        }
    }
}

impl Message {
    /// Wipe the plaintext of the body (texts, edits, captions, system texts) and replace it with
    /// `with`.
    pub fn wipe_body(&mut self, with: Body) {
        use zeroize::Zeroize;
        match &mut self.body {
            Body::Text { body, .. } | Body::Edit { body, .. } => body.zeroize(),
            Body::Headline { headline } => headline.zeroize(),
            Body::Metadata { title } => title.zeroize(),
            Body::System { text } => text.zeroize(),
            Body::Reaction { emoji, .. } => emoji.zeroize(),
            Body::Attachment(a) | Body::AttachmentUploaded { attachment: a, .. } => {
                a.object.title.zeroize();
                a.object.filename.zeroize();
            }
            _ => {}
        }
        self.body = with;
    }
}

/// The messages a verified message changes (edits, reactions, uploads, deletes), by the ids in
/// its signed body.
pub fn targets(m: &Message) -> Vec<u64> {
    match &m.body {
        Body::Edit { target, .. }
        | Body::Reaction { target, .. }
        | Body::AttachmentUploaded { target, .. } => vec![*target],
        Body::Delete { targets } => targets.clone(),
        _ => vec![],
    }
}

/// The ids of the messages the server says supersede `boxed` (`supersededBy`: the latest edit
/// or delete; `r`: reactions), as Go's supersedes transform fetches them. Server data: what
/// they claim is checked when they are unboxed and applied by [`render`].
pub fn superseder_ids(boxed: &[Value]) -> BTreeSet<u64> {
    boxed
        .iter()
        .filter_map(|b| field(b, "serverHeader"))
        .flat_map(|h| std::iter::once(uint(h, "supersededBy")).chain(uints(h, "r")))
        .filter(|&id| id > 0)
        .collect()
}

/// The items among `items` that a page of messages `page` is rendered with: the page, the
/// parents its replies quote, the superseders (edits, reactions, uploads, deletes) of those, the
/// deletes of the superseders, and delete-history markers. Rendering a page with these shows it
/// as rendering everything would.
pub fn related(items: &BTreeMap<u64, Item>, page: &BTreeSet<u64>) -> Vec<Item> {
    let mut want = page.clone();
    for id in page {
        if let Some(Ok(Message {
            body: Body::Text {
                reply_to: Some(p), ..
            },
            ..
        })) = items.get(id).map(|i| &i.msg)
        {
            want.insert(*p);
        }
    }
    let first = want.first().copied().unwrap_or(0);
    // Superseders, then deletes of superseders; both are newer than what they change.
    for _ in 0..2 {
        let add: Vec<u64> = items
            .range(first..)
            .filter(|(id, _)| !want.contains(id))
            .filter_map(|(id, i)| {
                let m = i.msg.as_ref().ok()?;
                let hit = matches!(m.body, Body::DeleteHistory { .. })
                    || targets(m).iter().any(|t| want.contains(t));
                hit.then_some(*id)
            })
            .collect();
        if add.is_empty() {
            break;
        }
        want.extend(add);
    }
    want.iter().filter_map(|id| items.get(id).cloned()).collect()
}

/// When an exploding message explodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Explode {
    /// Signed lifetime (seconds).
    pub lifetime: u64,
    /// Team EK generation of the body key.
    pub generation: u64,
    /// Explosion time on the local clock (ms): `rtime + min(l, l - (server now - ctime))`
    /// (`chat1.Etime`), `rtime` being when we received it.
    pub etime: i64,
}

/// `ShowExplosionLifetime`: an exploded message's ash line stays this long (ms).
pub const SHOW_EXPLOSION_MS: i64 = 7 * 86_400_000;

/// The local clock (ms).
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// Keys for exploding messages (docs/protocol/ephemeral.md §5).
pub struct EkKeys<'a> {
    /// Our device's encryption key: pairwise MACs addressed to us.
    pub device_dh: Option<&'a DhKey>,
    /// Team EK seeds by generation, or why a generation is not available to us.
    pub team: HashMap<u64, std::result::Result<Zeroizing<[u8; 32]>, String>>,
    /// The local time the messages are received at (`rtime`, ms).
    pub now: i64,
    /// Earlier absolute deadlines recorded for these message IDs in this session.
    pub deadlines: BTreeMap<u64, i64>,
    /// When our device was added (ms), to explain messages from before it.
    pub device_ctime: i64,
}

impl EkKeys<'_> {
    /// No ephemeral keys: exploding messages are unavailable (but explode on time).
    pub fn none() -> EkKeys<'static> {
        EkKeys {
            device_dh: None,
            team: HashMap::new(),
            now: now_ms(),
            deadlines: BTreeMap::new(),
            device_ctime: 0,
        }
    }

    fn explode_of(&self, boxed: &Value) -> Option<Explode> {
        let mut explode = explode_of(boxed, self.now)?;
        let id = field(boxed, "serverHeader").map(|header| uint(header, "messageID")).unwrap_or_default();
        if let Some(&earlier) = self.deadlines.get(&id) { explode.etime = explode.etime.min(earlier); }
        Some(explode)
    }

    fn unavailable(&self, ctime: i64) -> Error {
        let why = if self.device_dh.is_none() {
            NO_DEVICE_KEY
        } else if ctime < self.device_ctime {
            crate::ephemeral::DEVICE_AFTER
        } else {
            NOT_FOR_THIS_DEVICE
        };
        Error::Ephemeral(format!("{} {why}", crate::ephemeral::UNAVAILABLE))
    }
}

/// Why this device has no key for an exploding message (after `UNAVAILABLE`).
const NO_DEVICE_KEY: &str = "on this device";
const NOT_FOR_THIS_DEVICE: &str = "to this device";

/// Whether an unboxing error only says that this device has no key for an exploding message
/// (none boxed or MAC'd for it, or no device keys at all), not that anything failed to verify.
pub fn no_key_here(e: &str) -> bool {
    let Some(why) = e.strip_prefix(crate::ephemeral::UNAVAILABLE) else { return false };
    why.strip_prefix(' ')
        .is_some_and(|why| [NO_DEVICE_KEY, crate::ephemeral::DEVICE_AFTER, NOT_FOR_THIS_DEVICE].contains(&why))
        || why.strip_prefix(": ") == Some(crate::client::EXPLODING_PAPER_ONLY)
}

/// The explosion time of a boxed message, if it is exploding (`em` in its client header).
pub fn explode_of(boxed: &Value, now: i64) -> Option<Explode> {
    let em = norm(field(boxed, "clientHeader").and_then(|ch| field(ch, "em")));
    if em.is_nil() {
        return None;
    }
    let sh = field(boxed, "serverHeader").cloned().unwrap_or(Value::Nil);
    let lifetime = uint(&em, "l");
    let life = (lifetime as i64).saturating_mul(1000);
    let remaining = life.saturating_sub(int(&sh, "n").saturating_sub(int(&sh, "ctime")));
    Some(Explode {
        lifetime,
        generation: uint(&em, "g"),
        etime: now.saturating_add(remaining.min(life)),
    })
}

/// The team EK generations needed to read the not yet exploded messages of `boxed`.
pub fn ephemeral_generations(boxed: &[Value], now: i64) -> BTreeSet<u64> {
    boxed
        .iter()
        .filter_map(|b| explode_of(b, now))
        .filter(|x| x.etime > now)
        .map(|x| x.generation)
        .collect()
}

/// `pm`: device encryption KID (hex) -> MAC.
fn pairwise_macs(ch: &Value) -> Result<Vec<(String, Vec<u8>)>> {
    match norm(field(ch, "pm")) {
        Value::Nil => Ok(vec![]),
        Value::Map(m) => m
            .iter()
            .map(|(k, v)| {
                let k = k.as_str().ok_or_else(|| chat_err("bad pairwise MAC key"))?;
                Ok((k.to_lowercase(), msgpack::as_bytes(v)?))
            })
            .collect(),
        _ => Err(chat_err("bad pairwise MACs")),
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Where conversation keys come from.
pub enum Keys<'a> {
    Team(&'a Team),
    /// Public conversations use the all-zero key at generation 1.
    Public,
}

/// The key a message of `conv` is encrypted with at `generation` (Go's `FindForDecryption`):
/// zero for public conversations, the team's chat key (or the restricted bot's teambot key),
/// or for a conversation upgraded from KBFS a legacy KBFS key kept in its team
/// (`kbfsCryptKeysUsed` unset or true, `getEffectiveMembersType`).
fn base_key(
    keys: &Keys,
    conv: &Conversation,
    ch: &Value,
    generation: u32,
    bot_uid: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    match keys {
        // The zero key only for conversations that are public by the server's flag, the
        // (public-team) TLF id, and the signed header's tlfPublic (compared later).
        Keys::Public => {
            if !conv.public() || !matches!(conv.tlfid.last(), Some(0x2e | 0x2f)) {
                return Err(chat_err("public key for a private conversation"));
            }
            if generation != 1 {
                return Err(chat_err("public message with key generation != 1"));
            }
            Ok(Zeroizing::new([0; 32]))
        }
        Keys::Team(t) => {
            let kbfs_flag = field(ch, "kbfsCryptKeysUsed").and_then(Value::as_bool);
            if conv.public() || t.public {
                return Err(chat_err("conversation key source mismatch"));
            }
            if conv.members_type == MEMBERS_IMPTEAMUPGRADE {
                if !t.implicit || !t.kbfs_tlf_ids.contains(&hex::encode(&conv.tlfid)) {
                    return Err(chat_err("conversation is not a TLF of its team"));
                }
                if kbfs_flag != Some(false) {
                    if !bot_uid.is_empty() {
                        return Err(chat_err("KBFS-keyed message for a bot"));
                    }
                    return Ok(Zeroizing::new(*t.kbfs_chat_key(generation)?));
                }
            } else if hex::encode(&conv.tlfid) != t.id {
                return Err(chat_err("conversation key source mismatch"));
            } else if kbfs_flag == Some(true) {
                return Err(chat_err("KBFS-keyed message in a team conversation"));
            }
            let app = t.chat_key(generation)?;
            Ok(if bot_uid.is_empty() {
                Zeroizing::new(*app)
            } else {
                crate::crypto::teambot_key(app, bot_uid, TEAM_APP_CHAT)
            })
        }
    }
}

impl<'a> Keys<'a> {
    /// The key source of `conv` with its verified team `team`.
    pub fn of(conv: &Conversation, team: &'a Team) -> Keys<'a> {
        if conv.public() {
            Keys::Public
        } else {
            Keys::Team(team)
        }
    }
}

/// The newest team key generation `boxed` (messages of `conv`) need: none for public
/// conversations and for KBFS-keyed messages (their generations are KBFS ones).
pub fn team_generation_needed(conv: &Conversation, boxed: &[Value]) -> u32 {
    if conv.public() {
        return 0;
    }
    boxed
        .iter()
        .filter(|b| {
            let kbfs = field(b, "clientHeader")
                .and_then(|ch| field(ch, "kbfsCryptKeysUsed"))
                .and_then(Value::as_bool);
            conv.members_type != MEMBERS_IMPTEAMUPGRADE || kbfs == Some(false)
        })
        .filter_map(|b| field(b, "keyGeneration").and_then(Value::as_u64))
        .max()
        .unwrap_or(0) as u32
}

/// How a message's sender key checked out.
struct SenderKey<'a> {
    device: &'a crate::user::Device,
    revoked_later: bool,
    past_incarnation: bool,
    /// `subchain_start` of the incarnation the key belongs to.
    eldest_seqno: u64,
}

/// `ValidSenderKey` plus the device binding: `key` (a sibkey, or with pairwise MACs the device's
/// encryption subkey) of the sender's current incarnation, else of an incarnation from before an
/// account reset (Go's `CheckKID` "deleted" keys), must belong to `device_id` and must not have
/// been revoked at or before the (server-supplied) `ctime`.
fn check_sender_key<'a>(
    user: &'a User,
    key: &Kid,
    sibkey: bool,
    device_id: &str,
    ctime: i64,
) -> Result<SenderKey<'a>> {
    let (inc, ki, past_incarnation) = std::iter::once((user, false))
        .chain(user.past.iter().rev().map(|u| (u, true)))
        .find_map(|(u, past)| {
            u.keys
                .get(key)
                .filter(|k| k.sibkey == sibkey)
                .map(|k| (u, k, past))
        })
        .ok_or_else(|| chat_err(format!("sender key not found for {}", user.username)))?;
    let device = inc
        .device_of(key)
        .filter(|d| d.id == device_id)
        .ok_or_else(|| chat_err("sender key does not belong to the sender device"))?;
    Ok(SenderKey {
        device,
        revoked_later: key_valid_at(ki, ctime)?,
        past_incarnation,
        eldest_seqno: inc.subchain_start,
    })
}

/// The sender-key rule at a message's (server-supplied) `ctime`: valid if active, or revoked
/// after `ctime` (then `true`: revoked later); an error if revoked at or before it.
fn key_valid_at(ki: &crate::user::KeyInfo, ctime: i64) -> Result<bool> {
    match (ki.status, ki.revoked_at) {
        (KeyStatus::Active, _) => Ok(false),
        (KeyStatus::Revoked, Some((_, at))) if at.saturating_mul(1000) > ctime => Ok(true),
        _ => Err(chat_err("key invalid for sender at message ctime")),
    }
}

/// A verified item checked again against a newer snapshot of its sender in `users` (a device
/// revoked, an account reset since it was verified), with the rule unboxing applies
/// ([`key_valid_at`]) to the keys of its device in the incarnation that sent it: a key revoked
/// at or before the message's time turns it into the failure a fresh unbox gives; a later
/// revocation or reset only adds the warning flags. A snapshot without that incarnation or
/// device (older than the one it was verified with) changes nothing; flags are never cleared.
pub fn recheck_sender(it: &mut Item, users: &HashMap<String, User>) {
    let Ok(m) = &mut it.msg else { return };
    let Some(u) = users.get(&m.sender_uid) else { return };
    let Some((inc, past)) = std::iter::once((u, false))
        .chain(u.past.iter().rev().map(|p| (p, true)))
        .find(|(i, _)| i.subchain_start == m.sender_eldest_seqno)
    else {
        return;
    };
    let verdict = inc
        .kid_to_device
        .iter()
        .filter(|(_, d)| **d == m.sender_device)
        .filter_map(|(k, _)| inc.keys.get(k))
        .try_fold(false, |later, ki| Ok::<_, Error>(later | key_valid_at(ki, m.ctime)?));
    match verdict {
        Ok(later) => {
            m.revoked_later |= later;
            m.past_incarnation |= past;
        }
        Err(e) => {
            it.wipe();
            it.msg = Err(e.to_string());
        }
    }
}

/// Hash over `int32_BE(v) || n || e` (`makeHeaderHash`/`makeBodyHash`).
fn sealed_hash(d: &Value, nonce_len: usize) -> Result<[u8; 32]> {
    let n = bytes(d, "n");
    if n.len() != nonce_len {
        return Err(chat_err("bad nonce length"));
    }
    let v = i32::try_from(int(d, "v")).map_err(|_| chat_err("bad version"))?;
    Ok(sha256(&[&v.to_be_bytes()[..], &n, &bytes(d, "e")].concat()))
}

/// Blocking unboxing workers for the whole process: pages unboxed at once (or a page whose
/// caller went away while its workers still run) share them.
pub const UNBOX_POOL: usize = 4;

pub(crate) fn unbox_pool() -> std::sync::Arc<tokio::sync::Semaphore> {
    static POOL: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    POOL.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(UNBOX_POOL))).clone()
}

/// Items wiped when dropped unless taken: what a cancelled worker unboxed.
struct Unboxed(Vec<Item>);

impl Drop for Unboxed {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(Item::wipe);
    }
}

/// Sets the flag when dropped: the caller of [`unbox_parallel`] went away.
pub(crate) struct CancelOnDrop(pub(crate) std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// [`unbox_with`] for each of `boxed` (in order) in chunks for up to `workers` blocking workers
/// of the process-wide pool ([`UNBOX_POOL`]); returns the items and the users back. Each worker
/// unboxes a contiguous chunk with the same keys, so the result is what unboxing one by one
/// gives (checks across messages, [`ThreadIndex`], run after, in order). Dropping the future
/// stops the workers at their next message and wipes what they unboxed (and their key copies).
pub async fn unbox_parallel(
    conv: &Conversation,
    team: &std::sync::Arc<Team>,
    users: HashMap<String, User>,
    ek: EkKeys<'_>,
    boxed: &[Value],
    workers: usize,
) -> Result<(Vec<Item>, HashMap<String, User>)> {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Job {
        conv: Conversation,
        team: std::sync::Arc<Team>,
        users: HashMap<String, User>,
        /// Our device key (a copy, wiped on drop) for pairwise MACs.
        dh: Option<crate::crypto::DhKey>,
        ek_team: HashMap<u64, std::result::Result<Zeroizing<[u8; 32]>, String>>,
        now: i64,
        deadlines: BTreeMap<u64, i64>,
        device_ctime: i64,
        started: std::time::Instant,
        cancelled: std::sync::Arc<AtomicBool>,
    }
    let cancelled = std::sync::Arc::new(AtomicBool::new(false));
    let _cancel = CancelOnDrop(cancelled.clone());
    let job = std::sync::Arc::new(Job {
        conv: conv.clone(),
        team: team.clone(),
        users,
        dh: ek.device_dh.cloned(),
        ek_team: ek.team,
        now: ek.now,
        deadlines: ek.deadlines,
        device_ctime: ek.device_ctime,
        started: std::time::Instant::now(),
        cancelled,
    });
    let boxed: std::sync::Arc<[Value]> = boxed.into();
    let n = boxed.len();
    let chunk = n.div_ceil(workers.clamp(1, UNBOX_POOL)).max(1);
    let pool = unbox_pool();
    let chunks = (0..n).step_by(chunk).map(|start| {
        let (job, boxed, pool) = (job.clone(), boxed.clone(), pool.clone());
        async move {
            // The permit goes with the worker: it is held until the worker returns, even if
            // this future is dropped first.
            let permit = pool.acquire_owned().await.map_err(|_| chat_err("unboxing pool closed"))?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let keys = Keys::of(&job.conv, &job.team);
                let mut ek = EkKeys {
                    device_dh: job.dh.as_ref(),
                    team: job.ek_team.clone(),
                    now: job.now,
                    deadlines: job.deadlines.clone(),
                    device_ctime: job.device_ctime,
                };
                let mut out = Unboxed(Vec::with_capacity(chunk));
                for b in &boxed[start..(start + chunk).min(n)] {
                    if job.cancelled.load(Ordering::Relaxed) {
                        return out;
                    }
                    // A worker can wait for a pool permit past a deadline.
                    let elapsed = job.started.elapsed().as_millis().min(i64::MAX as u128) as i64;
                    ek.now = job.now.saturating_add(elapsed);
                    out.0.push(unbox_with(b, &job.conv, &keys, &job.users, &ek));
                }
                out
            })
            .await
            .map_err(|e| chat_err(format!("unboxing: {e}")))
        }
    });
    let done = futures_util::future::join_all(chunks).await;
    let mut items = Vec::with_capacity(n);
    for r in done {
        items.append(&mut r?.0);
    }
    let users = std::sync::Arc::try_unwrap(job).map_or_else(|j| j.users.clone(), |j| j.users);
    Ok((items, users))
}

/// Unbox one message of `conv` (any failure becomes the `Err` of the item). Exploding messages
/// are unavailable (see [`unbox_with`]).
pub fn unbox(
    boxed: &Value,
    conv: &Conversation,
    keys: &Keys,
    users: &HashMap<String, User>,
) -> Item {
    unbox_with(boxed, conv, keys, users, &EkKeys::none())
}

/// [`unbox`] with the keys for exploding messages (V3/V4 boxes, pairwise MACs).
pub fn unbox_with(
    boxed: &Value,
    conv: &Conversation,
    keys: &Keys,
    users: &HashMap<String, User>,
    ek: &EkKeys,
) -> Item {
    let sh = field(boxed, "serverHeader").cloned().unwrap_or(Value::Nil);
    let explode = ek.explode_of(boxed);
    let mut sender = None;
    let msg = unbox_inner(boxed, &sh, conv, keys, users, ek, &mut sender)
        .map_err(|e| e.to_string());
    Item {
        id: uint(&sh, "messageID"),
        ctime: int(&sh, "ctime"),
        sender: sender.filter(|_| msg.is_err()),
        cached_edit: None,
        msg,
        explode,
    }
}

fn unbox_inner(
    boxed: &Value,
    sh: &Value,
    conv: &Conversation,
    keys: &Keys,
    users: &HashMap<String, User>,
    ek: &EkKeys,
    authenticated_sender: &mut Option<(String, String)>,
) -> Result<Message> {
    let explode = ek.explode_of(boxed);
    if sh.is_nil() {
        return Err(chat_err("no server header"));
    }
    let version = int(boxed, "version");
    if !matches!(version, 0..=4) {
        return Err(chat_err(format!(
            "unsupported message box version {version}"
        )));
    }
    let ch = field(boxed, "clientHeader").ok_or_else(|| chat_err("no client header"))?;
    if field(ch, "tlfPublic")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        != conv.public()
    {
        return Err(chat_err("public flag does not match the conversation"));
    }
    if explode.is_some() && version < 3 {
        return Err(chat_err("exploding message in a V1/V2 box"));
    }
    // Keyed for a restricted bot (`botUID`): encrypted with the teambot key of that bot, which
    // every member derives from the team's chat key. Go signs it in the header of every version
    // (`boxV2orV3orV4`) but compares it only from V3; we compare it always (below).
    let bot_uid = bytes(ch, "b");
    if !bot_uid.is_empty() && bot_uid.len() != 16 {
        return Err(chat_err("malformed bot uid"));
    }
    // Exploding messages for a restricted bot use teambot EKs, which we do not derive.
    if !bot_uid.is_empty() && explode.is_some() {
        return Err(chat_err("exploding messages for bots are not supported"));
    }
    let generation = uint(boxed, "keyGeneration") as u32;
    let base = base_key(keys, conv, ch, generation, &bot_uid)?;
    if version < 2 {
        // MBv1 (and VNONE): from before teams; never for bots.
        if !bot_uid.is_empty() {
            return Err(chat_err("V1 message for a bot"));
        }
        return v1::unbox(boxed, sh, ch, conv, &base, users);
    }
    let macs = pairwise_macs(ch)?;
    let hc = field(boxed, "headerCiphertext").ok_or_else(|| chat_err("no header ciphertext"))?;
    let header_hash = sealed_hash(hc, 16)?;
    let key = derive_symmetric_key(&base, HEADER_KEY_REASON);

    // Sender key: an Ed25519 sibkey of the claimed sender that belongs to the claimed device and
    // was not revoked at or before the (server-supplied) ctime. With pairwise MACs (V4) the
    // header is signed with the dummy key, and the MAC addressed to our device authenticates the
    // sender device's encryption key instead (`validatePairwiseMAC`).
    let verify = Kid::from_bytes(bytes(boxed, "verifyKey"))?;
    if verify.nacl_public(KID_TYPE_ED25519).is_none() {
        return Err(chat_err("bad verify key"));
    }
    let dummy = verify == dummy_signing_key().kid();
    let sender_uid = hex::encode(bytes(ch, "sender"));
    let sender_device = hex::encode(bytes(ch, "senderDevice"));
    let ctime = int(sh, "ctime");
    let user = users
        .get(&sender_uid)
        .ok_or_else(|| chat_err(format!("sender {sender_uid} not loaded")))?;
    let sender_key = if macs.is_empty() {
        if dummy {
            return Err(chat_err("dummy signing key without pairwise MACs"));
        }
        verify.clone()
    } else {
        if version != 3 && !dummy {
            return Err(chat_err(
                "pairwise-MAC'd message not signed with the dummy key",
            ));
        }
        let ours = ek.device_dh.ok_or_else(|| ek.unavailable(ctime))?;
        let mac = macs
            .iter()
            .find(|(k, _)| *k == ours.kid().to_hex())
            .map(|(_, m)| m)
            .ok_or_else(|| ek.unavailable(ctime))?;
        let enc = std::iter::once(user)
            .chain(user.past.iter().rev())
            .find_map(|u| u.device_enc_kid(&sender_device))
            .ok_or_else(|| chat_err("no encryption key for the sender device"))?;
        let public = enc
            .nacl_public(KID_TYPE_DH)
            .ok_or_else(|| chat_err("sender device key is not a DH key"))?;
        if !ct_eq(&ours.pairwise_mac(&public, &header_hash), mac) {
            return Err(chat_err("invalid pairwise MAC"));
        }
        enc.clone()
    };
    let SenderKey {
        device,
        revoked_later,
        past_incarnation,
        eldest_seqno,
    } = check_sender_key(user, &sender_key, macs.is_empty(), &sender_device, ctime)?;

    // Header: signencrypt, then compare with the unsigned copy.
    let hn: [u8; 16] = bytes(hc, "n").try_into().unwrap();
    let packed = signencrypt_open(&bytes(hc, "e"), &key, &verify, SIGNENCRYPT_PREFIX, &hn)?;
    let hp = msgpack::decode(&packed)?;
    if int(&hp, "version") != 1 {
        return Err(chat_err("header plaintext needs a newer client"));
    }
    let hv = field(&hp, "v1").ok_or_else(|| chat_err("header plaintext without v1"))?;
    if field(hv, "headerSignature").is_some() {
        return Err(chat_err("MBv2 header with a v1 signature"));
    }
    for k in [
        "conv",
        "tlfName",
        "tlfPublic",
        "messageType",
        "prev",
        "sender",
        "senderDevice",
        "merkleRoot",
        "outboxID",
        "outboxInfo",
        "b",
    ]
    .into_iter()
    .chain((version > 2).then_some("em"))
    {
        if norm(field(ch, k)) != norm(field(hv, k)) {
            return Err(chat_err(format!(
                "server header does not match the signed {k}"
            )));
        }
    }
    // Go only requires it present (boxer.go:1174-1180); also require a sane {seqno, 64-byte hash}.
    match field(hv, "merkleRoot") {
        None => return Err(chat_err("missing merkle root")),
        Some(mr) if int(mr, "seqno") <= 0 || bytes(mr, "hash").len() != 64 => {
            return Err(chat_err("malformed merkle root"));
        }
        Some(_) => {}
    }
    let triple = field(hv, "conv").ok_or_else(|| chat_err("no conv triple"))?;
    if !derivable(
        &bytes(triple, "tlfid"),
        int(triple, "topicType"),
        &bytes(triple, "topicID"),
        &conv.id,
    ) {
        return Err(chat_err("message belongs to another conversation"));
    }
    let typ = int(hv, "messageType");
    let message = |body: Body, body_hash: Option<[u8; 32]>| -> Result<Message> {
        Ok(Message {
            id: uint(sh, "messageID"),
            ctime,
            typ,
            sender_uid: sender_uid.clone(),
            sender_device: sender_device.clone(),
            sender_name: user.username.clone(),
            device_name: device.name.clone(),
            revoked_later,
            past_incarnation,
            sender_eldest_seqno: eldest_seqno,
            body,
            header_hash,
            body_hash,
            outbox_id: bytes(hv, "outboxID"),
            bot_uid: (!bot_uid.is_empty()).then(|| hex::encode(&bot_uid)),
            prev: list(hv, "prev")
                .iter()
                .map(|p| {
                    Ok((
                        uint(p, "id"),
                        bytes(p, "hash")
                            .try_into()
                            .map_err(|_| chat_err("bad prev hash"))?,
                    ))
                })
                .collect::<Result<_>>()?,
        })
    };

    // Body.
    let bc = field(boxed, "bodyCiphertext")
        .cloned()
        .unwrap_or(Value::Nil);
    // The signed body hash is kept even when the server removed the body (replay detection).
    let signed_bh: Option<[u8; 32]> = bytes(hv, "bodyHash").try_into().ok();
    let (body, body_hash) = if bytes(&bc, "e").is_empty() {
        let gone = if explode.is_some() {
            Body::Exploded
        } else {
            Body::Deleted
        };
        (gone, signed_bh)
    } else {
        let bh = sealed_hash(&bc, 24)?;
        if bytes(hv, "bodyHash") != bh {
            return Err(chat_err("body hash mismatch"));
        }
        // Exploding: the body key comes from the team EK; exploded bodies are not opened.
        // Without it the (authenticated) sender is still known.
        if explode.is_some() {
            *authenticated_sender = Some((user.username.clone(), device.name.clone()));
        }
        let body_key = match explode {
            None => key.clone(),
            Some(x) if x.etime <= ek.now => return message(Body::Exploded, Some(bh)),
            Some(x) => match ek.team.get(&x.generation) {
                Some(Ok(seed)) => crate::ephemeral::body_key(seed),
                Some(Err(e)) => return Err(Error::Ephemeral(e.clone())),
                None => return Err(ek.unavailable(ctime)),
            },
        };
        let bn: [u8; 24] = bytes(&bc, "n").try_into().unwrap();
        let plain = secretbox_open(&body_key, &bn, &bytes(&bc, "e"))?;
        let bp = msgpack::decode(&plain)?;
        let mb = match int(&bp, "version") {
            1 => field(&bp, "v1"),
            2 => field(&bp, "v2"),
            _ => None,
        }
        .and_then(|v| field(v, "messageBody"))
        .ok_or_else(|| chat_err("body needs a newer client"))?;
        // Go's `MessageBody.IsNil`: a zero body (`{messageType: 0}`) skips the type check.
        let nil_body = matches!(norm(Some(mb)), Value::Map(m)
            if m.iter().all(|(k, v)| k.as_str() == Some("messageType") && v.as_i64() == Some(0)));
        if nil_body {
            (Body::Empty, Some(bh))
        } else if int(mb, "messageType") != typ {
            return Err(chat_err("body type does not match the header"));
        } else {
            (parse_body(mb, typ), Some(bh))
        }
    };

    message(body, body_hash)
}

fn parse_body(mb: &Value, typ: i64) -> Body {
    let case = |k: &str| field(mb, k).cloned().unwrap_or(Value::Nil);
    match typ {
        MT_TEXT => {
            let t = case("text");
            Body::Text {
                body: string(&t, "body"),
                reply_to: field(&t, "replyTo").and_then(Value::as_u64),
            }
        }
        MT_ATTACHMENT => Body::Attachment(Box::new(crate::attachments::Attachment::from_value(
            &case("attachment"),
        ))),
        MT_ATTACHMENTUPLOADED => {
            let u = case("attachmentuploaded");
            Body::AttachmentUploaded {
                target: uint(&u, "messageID"),
                attachment: Box::new(crate::attachments::Attachment::from_value(&u)),
            }
        }
        MT_EDIT => {
            let e = case("edit");
            Body::Edit {
                target: uint(&e, "messageID"),
                body: string(&e, "body"),
            }
        }
        MT_DELETE => Body::Delete {
            targets: uints(&case("delete"), "messageIDs"),
        },
        MT_REACTION => {
            let r = case("reaction");
            Body::Reaction {
                target: uint(&r, "m"),
                emoji: string(&r, "b"),
            }
        }
        MT_METADATA => Body::Metadata {
            title: string(&case("metadata"), "conversationTitle"),
        },
        MT_HEADLINE => Body::Headline {
            headline: string(&case("headline"), "headline"),
        },
        MT_JOIN => Body::Join,
        MT_LEAVE => Body::Leave,
        MT_SYSTEM => Body::System {
            text: system::text(&case("system")),
        },
        MT_DELETEHISTORY => Body::DeleteHistory {
            upto: uint(&case("deletehistory"), "upto"),
        },
        _ => Body::Unsupported { typ },
    }
}

/// Thread-level consistency (`checkInvariants`, `chat/prev.go`) within what we fetched: unique ids,
/// a body hash used by only one message (no replays), and prev pointers that agree with each other
/// and with the headers we hold. Offending messages are turned into errors.
pub fn check_thread(items: &mut [Item]) {
    ThreadIndex::default().check(items);
}

/// What the verified messages of one conversation have claimed so far: header hash per message
/// id (its own, and those its prev pointers name) and the message id of each body hash. Kept
/// across fetches (thread pages, pushes), so a page of older history must agree with the newer
/// messages already shown. Holds hashes only, never plaintext.
#[derive(Clone, Debug, Default)]
pub struct ThreadIndex {
    bodies: HashMap<[u8; 32], u64>,
    headers: HashMap<u64, [u8; 32]>,
}

impl ThreadIndex {
    /// [`check_thread`] against this index. Transactional: the index then also holds the claims
    /// of the accepted items only, so a rejected message cannot poison later deliveries.
    pub fn check(&mut self, items: &mut [Item]) {
        let mut staged = self.clone();
        let mut bad = BTreeSet::new();
        let mut seen = BTreeSet::new();
        for it in items.iter() {
            if !seen.insert(it.id) {
                bad.insert(it.id);
            }
            let Ok(m) = &it.msg else { continue };
            if !staged.claim(m) {
                bad.insert(m.id);
            }
        }
        for it in items.iter_mut() {
            if bad.contains(&it.id) && it.msg.is_ok() {
                it.msg = Err(
                    "inconsistent with the rest of the thread (replay or forked history)".into(),
                );
            }
        }
        for m in items.iter().filter_map(|i| i.msg.as_ref().ok()) {
            let ok = self.claim(m);
            debug_assert!(ok, "accepted items agree with the index");
        }
    }

    /// Record `m`'s claims (body hash, own and prev header hashes); false if any conflicts with
    /// what is recorded (the agreeing ones are recorded anyway).
    fn claim(&mut self, m: &Message) -> bool {
        let mut ok = !m.prev.iter().any(|(id, _)| *id >= m.id);
        if let Some(bh) = m.body_hash
            && *self.bodies.entry(bh).or_insert(m.id) != m.id
        {
            ok = false;
        }
        for (id, h) in std::iter::once((m.id, m.header_hash)).chain(m.prev.iter().copied()) {
            if *self.headers.entry(id).or_insert(h) != h {
                ok = false;
            }
        }
        ok
    }
}

/// Removed by a verified delete in `items` (by the target's author, as `render` allows without
/// a team), or by the server (body gone).
fn is_removed(items: &[Item], id: u64) -> bool {
    let author = items
        .iter()
        .find(|i| i.id == id)
        .and_then(|i| i.msg.as_ref().ok());
    let Some(author) = author else { return true };
    matches!(author.body, Body::Deleted)
        || items.iter().filter_map(|i| i.msg.as_ref().ok()).any(|m| {
            matches!(&m.body, Body::Delete { targets } if targets.contains(&id))
                && m.sender_uid == author.sender_uid
        })
}

fn verified(items: &[Item], id: u64) -> Option<&Message> {
    items
        .iter()
        .find(|i| i.id == id)
        .and_then(|i| i.msg.as_ref().ok())
}

/// The target of an edit by `me`: our own, verified, not deleted text message.
pub fn check_editable(items: &[Item], target: u64, me: &str) -> Result<()> {
    match verified(items, target) {
        Some(m) if m.sender_uid != me => Err(chat_err("only your own messages can be edited")),
        Some(Message {
            body: Body::Text { .. },
            ..
        }) if !is_removed(items, target) => Ok(()),
        Some(_) => Err(chat_err("this message cannot be edited")),
        None => Err(chat_err("message not found or not verified")),
    }
}

/// The latest verified ATTACHMENTUPLOADED by the original sender that replaces the assets of
/// attachment `target` (legacy two-phase uploads; Go's supersedes).
/// Messages removed by authorized deletes (and warnings for unauthorized ones): the one rule
/// for rendering and for resolving attachments.
/// What verified deletes remove.
#[derive(Default)]
struct Removals {
    removed: BTreeSet<u64>,
    /// Refused (unauthorized) deletes, by target.
    warnings: BTreeMap<u64, Vec<String>>,
    /// Who deleted each removed message (an exploding one explodes instead: "explode now").
    deleted_by: BTreeMap<u64, String>,
}

fn removals(by_id: &HashMap<u64, &Message>, team: Option<&Team>) -> Removals {
    // Verified team role of a message's sender, by the user version of the incarnation that
    // signed it (an old key never inherits a later incarnation's role).
    let role = |m: &Message| {
        team.map_or(Role::None, |t| {
            t.role(&format!("{}%{}", m.sender_uid, m.sender_eldest_seqno))
        })
    };
    // Deleting others' messages: admins of named teams.
    let is_admin = |m: &Message| team.is_some_and(|t| !t.implicit) && role(m) >= Role::Admin;
    let mut removed = BTreeSet::new();
    let mut deleted_by = BTreeMap::new();
    let mut warnings: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let mut all: Vec<&&Message> = by_id.values().collect();
    all.sort_by_key(|m| m.id);
    for m in all {
        // Delete history: admins+ by verified role (in implicit teams the writers are owners,
        // readers are not).
        let (targets, authorized): (Vec<u64>, bool) = match &m.body {
            Body::Delete { targets } => (targets.clone(), is_admin(m)),
            Body::DeleteHistory { upto } => (
                by_id.keys().copied().filter(|id| id < upto).collect(),
                role(m) >= Role::Admin,
            ),
            _ => continue,
        };
        for t in targets {
            match by_id.get(&t) {
                Some(target) if authorized || target.sender_uid == m.sender_uid => {
                    removed.insert(t);
                    if matches!(m.body, Body::Delete { .. }) {
                        deleted_by.insert(t, m.sender_name.clone());
                    }
                }
                Some(_) => warnings
                    .entry(t)
                    .or_default()
                    .push(format!("unauthorized delete by {} ignored", m.sender_name)),
                None => {}
            }
        }
    }
    Removals {
        removed,
        warnings,
        deleted_by,
    }
}

/// The exploded messages among `items` at `now`: exploding messages past their time, and
/// those exploded early by an authorized delete ("explode now"); with the superseders
/// (edits, reactions, uploads) of any of them, whose content must go too.
pub fn exploded_ids<'a>(
    items: impl IntoIterator<Item = &'a Item>,
    team: Option<&Team>,
    now: i64,
) -> BTreeSet<u64> {
    let items: Vec<&Item> = items.into_iter().collect();
    let by_id: HashMap<u64, &Message> = items
        .iter()
        .filter_map(|i| i.msg.as_ref().ok())
        .map(|m| (m.id, m))
        .collect();
    let deleted = removals(&by_id, team).deleted_by;
    let mut out: BTreeSet<u64> = items
        .iter()
        .filter(|i| {
            i.explode
                .is_some_and(|x| x.etime <= now || deleted.contains_key(&i.id))
        })
        .map(|i| i.id)
        .collect();
    let superseders: Vec<u64> = by_id
        .values()
        .filter(|m| match &m.body {
            Body::Edit { target, .. }
            | Body::Reaction { target, .. }
            | Body::AttachmentUploaded { target, .. } => out.contains(target),
            _ => false,
        })
        .map(|m| m.id)
        .collect();
    out.extend(superseders);
    out
}

fn uploaded_for<'a>(
    items: &'a [Item],
    target: &Message,
    removed: &BTreeSet<u64>,
) -> Option<(&'a Message, &'a crate::attachments::Attachment)> {
    items
        .iter()
        .filter_map(|i| i.msg.as_ref().ok())
        .filter(|m| m.sender_uid == target.sender_uid && m.id > target.id)
        .filter(|m| !removed.contains(&m.id))
        .filter_map(|m| match &m.body {
            Body::AttachmentUploaded {
                target: t,
                attachment,
            } if *t == target.id => Some((m, &**attachment)),
            _ => None,
        })
        .max_by_key(|(m, _)| m.id)
}

/// The attachment of message `target` as shown: its verified body with the assets of the
/// original sender's latest upload applied. The one resolver for rendering and transfers.
/// Deletes count as `render` applies them (`team` gives the senders' roles).
pub fn resolve_attachment(
    items: &[Item],
    target: u64,
    team: Option<&Team>,
) -> Result<crate::attachments::Attachment> {
    let by_id: HashMap<u64, &Message> = items
        .iter()
        .filter_map(|i| i.msg.as_ref().ok())
        .map(|m| (m.id, m))
        .collect();
    let removed = removals(&by_id, team).removed;
    resolve_with(items, target, &removed)
}

fn resolve_with(
    items: &[Item],
    target: u64,
    removed: &BTreeSet<u64>,
) -> Result<crate::attachments::Attachment> {
    let m = verified(items, target).ok_or_else(|| chat_err("message not found or not verified"))?;
    let Body::Attachment(a) = &m.body else {
        return Err(chat_err("not an attachment"));
    };
    if removed.contains(&target) || matches!(m.body, Body::Deleted) {
        return Err(chat_err("the attachment was deleted"));
    }
    let mut a = (**a).clone();
    if let Some((_, up)) = uploaded_for(items, m, removed) {
        let title = std::mem::take(&mut a.object.title);
        a = up.clone();
        a.uploaded = true;
        if a.object.title.is_empty() {
            a.object.title = title;
        }
    }
    Ok(a)
}

/// The S3 assets of the messages in `ids` (attachments and their uploads), which a delete
/// should remove from S3 as Go's `AssetsForMessage` lists them.
pub fn assets_of(items: &[Item], ids: &[u64]) -> Vec<crate::attachments::Asset> {
    let mut out = Vec::new();
    for m in items
        .iter()
        .filter_map(|i| i.msg.as_ref().ok())
        .filter(|m| ids.contains(&m.id))
    {
        match &m.body {
            Body::Attachment(a) => {
                if !a.object.path.is_empty() {
                    out.push(a.object.clone());
                }
                out.extend(a.preview.clone());
                out.extend(a.previews.iter().cloned());
            }
            Body::AttachmentUploaded { attachment: a, .. } => {
                if !a.object.path.is_empty() {
                    out.push(a.object.clone());
                }
                out.extend(a.previews.iter().cloned());
            }
            _ => {}
        }
    }
    out
}

/// Ids a delete of our message `target` removes (Go's `getAllDeletedEdits`): the target, then
/// its verified edits, attachment uploads and reactions.
pub fn delete_ids(items: &[Item], target: u64, me: &str) -> Result<Vec<u64>> {
    let m = verified(items, target).ok_or_else(|| chat_err("message not found or not verified"))?;
    if m.sender_uid != me {
        return Err(chat_err("only your own messages can be deleted"));
    }
    let deletable = [MT_TEXT, MT_ATTACHMENT, MT_HEADLINE];
    if !deletable.contains(&m.typ) || is_removed(items, target) {
        return Err(chat_err("this message cannot be deleted"));
    }
    let mut ids = vec![target];
    for o in items.iter().filter_map(|i| i.msg.as_ref().ok()) {
        if let Body::Edit { target: t, .. }
        | Body::Reaction { target: t, .. }
        | Body::AttachmentUploaded { target: t, .. } = &o.body
            && *t == target
            && !ids.contains(&o.id)
        {
            ids.push(o.id);
        }
    }
    Ok(ids)
}

/// Our live reaction `emoji` on `target`, if any (sending it again removes it).
pub fn own_reaction(items: &[Item], target: u64, emoji: &str, me: &str) -> Option<u64> {
    items
        .iter()
        .filter_map(|i| i.msg.as_ref().ok())
        .filter(|m| m.sender_uid == me && !is_removed(items, m.id))
        .find(|m| matches!(&m.body, Body::Reaction { target: t, emoji: e } if *t == target && e == emoji))
        .map(|m| m.id)
}

/// The lifetime (seconds) of an edit or reaction of `target` (`getSupersederEphemeralMetadata`):
/// the target's remaining lifetime if it is exploding, `None` if it is not.
pub fn superseder_lifetime(items: &[Item], target: u64, now: i64) -> Result<Option<u64>> {
    let Some(x) = items
        .iter()
        .find(|i| i.id == target)
        .and_then(|i| i.explode)
    else {
        return Ok(None);
    };
    let remaining = (x.etime - now + 500) / 1000;
    if remaining <= 0 {
        return Err(chat_err("this message has exploded"));
    }
    Ok(Some(remaining as u64))
}

/// The uid of the verified sender of a message we can react or reply to.
pub fn target_sender(items: &[Item], target: u64) -> Result<String> {
    match verified(items, target) {
        Some(m) if matches!(m.body, Body::Exploded) => Err(chat_err("this message has exploded")),
        Some(m) if !is_removed(items, target) => Ok(m.sender_uid.clone()),
        _ => Err(chat_err("message not found or not verified")),
    }
}

// ---------------------------------------------------------------------------------------------
// Sending (BoxMessage / boxV2orV3orV4, chat/sender.go Prepare)

pub const SC_CHAT_DUPLICATE_MESSAGE: i64 = 2515;
/// Pages of 100 searched for the original of a duplicate send.
const DUPLICATE_SEARCH_PAGES: usize = 20;

/// `{seqno, hash}` of a verified Merkle root for a message header (receivers only require it
/// present). Taken from the session's shared Merkle client, so it is signed by the pinned key,
/// links back to the newest root this client has accepted (no rollback), is at most a week old,
/// and is persisted before use.
pub async fn merkle_root(api: &crate::api::Api, merkle: &crate::merkle::Merkle) -> Result<Value> {
    let root = merkle.root(api, crate::merkle::CHAT_FRESHNESS).await?;
    Ok(root_header(&root))
}

fn root_header(root: &crate::merkle::Root) -> Value {
    msgpack::map([
        ("seqno", Value::from(root.seqno)),
        ("hash", msgpack::bin(root.root_hash.to_vec())),
    ])
}

/// Prev pointers for a new message (`CheckPrevPointersAndGetUnpreved`): every valid message in the
/// window that no other message in the window points to, with our locally computed header hash.
pub fn unpreved(items: &[Item]) -> Vec<(u64, [u8; 32])> {
    unpreved_for(items, false)
}

/// [`unpreved`] for a regular or an exploding message: the regular view does not see exploding
/// messages at all (neither as targets nor as pointers), so they stay repudiable.
pub fn unpreved_for(items: &[Item], exploding: bool) -> Vec<(u64, [u8; 32])> {
    let valid: Vec<&Message> = items
        .iter()
        .filter(|i| exploding || i.explode.is_none())
        .filter_map(|i| i.msg.as_ref().ok())
        .collect();
    let pointed: BTreeSet<u64> = valid
        .iter()
        .flat_map(|m| m.prev.iter().map(|p| p.0))
        .collect();
    let mut out: Vec<_> = valid
        .iter()
        .filter(|m| !pointed.contains(&m.id))
        .map(|m| (m.id, m.header_hash))
        .collect();
    out.sort();
    out
}

/// Everything about us and the conversation that goes into an outgoing header.
pub struct Outgoing<'a> {
    pub conv: &'a Conversation,
    /// Canonical TLF name: the team name, or the implicit team's display name.
    pub tlf_name: &'a str,
    pub sender_uid: &'a str,
    pub sender_device: &'a str,
    pub signer: &'a SigningKey,
    /// Base key (team CHAT key at `generation`, or zero for public).
    pub key: &'a [u8; 32],
    pub generation: u32,
    pub prev: &'a [(u64, [u8; 32])],
    pub merkle_root: &'a Value,
    pub outbox_id: &'a [u8],
    /// Highest message id we know of (outboxInfo.prev).
    pub max_msgid: u64,
    /// Unsigned server hints: the message this one supersedes (edit/delete/reaction target, or
    /// the parent of a reply) and the ids a delete removes.
    pub supersedes: u64,
    pub deletes: &'a [u64],
    /// The restricted bot the message is keyed for (`key` is then its teambot key).
    pub bot_uid: Option<&'a [u8]>,
}

/// A message to send: type, body and the unsigned supersede hints (see [`Outgoing`]).
#[derive(Clone)]
pub struct Draft {
    pub typ: i64,
    pub body: Value,
    pub supersedes: u64,
    pub deletes: Vec<u64>,
    /// Mentioned users `(text, uid)`: the body's `userMentions` and `postRemote`'s `atMentions`
    /// (the server notifies them). Set by `Draft::mention`.
    pub mentions: Vec<(String, Vec<u8>)>,
    /// `postRemote`'s `channelMention`: `CHANNEL_MENTION_*`.
    pub channel: i64,
    /// Key the message for this restricted bot (16-byte uid; Go's `applyTeamBotSettings`).
    pub bot_uid: Option<Vec<u8>>,
}

pub const CHANNEL_MENTION_NONE: i64 = 0;
pub const CHANNEL_MENTION_ALL: i64 = 1;
pub const CHANNEL_MENTION_HERE: i64 = 2;

/// The `@` mentions of a text as Go's `ParseAtMentionedItems`: the mentioned names (as typed,
/// without `@` and `#channel`; `@channel`/`@everyone`/`@here` excluded) and the channel mention.
/// Code (``` blocks and `spans`) is skipped; quoted lines are not.
pub fn parse_mentions(body: &str) -> (Vec<String>, i64) {
    let (mut names, mut channel) = (Vec::new(), CHANNEL_MENTION_NONE);
    for range in mention_ranges(body) {
        let name = body[range.start + 1..range.end].split('#').next().unwrap();
        match name.to_ascii_lowercase().as_str() {
            "channel" | "everyone" => channel = CHANNEL_MENTION_ALL,
            "here" if channel != CHANNEL_MENTION_ALL => channel = CHANNEL_MENTION_HERE,
            "here" => {}
            _ => names.push(name.to_string()),
        }
    }
    (names, channel)
}

/// The original byte ranges of `@name` recognized by the protocol mention parser.
/// An optional `#channel` suffix is excluded. Renderers must not infer recipients after
/// removing formatting delimiters or quote prefixes.
pub fn mention_ranges(body: &str) -> Vec<std::ops::Range<usize>> {
    // utils.ReplaceQuotedSubstrings: blank out ```…``` then `…` (non-greedy, across lines).
    let mut b = body.as_bytes().to_vec();
    for fence in [&b"```"[..], &b"`"[..]] {
        let mut i = 0;
        while let Some(start) = find_bytes(&b[i..], fence).map(|o| i + o) {
            let Some(end) = find_bytes(&b[start + fence.len()..], fence)
                .map(|o| start + fence.len() + o + fence.len())
            else {
                break;
            };
            b[start..end].fill(b'$');
            i = end;
        }
    }
    // atMentionRegExp: (?:^|[\s([/{:;.,!?"'])(@[a-zA-Z0-9][a-zA-Z0-9._]*[a-zA-Z0-9_]+(?:#[a-z0-9A-Z_-]+)?)
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut ranges = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let at_ok = b[i] == b'@'
            && (i == 0 || b[i - 1].is_ascii_whitespace() || b"([/{:;.,!?\"'".contains(&b[i - 1]));
        if !at_ok || !b.get(i + 1).is_some_and(u8::is_ascii_alphanumeric) {
            i += 1;
            continue;
        }
        let start = i + 1;
        let mut end = start + 1;
        while end < b.len() && (word(b[end]) || b[end] == b'.') {
            end += 1;
        }
        while b[end - 1] == b'.' {
            end -= 1;
        }
        if end - start < 2 {
            i += 1;
            continue;
        }
        let mut next = end;
        if b.get(end) == Some(&b'#') {
            let mut e = end + 1;
            while e < b.len() && (word(b[e]) || b[e] == b'-') {
                e += 1;
            }
            if e > end + 1 {
                next = e;
            }
        }
        ranges.push(i..end);
        i = next;
    }
    ranges
}

fn find_bytes(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

/// Check a visible chat text before the GUI hands its only editable copy to an
/// outbox. The backend checks again after resolving mentions and reply metadata.
pub fn check_composer_text(text: &str, reply_to: Option<u64>) -> Result<()> {
    if text.len() > 10_000 { return Err(Error::MessageTooLong); }
    Draft::text(text, reply_to.map(|id| (id, "00000000000000000000000000000000")))?
        .check_text_bounds(TOPIC_CHAT)
}

/// Commands removed from the GUI must never become literal outgoing messages in
/// an existing scheduled queue. Unknown slash-prefixed prose remains ordinary text.
pub fn disabled_composer_command(text: &str) -> bool {
    let Some(rest) = text.trim_start().strip_prefix('/') else { return false };
    let name = rest.split_whitespace().next().unwrap_or_default();
    matches!(name.to_ascii_lowercase().as_str(),
        "msg" | "dm" | "join" | "leave" | "headline" | "topic" | "hide" | "unhide")
}

/// No built-in command can be deferred as a literal scheduled message.
pub fn scheduled_composer_command(text: &str) -> bool {
    if disabled_composer_command(text) { return true; }
    let Some(rest) = text.trim_start().strip_prefix('/') else { return false };
    matches!(rest.split_whitespace().next().unwrap_or_default().to_ascii_lowercase().as_str(),
        "me" | "shrug" | "mute" | "unmute" | "shh")
}

impl Draft {
    /// Match Go's chat/msgchecker UTF-8 text and encrypted body byte limits. The wrapper
    /// is the same MessageBodyVersioned used by box_message_with; secretbox adds 16 bytes.
    pub(crate) fn check_text_bounds(&self, topic: i64) -> Result<()> {
        if self.typ != MT_TEXT { return Ok(()); }
        let (text_limit, boxed_limit) = if topic == TOPIC_DEV { (1_000_000, 1_100_000) } else { (10_000, 11_000) };
        if self.text_of().is_some_and(|text| text.len() > text_limit) {
            return Err(Error::MessageTooLong);
        }
        let encoded = Zeroizing::new(msgpack::encode(&self.body));
        let shell = msgpack::encode(&msgpack::map([
            ("version", Value::from(1)),
            ("v1", msgpack::map([("messageBody", Value::Nil)])),
        ]));
        if encoded.len() + shell.len() - 1 + 16 > boxed_limit {
            return Err(Error::MessageTooLong);
        }
        Ok(())
    }

    /// A text, optionally replying to `reply_to` (message id and its sender's uid). Like Go's
    /// `handleReplyTo`, a reply supersedes its parent.
    pub fn text(text: &str, reply_to: Option<(u64, &str)>) -> Result<Draft> {
        let mut t = vec![("body", Value::from(text))];
        if let Some((id, uid)) = reply_to {
            t.push(("replyTo", Value::from(id)));
            t.push((
                "replyToUID",
                msgpack::bin(hex::decode(uid).map_err(chat_err)?),
            ));
        }
        // Go's GetTextAtMentionedItems: the parent's sender is mentioned (with empty text).
        let mentions = match reply_to {
            Some((_, uid)) => vec![(String::new(), hex::decode(uid).map_err(chat_err)?)],
            None => vec![],
        };
        Ok(Draft {
            typ: MT_TEXT,
            body: msgpack::map([
                ("messageType", Value::from(MT_TEXT)),
                ("text", msgpack::map(t)),
            ]),
            supersedes: reply_to.map_or(0, |r| r.0),
            deletes: vec![],
            mentions,
            channel: CHANNEL_MENTION_NONE,
            bot_uid: None,
        })
    }

    pub fn edit(target: u64, text: &str) -> Draft {
        let e = msgpack::map([
            ("messageID", Value::from(target)),
            ("body", Value::from(text)),
        ]);
        Draft {
            typ: MT_EDIT,
            body: msgpack::map([("messageType", Value::from(MT_EDIT)), ("edit", e)]),
            supersedes: target,
            deletes: vec![],
            mentions: vec![],
            channel: CHANNEL_MENTION_NONE,
            bot_uid: None,
        }
    }

    /// Delete `ids`; the first is the target, the rest its edits and reactions.
    pub fn delete(ids: Vec<u64>) -> Draft {
        let d = msgpack::map([(
            "messageIDs",
            Value::Array(ids.iter().map(|&i| i.into()).collect()),
        )]);
        Draft {
            typ: MT_DELETE,
            body: msgpack::map([("messageType", Value::from(MT_DELETE)), ("delete", d)]),
            supersedes: ids.first().copied().unwrap_or(0),
            deletes: ids,
            mentions: vec![],
            channel: CHANNEL_MENTION_NONE,
            bot_uid: None,
        }
    }

    /// React with `emoji` (a shortcode like `:+1:`) to `target`, sent by `target_uid`.
    pub fn reaction(target: u64, emoji: &str, target_uid: &str) -> Result<Draft> {
        let r = msgpack::map([
            ("m", Value::from(target)),
            ("b", Value::from(emoji)),
            (
                "t",
                msgpack::bin(hex::decode(target_uid).map_err(chat_err)?),
            ),
        ]);
        Ok(Draft {
            typ: MT_REACTION,
            body: msgpack::map([("messageType", Value::from(MT_REACTION)), ("reaction", r)]),
            supersedes: target,
            deletes: vec![],
            mentions: vec![],
            channel: CHANNEL_MENTION_NONE,
            bot_uid: None,
        })
    }

    /// An uploaded attachment (`attachments::attachment_body`).
    pub fn attachment(body: Value) -> Draft {
        Draft {
            typ: MT_ATTACHMENT,
            body,
            supersedes: 0,
            deletes: vec![],
            mentions: vec![],
            channel: CHANNEL_MENTION_NONE,
            bot_uid: None,
        }
    }

    /// The text of a text or edit draft, or an attachment's caption (what mentions are parsed
    /// from).
    pub fn text_of(&self) -> Option<&str> {
        let inner = match self.typ {
            MT_TEXT => field(&self.body, "text"),
            MT_EDIT => field(&self.body, "edit"),
            MT_ATTACHMENT => {
                return field(&self.body, "attachment")
                    .and_then(|a| field(a, "object"))
                    .and_then(|o| field(o, "title"))
                    .and_then(Value::as_str);
            }
            _ => None,
        }?;
        field(inner, "body").and_then(Value::as_str)
    }

    /// What bot triggers and commands are matched against (Go's `SearchableText`): a text or
    /// edit body, or an attachment's caption, else the base name of its filename.
    pub fn searchable_text(&self) -> String {
        if self.typ != MT_ATTACHMENT {
            return self.text_of().unwrap_or_default().to_string();
        }
        let object = field(&self.body, "attachment").and_then(|a| field(a, "object"));
        let get = |k| {
            object
                .and_then(|o| field(o, k))
                .and_then(Value::as_str)
                .unwrap_or("")
        };
        match get("title") {
            "" => go_base(get("filename")),
            title => title.to_string(),
        }
    }

    /// The text `@` mentions are parsed from (Go's `handleMentions`): a text or edit body, or an
    /// attachment's `GetTitle()` (its caption, else its filename's base name). `None` for types
    /// without mentions.
    pub fn mention_text(&self) -> Option<String> {
        matches!(self.typ, MT_TEXT | MT_EDIT | MT_ATTACHMENT).then(|| self.searchable_text())
    }

    /// Add the resolved user mentions `(text as typed, uid)` and the channel mention, as Go's
    /// `handleMentions`: into the text/edit body's `userMentions` (with `teamMentions` empty) and
    /// `postRemote`'s `atMentions`/`channelMention`.
    pub fn mention(&mut self, users: Vec<(String, Vec<u8>)>, channel: i64) {
        let key = match self.typ {
            MT_TEXT => "text",
            MT_EDIT => "edit",
            MT_ATTACHMENT => "attachment",
            _ => return,
        };
        self.mentions.extend(users);
        self.channel = channel;
        let known = Value::Array(
            self.mentions
                .iter()
                .map(|(t, uid)| {
                    msgpack::map([
                        ("text", Value::from(t.as_str())),
                        ("uid", msgpack::bin(uid.clone())),
                    ])
                })
                .collect(),
        );
        if let Value::Map(top) = &mut self.body
            && let Some((_, Value::Map(inner))) =
                top.iter_mut().find(|(k, _)| k.as_str() == Some(key))
        {
            inner.retain(|(k, _)| {
                !matches!(k.as_str(), Some("userMentions") | Some("teamMentions"))
            });
            inner.push(("userMentions".into(), known));
            inner.push(("teamMentions".into(), Value::Nil));
        }
    }
}

pub fn text_body(text: &str) -> Value {
    msgpack::map([
        ("messageType", Value::from(MT_TEXT)),
        ("text", msgpack::map([("body", Value::from(text))])),
    ])
}

/// Box a non-exploding message as MBv2 (serverHeader omitted, ready for `postRemote`).
pub fn box_message(o: &Outgoing, typ: i64, body: Value) -> Result<Value> {
    box_message_with(o, typ, body, None)
}

/// What makes a message exploding (`boxV2orV3orV4` with an ephemeral key).
pub struct BoxEk<'a> {
    /// Seconds.
    pub lifetime: u64,
    /// The team EK: its generation and seed.
    pub generation: u64,
    pub seed: &'a [u8; 32],
    /// Pairwise MACs from our device key to these device encryption keys (V4, signed with the
    /// dummy key); `None` for teams too large for them (V3, signed with our device key).
    pub macs: Option<(&'a DhKey, &'a [Kid])>,
}

/// [`box_message`], exploding if `ek` is given (MBv3, or MBv4 with pairwise MACs).
pub fn box_message_with(o: &Outgoing, typ: i64, body: Value, ek: Option<&BoxEk>) -> Result<Value> {
    // A conversation's first message (TLFNAME) has a zero body (`MessageBody.IsNil`).
    let first = typ == MT_TLFNAME && int(&body, "messageType") == 0;
    if int(&body, "messageType") != typ && !first {
        return Err(chat_err("body type does not match the message type"));
    }
    let key = derive_symmetric_key(o.key, HEADER_KEY_REASON);
    let (version, body_key) = match ek {
        None => (2, key.clone()),
        Some(e) => (
            if e.macs.is_some() { 4 } else { 3 },
            crate::ephemeral::body_key(e.seed),
        ),
    };
    let dummy;
    let signer = match ek.and_then(|e| e.macs) {
        Some(_) => {
            dummy = dummy_signing_key();
            &dummy
        }
        None => o.signer,
    };
    let bp = msgpack::encode(&msgpack::map([
        ("version", Value::from(1)),
        ("v1", msgpack::map([("messageBody", body)])),
    ]));
    let bn: [u8; 24] = crate::crypto::random_bytes();
    let bc = msgpack::map([
        ("v", Value::from(1)),
        (
            "e",
            msgpack::bin(crate::crypto::secretbox_seal(&body_key, &bn, &bp)),
        ),
        ("n", msgpack::bin(bn.to_vec())),
    ]);
    let body_hash = sealed_hash(&bc, 24)?;
    let prev = if o.prev.is_empty() {
        Value::Nil
    } else {
        Value::Array(
            o.prev
                .iter()
                .map(|(id, h)| {
                    msgpack::map([("id", Value::from(*id)), ("hash", msgpack::bin(h.to_vec()))])
                })
                .collect(),
        )
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);
    let common = vec![
        (
            "conv",
            msgpack::map([
                ("tlfid", msgpack::bin(o.conv.tlfid.clone())),
                ("topicType", Value::from(o.conv.topic_type)),
                ("topicID", msgpack::bin(o.conv.topic_id.clone())),
            ]),
        ),
        ("tlfName", Value::from(o.tlf_name)),
        ("tlfPublic", Value::from(o.conv.public())),
        ("messageType", Value::from(typ)),
        ("prev", prev),
        (
            "sender",
            msgpack::bin(hex::decode(o.sender_uid).map_err(chat_err)?),
        ),
        (
            "senderDevice",
            msgpack::bin(hex::decode(o.sender_device).map_err(chat_err)?),
        ),
        ("kbfsCryptKeysUsed", Value::from(false)),
        ("merkleRoot", o.merkle_root.clone()),
        ("outboxID", msgpack::bin(o.outbox_id.to_vec())),
        (
            "outboxInfo",
            msgpack::map([
                ("prev", Value::from(o.max_msgid.max(1))),
                ("composeTime", Value::from(now)),
            ]),
        ),
    ];
    let mut common = common;
    if let Some(e) = ek {
        common.push((
            "em",
            msgpack::map([
                ("l", Value::from(e.lifetime)),
                ("g", Value::from(e.generation)),
            ]),
        ));
    }
    if let Some(b) = o.bot_uid {
        common.push(("b", msgpack::bin(b.to_vec())));
    }
    let mut hv = common.clone();
    hv.push(("bodyHash", msgpack::bin(body_hash.to_vec())));
    let hp = msgpack::encode(&msgpack::map([
        ("version", Value::from(1)),
        ("v1", msgpack::map(hv)),
    ]));
    let hn: [u8; 16] = crate::crypto::random_bytes();
    let he = signencrypt_seal(&hp, &key, signer, SIGNENCRYPT_PREFIX, &hn);
    // MACs over the sealed header's hash (`makeAllPairwiseMACs`), keyed by hex KID.
    let pm = match ek.and_then(|e| e.macs) {
        None => Value::Nil,
        Some((ours, to)) => {
            let hh = sha256(&[&1i32.to_be_bytes()[..], &hn, &he].concat());
            let mut m = Vec::new();
            for kid in to {
                let public = kid
                    .nacl_public(KID_TYPE_DH)
                    .ok_or_else(|| chat_err("pairwise MAC recipient is not a DH key"))?;
                m.push((
                    Value::from(kid.to_hex()),
                    msgpack::bin(ours.pairwise_mac(&public, &hh).to_vec()),
                ));
            }
            Value::Map(m)
        }
    };
    let mut ch = common;
    let deletes = if o.deletes.is_empty() {
        Value::Nil
    } else {
        Value::Array(o.deletes.iter().map(|&i| i.into()).collect())
    };
    ch.extend([
        ("supersedes", Value::from(o.supersedes)),
        ("deletes", deletes),
        ("pm", pm),
    ]);
    Ok(msgpack::map([
        ("version", Value::from(version)),
        ("clientHeader", msgpack::map(ch)),
        (
            "headerCiphertext",
            msgpack::map([
                ("v", Value::from(1)),
                ("e", msgpack::bin(he)),
                ("n", msgpack::bin(hn.to_vec())),
            ]),
        ),
        ("bodyCiphertext", bc),
        ("verifyKey", msgpack::bin(signer.kid().as_bytes().to_vec())),
        ("keyGeneration", Value::from(o.generation)),
    ]))
}

/// `postRemote`; returns the boxed message with the server header filled in (ready to unbox).
pub async fn post(
    rpc: &Rpc,
    conv_id: &[u8],
    mut boxed: Value,
    at_mentions: &[Vec<u8>],
    channel_mention: i64,
) -> Result<Value> {
    let at = if at_mentions.is_empty() {
        Value::Nil
    } else {
        Value::Array(at_mentions.iter().cloned().map(msgpack::bin).collect())
    };
    let arg = msgpack::map([
        ("conversationID", msgpack::bin(conv_id.to_vec())),
        ("messageBoxed", boxed.clone()),
        ("atMentions", at),
        ("channelMention", Value::from(channel_mention)),
    ]);
    let res = rpc
        .call("chat.1.remote.postRemote", arg, CALL_TIMEOUT)
        .await?;
    let sh = field(&res, "msgHeader").ok_or_else(|| chat_err("postRemote without msgHeader"))?;
    if let Value::Map(m) = &mut boxed {
        m.push(("serverHeader".into(), sh.clone()));
    }
    Ok(boxed)
}

/// Who sends: our verified user, the device we act as and the session's Merkle client.
pub struct Sender<'a> {
    pub user: &'a User,
    pub device_id: &'a str,
    pub signer: &'a SigningKey,
    pub merkle: &'a crate::merkle::Merkle,
}

/// `SCChatConvExists`: a chat conversation for this TLF already exists.
pub const SC_CHAT_CONV_EXISTS: i64 = 2502;
/// `SCChatCollision`: the conversation id collided; retry with another topic id.
pub const SC_CHAT_COLLISION: i64 = 2510;
/// `SCChatStalePreviousState`: retry.
pub const SC_CHAT_STALE_PREVIOUS_STATE: i64 = 2518;
/// `ChatTopicIDSuffix`: last byte of a chat topic id.
const TOPIC_ID_SUFFIX: u8 = 0x20;
const NEW_CONV_ATTEMPTS: usize = 5;

/// Create the chat conversation of implicit team `team` (Go's `newConversationHelper.create`
/// for a 1:1 or group chat): a random topic id, a TLFNAME first message boxed with the team's
/// CHAT key, then `newConversationRemote2`. Returns the new conversation id. The server's
/// [`SC_CHAT_CONV_EXISTS`] is returned as an error: look the existing one up instead.
pub async fn new_conversation(
    rpc: &Rpc,
    api: &crate::api::Api,
    team: &Team,
    me: &Sender<'_>,
) -> Result<Vec<u8>> {
    if !team.implicit || team.public {
        return Err(chat_err("new conversations need a private implicit team"));
    }
    let tlf_name = team.implicit_display_name()?;
    let generation = team.latest_generation();
    let key = Zeroizing::new(*team.chat_key(generation)?);
    let tlfid = hex::decode(&team.id).map_err(chat_err)?;
    let mut last = None;
    for _ in 0..NEW_CONV_ATTEMPTS {
        let mut topic_id = crate::crypto::random_bytes::<16>().to_vec();
        topic_id[15] = TOPIC_ID_SUFFIX;
        // Only the triple and visibility go into the header.
        let conv = Conversation {
            id: Vec::new(),
            tlfid: tlfid.clone(),
            topic_type: TOPIC_CHAT,
            topic_id: topic_id.clone(),
            members_type: MEMBERS_IMPTEAM,
            visibility: VISIBILITY_PRIVATE,
            status: 0,
            member_status: 0,
            read_msgid: 0,
            max_msgid: 0,
            mtime: 0, version: 0,
            summaries: Vec::new(),
            reset_uids: Vec::new(),
            finalized_by: None,
            supersedes: Vec::new(),
            superseded_by: Vec::new(),
            notifications: Default::default(),
            retention: Default::default(),
            expunge_upto: 0,
        };
        let root = merkle_root(api, me.merkle).await?;
        let outbox_id = crate::crypto::random_bytes::<8>();
        let o = Outgoing {
            conv: &conv,
            tlf_name: &tlf_name,
            sender_uid: &me.user.uid,
            sender_device: me.device_id,
            signer: me.signer,
            key: &key,
            generation,
            prev: &[],
            merkle_root: &root,
            outbox_id: &outbox_id,
            max_msgid: 0,
            supersedes: 0,
            deletes: &[],
            bot_uid: None,
        };
        let boxed = box_message(
            &o,
            MT_TLFNAME,
            msgpack::map([("messageType", Value::from(0))]),
        )?;
        let arg = msgpack::map([
            (
                "idTriple",
                msgpack::map([
                    ("tlfid", msgpack::bin(tlfid.clone())),
                    ("topicType", Value::from(TOPIC_CHAT)),
                    ("topicID", msgpack::bin(topic_id)),
                ]),
            ),
            ("TLFMessage", boxed),
            ("membersType", Value::from(MEMBERS_IMPTEAM)),
        ]);
        let triple_topic = conv.topic_id.clone();
        match rpc
            .call("chat.1.remote.newConversationRemote2", arg, CALL_TIMEOUT)
            .await
        {
            Ok(res) => {
                let id = bytes(&res, "convID");
                // The id must be the one our triple derives (shard bytes aside): anything
                // else would send our next messages into another conversation.
                if !derivable(&tlfid, TOPIC_CHAT, &triple_topic, &id) {
                    return Err(chat_err(
                        "newConversationRemote2 returned a conversation id that is not ours",
                    ));
                }
                return Ok(id);
            }
            Err(Error::Api { status, endpoint })
                if matches!(
                    status.code,
                    SC_CHAT_COLLISION | SC_CHAT_STALE_PREVIOUS_STATE
                ) =>
            {
                last = Some(Error::Api { status, endpoint });
            }
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| chat_err("could not create the conversation")))
}

/// `markAsRead` up to `msg_id`. With `force_unread` the read marker may move backwards (the
/// official "Mark as unread"); without it the server only moves it forwards.
pub async fn mark_as_read(
    rpc: &Rpc,
    conv_id: &[u8],
    msg_id: u64,
    force_unread: bool,
) -> Result<()> {
    let arg = msgpack::map([
        ("conversationID", msgpack::bin(conv_id.to_vec())),
        ("msgID", Value::from(msg_id)),
        ("forceUnread", Value::from(force_unread)),
    ]);
    rpc.call("chat.1.remote.markAsRead", arg, CALL_TIMEOUT)
        .await
        .map(drop)
}

/// Who sends, into what.
pub struct SendCtx<'a> {
    pub conv: &'a Conversation,
    /// The conversation's verified team (for public conversations without keys).
    pub team: Option<&'a Team>,
    pub me: &'a User,
    pub device_id: &'a str,
    pub signer: &'a SigningKey,
    /// Verified users for unboxing (must include `me`).
    pub users: &'a HashMap<String, User>,
    /// The session's Merkle client (the header's root).
    pub merkle: &'a crate::merkle::Merkle,
}

/// Resolve the `@` mentions of a text or edit draft (Go's `handleMentions`/`parseItemAsUID`)
/// and add them: a user of the conversation by verified username, else any Keybase user,
/// verified through `src`. Names that are no user (maybe teams) are left out.
pub async fn resolve_mentions(
    api: &crate::api::Api,
    cx: &SendCtx<'_>,
    src: &impl UserSource,
    draft: &mut Draft,
) {
    let Some(text) = draft.mention_text() else {
        return;
    };
    let (names, channel) = parse_mentions(&text);
    let mut users = Vec::new();
    for name in names {
        let lower = name.to_lowercase();
        let known = std::iter::once((&cx.me.uid, &cx.me.username))
            .chain(cx.users.values().map(|u| (&u.uid, &u.username)))
            .chain(cx.team.into_iter().flat_map(|t| t.usernames.iter()))
            .find(|(_, n)| n.to_lowercase() == lower)
            .map(|(uid, _)| uid.clone());
        let uid = match known {
            Some(uid) => Some(uid),
            None => match crate::user::lookup(api, crate::user::UserRef::Name(&lower)).await {
                Ok(l) => src
                    .user(&l.uid)
                    .await
                    .ok()
                    .filter(|v| v.username.to_lowercase() == lower)
                    .map(|v| v.uid),
                Err(_) => None,
            },
        };
        if let Some(uid) = uid.and_then(|u| hex::decode(u).ok()) {
            users.push((name, uid));
        }
    }
    draft.mention(users, channel);
}

/// Prepare, box and post a message. `recent` is the unboxed newest page of the thread (prev
/// pointers). Posting again with the same `outbox_id` is a retry: on the server's duplicate
/// error the already posted message is looked up and returned instead.
pub async fn send(
    rpc: &Rpc,
    api: &crate::api::Api,
    cx: &SendCtx<'_>,
    recent: &[Item],
    outbox_id: &[u8],
    draft: Draft,
) -> Result<Item> {
    send_with(rpc, api, cx, recent, outbox_id, draft, None, None).await
}

/// What [`send_with`] fails with when the live retention policy became stricter than the
/// lifetime it was asked to send with (nothing was posted: prepare the send again).
pub const RETENTION_TIGHTENED: &str =
    "the conversation's retention policy changed while the message was prepared";

/// The retention policy as known now, read by [`send_with`] right before boxing; when it
/// refuses ([`RETENTION_TIGHTENED`]) it keeps the lifetime it saw, so the retry uses exactly
/// that one (a second read could see the policy relaxed again).
pub struct LivePolicy<'a> {
    read: &'a (dyn Fn() -> Option<u64> + Sync),
    refused_at: std::sync::Mutex<Option<u64>>,
    before_post: Option<&'a (dyn Fn() -> Result<()> + Sync)>,
    prepare_post: Option<&'a (dyn Fn() -> futures_util::future::BoxFuture<'a, Result<()>> + Sync)>,
    post_started: Option<&'a (dyn Fn() + Sync)>,
}

impl<'a> LivePolicy<'a> {
    pub fn new(read: &'a (dyn Fn() -> Option<u64> + Sync)) -> Self {
        LivePolicy {
            read,
            refused_at: Default::default(),
            before_post: None,
            prepare_post: None,
            post_started: None,
        }
    }

    /// An account-local cancellation/deadline guard, checked after the final network
    /// preparation and once more immediately before submitting the boxed message.
    pub(crate) fn with_send_check(mut self, check: &'a (dyn Fn() -> Result<()> + Sync)) -> Self {
        self.before_post = Some(check);
        self
    }

    /// Durable account-local preparation after boxing, immediately before the post.
    /// The synchronous marker runs only after its final deadline/policy checks pass.
    pub(crate) fn with_post_hooks(
        mut self,
        prepare: &'a (dyn Fn() -> futures_util::future::BoxFuture<'a, Result<()>> + Sync),
        started: &'a (dyn Fn() + Sync),
    ) -> Self {
        self.prepare_post = Some(prepare);
        self.post_started = Some(started);
        self
    }

    fn check_send(&self) -> Result<()> {
        self.before_post.map_or(Ok(()), |check| check())
    }

    /// Read the policy once: `false` (and the forced lifetime kept) if a message of type `typ`
    /// sent with `lifetime` would outlive it.
    pub fn allows(&self, typ: i64, lifetime: Option<u64>) -> bool {
        let live = (self.read)();
        if outlives_policy(typ, lifetime, live) {
            *self.refused_at.lock().unwrap() = live;
            return false;
        }
        true
    }

    /// The forced lifetime the refusal saw (`None` if nothing was refused).
    pub fn refused_at(&self) -> Option<u64> {
        *self.refused_at.lock().unwrap()
    }
}

/// The live check right before boxing: whether a message of type `typ`, to be sent with
/// `lifetime` (`None`: not exploding), would outlive the policy now in force (`live`).
pub fn outlives_policy(typ: i64, lifetime: Option<u64>, live: Option<u64>) -> bool {
    retention::applies_to(typ)
        && live.is_some_and(|f| lifetime.is_none_or(|l| l > f))
}

/// The keys of an exploding send.
pub struct EkSend<'a> {
    /// Seconds (at most [`crate::ephemeral::MAX_LIFETIME`]).
    pub lifetime: u64,
    /// The team's latest team EK.
    pub generation: u64,
    pub seed: Zeroizing<[u8; 32]>,
    /// Our device's encryption key (pairwise MACs).
    pub device_dh: &'a DhKey,
    /// Every unrevoked device encryption key of the team's members; `None` if the team is too
    /// large for pairwise MACs.
    pub mac_recipients: Option<Vec<Kid>>,
}

/// [`send`], exploding if `ek` is given.
#[allow(clippy::too_many_arguments)]
pub async fn send_with(
    rpc: &Rpc,
    api: &crate::api::Api,
    cx: &SendCtx<'_>,
    recent: &[Item],
    outbox_id: &[u8],
    draft: Draft,
    ek: Option<&EkSend<'_>>,
    // The exploding lifetime the retention policy forces now (read again right before boxing,
    // after the last await); see [`RETENTION_TIGHTENED`].
    live_forced: Option<&LivePolicy<'_>>,
) -> Result<Item> {
    draft.check_text_bounds(cx.conv.topic_type)?;
    if ek.is_some() && draft.bot_uid.is_some() {
        return Err(chat_err("exploding messages for bots are not supported"));
    }
    // An ephemeral retention policy: nothing may outlive it (the server refuses that as well,
    // with 2519).
    if retention::applies_to(draft.typ)
        && let Some(forced) = cx.conv.forced_lifetime()
        && ek.is_none_or(|e| e.lifetime > forced)
    {
        return Err(chat_err(format!(
            "messages in this conversation must explode within {} (its retention policy)",
            retention::title(forced)
        )));
    }
    let ek_keys = match ek {
        None => EkKeys::none(),
        Some(e) => {
            // Edits and reactions carry what is left of their target's lifetime, which may be
            // below the minimum a new message may have.
            if !(1..=crate::ephemeral::MAX_LIFETIME).contains(&e.lifetime) {
                return Err(chat_err("exploding lifetime out of range"));
            }
            EkKeys {
                device_dh: Some(e.device_dh),
                team: HashMap::from([(e.generation, Ok(e.seed.clone()))]),
                now: now_ms(),
                deadlines: BTreeMap::new(),
                device_ctime: 0,
            }
        }
    };
    let (keys, key, generation, tlf_name) = match cx.team {
        // Public (implicit-team) conversations: the all-zero key at generation 1
        // (`publicCryptKey`); never exploding, never for bots.
        Some(t) if cx.conv.public() => {
            if !t.public || !t.implicit || hex::encode(&cx.conv.tlfid) != t.id {
                return Err(chat_err("conversation key source mismatch"));
            }
            if ek.is_some() || draft.bot_uid.is_some() {
                return Err(chat_err(
                    "public conversations have no exploding or bot messages",
                ));
            }
            (
                Keys::Public,
                Zeroizing::new([0; 32]),
                1,
                t.implicit_display_name()?,
            )
        }
        Some(t) => {
            let g = t.latest_generation();
            let name = if t.implicit {
                t.implicit_display_name()?
            } else {
                t.name.clone()
            };
            let app = t.chat_key(g)?;
            let key = match &draft.bot_uid {
                Some(b) => crate::crypto::teambot_key(app, b, TEAM_APP_CHAT),
                None => Zeroizing::new(*app),
            };
            (Keys::Team(t), key, g, name)
        }
        None => return Err(chat_err("no verified team for the conversation")),
    };
    // Our own earlier attempt with this outbox id may already be in the thread.
    let ours = |items: &[Item]| {
        items
            .iter()
            .find(|i| {
                i.msg
                    .as_ref()
                    .is_ok_and(|m| m.outbox_id == outbox_id && m.sender_uid == cx.me.uid)
            })
            .cloned()
    };
    if let Some(done) = ours(recent) {
        return Ok(done);
    }
    let root = merkle_root(api, cx.merkle).await?;
    if let Some(live) = live_forced { live.check_send()?; }
    // No await from here to the box: a stricter policy learned until now is honored.
    if let Some(live) = live_forced
        && !live.allows(draft.typ, ek.map(|e| e.lifetime))
    {
        return Err(Error::Ephemeral(RETENTION_TIGHTENED.into()));
    }
    let prev = unpreved_for(recent, ek.is_some());
    let max_msgid = recent
        .iter()
        .map(|i| i.id)
        .max()
        .unwrap_or(cx.conv.max_msgid);
    let o = Outgoing {
        conv: cx.conv,
        tlf_name: &tlf_name,
        sender_uid: &cx.me.uid,
        sender_device: cx.device_id,
        signer: cx.signer,
        key: &key,
        generation,
        prev: &prev,
        merkle_root: &root,
        outbox_id,
        max_msgid,
        supersedes: draft.supersedes,
        deletes: &draft.deletes,
        bot_uid: draft.bot_uid.as_deref(),
    };
    let mut at: Vec<Vec<u8>> = Vec::new();
    for (_, uid) in &draft.mentions {
        if !at.contains(uid) {
            at.push(uid.clone());
        }
    }
    let box_ek = ek.map(|e| BoxEk {
        lifetime: e.lifetime,
        generation: e.generation,
        seed: &e.seed,
        macs: e.mac_recipients.as_deref().map(|r| (e.device_dh, r)),
    });
    let boxed = box_message_with(&o, draft.typ, draft.body, box_ek.as_ref())?;
    if let Some(prepare) = live_forced.and_then(|live| live.prepare_post) { prepare().await?; }
    if let Some(live) = live_forced { live.check_send()?; }
    // The durable hook awaited disk I/O. Honor a policy tightened during that wait
    // before submitting the already-boxed message, and never mark this as a post.
    if let Some(live) = live_forced {
        if !live.allows(draft.typ, ek.map(|e| e.lifetime)) {
            return Err(Error::Ephemeral(RETENTION_TIGHTENED.into()));
        }
        if let Some(started) = live.post_started { started(); }
    }
    match post(rpc, &cx.conv.id, boxed, &at, draft.channel).await {
        Ok(posted) => {
            let item = unbox_with(&posted, cx.conv, &keys, cx.users, &ek_keys);
            item.msg.as_ref().map_err(chat_err)?;
            Ok(item)
        }
        // The error names only the outbox id: page back (bounded) to find the earlier message.
        Err(Error::Api { status, .. }) if status.code == SC_CHAT_DUPLICATE_MESSAGE => {
            let mut next = None;
            for _ in 0..DUPLICATE_SEARCH_PAGES {
                let (page, n) = get_thread(rpc, &cx.conv.id, 100, next.as_deref()).await?;
                let items: Vec<Item> = page
                    .iter()
                    .map(|b| unbox_with(b, cx.conv, &keys, cx.users, &ek_keys))
                    .collect();
                if let Some(found) = ours(&items) {
                    return Ok(found);
                }
                match n {
                    Some(n) if !page.is_empty() => next = Some(n),
                    _ => break,
                }
            }
            Err(chat_err(
                "duplicate outbox id, but the earlier message was not found",
            ))
        }
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------------------------
// Pushes (chat/push.go)

/// A `chat.activity` update we act on.
#[derive(Clone, Debug)]
pub enum Activity {
    /// A new message (boxed, with server header) in a conversation.
    NewMessage { conv_id: Vec<u8>, boxed: Value },
    /// Read marker, status, new conversation, ...: refetch the conversation.
    ConvChanged { conv_id: Vec<u8>, action: String },
    /// A `team.*` gregor item (membership change, key rotation, rename, ...): reload these teams
    /// (all teams if empty).
    TeamChanged { team_ids: Vec<String> },
    /// A `team.clkr` gregor item: the server asks members to rotate the team's key (a member's
    /// per-user key changed, e.g. a device was revoked). Untrusted: the handler checks the
    /// verified team.
    RotateRequest(GregorItem),
    /// Our own keys changed (`user.key_change`: a device added or revoked): reload our
    /// sigchain (Go's `userHandler.keyChange`).
    KeyChanged,
    /// A team's retention policy changed (`chat.teamretention`): refetch its conversations.
    TeamRetention { team_id: String },
    /// A server-counted unread badge for a conversation (from a newMessage/readMessage push).
    Unread {
        conv_id: Vec<u8>,
        count: i64,
        /// Total unread visible messages, independent of desktop notification settings.
        total: Option<i64>,
        /// The enclosing chat activity inbox version; absent means the total is unordered.
        inbox_version: Option<u64>,
        /// `count` is a signed delta.
        diff: bool,
    },
    /// Someone (`uid`, unverified server claim) started or stopped typing.
    Typing {
        conv_id: Vec<u8>,
        uid: String,
        device_id: String,
        typing: bool,
    },
}

/// Decode a pushed `gregor.1.outgoing.broadcastMessage` into chat activity, if it is any.
pub fn parse_push(p: &crate::rpc::Push) -> Option<Activity> {
    if p.method != "gregor.1.outgoing.broadcastMessage" {
        return None;
    }
    let m = field(&p.arg, "m")?;
    let update = field(m, "ibm").and_then(|i| field(i, "stateUpdate"));
    if let Some(u) = update
        && let Some(item) = field(u, "creation")
        && string(item, "category") == CLKR_CATEGORY
    {
        return Some(Activity::RotateRequest(GregorItem {
            msg_id: field(u, "md").map(|md| bytes(md, "msgID")).unwrap_or_default(),
            category: CLKR_CATEGORY.into(),
            body: bytes(item, "body"),
        }));
    }
    if let Some(item) = update.and_then(|u| field(u, "creation"))
        && string(item, "category") == KEY_CHANGE_CATEGORY
    {
        return Some(Activity::KeyChanged);
    }
    if let Some(item) = update.and_then(|u| field(u, "creation"))
        && string(item, "category").starts_with("team.")
    {
        return Some(Activity::TeamChanged {
            team_ids: team_ids_of(&bytes(item, "body")),
        });
    }
    parse_oobm(field(m, "oobm")?).into_iter().next()
}

/// All activities of a pushed out-of-band message (`chat.activity`, `chat.typing`).
pub fn parse_push_all(p: &crate::rpc::Push) -> Vec<Activity> {
    if p.method != "gregor.1.outgoing.broadcastMessage" {
        return vec![];
    }
    let Some(m) = field(&p.arg, "m") else {
        return vec![];
    };
    match field(m, "oobm") {
        Some(o) => parse_oobm(o),
        None => parse_push(p).into_iter().collect(),
    }
}

fn parse_oobm(oobm: &Value) -> Vec<Activity> {
    let Ok(body) = msgpack::decode(&bytes(oobm, "body")) else {
        return vec![];
    };
    match string(oobm, "system").as_str() {
        "chat.typing" => {
            let conv_id = bytes(&body, "convID");
            if conv_id.is_empty() {
                return vec![];
            }
            vec![Activity::Typing {
                conv_id,
                uid: hex::encode(bytes(&body, "uid")),
                device_id: hex::encode(bytes(&body, "deviceID")),
                typing: field(&body, "typing")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            }]
        }
        // Retention policy changes (`SetConvRetentionUpdate`, `SetTeamRetentionUpdate`): the
        // policy itself is read back from the inbox.
        "chat.convretention" => {
            let conv_id = bytes(&body, "convID");
            if conv_id.is_empty() {
                return vec![];
            }
            vec![Activity::ConvChanged {
                conv_id,
                action: "setConvRetention".into(),
            }]
        }
        "chat.teamretention" => {
            let team_id = string(&body, "teamID");
            if team_id.is_empty() {
                return vec![];
            }
            vec![Activity::TeamRetention { team_id }]
        }
        "chat.activity" => {
            let action = string(&body, "Action");
            let conv_id = bytes(&body, "convID");
            let mut out = Vec::new();
            match action.as_str() {
                "newMessage" => {
                    if let Some(b) = field(&body, "message") {
                        out.push(Activity::NewMessage {
                            conv_id,
                            boxed: b.clone(),
                        });
                    }
                }
                _ if !conv_id.is_empty() => out.push(Activity::ConvChanged { conv_id, action }),
                _ => {}
            }
            if let Some((conv_id, count, diff)) =
                field(&body, "unreadUpdate").and_then(unread_update)
            {
                out.push(Activity::Unread {
                    conv_id,
                    count,
                    total: field(&body, "unreadUpdate").and_then(unread_total),
                    inbox_version: field(&body, "inboxVers").and_then(Value::as_u64),
                    diff,
                });
            }
            out
        }
        _ => vec![],
    }
}

/// Team ids named in a `team.*` item body (JSON: one object or a list, `id` or `team_id`).
fn team_ids_of(body: &[u8]) -> Vec<String> {
    let j: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    let rows = match &j {
        serde_json::Value::Array(a) => a.iter().collect(),
        v => vec![v],
    };
    rows.iter()
        .filter_map(|r| r["id"].as_str().or(r["team_id"].as_str()))
        .map(String::from)
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Display

/// A message as shown in a thread, after applying edits, deletes and reactions.
#[derive(Clone, Debug)]
pub struct Shown {
    pub id: u64,
    /// Copied only from a successfully authenticated message header.
    pub outbox_id: Vec<u8>,
    pub ctime: i64,
    pub sender: String,
    pub device: String,
    /// Text to show, or the unboxing error.
    pub text: std::result::Result<String, String>,
    /// `text` is a bracketed description (join, attachment, ...), not a user's text.
    pub placeholder: bool,
    pub edited: bool,
    /// The parent of a reply (signed `replyTo`).
    pub reply_to: Option<u64>,
    /// emoji -> usernames.
    pub reactions: BTreeMap<String, Vec<String>>,
    /// Notes such as "sent from a since-revoked device" or ignored unauthorized edits.
    pub warnings: Vec<String>,
    /// An attachment message's file (no keys).
    pub attachment: Option<crate::attachments::AttachmentMeta>,
    /// An exploding message: when it explodes, and whether it has (then `text` is empty).
    pub explode: Option<Exploding>,
    /// The sender is a bot or restricted bot of the conversation's team (verified chain role).
    pub sender_is_bot: bool,
    /// Username of the restricted bot the message was also encrypted for (if not the sender).
    pub bot: Option<String>,
}

/// The explosion state of a shown message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exploding {
    /// Local clock (ms).
    pub etime: i64,
    pub exploded: bool,
    /// Exploded early by this user's delete ("explode now").
    pub exploded_by: Option<String>,
}

/// How an attachment is described in text (snippets, quotes): its caption, else its filename.
pub fn attachment_text(title: &str, filename: &str) -> String {
    let name = if title.is_empty() { filename } else { title };
    format!("[attachment: {name}]")
}

/// Go's `filepath.Base` (Unix): the last element after trailing slashes, `.` for an empty path,
/// `/` for only slashes.
fn go_base(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".into();
    }
    trimmed.rsplit('/').next().unwrap_or(trimmed).to_string()
}

/// Apply supersedes by the ids in the *signed* bodies. Edits must come from the author; deletes
/// from the author or (in named teams) an admin. Messages are returned oldest first.
pub fn render(all: &[Item], team: Option<&Team>, users: &HashMap<String, User>) -> Vec<Shown> {
    let mut items: Vec<&Item> = all.iter().collect();
    items.sort_by_key(|i| i.id);
    let by_id: HashMap<u64, &Message> = items
        .iter()
        .filter_map(|i| i.msg.as_ref().ok())
        .map(|m| (m.id, m))
        .collect();
    let Removals {
        removed,
        mut warnings,
        deleted_by: exploded_by,
    } = removals(&by_id, team);
    let now = now_ms();
    let mut out: Vec<Shown> = Vec::new();
    let mut index = HashMap::new();
    for it in &items {
        // Exploding messages: an ash line once exploded (by time or by a delete), gone a week
        // later (`HideExplosion`).
        let explode = it.explode.map(|x| {
            let by = exploded_by.get(&it.id).cloned();
            let gone = matches!(&it.msg, Ok(m) if matches!(m.body, Body::Exploded | Body::Deleted));
            Exploding {
                etime: x.etime,
                exploded: by.is_some() || gone || x.etime <= now,
                exploded_by: by,
            }
        });
        if let Some(x) = &explode
            && x.exploded
        {
            if x.etime.saturating_add(SHOW_EXPLOSION_MS) < now {
                continue;
            }
            let shown_type = match &it.msg {
                Ok(m) => matches!(m.typ, MT_TEXT | MT_ATTACHMENT),
                Err(_) => true,
            };
            if !shown_type {
                continue;
            }
            let m = it.msg.as_ref().ok();
            // Only a message that unboxed (header signature or pairwise MAC checked) has an
            // authenticated explosion; otherwise its metadata is the server's word, and why it
            // could not be opened stays attached. That this device has no key for it does not:
            // an exploded message is not opened anyway (the official ash line).
            let warnings = match &it.msg {
                Ok(_) => warnings.remove(&it.id).unwrap_or_default(),
                Err(e) if no_key_here(e) => Vec::new(),
                Err(e) => vec![e.clone()],
            };
            index.insert(it.id, out.len());
            let (sender, device) = who(it, m);
            out.push(Shown {
                id: it.id,
                outbox_id: m.map(|m| m.outbox_id.clone()).unwrap_or_default(),
                ctime: it.ctime,
                sender,
                device,
                text: Ok(String::new()),
                placeholder: true,
                edited: false,
                reply_to: None,
                reactions: BTreeMap::new(),
                warnings,
                attachment: None,
                explode,
                sender_is_bot: false,
                bot: None,
            });
            continue;
        }
        let (text, m) = match &it.msg {
            Err(e) => (Err(e.clone()), None),
            Ok(m) if removed.contains(&m.id) => continue,
            Ok(m) => (
                match &m.body {
                    Body::Text { body, .. } => Ok(body.clone()),
                    Body::Attachment(a) => Ok(attachment_text(&a.object.title, &a.object.filename)),
                    Body::Headline { headline } => {
                        Ok(format!("[set the channel description: {headline}]"))
                    }
                    Body::Join => Ok("[joined]".into()),
                    Body::Leave => Ok("[left]".into()),
                    Body::System { text } => Ok(format!("[{text}]")),
                    // Only decorates a message whose text already has the link.
                    Body::Unsupported { typ: MT_UNFURL } => continue,
                    Body::Unsupported { typ } => Ok(format!("[unsupported message type {typ}]")),
                    _ => continue, // bookkeeping and deleted bodies
                },
                Some(m),
            ),
        };
        index.insert(it.id, out.len());
        let mut w = warnings.remove(&it.id).unwrap_or_default();
        if m.is_some_and(|m| m.revoked_later) {
            w.push("sent from a device that has since been revoked".into());
        }
        if let Some(m) = m.filter(|m| m.past_incarnation) {
            w.push(past_note(m, "sent"));
        }
        let (sender, device) = who(it, m);
        out.push(Shown {
            id: it.id,
            outbox_id: m.map(|m| m.outbox_id.clone()).unwrap_or_default(),
            ctime: it.ctime,
            sender,
            device,
            placeholder: m.is_some_and(|m| !matches!(m.body, Body::Text { .. })),
            text,
            edited: false,
            reply_to: m.and_then(|m| match m.body {
                Body::Text { reply_to, .. } => reply_to,
                _ => None,
            }),
            reactions: BTreeMap::new(),
            warnings: w,
            attachment: m.and_then(|m| match &m.body {
                Body::Attachment(a) => Some(a.meta()),
                _ => None,
            }),
            explode,
            sender_is_bot: m.is_some_and(|m| team.is_some_and(|t| t.is_bot(&m.sender_uid))),
            bot: m
                .and_then(|m| m.bot_uid.as_ref().filter(|b| **b != m.sender_uid))
                .map(|b| {
                    users
                        .get(b)
                        .map_or_else(|| b.clone(), |u| u.username.clone())
                }),
        });
    }
    for it in &items {
        let Ok(m) = &it.msg else { continue };
        if removed.contains(&m.id) || matches!(m.body, Body::Exploded) {
            continue;
        }
        match &m.body {
            Body::Edit { target, body } => {
                let Some(&i) = index.get(target) else {
                    continue;
                };
                if out[i].explode.as_ref().is_some_and(|x| x.exploded) {
                    continue;
                }
                let author = by_id.get(target).filter(|t| t.sender_uid == m.sender_uid);
                // Editing an attachment changes its caption (Go's supersedes.go).
                if let (Some(t), Some(a)) = (author, out[i].attachment.as_mut())
                    && matches!(t.body, Body::Attachment(_))
                {
                    a.title = body.clone();
                    out[i].text = Ok(attachment_text(&a.title, &a.filename));
                    out[i].edited = true;
                    attribute(&mut out[i], m, "edited");
                } else if author.is_some_and(|t| matches!(t.body, Body::Text { .. })) {
                    out[i].text = Ok(body.clone());
                    out[i].edited = true;
                    attribute(&mut out[i], m, "edited");
                } else {
                    out[i]
                        .warnings
                        .push(format!("unauthorized edit by {} ignored", m.sender_name));
                }
            }
            Body::AttachmentUploaded { target, .. } => {
                let Some(&i) = index.get(target) else {
                    continue;
                };
                let original = by_id.get(target).filter(|t| {
                    t.sender_uid == m.sender_uid && matches!(t.body, Body::Attachment(_))
                });
                if let Some(t) = original {
                    // Only the latest upload applies (the same rule as for transfers).
                    if uploaded_for(all, t, &removed).is_some_and(|(u, _)| u.id == m.id)
                        && let Ok(a) = resolve_with(all, *target, &removed)
                    {
                        let edited_title = out[i].attachment.as_ref().map(|a| a.title.clone());
                        let mut meta = a.meta();
                        // A caption edit applies on top of the upload.
                        if out[i].edited
                            && let Some(t) = edited_title
                        {
                            meta.title = t;
                        }
                        out[i].text = Ok(attachment_text(&meta.title, &meta.filename));
                        out[i].attachment = Some(meta);
                    }
                    attribute(&mut out[i], m, "uploaded");
                } else {
                    out[i]
                        .warnings
                        .push(format!("unauthorized upload by {} ignored", m.sender_name));
                }
            }
            Body::Reaction { target, emoji } => {
                if let Some(&i) = index.get(target)
                    && !out[i].explode.as_ref().is_some_and(|x| x.exploded)
                {
                    out[i]
                        .reactions
                        .entry(emoji.clone())
                        .or_default()
                        .push(m.sender_name.clone());
                }
            }
            _ => {}
        }
    }
    out
}

/// Who sent an item: the verified sender, or for an exploding message we have no key for, its
/// authenticated sender; else nobody.
fn who(it: &Item, m: Option<&Message>) -> (String, String) {
    match (m, &it.sender) {
        (Some(m), _) => (m.sender_name.clone(), m.device_name.clone()),
        (None, Some((name, device))) => (name.clone(), device.clone()),
        (None, None) => (String::new(), String::new()),
    }
}

/// Attribute a change (edit, upload) to its device, and warn if that device was revoked later.
fn attribute(s: &mut Shown, m: &Message, what: &str) {
    if m.device_name != s.device && !s.device.contains(&format!("{what} on {}", m.device_name)) {
        s.device = format!("{}, {what} on {}", s.device, m.device_name);
    }
    let w = format!("{what} from a device that has since been revoked");
    if m.revoked_later && !s.warnings.contains(&w) {
        s.warnings.push(w);
    }
    let w = past_note(m, what);
    if m.past_incarnation && !s.warnings.contains(&w) {
        s.warnings.push(w);
    }
}

/// The note on a message (or change) signed by a key from before its sender's account reset.
fn past_note(m: &Message, what: &str) -> String {
    format!(
        "{what} with keys from before {} reset their account",
        m.sender_name
    )
}

#[cfg(test)]
pub(crate) mod tests {
    #[test]
    fn rotate_requests_from_gregor() {
        let body = br#"{"team_id":"EF3799E574CAAD017C68370058E58124","generation":11,"score":0,"reset_users":null}"#;
        let push = |cat: &str| crate::rpc::Push {
            method: "gregor.1.outgoing.broadcastMessage".into(),
            arg: msgpack::map([(
                "m",
                msgpack::map([(
                    "ibm",
                    msgpack::map([(
                        "stateUpdate",
                        msgpack::map([
                            ("md", msgpack::map([("msgID", msgpack::bin(vec![7; 16]))])),
                            (
                                "creation",
                                msgpack::map([
                                    ("category", Value::from(cat)),
                                    ("body", msgpack::bin(body.to_vec())),
                                ]),
                            ),
                        ]),
                    )]),
                )]),
            )]),
        };
        match parse_push(&push("team.clkr")) {
            Some(Activity::RotateRequest(i)) => {
                assert_eq!(i.msg_id, vec![7; 16]);
                assert_eq!(
                    parse_clkr(&i.body),
                    Some(("ef3799e574caad017c68370058e58124".into(), 11))
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            parse_push(&push("team.change")),
            Some(Activity::TeamChanged { .. })
        ));
        assert!(matches!(parse_push(&push("user.key_change")), Some(Activity::KeyChanged)));
        assert_eq!(parse_clkr(br#"{"team_id":"x","generation":1}"#), None);
    }

    #[test]
    fn unread_deltas_are_signed() {
        let u = msgpack::map([
            ("convID", msgpack::bin(vec![1])),
            ("unreadMessages", Value::from(-2)),
            ("diff", Value::from(true)),
        ]);
        assert_eq!(unread_update(&u), Some((vec![1], -2, true)));
    }

    #[test]
    fn total_unread_is_independent_of_notification_preferences() {
        let update = msgpack::map([
            ("convID", msgpack::bin(vec![1; 32])),
            ("unreadMessages", 17.into()),
            ("unreadNotifyingMessages", Value::Map(vec![(0.into(), 0.into())])),
        ]);
        let badge = msgpack::map([
            ("updates", Value::Array(vec![update.clone()])),
            ("ignore", false.into()), ("inboxVers", 4.into()), ("inboxSyncStatus", 2.into()),
        ]);
        let counts = unread_snapshot(&badge);
        assert_eq!(counts.desktop.get(&vec![1; 32]), Some(&0));
        assert_eq!(counts.total.updates[0].total, Some(17));
        assert_eq!(counts.total.version, Some(4));
        assert_eq!(counts.total.sync, Some(UnreadSync::Clear));
        assert_eq!(counts.total.ignore, Some(false));
        let body = msgpack::map([
            ("Action", "readMessage".into()), ("convID", msgpack::bin(vec![1; 32])),
            ("inboxVers", 5.into()),
            ("unreadUpdate", update),
        ]);
        let oobm = msgpack::map([("system", "chat.activity".into()), ("body", msgpack::bin(msgpack::encode(&body)))]);
        assert!(parse_oobm(&oobm).iter().any(|a| matches!(a,
            Activity::Unread { count: 0, total: Some(17), inbox_version: Some(5), diff: false, .. }
        )));
        let delta = msgpack::map([
            ("convID", msgpack::bin(vec![1; 32])), ("unreadMessages", (-3).into()),
            ("unreadNotifyingMessages", Value::Map(vec![(0.into(), (-1).into())])),
            ("diff", true.into()),
        ]);
        assert_eq!(unread_update(&delta), Some((vec![1; 32], -1, true)));
        assert_eq!(unread_total(&delta), Some(-3));
        let damaged = unread_snapshot(&msgpack::map([
            ("ignore", false.into()), ("inboxVers", 6.into()), ("inboxSyncStatus", 2.into()),
        ]));
        assert_eq!(damaged.total.sync, None, "a missing updates field is not an empty full snapshot");
    }

    #[test]
    fn searchable_text_like_go() {
        use super::*;
        assert_eq!(go_base("dir/sub/photo.png"), "photo.png");
        assert_eq!(go_base("photo.png"), "photo.png");
        assert_eq!(go_base("a/b/"), "b");
        assert_eq!(go_base(""), ".");
        assert_eq!(go_base("//"), "/");
        let att = |title: &str, filename: &str| Draft {
            typ: MT_ATTACHMENT,
            body: msgpack::map([(
                "attachment",
                msgpack::map([(
                    "object",
                    msgpack::map([("title", title.into()), ("filename", filename.into())]),
                )]),
            )]),
            supersedes: 0,
            deletes: vec![],
            mentions: vec![],
            channel: CHANNEL_MENTION_NONE,
            bot_uid: None,
        };
        assert_eq!(att("", "tmp/weather.png").searchable_text(), "weather.png");
        assert_eq!(
            att("forecast", "tmp/weather.png").searchable_text(),
            "forecast"
        );
        // Mentions of an uncaptioned attachment come from its filename, as Go's GetTitle().
        let m = att("", "tmp/ask @botty now.png").mention_text().unwrap();
        assert_eq!(parse_mentions(&m).0, ["botty"]);
        assert_eq!(
            parse_mentions(&att("hi @carol", "@botty.png").mention_text().unwrap()).0,
            ["carol"]
        );
        assert_eq!(
            Draft::edit(3, "@y z").mention_text().as_deref(),
            Some("@y z")
        );
    }

    #[test]
    fn mentions_like_go() {
        use super::*;
        let (n, c) =
            parse_mentions("hi @Alice, @bob.x. and @here (@carol#general) `@code` mail a@b.c");
        assert_eq!(n, ["Alice", "bob.x", "carol"]);
        assert_eq!(c, CHANNEL_MENTION_HERE);
        let (n, c) = parse_mentions("```\n@nope\n``` @a @channel @here\n> @quoted");
        assert_eq!(n, ["quoted"]);
        assert_eq!(c, CHANNEL_MENTION_ALL);
        let mut d = Draft::text("@x", Some((5, "aa"))).unwrap();
        d.mention(vec![("x".into(), vec![1])], CHANNEL_MENTION_NONE);
        assert_eq!(
            d.mentions,
            [(String::new(), vec![0xaa]), ("x".into(), vec![1])]
        );
        let um = field(field(&d.body, "text").unwrap(), "userMentions").unwrap();
        assert!(matches!(um, Value::Array(a) if a.len() == 2));
        assert_eq!(Draft::edit(3, "@y z").text_of(), Some("@y z"));
    }

    use super::*;

    #[test]
    fn signencrypt_roundtrip_and_truncation() {
        let key = [7; 32];
        let signer = SigningKey::from_seed(&[1; 32]);
        let nonce = [9; 16];
        for len in [0, 5, CHUNK, CHUNK + 3] {
            let msg = vec![0x5a; len];
            let sealed = signencrypt_seal(&msg, &key, &signer, SIGNENCRYPT_PREFIX, &nonce);
            assert_eq!(sealed.len(), len + (len / CHUNK + 1) * 80);
            let opened =
                signencrypt_open(&sealed, &key, &signer.kid(), SIGNENCRYPT_PREFIX, &nonce).unwrap();
            assert_eq!(opened, msg);
            // Dropping the terminal packet (or any byte) must fail.
            if len >= CHUNK {
                assert!(
                    signencrypt_open(
                        &sealed[..PACKET],
                        &key,
                        &signer.kid(),
                        SIGNENCRYPT_PREFIX,
                        &nonce
                    )
                    .is_err()
                );
            }
            assert!(
                signencrypt_open(
                    &sealed[..sealed.len() - 1],
                    &key,
                    &signer.kid(),
                    SIGNENCRYPT_PREFIX,
                    &nonce
                )
                .is_err()
            );
            let other = SigningKey::from_seed(&[2; 32]).kid();
            assert!(signencrypt_open(&sealed, &key, &other, SIGNENCRYPT_PREFIX, &nonce).is_err());
            assert!(
                signencrypt_open(&sealed, &key, &signer.kid(), b"Keybase-Chat-1", &nonce).is_err()
            );
        }
        assert!(signencrypt_open(&[], &key, &signer.kid(), SIGNENCRYPT_PREFIX, &nonce).is_err());
    }

    /// A public conversation (all-zero key) with one sender whose device key is `[5; 32]`.
    pub(crate) struct Fixture {
        pub(crate) conv: Conversation,
        pub(crate) users: HashMap<String, User>,
        pub(crate) signer: SigningKey,
    }

    #[test]
    fn unread_counts_only_visible_messages() {
        let mut c = fixture().conv;
        let sum = |msg_id, typ| Summary { msg_id, typ, tlf_name: String::new(), ctime: 0 };
        (c.read_msgid, c.max_msgid) = (5, 7);
        c.summaries = vec![sum(5, MT_TEXT), sum(6, MT_EDIT), sum(7, MT_REACTION)];
        assert_eq!(c.max_visible_msgid(), 5);
        assert!(!c.unread());
        c.summaries.push(sum(8, MT_ATTACHMENT));
        assert!(c.unread());
        // No summaries: the newest message of any type.
        c.summaries.clear();
        assert!(c.unread());
    }

    pub(crate) fn fixture() -> Fixture {
        use crate::user::{Device, KeyInfo};
        let mut tlf = vec![1u8; 16];
        tlf[15] = 0x2e; // public team id
        let topic = vec![2u8; 16];
        let id = sha256(&[&tlf[..], &topic, b"1"].concat()).to_vec();
        let conv = Conversation {
            id,
            tlfid: tlf,
            topic_type: 1,
            topic_id: topic,
            members_type: MEMBERS_IMPTEAM,
            visibility: VISIBILITY_PUBLIC,
            status: 0,
            member_status: 0,
            read_msgid: 0,
            max_msgid: 0,
            mtime: 0, version: 0,
            summaries: vec![],
            reset_uids: vec![],
            finalized_by: None,
            supersedes: vec![],
            superseded_by: vec![],
            notifications: Default::default(),
            retention: Default::default(),
            expunge_upto: 0,
        };
        let signer = SigningKey::from_seed(&[5; 32]);
        let mut u = User {
            uid: "aa".repeat(15) + "19",
            username: "alice".into(),
            ..Default::default()
        };
        u.keys.insert(
            signer.kid(),
            KeyInfo {
                kid: signer.kid(),
                sibkey: true,
                status: KeyStatus::Active,
                parent: None,
                delegated_ctime: 0,
                revoked_at: None,
            },
        );
        let dev = "bb".repeat(15) + "18";
        u.devices.insert(
            dev.clone(),
            Device {
                id: dev.clone(),
                name: "laptop".into(),
                typ: "desktop".into(),
                status: 1,
            },
        );
        u.kid_to_device.insert(signer.kid(), dev);
        Fixture {
            conv,
            users: HashMap::from([(u.uid.clone(), u)]),
            signer,
        }
    }

    /// Box a message the way `boxV2orV3orV4` does.
    pub(crate) fn boxed(f: &Fixture, id: u64, body: Value, typ: i64) -> Value {
        boxed_with(f, id, body, typ, &[0; 32], 1, None)
    }

    /// A signed V3 text with exactly zero lifetime left at receipt.
    pub(crate) fn expired_text(f: &Fixture, id: u64) -> Value {
        let user = f.users.values().next().unwrap();
        let root = msgpack::map([("seqno", 9.into()), ("hash", msgpack::bin(vec![3; 64]))]);
        let out = Outgoing {
            conv: &f.conv, tlf_name: "alice", sender_uid: &user.uid,
            sender_device: user.devices.keys().next().unwrap(), signer: &f.signer,
            key: &[0; 32], generation: 1, prev: &[], merkle_root: &root,
            outbox_id: &[id as u8; 16], max_msgid: id - 1, supersedes: 0, deletes: &[], bot_uid: None,
        };
        let ek = BoxEk { lifetime: 30, generation: 1, seed: &[1; 32], macs: None };
        let mut boxed = box_message_with(&out, MT_TEXT, text_body("gone"), Some(&ek)).unwrap();
        let Value::Map(fields) = &mut boxed else { unreachable!() };
        fields.push(("serverHeader".into(), msgpack::map([
            ("messageID", id.into()), ("ctime", 1_000.into()), ("n", 31_000.into()),
        ])));
        boxed
    }

    /// [`boxed`] with conversation key `base` at `generation` and the `kbfsCryptKeysUsed` flag.
    fn boxed_with(
        f: &Fixture,
        id: u64,
        body: Value,
        typ: i64,
        base: &[u8; 32],
        generation: u32,
        kbfs: Option<bool>,
    ) -> Value {
        let key = derive_symmetric_key(base, HEADER_KEY_REASON);
        let u = f.users.values().next().unwrap();
        let bp = msgpack::encode(&msgpack::map([
            ("version", Value::from(1)),
            ("v1", msgpack::map([("messageBody", body)])),
        ]));
        let bn = [id as u8; 24];
        let be = crate::crypto::secretbox_seal(&key, &bn, &bp);
        let bc = msgpack::map([
            ("v", Value::from(1)),
            ("e", msgpack::bin(be)),
            ("n", msgpack::bin(bn.to_vec())),
        ]);
        let triple = msgpack::map([
            ("tlfid", msgpack::bin(f.conv.tlfid.clone())),
            ("topicType", Value::from(1)),
            ("topicID", msgpack::bin(f.conv.topic_id.clone())),
        ]);
        let common = vec![
            ("conv", triple),
            ("tlfName", Value::from("alice")),
            ("tlfPublic", Value::from(f.conv.public())),
            ("messageType", Value::from(typ)),
            ("outboxID", msgpack::bin(vec![id as u8; 16])),
            ("prev", Value::Nil),
            ("sender", msgpack::bin(hex::decode(&u.uid).unwrap())),
            (
                "senderDevice",
                msgpack::bin(hex::decode(u.devices.keys().next().unwrap()).unwrap()),
            ),
            (
                "merkleRoot",
                msgpack::map([
                    ("seqno", Value::from(9)),
                    ("hash", msgpack::bin(vec![3; 64])),
                ]),
            ),
        ];
        let mut common = common;
        if let Some(k) = kbfs {
            common.push(("kbfsCryptKeysUsed", Value::from(k)));
        }
        let mut hv = common.clone();
        hv.push((
            "bodyHash",
            msgpack::bin(sealed_hash(&bc, 24).unwrap().to_vec()),
        ));
        let hp = msgpack::encode(&msgpack::map([
            ("version", Value::from(1)),
            ("v1", msgpack::map(hv)),
        ]));
        let hn = [id as u8; 16];
        let he = signencrypt_seal(&hp, &key, &f.signer, SIGNENCRYPT_PREFIX, &hn);
        let mut ch = common;
        ch.push(("supersedes", Value::from(0)));
        msgpack::map([
            ("version", Value::from(2)),
            (
                "serverHeader",
                msgpack::map([
                    ("messageID", Value::from(id)),
                    ("ctime", Value::from(1_800_000_000_000i64)),
                ]),
            ),
            ("clientHeader", msgpack::map(ch)),
            (
                "headerCiphertext",
                msgpack::map([
                    ("v", Value::from(1)),
                    ("e", msgpack::bin(he)),
                    ("n", msgpack::bin(hn.to_vec())),
                ]),
            ),
            ("bodyCiphertext", bc),
            (
                "verifyKey",
                msgpack::bin(f.signer.kid().as_bytes().to_vec()),
            ),
            ("keyGeneration", Value::from(generation)),
        ])
    }

    #[test]
    fn kbfs_keyed_messages_of_upgraded_conversations() {
        // An implicit team upgraded from KBFS TLF `tlf`: messages without the flag (or with it
        // set) use the team's legacy KBFS keys, messages with it unset the team's chat keys.
        let mut f = fixture();
        let tlf = vec![7u8; 16];
        f.conv.tlfid = tlf.clone();
        f.conv.visibility = VISIBILITY_PRIVATE;
        f.conv.members_type = MEMBERS_IMPTEAMUPGRADE;
        f.conv.id = sha256(&[&tlf[..], &f.conv.topic_id, b"1"].concat()).to_vec();
        let (kbfs_key, chat_key) = ([8u8; 32], [9u8; 32]);
        let team = Team::with_test_keys(
            &("ab".repeat(15) + "25"),
            &[(1, chat_key)],
            &[(3, kbfs_key)],
            &[hex::encode(&tlf)],
        );
        let keys = Keys::Team(&team);
        let ok = |b: &Value| unbox(b, &f.conv, &keys, &f.users).msg;
        assert!(ok(&boxed_with(&f, 1, text("old"), MT_TEXT, &kbfs_key, 3, None)).is_ok());
        assert!(
            ok(&boxed_with(
                &f,
                2,
                text("old"),
                MT_TEXT,
                &kbfs_key,
                3,
                Some(true)
            ))
            .is_ok()
        );
        assert!(
            ok(&boxed_with(
                &f,
                3,
                text("new"),
                MT_TEXT,
                &chat_key,
                1,
                Some(false)
            ))
            .is_ok()
        );
        // Wrong key for the flag, unknown KBFS generation.
        assert!(ok(&boxed_with(&f, 4, text("x"), MT_TEXT, &chat_key, 1, None)).is_err());
        assert!(ok(&boxed_with(&f, 5, text("x"), MT_TEXT, &kbfs_key, 2, None)).is_err());
        // The TLF must be in the team's chain; a plain implicit-team conversation never uses
        // KBFS keys.
        let other = Team::with_test_keys(&team.id, &[(1, chat_key)], &[(3, kbfs_key)], &[]);
        let b = boxed_with(&f, 6, text("old"), MT_TEXT, &kbfs_key, 3, None);
        assert!(
            unbox(&b, &f.conv, &Keys::Team(&other), &f.users)
                .msg
                .is_err()
        );
        f.conv.members_type = MEMBERS_IMPTEAM;
        assert!(unbox(&b, &f.conv, &keys, &f.users).msg.is_err());
    }

    pub(crate) fn text(s: &str) -> Value {
        msgpack::map([
            ("messageType", Value::from(MT_TEXT)),
            ("text", msgpack::map([("body", Value::from(s))])),
        ])
    }

    fn set(v: &mut Value, path: &[&str], x: Value) {
        let Value::Map(m) = v else { panic!() };
        let e = &mut m
            .iter_mut()
            .find(|(k, _)| k.as_str() == Some(path[0]))
            .unwrap()
            .1;
        if path.len() == 1 {
            *e = x;
        } else {
            set(e, &path[1..], x);
        }
    }

    #[test]
    fn conversation_metadata() {
        let (tlf, topic) = (vec![1u8; 16], vec![2u8; 16]);
        let id = sha256(&[&tlf[..], &topic, b"1"].concat()).to_vec();
        let md = |extra: Vec<(&str, Value)>| {
            let mut m = vec![
                ("conversationID", msgpack::bin(id.clone())),
                (
                    "idTriple",
                    msgpack::map([
                        ("tlfid", msgpack::bin(tlf.clone())),
                        ("topicType", Value::from(1)),
                        ("topicID", msgpack::bin(topic.clone())),
                    ]),
                ),
                ("membersType", Value::from(MEMBERS_IMPTEAMUPGRADE)),
                ("visibility", Value::from(VISIBILITY_PRIVATE)),
            ];
            m.extend(extra);
            msgpack::map([("metadata", msgpack::map(m))])
        };
        let c = Conversation::from_value(&md(vec![
            (
                "resetList",
                Value::Array(vec![msgpack::bin(vec![0xaa; 16]), msgpack::bin(vec![1])]),
            ),
            ("finalizeInfo", msgpack::map([("resetUser", Value::from("bob"))])),
            (
                "supersededBy",
                Value::Array(vec![msgpack::map([(
                    "conversationID",
                    msgpack::bin(vec![9; 32]),
                )])]),
            ),
        ]))
        .unwrap();
        assert_eq!(c.reset_uids, ["aa".repeat(16)]);
        assert_eq!(c.finalized_by.as_deref(), Some("bob"));
        assert_eq!(c.superseded_by, [vec![9; 32]]);
        assert!(c.supersedes.is_empty());
        let plain = Conversation::from_value(&md(vec![])).unwrap();
        assert!(plain.finalized_by.is_none() && plain.reset_uids.is_empty());
        assert_eq!(plain.notifications, notifications::ChatNotifications::default());
        // Settings are top-level server metadata, independent of status and readerInfo.
        let mut with_settings = md(vec![("status", CONV_STATUS_MUTED.into())]);
        let Value::Map(fields) = &mut with_settings else { unreachable!() };
        fields.push(("notifications".into(), msgpack::decode(&hex::decode(
            "82ab6368616e6e656c57696465c3a873657474696e677382008200c201c3018200c301c2"
        ).unwrap()).unwrap()));
        let c = Conversation::from_value(&with_settings).unwrap();
        assert_eq!(c.status, CONV_STATUS_MUTED);
        assert_eq!(c.notifications.desktop, notifications::NotificationMode::Mentions);
        assert_eq!(c.notifications.mobile, notifications::NotificationMode::AnyActivity);
        assert!(c.notifications.channel_wide);
    }

    #[test]
    fn past_incarnation_keys() {
        // The sender reset: the signing key now belongs to an earlier incarnation. Accepted as Go
        // does ("deleted" key), flagged; a key revoked before ctime in that incarnation is not.
        let mut f = fixture();
        let u = f.users.values_mut().next().unwrap();
        let old = std::mem::take(u);
        u.uid = old.uid.clone();
        u.username = old.username.clone();
        u.devices = old.devices.clone(); // (only for `boxed`; the key is in the past)
        u.past = vec![old];
        let b = boxed(&f, 1, text("hi"), MT_TEXT);
        let m = unbox(&b, &f.conv, &Keys::Public, &f.users).msg.unwrap();
        assert!(m.past_incarnation && !m.revoked_later);
        let shown = render(
            &[unbox(&b, &f.conv, &Keys::Public, &f.users)],
            None,
            &f.users,
        );
        assert_eq!(
            shown[0].warnings,
            ["sent with keys from before alice reset their account"]
        );
        // Team roles go by the signing incarnation's user version: the new incarnation being an
        // admin does not authorize a delete signed with the old key.
        assert_eq!(m.sender_eldest_seqno, f.users.values().next().unwrap().past[0].subchain_start);
        let mut team = Team::with_test_keys(&"ab".repeat(16), &[], &[], &[]);
        team.implicit = false;
        team.members
            .insert(format!("{}%{}", m.sender_uid, m.sender_eldest_seqno + 10), Role::Admin);
        let mut target = m.clone();
        target.sender_uid = "00".repeat(16);
        let mut del = m.clone();
        del.id = 2;
        del.body = Body::Delete { targets: vec![1] };
        let by_id = HashMap::from([(1, &target), (2, &del)]);
        assert!(removals(&by_id, Some(&team)).removed.is_empty());
        team.members
            .insert(format!("{}%{}", m.sender_uid, m.sender_eldest_seqno), Role::Admin);
        assert_eq!(removals(&by_id, Some(&team)).removed, BTreeSet::from([1]));
        let u = f.users.values_mut().next().unwrap();
        for k in u.past[0].keys.values_mut() {
            k.status = KeyStatus::Revoked;
            k.revoked_at = Some((3, 1_700_000_000));
        }
        assert!(unbox(&b, &f.conv, &Keys::Public, &f.users).msg.is_err());
    }

    /// The sender adds a second device after we loaded it: its messages fail against the
    /// cached copy, the sender is reloaded once, and they unbox with the reloaded copy.
    #[tokio::test]
    async fn sender_device_added_after_load_is_reloaded() {
        use crate::user::{Device, KeyInfo};
        let first = fixture();
        let uid = first.users.keys().next().unwrap().clone();
        // The sender's view now: a new device (sorted first, so the fixture sends from it)
        // with its own key, and a longer chain.
        let mut now = fixture();
        now.signer = SigningKey::from_seed(&[6; 32]);
        let u = now.users.get_mut(&uid).unwrap();
        let dev2 = "11".repeat(15) + "18";
        u.keys.insert(
            now.signer.kid(),
            KeyInfo {
                kid: now.signer.kid(),
                sibkey: true,
                status: KeyStatus::Active,
                parent: None,
                delegated_ctime: 0,
                revoked_at: None,
            },
        );
        u.devices.insert(
            dev2.clone(),
            Device { id: dev2.clone(), name: "new laptop".into(), typ: "desktop".into(), status: 1 },
        );
        u.kid_to_device.insert(now.signer.kid(), dev2);
        u.tail = Some((2, [2; 32]));
        let reloaded = u.clone();
        let old = boxed(&first, 1, text("from the old device"), MT_TEXT);
        let new = boxed(&now, 2, text("from the new device"), MT_TEXT);
        let all = [old, new];

        let mut users = first.users.clone();
        let items: Vec<Item> = all.iter().map(|b| unbox(b, &first.conv, &Keys::Public, &users)).collect();
        assert!(items[0].msg.is_ok());
        assert!(items[1].msg.as_ref().unwrap_err().contains("sender key not found"));
        assert_eq!(unknown_sender_key(&all[1], &users), Some(uid.clone()));
        assert_eq!(unknown_sender_key(&all[0], &users), None);

        // A reload that brings nothing new: nothing is tried again.
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let same = first.users[&uid].clone();
        let again = reload_unknown_senders(&items, &all, &mut users, |_| {
            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let u = same.clone();
            async move { Some(u) }
        })
        .await;
        assert!(again.is_empty());
        // A rate-limited reload (none): nothing either.
        let again = reload_unknown_senders(&items, &all, &mut users, |_| async { None }).await;
        assert!(again.is_empty());

        // The reload shows the new device: one reload, and the failed message unboxes.
        calls.store(0, std::sync::atomic::Ordering::Relaxed);
        let again = reload_unknown_senders(&items, &all, &mut users, |u| {
            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            assert_eq!(u, uid);
            let r = reloaded.clone();
            async move { Some(r) }
        })
        .await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        // Both of its messages: the verified one is decided again with the new snapshot.
        assert_eq!(again, vec![0, 1]);
        let m = unbox(&all[1], &first.conv, &Keys::Public, &users).msg.unwrap();
        assert_eq!(m.device_name, "new laptop");
        // Nothing unknown is left.
        assert_eq!(unknown_sender_key(&all[1], &users), None);
    }

    #[test]
    fn unbox_v2_and_tampering() {
        let f = fixture();
        let ok = unbox(
            &boxed(&f, 1, text("hi"), MT_TEXT),
            &f.conv,
            &Keys::Public,
            &f.users,
        );
        let m = ok.msg.unwrap();
        assert_eq!(
            (m.body, m.sender_name.as_str(), m.device_name.as_str()),
            (
                Body::Text {
                    body: "hi".into(),
                    reply_to: None
                },
                "alice",
                "laptop"
            )
        );

        type Mutation = fn(&mut Value, &mut Fixture);
        let cases: [(&str, Mutation); 8] = [
            ("server header sender", |b, _| {
                set(b, &["clientHeader", "tlfName"], "mallory".into())
            }),
            ("server header type", |b, _| {
                set(b, &["clientHeader", "messageType"], Value::from(MT_EDIT))
            }),
            ("swapped body", |b, f| {
                let other = boxed(f, 1, text("evil"), MT_TEXT);
                set(
                    b,
                    &["bodyCiphertext"],
                    field(&other, "bodyCiphertext").unwrap().clone(),
                );
            }),
            ("other conversation", |_, f| f.conv.id[5] ^= 1),
            ("key revoked before ctime", |_, f| {
                let k = f
                    .users
                    .values_mut()
                    .next()
                    .unwrap()
                    .keys
                    .values_mut()
                    .next()
                    .unwrap();
                k.status = KeyStatus::Revoked;
                k.revoked_at = Some((3, 1_800_000_000));
            }),
            ("unknown sender key", |b, _| {
                set(
                    b,
                    &["verifyKey"],
                    msgpack::bin(SigningKey::from_seed(&[6; 32]).kid().as_bytes().to_vec()),
                )
            }),
            ("truncated header", |b, _| {
                let e = bytes(field(b, "headerCiphertext").unwrap(), "e");
                set(
                    b,
                    &["headerCiphertext", "e"],
                    msgpack::bin(e[..e.len() - 1].to_vec()),
                );
            }),
            ("private conversation with the public key", |_, f| {
                f.conv.visibility = 2
            }),
        ];
        for (what, mutate) in cases {
            let mut f = fixture();
            let mut b = boxed(&f, 1, text("hi"), MT_TEXT);
            mutate(&mut b, &mut f);
            assert!(
                unbox(&b, &f.conv, &Keys::Public, &f.users).msg.is_err(),
                "accepted: {what}"
            );
        }
        // Revoked after ctime: valid, flagged.
        let mut f = fixture();
        let k = f
            .users
            .values_mut()
            .next()
            .unwrap()
            .keys
            .values_mut()
            .next()
            .unwrap();
        k.status = KeyStatus::Revoked;
        k.revoked_at = Some((3, 1_800_000_001));
        assert!(
            unbox(
                &boxed(&f, 1, text("hi"), MT_TEXT),
                &f.conv,
                &Keys::Public,
                &f.users
            )
            .msg
            .unwrap()
            .revoked_later
        );
    }

    /// A verified message checked again against a newer snapshot of its sender gets what a
    /// fresh unbox with that snapshot gives: a failure for a key revoked at or before its time,
    /// the warning for one revoked later; a snapshot without its incarnation changes nothing.
    #[test]
    fn recheck_matches_a_fresh_unbox() {
        let f = fixture();
        let b = boxed(&f, 1, text("hi"), MT_TEXT);
        let verified = unbox(&b, &f.conv, &Keys::Public, &f.users);
        assert!(verified.msg.as_ref().is_ok_and(|m| !m.revoked_later));
        let revoked = |at: i64| {
            let mut users = f.users.clone();
            for k in users.values_mut().next().unwrap().keys.values_mut() {
                k.status = KeyStatus::Revoked;
                k.revoked_at = Some((3, at));
            }
            users
        };
        for at in [1_700_000_000, 1_800_000_001] {
            let users = revoked(at);
            let mut again = verified.clone();
            recheck_sender(&mut again, &users);
            let fresh = unbox(&b, &f.conv, &Keys::Public, &users);
            assert_eq!(format!("{:?}", again.msg), format!("{:?}", fresh.msg), "revoked at {at}");
        }
        let mut again = verified.clone();
        recheck_sender(&mut again, &revoked(1_700_000_000));
        assert!(again.msg.is_err_and(|e| e.contains("key invalid for sender at message ctime")));
        // An older snapshot (another incarnation only) or another sender: left as verified.
        let mut users = revoked(1_700_000_000);
        users.values_mut().next().unwrap().subchain_start += 5;
        let mut again = verified.clone();
        recheck_sender(&mut again, &users);
        assert_eq!(format!("{:?}", again.msg), format!("{:?}", verified.msg));
        recheck_sender(&mut again, &HashMap::new());
        assert_eq!(format!("{:?}", again.msg), format!("{:?}", verified.msg));
    }

    #[test]
    fn attachments_render_with_meta_and_supersedes() {
        use crate::attachments::{Asset, Metadata, attachment_body};
        let f = fixture();
        let users = f.users.clone();
        let placeholder = Asset {
            filename: "cat.jpg".into(),
            title: "a cat".into(),
            ..Default::default()
        };
        let uploaded = Asset {
            filename: "cat.jpg".into(),
            path: "obj".into(),
            size: crate::attachments::sealed_size(1000) as i64,
            mime_type: "image/jpeg".into(),
            metadata: Metadata::Image {
                width: 1600,
                height: 1000,
            },
            ..Default::default()
        };
        let preview = Asset {
            path: "obj50".into(),
            mime_type: "image/jpeg".into(),
            metadata: Metadata::Image {
                width: 640,
                height: 400,
            },
            ..Default::default()
        };
        let up = msgpack::map([
            ("messageType", Value::from(MT_ATTACHMENTUPLOADED)),
            (
                "attachmentuploaded",
                msgpack::map([
                    ("messageID", Value::from(1)),
                    ("object", uploaded.to_value()),
                    ("previews", Value::Array(vec![preview.to_value()])),
                ]),
            ),
        ]);
        let edit = msgpack::map([
            ("messageType", Value::from(MT_EDIT)),
            (
                "edit",
                msgpack::map([("messageID", Value::from(1)), ("body", "a dog".into())]),
            ),
        ]);
        let mut items: Vec<Item> = [
            boxed(&f, 1, attachment_body(&placeholder, None), MT_ATTACHMENT),
            boxed(&f, 2, up, MT_ATTACHMENTUPLOADED),
            boxed(&f, 3, edit, MT_EDIT),
        ]
        .iter()
        .map(|b| unbox(b, &f.conv, &Keys::Public, &users))
        .collect();
        assert!(items.iter().all(|i| i.msg.is_ok()), "{items:?}");
        check_thread(&mut items);
        let shown = render(&items, None, &users);
        assert_eq!(shown.len(), 1, "{shown:?}");
        let a = shown[0].attachment.as_ref().unwrap();
        assert!(a.ready);
        assert_eq!(a.title, "a dog");
        assert_eq!(a.size, 1000);
        assert_eq!(a.dims, Some((1600, 1000)));
        assert_eq!(a.preview.as_ref().unwrap().dims, Some((640, 400)));
        assert_eq!(shown[0].text.as_deref(), Ok("[attachment: a dog]"));
        assert!(shown[0].edited);
        // Transfers resolve the same assets as shown.
        let r = resolve_attachment(&items, 1, None).unwrap();
        assert_eq!(r.object.path, "obj");
        assert!(r.uploaded);
        // Deleting it also deletes the upload message, and lists every asset for S3.
        let me = items[0].msg.as_ref().unwrap().sender_uid.clone();
        let ids = delete_ids(&items, 1, &me).unwrap();
        assert_eq!(ids, [1, 2, 3]);
        let paths: Vec<String> = assets_of(&items, &ids)
            .into_iter()
            .map(|a| a.path)
            .collect();
        assert_eq!(paths, ["obj", "obj50"]);
        // A deleted upload no longer applies, for display and transfers alike.
        let del = msgpack::map([
            ("messageType", Value::from(MT_DELETE)),
            (
                "delete",
                msgpack::map([("messageIDs", Value::Array(vec![Value::from(2)]))]),
            ),
        ]);
        let mut more = items.clone();
        more.push(unbox(
            &boxed(&f, 4, del, MT_DELETE),
            &f.conv,
            &Keys::Public,
            &users,
        ));
        check_thread(&mut more);
        let shown = render(&more, None, &users);
        assert!(!shown[0].attachment.as_ref().unwrap().ready);
        let r = resolve_attachment(&more, 1, None).unwrap();
        assert!(r.object.path.is_empty());
        // The caption is what mentions are parsed from.
        let d = Draft::attachment(attachment_body(&placeholder, None));
        assert_eq!(d.text_of(), Some("a cat"));
    }

    #[test]
    fn render_applies_only_authorized_supersedes() {
        let f = fixture();
        let mut other = fixture();
        other.signer = SigningKey::from_seed(&[8; 32]);
        let mut users = f.users.clone();
        {
            let u = users.values_mut().next().unwrap();
            let k = u.keys.values().next().unwrap().clone();
            let dev = u.kid_to_device.values().next().unwrap().clone();
            u.keys.insert(
                other.signer.kid(),
                crate::user::KeyInfo {
                    kid: other.signer.kid(),
                    ..k
                },
            );
            u.kid_to_device.insert(other.signer.kid(), dev);
        }
        let mut bob = users.values().next().unwrap().clone();
        bob.uid = "cc".repeat(15) + "19";
        bob.username = "bob".into();
        users.insert(bob.uid.clone(), bob.clone());
        let mut items = vec![
            unbox(
                &boxed(&f, 1, text("one"), MT_TEXT),
                &f.conv,
                &Keys::Public,
                &users,
            ),
            unbox(
                &boxed(&f, 2, text("two"), MT_TEXT),
                &f.conv,
                &Keys::Public,
                &users,
            ),
            unbox(
                &boxed(
                    &f,
                    3,
                    msgpack::map([
                        ("messageType", Value::from(MT_EDIT)),
                        (
                            "edit",
                            msgpack::map([("messageID", Value::from(1)), ("body", "one!".into())]),
                        ),
                    ]),
                    MT_EDIT,
                ),
                &f.conv,
                &Keys::Public,
                &users,
            ),
            unbox(
                &boxed(
                    &f,
                    4,
                    msgpack::map([
                        ("messageType", Value::from(MT_DELETE)),
                        (
                            "delete",
                            msgpack::map([("messageIDs", Value::Array(vec![2.into()]))]),
                        ),
                    ]),
                    MT_DELETE,
                ),
                &f.conv,
                &Keys::Public,
                &users,
            ),
            unbox(
                &boxed(
                    &f,
                    5,
                    msgpack::map([
                        ("messageType", Value::from(MT_REACTION)),
                        (
                            "reaction",
                            msgpack::map([("m", Value::from(1)), ("b", ":+1:".into())]),
                        ),
                    ]),
                    MT_REACTION,
                ),
                &f.conv,
                &Keys::Public,
                &users,
            ),
        ];
        // An edit and a delete of alice's message 1 by bob (validly signed by bob's device) must
        // not apply.
        let fb = Fixture {
            conv: f.conv.clone(),
            users: HashMap::from([(bob.uid.clone(), bob.clone())]),
            signer: SigningKey::from_seed(&[5; 32]),
        };
        let edit = msgpack::map([
            ("messageType", Value::from(MT_EDIT)),
            (
                "edit",
                msgpack::map([("messageID", Value::from(1)), ("body", "hijacked".into())]),
            ),
        ]);
        let del = msgpack::map([
            ("messageType", Value::from(MT_DELETE)),
            (
                "delete",
                msgpack::map([("messageIDs", Value::Array(vec![1.into()]))]),
            ),
        ]);
        items.push(unbox(
            &boxed(&fb, 6, edit, MT_EDIT),
            &f.conv,
            &Keys::Public,
            &users,
        ));
        items.push(unbox(
            &boxed(&fb, 7, del, MT_DELETE),
            &f.conv,
            &Keys::Public,
            &users,
        ));
        assert!(items.iter().all(|i| i.msg.is_ok()));
        check_thread(&mut items);
        let shown = render(&items, None, &users);
        assert_eq!(shown.len(), 1, "{shown:?}");
        assert_eq!(shown[0].text.as_deref(), Ok("one!"));
        assert!(shown[0].edited);
        assert_eq!(shown[0].reactions[":+1:"], vec!["alice".to_string()]);
        assert_eq!(shown[0].warnings.len(), 2, "{:?}", shown[0].warnings);

        // A replayed body (same ciphertext under another id) is caught by the thread check.
        let mut replay = boxed(&f, 9, text("one"), MT_TEXT);
        let orig = boxed(&f, 1, text("one"), MT_TEXT);
        for k in ["headerCiphertext", "bodyCiphertext"] {
            set(&mut replay, &[k], field(&orig, k).unwrap().clone());
        }
        items.push(unbox(&replay, &f.conv, &Keys::Public, &users));
        check_thread(&mut items);
        assert!(items.last().unwrap().msg.is_err());
    }

    #[test]
    fn box_then_unbox_and_prev_pointers() {
        let f = fixture();
        let u = f.users.values().next().unwrap();
        let first = unbox(
            &boxed(&f, 1, text("one"), MT_TEXT),
            &f.conv,
            &Keys::Public,
            &f.users,
        );
        let prev = unpreved(std::slice::from_ref(&first));
        assert_eq!(prev, vec![(1, first.msg.as_ref().unwrap().header_hash)]);
        let root = msgpack::map([
            ("seqno", Value::from(9)),
            ("hash", msgpack::bin(vec![3; 64])),
        ]);
        let o = Outgoing {
            conv: &f.conv,
            tlf_name: "alice",
            sender_uid: &u.uid,
            sender_device: u.devices.keys().next().unwrap(),
            signer: &f.signer,
            key: &[0; 32],
            generation: 1,
            prev: &prev,
            merkle_root: &root,
            outbox_id: &[7; 16],
            max_msgid: 1,
            supersedes: 0,
            bot_uid: None,
            deletes: &[],
        };
        let mut b = box_message(&o, MT_TEXT, text_body("two")).unwrap();
        assert!(box_message(&o, MT_EDIT, text_body("x")).is_err());
        if let Value::Map(m) = &mut b {
            m.push((
                "serverHeader".into(),
                msgpack::map([("messageID", Value::from(2)), ("ctime", Value::from(1))]),
            ));
        }
        let second = unbox(&b, &f.conv, &Keys::Public, &f.users);
        let m = second.msg.clone().unwrap();
        assert_eq!(
            m.body,
            Body::Text {
                body: "two".into(),
                reply_to: None
            }
        );
        assert_eq!((m.prev.clone(), m.outbox_id.clone()), (prev, vec![7; 16]));
        let mut items = vec![first, second];
        check_thread(&mut items);
        assert!(items.iter().all(|i| i.msg.is_ok()));
        assert_eq!(unpreved(&items), vec![(2, m.header_hash)]);
    }

    #[test]
    fn exploding_v3_v4_boxes_macs_and_explosion() {
        let f = fixture();
        let mut users = f.users.clone();
        let sender_dh = DhKey::from_secret(&[6; 32]);
        let ours = DhKey::from_secret(&[8; 32]);
        let (uid, dev) = {
            let u = users.values_mut().next().unwrap();
            let dev = u.devices.keys().next().unwrap().clone();
            u.keys.insert(
                sender_dh.kid(),
                crate::user::KeyInfo {
                    kid: sender_dh.kid(),
                    sibkey: false,
                    status: KeyStatus::Active,
                    parent: Some(f.signer.kid()),
                    delegated_ctime: 0,
                    revoked_at: None,
                },
            );
            u.kid_to_device.insert(sender_dh.kid(), dev.clone());
            (u.uid.clone(), dev)
        };
        let first = unbox(
            &boxed(&f, 1, text("one"), MT_TEXT),
            &f.conv,
            &Keys::Public,
            &users,
        );
        let root = msgpack::map([
            ("seqno", Value::from(9)),
            ("hash", msgpack::bin(vec![3; 64])),
        ]);
        let prev = unpreved(std::slice::from_ref(&first));
        let o = Outgoing {
            conv: &f.conv,
            tlf_name: "alice",
            sender_uid: &uid,
            sender_device: &dev,
            signer: &f.signer,
            key: &[0; 32],
            generation: 1,
            prev: &prev,
            merkle_root: &root,
            outbox_id: &[7; 16],
            max_msgid: 1,
            supersedes: 0,
            deletes: &[],
            bot_uid: None,
        };
        let seed = Zeroizing::new([1u8; 32]);
        let recipients = [ours.kid(), sender_dh.kid()];
        let posted = |ek: &BoxEk, id: u64, n: i64| {
            let mut b = box_message_with(&o, MT_TEXT, text_body("boom"), Some(ek)).unwrap();
            if let Value::Map(m) = &mut b {
                m.push((
                    "serverHeader".into(),
                    msgpack::map([
                        ("messageID", Value::from(id)),
                        ("ctime", Value::from(1_000)),
                        ("n", Value::from(n)),
                    ]),
                ));
            }
            b
        };
        let v4 = BoxEk {
            lifetime: 300,
            generation: 2,
            seed: &seed,
            macs: Some((&sender_dh, &recipients)),
        };
        let b4 = posted(&v4, 2, 1_000);
        assert_eq!(int(&b4, "version"), 4);
        assert_eq!(
            bytes(&b4, "verifyKey"),
            dummy_signing_key().kid().as_bytes()
        );
        let keys = |dh: Option<&'static DhKey>, with_seed: bool, now: i64| EkKeys {
            device_dh: dh,
            team: if with_seed {
                HashMap::from([(2, Ok(seed.clone()))])
            } else {
                HashMap::new()
            },
            now,
            deadlines: BTreeMap::new(),
            device_ctime: 0,
        };
        let ours: &'static DhKey = Box::leak(Box::new(ours));
        let it = unbox_with(
            &b4,
            &f.conv,
            &Keys::Public,
            &users,
            &keys(Some(ours), true, 10_000),
        );
        let m = it.msg.clone().unwrap();
        assert_eq!(
            m.body,
            Body::Text {
                body: "boom".into(),
                reply_to: None
            }
        );
        assert_eq!(
            it.explode,
            Some(Explode {
                lifetime: 300,
                generation: 2,
                etime: 310_000
            })
        );
        // A retry can reuse the original server header long after receipt. The
        // earlier deadline must prevent body opening even without the body key.
        let mut delayed = keys(Some(ours), false, 310_001);
        delayed.deadlines.insert(2, 310_000);
        let expired = unbox_with(&b4, &f.conv, &Keys::Public, &users, &delayed);
        assert_eq!(expired.explode.unwrap().etime, 310_000);
        assert_eq!(expired.msg.unwrap().body, Body::Exploded);
        // Not addressed to this device, no team EK, or a forged MAC: unavailable / refused.
        let other: &'static DhKey = Box::leak(Box::new(DhKey::from_secret(&[9; 32])));
        let e = unbox_with(
            &b4,
            &f.conv,
            &Keys::Public,
            &users,
            &keys(Some(other), true, 0),
        );
        // No MAC for this device: the sender is not authenticated, so not shown.
        assert_eq!(e.sender, None);
        assert!(
            e.msg
                .unwrap_err()
                .starts_with(crate::ephemeral::UNAVAILABLE)
        );
        let e = unbox_with(
            &b4,
            &f.conv,
            &Keys::Public,
            &users,
            &keys(Some(ours), false, 0),
        );
        // The MAC authenticated the sender; only the team EK is missing.
        assert_eq!(e.sender, Some(("alice".into(), "laptop".into())));
        let mut pending = e.clone();
        pending.explode.as_mut().unwrap().etime = now_ms() + 60_000;
        let shown = render(&[pending], None, &users);
        assert_eq!((shown[0].sender.as_str(), shown[0].device.as_str()), ("alice", "laptop"));
        assert!(
            e.msg
                .unwrap_err()
                .starts_with(crate::ephemeral::UNAVAILABLE)
        );
        let mut forged = b4.clone();
        let entry = |m: &mut Vec<(Value, Value)>, k: &str| {
            m.iter_mut().position(|(key, _)| key.as_str() == Some(k))
        };
        if let Value::Map(top) = &mut forged
            && let Some(i) = entry(top, "clientHeader")
            && let Value::Map(ch) = &mut top[i].1
            && let Some(j) = entry(ch, "pm")
            && let Value::Map(pm) = &mut ch[j].1
        {
            pm[0].1 = msgpack::bin(vec![0; 32]);
        }
        let e = unbox_with(
            &forged,
            &f.conv,
            &Keys::Public,
            &users,
            &keys(Some(ours), true, 0),
        );
        assert!(e.msg.unwrap_err().contains("pairwise MAC"));
        // The server says the lifetime is over: exploded, nothing to decrypt (no keys needed).
        let late = posted(&v4, 3, 1_000 + 300_000);
        let it = unbox_with(
            &late,
            &f.conv,
            &Keys::Public,
            &users,
            &keys(Some(ours), false, 5),
        );
        assert_eq!(it.msg.as_ref().unwrap().body, Body::Exploded);
        assert_eq!(it.explode.unwrap().etime, 5);

        // V3: signed with the device key, no MACs needed to read.
        let v3 = BoxEk { macs: None, ..v4 };
        let b3 = posted(&v3, 4, 1_000);
        assert_eq!(int(&b3, "version"), 3);
        let third = unbox_with(&b3, &f.conv, &Keys::Public, &users, &keys(None, true, 0));
        assert!(third.msg.is_ok());
        // Without keys, V3/V4 bodies are unavailable but the explosion time is known.
        let no_keys = unbox(&b3, &f.conv, &Keys::Public, &users);
        assert!(no_keys.explode.is_some() && no_keys.msg.is_err());
        assert_eq!(no_keys.sender, Some(("alice".into(), "laptop".into())));

        // Prev pointers: the regular view does not see exploding messages.
        let second = unbox_with(
            &b4,
            &f.conv,
            &Keys::Public,
            &users,
            &keys(Some(ours), true, 0),
        );
        let items = vec![first.clone(), second.clone()];
        assert_eq!(unpreved_for(&items, false), prev);
        assert_eq!(
            unpreved_for(&items, true),
            vec![(2, second.msg.as_ref().unwrap().header_hash)]
        );

        // Render: counting down, then "explode now" by the author's delete.
        let fresh = |etime| Item {
            explode: Some(Explode {
                lifetime: 300,
                generation: 2,
                etime,
            }),
            ..second.clone()
        };
        let shown = render(&[first.clone(), fresh(i64::MAX)], None, &users);
        assert_eq!(shown[1].text, Ok("boom".into()));
        assert_eq!(shown[1].explode.as_ref().map(|x| x.exploded), Some(false));
        let del = unbox(
            &boxed(
                &f,
                5,
                msgpack::map([
                    ("messageType", Value::from(MT_DELETE)),
                    (
                        "delete",
                        msgpack::map([("messageIDs", Value::Array(vec![2.into()]))]),
                    ),
                ]),
                MT_DELETE,
            ),
            &f.conv,
            &Keys::Public,
            &users,
        );
        let shown = render(&[first.clone(), fresh(i64::MAX), del.clone()], None, &users);
        let x = shown[1].explode.clone().unwrap();
        assert!(x.exploded && x.exploded_by.as_deref() == Some("alice"));
        assert_eq!(shown[1].text, Ok(String::new()));
        // What must be wiped: the deleted exploding message (not the regular one), and only
        // once the delete is there.
        let live = [first.clone(), fresh(i64::MAX)];
        assert!(exploded_ids(&live, None, now_ms()).is_empty());
        let all = [first.clone(), fresh(i64::MAX), del];
        assert_eq!(
            exploded_ids(&all, None, now_ms()),
            BTreeSet::from([2])
        );
        // A message that failed authentication (forged MAC) keeps its error once its
        // unauthenticated metadata says it exploded: never a clean ash line.
        let bad = unbox_with(
            &forged,
            &f.conv,
            &Keys::Public,
            &users,
            &keys(Some(ours), true, 0),
        );
        let bad = Item {
            explode: Some(Explode {
                lifetime: 300,
                generation: 2,
                etime: now_ms() - 1,
            }),
            ..bad
        };
        let shown = render(&[bad], None, &users);
        assert!(shown[0].explode.as_ref().unwrap().exploded);
        assert!(shown[0].warnings[0].contains("pairwise MAC"));
        // One this device only has no key for (no MAC for it) is the plain ash line.
        let missing = unbox_with(&b4, &f.conv, &Keys::Public, &users, &keys(Some(other), true, 0));
        assert!(missing.msg.as_ref().unwrap_err().starts_with(crate::ephemeral::UNAVAILABLE));
        let missing = Item {
            explode: Some(Explode { lifetime: 300, generation: 2, etime: now_ms() - 1 }),
            ..missing
        };
        assert!(no_key_here(missing.msg.as_ref().unwrap_err()));
        let shown = render(std::slice::from_ref(&missing), None, &users);
        assert!(shown[0].explode.as_ref().unwrap().exploded);
        assert_eq!(shown[0].warnings, Vec::<String>::new());
        // Not when its team EK failed to load or verify.
        let bad_ek = Item {
            msg: Err(format!("{} (ephemeral key: bad statement signature)", crate::ephemeral::UNAVAILABLE)),
            ..missing
        };
        let shown = render(&[bad_ek], None, &users);
        assert!(shown[0].explode.as_ref().unwrap().exploded);
        assert!(shown[0].warnings[0].contains("bad statement signature"));
        let unavailable = |dh, device_ctime| EkKeys { device_dh: dh, device_ctime, ..EkKeys::none() }.unavailable(5).to_string();
        let paper = format!("{}: {}", crate::ephemeral::UNAVAILABLE, crate::client::EXPLODING_PAPER_ONLY);
        for e in [unavailable(None, 0), unavailable(Some(other), 0), unavailable(Some(other), 9), paper.clone()] {
            assert!(no_key_here(&e), "{e}");
        }
        assert!(unavailable(Some(other), 9).ends_with(crate::ephemeral::DEVICE_AFTER));
        for e in [format!("{paper}!"), format!("{} to this device; x", crate::ephemeral::UNAVAILABLE), "invalid pairwise MAC".into()] {
            assert!(!no_key_here(&e), "{e}");
        }
        // Exploded by time; ash lines disappear a week later.
        let now = now_ms();
        assert!(
            render(&[fresh(now - 1)], None, &users)[0]
                .explode
                .as_ref()
                .unwrap()
                .exploded
        );
        assert!(render(&[fresh(now - SHOW_EXPLOSION_MS - 1000)], None, &users).is_empty());
    }

    #[test]
    fn link_previews_are_not_shown_but_other_unknown_types_are() {
        let f = fixture();
        let text = Draft::text("see https://example.com", None).unwrap();
        let other = |typ: i64, case: &str| {
            msgpack::map([("messageType", Value::from(typ)), (case, msgpack::map([("messageID", Value::from(1))]))])
        };
        let items: Vec<Item> = [(1, text.body, text.typ), (2, other(MT_UNFURL, "unfurl"), MT_UNFURL), (3, other(18, "pin"), 18)]
            .into_iter()
            .map(|(id, body, typ)| unbox(&boxed(&f, id, body, typ), &f.conv, &Keys::Public, &f.users))
            .collect();
        assert!(matches!(items[1].msg.as_ref().unwrap().body, Body::Unsupported { typ: MT_UNFURL }));
        let shown = render(&items, None, &f.users);
        assert_eq!(shown.iter().map(|s| s.id).collect::<Vec<_>>(), [1, 3]);
        assert_eq!(shown[1].text.as_deref(), Ok("[unsupported message type 18]"));
    }

    #[test]
    fn supersede_drafts_and_targets() {
        let f = fixture();
        let me = f.users.keys().next().unwrap().clone();
        let d = |dr: Draft| (dr.body, dr.typ);
        let reply = Draft::text("re", Some((1, &me))).unwrap();
        assert_eq!(reply.supersedes, 1);
        let mut items: Vec<Item> = [
            (1, d(Draft::text("one", None).unwrap())),
            (2, d(reply)),
            (3, d(Draft::edit(1, "uno"))),
            (4, d(Draft::reaction(1, ":+1:", &me).unwrap())),
            (5, d(Draft::reaction(2, ":tada:", &me).unwrap())),
            (6, d(Draft::delete(vec![5]))),
        ]
        .into_iter()
        .map(|(id, (body, typ))| unbox(&boxed(&f, id, body, typ), &f.conv, &Keys::Public, &f.users))
        .collect();
        check_thread(&mut items);
        assert!(items.iter().all(|i| i.msg.is_ok()));
        let shown = render(&items, None, &f.users);
        assert_eq!(shown[0].text.as_deref(), Ok("uno"));
        assert_eq!(shown[1].reply_to, Some(1));
        assert!(shown[1].reactions.is_empty()); // removed by the delete
        assert_eq!(own_reaction(&items, 1, ":+1:", &me), Some(4));
        assert_eq!(own_reaction(&items, 2, ":tada:", &me), None);
        assert_eq!(own_reaction(&items, 1, ":+1:", "someone else"), None);
        assert_eq!(delete_ids(&items, 1, &me).unwrap(), vec![1, 3, 4]);
        assert!(delete_ids(&items, 1, "someone else").is_err());
        assert!(delete_ids(&items, 3, &me).is_err()); // an edit itself
        assert!(check_editable(&items, 1, &me).is_ok());
        assert!(check_editable(&items, 4, &me).is_err());
        let del = Draft::delete(vec![1, 3, 4]);
        assert_eq!((del.supersedes, del.deletes.clone()), (1, vec![1, 3, 4]));
    }

    /// Text 1 (edited by 3, reacted to by 5), text 2 (deleted by 4), text 6 replying to 1,
    /// reaction 7 to 6 (removed by delete 8), text 9.
    fn superseded_thread(f: &Fixture) -> Vec<Item> {
        let body = |typ: i64, key: &str, v: Value| {
            msgpack::map([("messageType", Value::from(typ)), (key, v)])
        };
        let reply = msgpack::map([
            ("messageType", Value::from(MT_TEXT)),
            (
                "text",
                msgpack::map([("body", "six".into()), ("replyTo", Value::from(1))]),
            ),
        ]);
        let msgs = [
            (1, text("one"), MT_TEXT),
            (2, text("two"), MT_TEXT),
            (
                3,
                body(MT_EDIT, "edit", msgpack::map([("messageID", Value::from(1)), ("body", "one!".into())])),
                MT_EDIT,
            ),
            (
                4,
                body(MT_DELETE, "delete", msgpack::map([("messageIDs", Value::Array(vec![2.into()]))])),
                MT_DELETE,
            ),
            (
                5,
                body(MT_REACTION, "reaction", msgpack::map([("m", Value::from(1)), ("b", ":+1:".into())])),
                MT_REACTION,
            ),
            (6, reply, MT_TEXT),
            (
                7,
                body(MT_REACTION, "reaction", msgpack::map([("m", Value::from(6)), ("b", ":tada:".into())])),
                MT_REACTION,
            ),
            (
                8,
                body(MT_DELETE, "delete", msgpack::map([("messageIDs", Value::Array(vec![7.into()]))])),
                MT_DELETE,
            ),
            (9, text("nine"), MT_TEXT),
        ];
        msgs.into_iter()
            .map(|(id, b, t)| unbox(&boxed(f, id, b, t), &f.conv, &Keys::Public, &f.users))
            .collect()
    }

    #[test]
    fn a_page_renders_as_the_whole_thread_does() {
        let f = fixture();
        let items = superseded_thread(&f);
        let all: BTreeMap<u64, Item> = items.iter().map(|i| (i.id, i.clone())).collect();
        let whole = render(&items, None, &f.users);
        let show = |v: &[Shown], page: &BTreeSet<u64>| -> Vec<String> {
            v.iter().filter(|s| page.contains(&s.id)).map(|s| format!("{s:?}")).collect()
        };
        for page in [vec![1, 2], vec![6], vec![9], vec![1, 2, 3, 4, 5], vec![6, 7, 8, 9]] {
            let page: BTreeSet<u64> = page.into_iter().collect();
            let rel = related(&all, &page);
            // The page's own render needs only the related items.
            assert_eq!(show(&render(&rel, None, &f.users), &page), show(&whole, &page), "{page:?}");
        }
        let ids = |p: &[u64]| -> Vec<u64> {
            related(&all, &p.iter().copied().collect()).iter().map(|i| i.id).collect()
        };
        // The reply's parent and its superseders come along; unrelated messages do not.
        assert_eq!(ids(&[6]), [1, 3, 5, 6, 7, 8]);
        assert_eq!(ids(&[2]), [2, 4]);
        assert_eq!(ids(&[9]), [9]);
        let m = items[2].msg.as_ref().unwrap();
        assert_eq!(targets(m), [1]);
        let mut wiped = items[0].clone();
        wiped.wipe();
        assert!(matches!(wiped.msg.as_ref().unwrap().body, Body::Empty));
    }

    pub(crate) async fn action_request(server: &mut tokio::io::DuplexStream) -> Vec<Value> {
        use tokio::io::AsyncReadExt;
        let size = match server.read_u8().await.unwrap() {
            n @ 0..=127 => n as usize,
            0xcc => server.read_u8().await.unwrap() as usize,
            0xcd => server.read_u16().await.unwrap() as usize,
            _ => panic!("unexpected frame size"),
        };
        let mut bytes = vec![0; size];
        server.read_exact(&mut bytes).await.unwrap();
        msgpack::decode(&bytes).unwrap().as_array().unwrap().clone()
    }

    pub(crate) async fn action_response(server: &mut tokio::io::DuplexStream, request: &[Value], reply: Value) {
        use tokio::io::AsyncWriteExt;
        let response = msgpack::encode(&Value::Array(vec![1.into(), request[1].clone(), Value::Nil, reply]));
        let mut framed = msgpack::encode(&Value::from(response.len() as u64));
        framed.extend(response);
        server.write_all(&framed).await.unwrap();
    }

    #[tokio::test]
    async fn inbox_queries_preserve_muted_hidden_chats_and_membership_filters() {
        for mode in ["full", "ids", "topic"] {
            let topic = if mode == "topic" { TOPIC_DEV } else { TOPIC_CHAT };
            let row = |status: i64, member: i64| {
                let tlf = [9u8; 16];
                let tid = [status as u8 + 10 * member as u8; 16];
                let id = sha256(&[tlf.as_slice(), tid.as_slice(), topic.to_string().as_bytes()].concat());
                msgpack::map([
                    ("metadata", msgpack::map([
                        ("conversationID", msgpack::bin(id)),
                        ("idTriple", msgpack::map([
                            ("tlfid", msgpack::bin(tlf)), ("topicType", topic.into()),
                            ("topicID", msgpack::bin(tid)),
                        ])),
                        ("status", status.into()), ("membersType", MEMBERS_TEAM.into()),
                    ])),
                    ("readerInfo", msgpack::map([("status", member.into())])),
                ])
            };
            let rows: Vec<_> = [0, 2].into_iter().flat_map(|member| (0..=5).map(move |status| row(status, member))).collect();
            let id = |r: &Value| bytes(field(r, "metadata").unwrap(), "conversationID");
            // Include blocked/reported IDs to ensure the explicit status filter still excludes them.
            let ids: Vec<_> = rows.iter().filter(|r| int(field(r, "metadata").unwrap(), "status") >= 2)
                .map(id).collect();
            let (rpc, mut server) = Rpc::test_connection();
            let task = tokio::spawn(async move {
                match mode {
                    "full" => get_inbox(&rpc, &[]).await,
                    "ids" => get_inbox(&rpc, &ids).await,
                    _ => get_inbox_topic(&rpc, &ids, topic).await,
                }
            });
            let request = action_request(&mut server).await;
            assert_eq!(request[2].as_str(), Some("chat.1.remote.getInboxRemote"));
            let query = field(&request[3].as_array().unwrap()[0], "query").unwrap();
            let statuses = list(query, "status");
            let statuses = if statuses.is_empty() { vec![0.into(), 1.into()] } else { statuses.to_vec() };
            let members = list(query, "memberStatus");
            assert_eq!(members.len(), if mode == "topic" { 6 } else { 0 }, "do not alter membership selection");
            let members = if members.is_empty() { vec![0.into(), 3.into(), 4.into()] } else { members.to_vec() };
            let ids = list(query, "convIDs");
            // Model documented remote defaults rather than returning every fixture unconditionally.
            let returned = rows.into_iter().filter(|r| {
                let metadata = field(r, "metadata").unwrap();
                statuses.contains(field(metadata, "status").unwrap())
                    && members.contains(field(field(r, "readerInfo").unwrap(), "status").unwrap())
                    && (ids.is_empty() || ids.contains(field(metadata, "conversationID").unwrap()))
            }).collect();
            let full = msgpack::map([("conversations", Value::Array(returned))]);
            action_response(&mut server, &request, msgpack::map([("inbox", msgpack::map([("full", full)]))])).await;
            let convs = task.await.unwrap().unwrap();
            let mut found: Vec<_> = convs.iter().map(|c| (c.status, c.member_status)).collect();
            found.sort_unstable();
            let expected: Vec<_> = if mode == "full" { vec![(0, 0), (1, 0), (2, 0), (4, 0)] }
                else if mode == "ids" { vec![(2, 0), (4, 0)] }
                else { vec![(2, 0), (2, 2), (4, 0), (4, 2)] };
            assert_eq!(found, expected, "{mode}");
        }
    }

    #[tokio::test]
    async fn actions_reach_a_target_more_than_a_thousand_messages_back() {
        let f = fixture();
        let mut original = boxed(&f, 100, text("old"), MT_TEXT);
        let mut reaction = boxed(&f, 102, Draft::reaction(100, ":+1:", f.users.keys().next().unwrap()).unwrap().body, MT_REACTION);
        for (row, next, reactions) in [(&mut original, 101, vec![102.into()]), (&mut reaction, 103, vec![])] {
            let mut fields = field(row, "serverHeader").unwrap().as_map().unwrap().clone();
            fields.push(("supersededBy".into(), Value::from(next)));
            fields.push(("r".into(), Value::Array(reactions)));
            set(row, &["serverHeader"], Value::Map(fields));
        }
        let edit = boxed(&f, 101, Draft::edit(100, "edited").body, MT_EDIT);
        let deleted = boxed(&f, 103, Draft::delete(vec![102]).body, MT_DELETE);
        let tail = unbox(&boxed(&f, 1200, text("recent"), MT_TEXT), &f.conv, &Keys::Public, &f.users);
        let (rpc, mut server) = Rpc::test_connection();
        let id = f.conv.id.clone();
        let task = tokio::spawn(async move {
            let mut budget = ACTION_TARGET_CALLS;
            get_action_targets(&rpc, &id, &[tail], &[100, 1200, 100], false, &mut budget).await
        });
        for (ids, replies) in [(vec![100], vec![original]), (vec![101, 102], vec![edit, reaction]), (vec![103], vec![deleted])] {
            let request = action_request(&mut server).await;
            assert_eq!(request[2].as_str(), Some("chat.1.remote.getMessagesRemote"));
            let arg = &request[3].as_array().unwrap()[0];
            assert_eq!(bytes(arg, "conversationID"), f.conv.id);
            assert_eq!(uints(arg, "messageIDs"), ids);
            action_response(&mut server, &request, msgpack::map([("msgs", Value::Array(replies))])).await;
        }
        let rows = task.await.unwrap().unwrap();
        let mut items: Vec<_> = rows.iter().map(|b| unbox(b, &f.conv, &Keys::Public, &f.users)).collect();
        check_thread(&mut items);
        let me = f.users.keys().next().unwrap();
        assert_eq!(&target_sender(&items, 100).unwrap(), me);
        assert!(check_editable(&items, 100, me).is_ok());
        assert_eq!(delete_ids(&items, 100, me).unwrap(), [100, 101, 102]);
        let shown = render(&items, None, &f.users);
        assert_eq!(shown[0].text.as_deref(), Ok("edited"));
        assert!(shown[0].reactions.is_empty());
    }

    #[tokio::test]
    async fn deleting_an_old_message_includes_edits_older_than_the_named_latest() {
        let f = fixture();
        let mut original = boxed(&f, 100, text("old"), MT_TEXT);
        let mut header = field(&original, "serverHeader").unwrap().as_map().unwrap().clone();
        header.push(("supersededBy".into(), 105.into()));
        set(&mut original, &["serverHeader"], Value::Map(header));
        let edit = |id, target| boxed(&f, id, Draft::edit(target, "new").body, MT_EDIT);
        let (rpc, mut server) = Rpc::test_connection();
        let id = f.conv.id.clone();
        let task = tokio::spawn(async move {
            let mut budget = ACTION_TARGET_CALLS;
            get_action_targets(&rpc, &id, &[], &[100], true, &mut budget).await
        });
        for row in [original, edit(105, 100)] {
            let request = action_request(&mut server).await;
            action_response(&mut server, &request, msgpack::map([("msgs", Value::Array(vec![row]))])).await;
        }
        let request = action_request(&mut server).await;
        assert_eq!(request[2].as_str(), Some("chat.1.remote.getThreadRemote"));
        let arg = &request[3].as_array().unwrap()[0];
        let query = field(arg, "query").unwrap();
        assert_eq!(uints(query, "messageTypes"), [MT_EDIT as u64, MT_ATTACHMENTUPLOADED as u64]);
        assert_eq!(int(query, "after"), 1_800_000_000_000 - 2000);
        assert_eq!(field(query, "markAsRead").and_then(Value::as_bool), Some(false));
        let thread = msgpack::map([
            ("messages", Value::Array(vec![edit(105, 100), edit(104, 99)])),
            ("pagination", msgpack::map([("next", msgpack::bin(vec![1]))])),
        ]);
        action_response(&mut server, &request, msgpack::map([("thread", thread)])).await;
        let request = action_request(&mut server).await;
        let arg = &request[3].as_array().unwrap()[0];
        assert_eq!(bytes(field(arg, "pagination").unwrap(), "next"), [1]);
        let thread = msgpack::map([("messages", Value::Array(vec![edit(101, 100)]))]);
        action_response(&mut server, &request, msgpack::map([("thread", thread)])).await;

        let rows = task.await.unwrap().unwrap();
        assert_eq!(rows.len(), 4, "the named latest edit should appear only once");
        let mut items: Vec<_> = rows.iter().map(|b| unbox(b, &f.conv, &Keys::Public, &f.users)).collect();
        check_thread(&mut items);
        items.sort_by_key(|i| i.id);
        let me = f.users.keys().next().unwrap();
        assert_eq!(delete_ids(&items, 100, me).unwrap(), [100, 101, 105]);
    }

    #[tokio::test]
    async fn an_oversized_action_batch_is_refused_before_any_history_call() {
        let (rpc, _server) = Rpc::test_connection();
        let targets = (1..=1001).collect::<Vec<_>>();
        let mut budget = ACTION_TARGET_CALLS;
        let result = get_action_targets(&rpc, &[3; 32], &[], &targets, false, &mut budget).await;
        assert!(result.unwrap_err().to_string().contains("too many related messages"));
    }

    #[test]
    fn server_named_superseders() {
        let header = |h: Value| msgpack::map([("serverHeader", h)]);
        let b = header(msgpack::map([
            ("messageID", Value::from(1)),
            ("supersededBy", Value::from(7)),
            ("r", Value::Array(vec![Value::from(9), Value::from(8)])),
        ]));
        let plain = header(msgpack::map([("messageID", Value::from(2)), ("supersededBy", Value::from(0))]));
        assert_eq!(superseder_ids(&[b, plain]), BTreeSet::from([7, 8, 9]));
    }

    fn many_boxed(f: &Fixture, n: u64) -> Vec<Value> {
        (1..=n)
            .map(|id| {
                let t = format!("message {id} {}", "lorem ipsum ".repeat((id % 40) as usize));
                boxed(f, id, text(&t), MT_TEXT)
            })
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn parallel_unboxing_matches_one_by_one() {
        let f = fixture();
        let mut b = many_boxed(&f, 97);
        // A tampered message fails in place.
        set(&mut b[40], &["serverHeader", "messageID"], Value::from(999));
        let team = std::sync::Arc::new(Team::default());
        let one: Vec<String> = b
            .iter()
            .map(|x| format!("{:?}", unbox(x, &f.conv, &Keys::Public, &f.users)))
            .collect();
        for workers in [1, 3, 4, 8] {
            let (items, users) =
                unbox_parallel(&f.conv, &team, f.users.clone(), EkKeys::none(), &b, workers)
                    .await
                    .unwrap();
            let par: Vec<String> = items.iter().map(|i| format!("{i:?}")).collect();
            assert_eq!(par, one, "{workers} workers");
            assert_eq!(users.len(), f.users.len());
        }
    }

    /// `cargo test -p kbcore --release unboxing_speed -- --ignored --nocapture`
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn unboxing_speed() {
        let f = fixture();
        let b = many_boxed(&f, 100);
        let team = std::sync::Arc::new(Team::default());
        let reps = 20;
        let t = std::time::Instant::now();
        for _ in 0..reps {
            for x in &b {
                std::hint::black_box(unbox(x, &f.conv, &Keys::Public, &f.users));
            }
        }
        let one = t.elapsed() / reps;
        for workers in [2, 4] {
            let t = std::time::Instant::now();
            for _ in 0..reps {
                let r = unbox_parallel(&f.conv, &team, f.users.clone(), EkKeys::none(), &b, workers);
                std::hint::black_box(r.await.unwrap());
            }
            println!("page of 100: one by one {one:?}, {workers} workers {:?}", t.elapsed() / reps);
        }
    }

    /// The message cache against the server for a 20,000-message conversation (verified
    /// fixture messages; the server is simulated as 100 ms per page of 100, the latency
    /// `RUSTKEYBASE_MOCK_LATENCY_MS=100` gives the GUI mock):
    /// `cargo test -p kbcore --release cache_speed -- --ignored --nocapture`
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn cache_speed() {
        use crate::msgcache::{Change, Engine, Ingest};
        const N: u64 = 20_000;
        const LATENCY: std::time::Duration = std::time::Duration::from_millis(100);
        let f = fixture();
        // Chat-like text: 3-30 words from a vocabulary, a "needle" in one message of 2,000.
        let words = [
            "the", "a", "meeting", "tomorrow", "lunch", "deploy", "branch", "review", "ok", "thanks",
            "build", "fails", "on", "my", "machine", "can", "you", "check", "logs", "server",
            "coffee", "later", "weekend", "plans", "release", "notes", "bug", "fixed", "ticket",
        ];
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let boxed: Vec<Value> = (1..=N)
            .map(|id| {
                let mut t = Vec::new();
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                for i in 0..(3 + seed % 28) {
                    t.push(words[((seed >> (i % 50)) as usize + i as usize * 7) % words.len()]);
                }
                if id % 2000 == 0 {
                    t.push("needle");
                }
                boxed(&f, id, text(&t.join(" ")), MT_TEXT)
            })
            .collect();
        let team = std::sync::Arc::new(Team::default());
        let page = |hi: u64, n: u64| -> Vec<Value> {
            let lo = hi.saturating_sub(n);
            boxed[lo as usize..hi as usize].to_vec()
        };
        let unbox_page = |b: Vec<Value>| {
            let (conv, team, users) = (f.conv.clone(), team.clone(), f.users.clone());
            async move { unbox_parallel(&conv, &team, users, EkKeys::none(), &b, 4).await.unwrap().0 }
        };
        let users = f.users.clone();
        let search = |items: &[Item]| {
            render(items, None, &users)
                .iter()
                .filter(|m| m.text.as_ref().is_ok_and(|t| t.contains("needle")))
                .count()
        };

        // Cold: the newest page of 50 from the server, then the whole history for a search.
        let t = std::time::Instant::now();
        tokio::time::sleep(LATENCY).await;
        let first = unbox_page(page(N, 50)).await;
        std::hint::black_box(render(&first, None, &users));
        let cold_open = t.elapsed();
        let t = std::time::Instant::now();
        let (mut hits, mut all) = (0, Vec::new());
        let mut hi = N;
        while hi > 0 {
            tokio::time::sleep(LATENCY).await;
            let items = unbox_page(page(hi, 100)).await;
            hits += search(&items);
            all.extend(items);
            hi = hi.saturating_sub(100);
        }
        let cold_search = t.elapsed();
        assert_eq!(hits, (N / 2000) as usize);

        // Filling the cache with what was fetched.
        let dir = std::env::temp_dir()
            .join(format!("kbcore-bench-{}", hex::encode(crate::crypto::random_bytes::<8>())))
            .join("v.cache");
        let key = [9u8; 32];
        let mut e = Engine::open(&dir, &key, "aa", 0).unwrap();
        all.sort_by_key(|i| i.id);
        let t = std::time::Instant::now();
        for c in all.chunks(1000) {
            let ing = Ingest {
                conv: f.conv.id.clone(),
                items: c.to_vec(),
                covered: Some((c[0].id, c[c.len() - 1].id, c[0].id == 1)),
                ..Default::default()
            };
            let p = e.prepare(vec![Change::Ingest(ing)]).unwrap().unwrap();
            e.finish(p).unwrap();
        }
        let fill = t.elapsed();
        let st = e.status();
        let g = e.generation();
        drop(e);

        // Warm, as after a restart: open the cache, read the newest page; search everything.
        let t = std::time::Instant::now();
        let mut e = Engine::open(&dir, &key, "aa", g).unwrap();
        let (lo, hi, _) = e.range(&f.conv.id).unwrap();
        let mut recs = e.read(&f.conv.id, hi - 49, hi);
        let items: Vec<Item> = recs.drain(..).filter_map(crate::msgcache::Record::into_item).collect();
        std::hint::black_box(render(&items, None, &users));
        let warm_open = t.elapsed();
        let t = std::time::Instant::now();
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
        let (mut hits, mut top) = (0, hi + 1);
        while top > lo {
            let from = top.saturating_sub(1024).max(lo);
            let runs = e.jobs(&f.conv.id, from, top - 1).into_iter().map(|job| {
                let sem = sem.clone();
                async move {
                    let _p = sem.acquire_owned().await.unwrap();
                    tokio::task::spawn_blocking(move || job.run()).await.unwrap().unwrap()
                }
            });
            let mut items: Vec<Item> = futures_util::future::join_all(runs)
                .await
                .into_iter()
                .flatten()
                .filter(|r| (from..top).contains(&r.id))
                .filter_map(crate::msgcache::Record::into_item)
                .collect();
            hits += search(&items);
            items.iter_mut().for_each(Item::wipe);
            top = from;
        }
        let warm_search = t.elapsed();
        assert_eq!(hits, (N / 2000) as usize);
        crate::msgcache::remove_dir(&dir).unwrap();
        println!(
            "{N} messages: open cold {cold_open:?}, warm {warm_open:?}; full-history search cold \
             {cold_search:?}, warm {warm_search:?}; filling the cache {fill:?}; on disk {} bytes \
             in {} chunks ({} bytes/message)",
            st.bytes,
            st.chunks,
            st.bytes / N
        );
    }

    /// The search across all conversations (`search::all::run`, the GUI's inbox search), warm
    /// (everything cached: phase 1 only, chunks decrypted on 4 workers) and cold (cache off:
    /// every conversation through the simulated server, 100 ms per page of 100, 3 at once):
    /// one conversation of 20,000 messages and 19 of 1,000, chat-like text as `cache_speed`.
    /// `cargo test -p kbcore --release search_all_speed -- --ignored --nocapture`
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn search_all_speed() {
        use crate::msgcache::{BLOCK, Change, Engine, Ingest};
        use crate::search::all::{self, Cursor, Page, Source, Step, Target};
        const BIG: u64 = 20_000;
        const SMALL: u64 = 1_000;
        const CONVS: usize = 20;
        const LATENCY: std::time::Duration = std::time::Duration::from_millis(100);
        let f = fixture();
        let words = [
            "the", "a", "meeting", "tomorrow", "lunch", "deploy", "branch", "review", "ok", "thanks",
            "build", "fails", "on", "my", "machine", "can", "you", "check", "logs", "server",
            "coffee", "later", "weekend", "plans", "release", "notes", "bug", "fixed", "ticket",
        ];
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let boxed: Vec<Value> = (1..=BIG)
            .map(|id| {
                let mut t = Vec::new();
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                for i in 0..(3 + seed % 28) {
                    t.push(words[((seed >> (i % 50)) as usize + i as usize * 7) % words.len()]);
                }
                if id % 2000 == 0 {
                    t.push("needle");
                }
                boxed(&f, id, text(&t.join(" ")), MT_TEXT)
            })
            .collect();
        let team = std::sync::Arc::new(Team::default());
        let items: Vec<Item> = unbox_parallel(&f.conv, &team, f.users.clone(), EkKeys::none(), &boxed, 4).await.unwrap().0;
        // Conversation `i`: ids 1..=n of the corpus (the first one all of it).
        let size = |i: usize| if i == 0 { BIG } else { SMALL };
        let conv_id = |i: usize| vec![i as u8 + 1; 32];

        struct Bench {
            engine: std::sync::Mutex<Engine>,
            cold: bool,
            boxed: Vec<Value>,
            conv: Conversation,
            team: std::sync::Arc<Team>,
            users: HashMap<String, User>,
            sizes: Vec<u64>,
            pool: std::sync::Arc<tokio::sync::Semaphore>,
        }
        struct BScan {
            conv: usize,
            cursor: Option<u64>,
        }
        impl Bench {
            fn hits(&self, items: &[Item], q: &crate::search::Query) -> Vec<u64> {
                render(items, None, &self.users)
                    .into_iter()
                    .filter(|m| m.text.as_ref().is_ok_and(|t| q.matches_text(&m.sender, m.ctime, t)))
                    .map(|m| m.id)
                    .collect()
            }
        }
        impl Source for Bench {
            type Msg = u64;
            type Scan = BScan;
            async fn targets(&self) -> crate::Result<Vec<Target>> {
                Ok((0..self.sizes.len()).map(|i| Target { conv: i.to_string(), priority: -(i as f64) }).collect())
            }
            fn carry(&self, _: &BScan) -> Vec<all::Carried> {
                Vec::new()
            }
            fn open(&self, conv: &str, cursor: Cursor, _: &[all::Carried]) -> crate::Result<BScan> {
                let conv: usize = conv.parse().unwrap();
                let cursor = match cursor {
                    Cursor::Below(c) => Some(c),
                    _ => Some(self.sizes[conv] + 1),
                };
                Ok(BScan { conv, cursor })
            }
            async fn cached(&self, s: &mut BScan, q: &crate::search::Query) -> crate::Result<Step<u64>> {
                let Some(top) = s.cursor.filter(|c| !self.cold && *c > 1) else { return Ok(Step::Server) };
                let from = top.saturating_sub(1024).max(1);
                let jobs = self.engine.lock().unwrap().jobs(&[s.conv as u8 + 1; 32], from, top - 1);
                let runs = jobs.into_iter().map(|job| {
                    let pool = self.pool.clone();
                    async move {
                        let _p = pool.acquire_owned().await.unwrap();
                        tokio::task::spawn_blocking(move || job.run()).await.unwrap().unwrap()
                    }
                });
                let mut items: Vec<Item> = futures_util::future::join_all(runs)
                    .await
                    .into_iter()
                    .flatten()
                    .filter(|r| (from..top).contains(&r.id))
                    .filter_map(crate::msgcache::Record::into_item)
                    .collect();
                items.sort_by_key(|i| i.id);
                let hits = self.hits(&items, q);
                let scanned = items.len();
                items.iter_mut().for_each(Item::wipe);
                s.cursor = (from > 1).then_some(from);
                Ok(Step::Page(Page { hits, scanned, oldest: None, next: s.cursor }))
            }
            async fn online(&self, s: &mut BScan, q: &crate::search::Query) -> crate::Result<Option<Page<u64>>> {
                let Some(top) = s.cursor.filter(|c| *c > 1) else { return Ok(None) };
                tokio::time::sleep(LATENCY).await;
                let from = top.saturating_sub(100).max(1);
                let page = &self.boxed[from as usize - 1..top as usize - 1];
                let (mut items, _) =
                    unbox_parallel(&self.conv, &self.team, self.users.clone(), EkKeys::none(), page, 4).await.unwrap();
                let hits = self.hits(&items, q);
                items.iter_mut().for_each(Item::wipe);
                s.cursor = (from > 1).then_some(from);
                Ok(Some(Page { hits, scanned: page.len(), oldest: None, next: s.cursor }))
            }
        }

        // The cache, filled with every conversation.
        let dir = std::env::temp_dir()
            .join(format!("kbcore-bench-{}", hex::encode(crate::crypto::random_bytes::<8>())))
            .join("v.cache");
        let mut e = Engine::open(&dir, &[9u8; 32], "aa", 0).unwrap();
        for i in 0..CONVS {
            for c in items[..size(i) as usize].chunks(BLOCK as usize * 4) {
                let ing = Ingest {
                    conv: conv_id(i),
                    items: c.to_vec(),
                    covered: Some((c[0].id, c[c.len() - 1].id, c[0].id == 1)),
                    ..Default::default()
                };
                let p = e.prepare(vec![Change::Ingest(ing)]).unwrap().unwrap();
                e.finish(p).unwrap();
            }
        }
        let total: u64 = (0..CONVS).map(size).sum();
        let st = e.status();
        let bench = |cold: bool, engine: Engine| Bench {
            engine: std::sync::Mutex::new(engine),
            cold,
            boxed: boxed.clone(),
            conv: f.conv.clone(),
            team: team.clone(),
            users: f.users.clone(),
            sizes: (0..CONVS).map(size).collect(),
            pool: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
        };
        let q = crate::search::Query::parse("needle", "me");
        let mut times = Vec::new();
        let g = e.generation();
        let mut engine = Some(e);
        for cold in [false, true] {
            let src = bench(cold, engine.take().unwrap_or_else(|| Engine::open(&dir, &[9u8; 32], "aa", g).unwrap()));
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let t = std::time::Instant::now();
            all::run(&src, &q, None, all::TOTAL, &tx).await;
            let took = t.elapsed();
            drop(tx);
            let (mut hits, mut scanned) = (0, 0);
            while let Ok(ev) = rx.try_recv() {
                if let all::Event::Conv { hits: h, scanned: n, .. } = ev {
                    hits += h.len();
                    scanned += n;
                }
            }
            assert_eq!(scanned as u64, total);
            assert_eq!(hits, (BIG / 2000) as usize);
            times.push(took);
        }
        crate::msgcache::remove_dir(&dir).unwrap();
        println!(
            "search across {CONVS} conversations ({total} messages; cache {} bytes): warm (cached) {:?}, \
             cold (cache off, 100 ms per page of 100, 3 conversations at once) {:?}",
            st.bytes, times[0], times[1]
        );
    }

    #[test]
    fn thread_index_checks_across_pages() {
        let f = fixture();
        let mk = |id: u64, s: &str| {
            unbox(
                &boxed(&f, id, text(s), MT_TEXT),
                &f.conv,
                &Keys::Public,
                &f.users,
            )
        };
        let mut index = ThreadIndex::default();
        let mut newer = vec![mk(3, "c"), mk(4, "d")];
        index.check(&mut newer);
        // The same message again (a reload) is fine; a different one under a known id is not.
        let mut again = vec![mk(3, "c")];
        index.check(&mut again);
        assert!(again[0].msg.is_ok());
        let mut forked = vec![mk(4, "other")];
        index.check(&mut forked);
        assert!(forked[0].msg.is_err());
        // Rejected messages (here: a duplicated id) leave no claims behind.
        let mut dup = vec![mk(5, "e"), mk(5, "e2")];
        index.check(&mut dup);
        assert!(dup.iter().all(|i| i.msg.is_err()));
        let mut later = vec![mk(5, "e2")];
        index.check(&mut later);
        assert!(later[0].msg.is_ok());
    }

    #[test]
    fn header_normalization() {
        let a = msgpack::map([("hash", msgpack::bin(vec![1])), ("seqno", Value::from(5))]);
        let b = Value::Map(vec![
            ("seqno".into(), Value::from(5)),
            ("hash".into(), msgpack::bin(vec![1])),
        ]);
        assert_eq!(norm(Some(&a)), norm(Some(&b)));
        assert_eq!(norm(Some(&Value::Array(vec![]))), norm(None));
        assert_ne!(norm(Some(&Value::from(1))), norm(None));
    }

    #[test]
    fn conversation_id_derivation() {
        let (tlf, topic) = ([1u8; 16], [2u8; 16]);
        let mut id = sha256(&[&tlf[..], &topic, b"1"].concat());
        id[0] = 0xff;
        assert!(derivable(&tlf, 1, &topic, &id));
        assert!(!derivable(&tlf, 2, &topic, &id));
    }

    #[test]
    fn team_change_push_ids() {
        let rows = br#"[{"id":"aa","name":"t","key_rotated":true},{"id":"bb"}]"#;
        assert_eq!(team_ids_of(rows), ["aa", "bb"]);
        assert_eq!(team_ids_of(br#"{"team_id":"cc","generation":2}"#), ["cc"]);
        assert!(team_ids_of(b"junk").is_empty());
    }

    #[test]
    fn live_policy_check_before_boxing() {
        // A text without a timer, or with a longer one, outlives a policy learned meanwhile.
        assert!(outlives_policy(MT_TEXT, None, Some(300)));
        assert!(outlives_policy(MT_TEXT, Some(3600), Some(300)));
        assert!(outlives_policy(MT_ATTACHMENT, None, Some(300)));
        // Within it, or no policy: box it.
        assert!(!outlives_policy(MT_TEXT, Some(300), Some(300)));
        assert!(!outlives_policy(MT_TEXT, Some(30), Some(300)));
        assert!(!outlives_policy(MT_TEXT, None, None));
        // Edits, reactions and others follow their own rules.
        assert!(!outlives_policy(MT_EDIT, None, Some(300)));
        assert!(!outlives_policy(MT_REACTION, Some(3600), Some(300)));
        assert!(!outlives_policy(MT_JOIN, None, Some(300)));
    }

    #[test]
    fn live_policy_keeps_what_the_refusal_saw() {
        use std::sync::atomic::{AtomicU64, Ordering};
        // 0 = no policy.
        let policy = AtomicU64::new(300);
        let read = || Some(policy.load(Ordering::SeqCst)).filter(|f| *f > 0);
        let live = LivePolicy::new(&read);
        assert!(live.allows(MT_TEXT, Some(300)));
        assert_eq!(live.refused_at(), None);
        assert!(!live.allows(MT_TEXT, None));
        // The policy relaxes after the refusal: the retry still gets what was refused at.
        policy.store(0, Ordering::SeqCst);
        assert_eq!(live.refused_at(), Some(300));
        assert!(live.allows(MT_TEXT, None));
    }

    #[tokio::test]
    async fn public_exploding_refusal_precedes_the_durable_post_hook() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let mut f = fixture();
        f.conv.visibility = VISIBILITY_PUBLIC;
        let mut team = Team::default();
        team.id = hex::encode(&f.conv.tlfid);
        team.public = true;
        team.implicit = true;
        let me = f.users.values().next().unwrap();
        let merkle = crate::merkle::Merkle::new(None);
        let cx = SendCtx { conv: &f.conv, team: Some(&team), me,
            device_id: me.devices.keys().next().unwrap(), signer: &f.signer,
            users: &f.users, merkle: &merkle };
        let api = crate::api::Api::for_test("http://127.0.0.1:9/".into());
        let (rpc, _server) = Rpc::test_connection();
        let dh = DhKey::from_secret(&[7; 32]);
        let ek = EkSend { lifetime: 30, generation: 1, seed: Zeroizing::new([8; 32]),
            device_dh: &dh, mac_recipients: None };
        let armed = AtomicBool::new(false);
        let posted = AtomicBool::new(false);
        let prepare = || -> futures_util::future::BoxFuture<'_, Result<()>> { Box::pin(async {
            armed.store(true, Ordering::SeqCst); Ok(())
        }) };
        let started = || posted.store(true, Ordering::SeqCst);
        let read = || None;
        let live = LivePolicy::new(&read).with_post_hooks(&prepare, &started);
        let error = send_with(&rpc, &api, &cx, &[], &[9; 16],
            Draft::text("synthetic public refusal", None).unwrap(), Some(&ek), Some(&live)).await.unwrap_err();
        assert!(error.to_string().contains("public conversations"));
        assert!(!armed.load(Ordering::SeqCst) && !posted.load(Ordering::SeqCst));
    }

    #[test]
    fn retention_pushes() {
        use crate::msgpack::{bin, encode, map};
        let oobm = |system: &str, body: Value| {
            map([
                ("system", Value::from(system)),
                ("body", bin(encode(&body))),
            ])
        };
        let policy = map([
            ("typ", Value::from(4)),
            ("ephemeral", map([("age", Value::from(300))])),
        ]);
        let conv = oobm(
            "chat.convretention",
            map([
                ("inboxVers", Value::from(7)),
                ("convID", bin(vec![1u8; 32])),
                ("policy", policy.clone()),
            ]),
        );
        match parse_oobm(&conv).as_slice() {
            [Activity::ConvChanged { conv_id, action }] => {
                assert_eq!(conv_id, &vec![1u8; 32]);
                assert_eq!(action, "setConvRetention");
            }
            a => panic!("{a:?}"),
        }
        let team = oobm(
            "chat.teamretention",
            map([
                ("inboxVers", Value::from(7)),
                ("teamID", Value::from("ab".repeat(15) + "24")),
                ("policy", policy),
            ]),
        );
        match parse_oobm(&team).as_slice() {
            [Activity::TeamRetention { team_id }] => assert_eq!(team_id, &("ab".repeat(15) + "24")),
            a => panic!("{a:?}"),
        }
        assert!(parse_oobm(&oobm("chat.teamretention", map([("x", Value::Nil)]))).is_empty());
    }

    #[test]
    fn notification_settings_push_only_requests_fresh_conversation_metadata() {
        use crate::msgpack::{bin, encode, map};
        let body = map([
            ("Action", "setAppNotificationSettings".into()),
            ("convID", bin(vec![9; 32])),
            ("settings", "untrusted push settings must not be applied directly".into()),
        ]);
        let oobm = map([("system", "chat.activity".into()), ("body", bin(encode(&body)))]);
        match parse_oobm(&oobm).as_slice() {
            [Activity::ConvChanged { conv_id, action }] => {
                assert_eq!(conv_id, &vec![9; 32]);
                assert_eq!(action, "setAppNotificationSettings");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn shown_outbox_ids_come_only_from_authenticated_original_headers() {
        let f = fixture();
        let b = boxed(&f, 19, text("signed outbox metadata"), MT_TEXT);
        let item = unbox(&b, &f.conv, &Keys::Public, &f.users);
        assert_eq!(item.msg.as_ref().unwrap().outbox_id, vec![19; 16]);
        let shown = render(std::slice::from_ref(&item), None, &f.users);
        assert_eq!(shown[0].outbox_id, vec![19; 16]);
        let mut tampered = b;
        let Value::Map(outer) = &mut tampered else { unreachable!() };
        let (_, Value::Map(header)) = outer.iter_mut().find(|(k, _)| k.as_str() == Some("clientHeader")).unwrap() else { unreachable!() };
        header.iter_mut().find(|(k, _)| k.as_str() == Some("outboxID")).unwrap().1 = msgpack::bin(vec![20; 16]);
        let rejected = unbox(&tampered, &f.conv, &Keys::Public, &f.users);
        assert!(rejected.msg.is_err());
        assert!(render(&[rejected], None, &f.users)[0].outbox_id.is_empty());
        let mut failed = item;
        failed.wipe();
        failed.msg = Err("synthetic authentication failure".into());
        assert!(render(&[failed], None, &f.users)[0].outbox_id.is_empty());
    }

}
