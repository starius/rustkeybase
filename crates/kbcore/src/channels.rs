//! Team channels and conversation settings (docs/protocol/chat.md §3.8): listing a team's
//! channels (`getTLFConversations`), creating one (`newConversationRemote2` with a METADATA
//! first message and the topic name state, Go `newConversationHelper.create`), joining and
//! leaving (`joinConversation` / a LEAVE message / `leaveConversation`), and the conversation
//! status (mute, hide; `SetConversationStatus`).

use crate::chat::{
    self, Conversation, MEMBERS_TEAM, MT_HEADLINE, MT_JOIN, MT_LEAVE, MT_METADATA, MT_SYSTEM,
    Outgoing, SC_CHAT_COLLISION, SC_CHAT_CONV_EXISTS, SC_CHAT_STALE_PREVIOUS_STATE, Sender,
    TOPIC_CHAT, VISIBILITY_PRIVATE,
};
use crate::crypto::sha256;
use crate::error::{Error, Result};
use crate::msgpack::{self, Value};
use crate::rpc::{CALL_TIMEOUT, Rpc};
use crate::team::Team;
use zeroize::Zeroizing;

/// `globals.DefaultTeamTopic`.
pub const DEFAULT_TOPIC: &str = "general";
/// `msgchecker.TopicMaxLength`.
const TOPIC_MAX: usize = 20;
/// `msgchecker.HeadlineMaxLength`.
pub const HEADLINE_MAX: usize = 280;
/// `ChatTopicIDSuffix`.
const TOPIC_ID_SUFFIX: u8 = 0x20;
const NEW_CONV_ATTEMPTS: usize = 5;

/// `ConversationStatus`.
pub const STATUS_UNFILED: i64 = 0;
pub const STATUS_IGNORED: i64 = 2;
pub const STATUS_MUTED: i64 = 4;
/// `ConversationMemberStatus`.
pub const MEMBER_ACTIVE: i64 = 0;
pub const MEMBER_LEFT: i64 = 2;
pub const MEMBER_PREVIEW: i64 = 3;

/// `MessageSystemType`.
const SYSTEM_CREATETEAM: i64 = 3;
const SYSTEM_NEWCHANNEL: i64 = 9;

fn chat_err(m: impl std::fmt::Display) -> Error {
    Error::Team(m.to_string())
}

/// Check a channel name (`SanitizeTopicName` + `validateTopicName`): a leading `#` is dropped;
/// 1-20 letters, digits, `_` or `-`.
pub fn check_topic_name(name: &str) -> Result<String> {
    let n = name.trim().trim_start_matches('#');
    if n.is_empty() || n.len() > TOPIC_MAX {
        return Err(chat_err(
            "invalid channel name length. Must be greater than 0 and less than or equal to 20",
        ));
    }
    if !n
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(chat_err(
            "invalid characters in channel name, please use alphanumeric, underscores, or dashes",
        ));
    }
    Ok(n.to_string())
}

/// A conversation of a team's TLF and whether the server lists us as a reader of it.
#[derive(Clone, Debug)]
pub struct TlfConv {
    pub conv: Conversation,
    /// `readerInfo` is present: we are (or were) in it; see `conv.member_status`.
    pub reader: bool,
}

impl TlfConv {
    /// We are an active member.
    pub fn joined(&self) -> bool {
        self.reader && self.conv.member_status == MEMBER_ACTIVE
    }
}

/// All chat channels of team `tlfid` (`getTLFConversations`, with message summaries), whether
/// we are in them or not.
pub async fn tlf_conversations(rpc: &Rpc, tlfid: &[u8]) -> Result<Vec<TlfConv>> {
    let arg = msgpack::map([
        ("tlfID", msgpack::bin(tlfid.to_vec())),
        ("topicType", Value::from(TOPIC_CHAT)),
        ("summarizeMaxMsgs", Value::from(true)),
    ]);
    let res = rpc
        .call("chat.1.remote.getTLFConversations", arg, CALL_TIMEOUT)
        .await?;
    let mut out = Vec::new();
    for c in msgpack::get(&res, "conversations")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let reader = msgpack::get(c, "readerInfo").is_some_and(|r| !r.is_nil());
        let conv = Conversation::from_value(c)?;
        if conv.tlfid != tlfid || conv.members_type != MEMBERS_TEAM || conv.topic_type != TOPIC_CHAT
        {
            return Err(chat_err(
                "getTLFConversations returned another team's conversation",
            ));
        }
        out.push(TlfConv { conv, reader });
    }
    Ok(out)
}

/// Maximum channel-member list accepted from the server. Member names are resolved only
/// after this bound and each fixed-size UID have been checked.
const MAX_PARTICIPANTS: usize = 10_000;

/// The channel's current member UIDs, requested fresh (`ParticipantSource` in the official
/// client). Membership in a channel is server data; callers verify names and team roles
/// separately. This does not join the channel or change any membership.
pub async fn participant_uids(rpc: &Rpc, conv_id: &[u8]) -> Result<Vec<String>> {
    if conv_id.len() != 32 {
        return Err(chat_err("invalid channel conversation id"));
    }
    let arg = msgpack::map([
        ("convID", msgpack::bin(conv_id.to_vec())),
        ("hash", Value::from("")),
    ]);
    let response = rpc.call("chat.1.remote.refreshParticipantsRemote", arg, CALL_TIMEOUT).await?;
    parse_participant_uids(&response)
}

fn parse_participant_uids(response: &Value) -> Result<Vec<String>> {
    if msgpack::get(response, "hashMatch").and_then(Value::as_bool) != Some(false) {
        return Err(chat_err("the channel member list was not returned"));
    }
    let uids: &[Value] = match msgpack::get(response, "uids") {
        Some(Value::Array(uids)) if uids.len() <= MAX_PARTICIPANTS => uids,
        Some(Value::Nil) => &[],
        _ => return Err(chat_err("invalid or oversized channel member list")),
    };
    let mut seen = std::collections::BTreeSet::new();
    for value in uids {
        match value {
            Value::Binary(bytes) if bytes.len() == 16 => {},
            Value::Array(bytes) if bytes.len() == 16 => {},
            _ => return Err(chat_err("invalid channel member uid")),
        }
        let uid = hex::encode(msgpack::as_array::<16>(value)?);
        if !seen.insert(uid) {
            return Err(chat_err("duplicate channel member uid"));
        }
    }
    Ok(seen.into_iter().collect())
}

/// The newest METADATA message of each conversation, sorted by conversation id, hashed as Go's
/// `GetTopicNameState` (`sha256(msgpack({pairs: [{convID, msgID}]}))`). The server refuses a
/// new channel whose state is stale (someone else created or renamed one meanwhile).
pub fn topic_name_state(convs: &[Conversation]) -> [u8; 32] {
    let mut convs: Vec<&Conversation> = convs.iter().collect();
    convs.sort_by(|a, b| a.id.cmp(&b.id));
    let pairs: Vec<Value> = convs
        .iter()
        .filter_map(|c| {
            let id = c
                .summaries
                .iter()
                .filter(|s| s.typ == MT_METADATA)
                .map(|s| s.msg_id)
                .max()?;
            Some(msgpack::map([
                ("convID", msgpack::bin(c.id.clone())),
                ("msgID", Value::from(id)),
            ]))
        })
        .collect();
    let pairs = if pairs.is_empty() {
        Value::Nil
    } else {
        Value::Array(pairs)
    };
    sha256(&msgpack::encode(&msgpack::map([("pairs", pairs)])))
}

pub fn metadata_body(topic: &str) -> Value {
    msgpack::map([
        ("messageType", Value::from(MT_METADATA)),
        (
            "metadata",
            msgpack::map([("conversationTitle", Value::from(topic))]),
        ),
    ])
}

pub fn headline_body(text: &str) -> Value {
    msgpack::map([
        ("messageType", Value::from(MT_HEADLINE)),
        (
            "headline",
            msgpack::map([("headline", Value::from(text)), ("emojis", Value::Nil)]),
        ),
    ])
}

pub fn join_body() -> Value {
    msgpack::map([
        ("messageType", Value::from(MT_JOIN)),
        (
            "join",
            msgpack::map([("joiners", Value::Nil), ("leavers", Value::Nil)]),
        ),
    ])
}

pub fn leave_body() -> Value {
    msgpack::map([
        ("messageType", Value::from(MT_LEAVE)),
        ("leave", msgpack::map::<&str>([])),
    ])
}

/// The `createteam` system message the creator posts into #general.
pub fn system_create_team(team: &str, creator: &str) -> Value {
    system_body(
        SYSTEM_CREATETEAM,
        "createteam",
        msgpack::map([
            ("team", Value::from(team)),
            ("creator", Value::from(creator)),
        ]),
    )
}

/// The `newchannel` system message posted into #general for a new channel.
pub fn system_new_channel(creator: &str, name: &str, conv_id: &[u8]) -> Value {
    system_body(
        SYSTEM_NEWCHANNEL,
        "newchannel",
        msgpack::map([
            ("creator", Value::from(creator)),
            ("nameAtCreation", Value::from(name)),
            ("convID", msgpack::bin(conv_id.to_vec())),
            ("convIDs", Value::Nil),
        ]),
    )
}

fn system_body(typ: i64, key: &str, v: Value) -> Value {
    msgpack::map([
        ("messageType", Value::from(MT_SYSTEM)),
        (
            "system",
            msgpack::map([("systemType", Value::from(typ)), (key, v)]),
        ),
    ])
}

/// Verified channel names (for duplicate checks): fails if any name cannot be verified.
pub trait ChannelNames: Sync {
    fn channel_names(
        &self,
        convs: &[Conversation],
    ) -> impl std::future::Future<Output = Result<Vec<String>>> + Send;
}

/// Create channel `topic` of named team `team` (Go `newConversationHelper.create` for a TEAM
/// conversation): a random topic id, a METADATA first message with the channel name boxed with
/// the team's CHAT key, and the current topic name state of the team's channels. `names`
/// returns the verified names of the listed channels (failing if any cannot be verified); it
/// is called on every attempt with the same listing the topic name state is computed from.
/// Returns the new conversation id; a name already in use is an error.
pub async fn new_team_conversation(
    rpc: &Rpc,
    api: &crate::api::Api,
    team: &Team,
    me: &Sender<'_>,
    topic: &str,
    names: &impl ChannelNames,
) -> Result<Vec<u8>> {
    if team.implicit || team.public {
        return Err(chat_err("channels need a private named team"));
    }
    let topic = check_topic_name(topic)?;
    let tlfid = hex::decode(&team.id).map_err(chat_err)?;
    let generation = team.latest_generation();
    let key = Zeroizing::new(*team.chat_key(generation)?);
    let mut last = None;
    for _ in 0..NEW_CONV_ATTEMPTS {
        // The state must cover every channel the server knows of right now.
        let convs: Vec<Conversation> = tlf_conversations(rpc, &tlfid)
            .await?
            .into_iter()
            .map(|c| c.conv)
            .collect();
        if convs.iter().any(|c| c.tlfid != tlfid) {
            return Err(chat_err(
                "getTLFConversations returned another team's conversation",
            ));
        }
        // Names and state from the same listing (a concurrent creation shows up in both).
        if names.channel_names(&convs).await?.contains(&topic) {
            return Err(chat_err(format!("#{topic} already exists")));
        }
        let state = topic_name_state(&convs);
        let mut topic_id = crate::crypto::random_bytes::<16>().to_vec();
        topic_id[15] = TOPIC_ID_SUFFIX;
        let conv = Conversation {
            id: Vec::new(),
            tlfid: tlfid.clone(),
            topic_type: TOPIC_CHAT,
            topic_id: topic_id.clone(),
            members_type: MEMBERS_TEAM,
            visibility: VISIBILITY_PRIVATE,
            status: 0,
            member_status: 0,
            read_msgid: 0,
            max_msgid: 0,
            mtime: 0,
            version: 0,
            summaries: Vec::new(),
            reset_uids: Vec::new(),
            finalized_by: None,
            supersedes: vec![],
            superseded_by: vec![],
            notifications: Default::default(),
            retention: Default::default(),
            expunge_upto: 0,
        };
        let root = chat::merkle_root(api, me.merkle).await?;
        let outbox_id = crate::crypto::random_bytes::<8>();
        let o = Outgoing {
            conv: &conv,
            tlf_name: &team.name,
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
        let boxed = chat::box_message(&o, MT_METADATA, metadata_body(&topic))?;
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
            ("membersType", Value::from(MEMBERS_TEAM)),
            ("topicNameState", msgpack::bin(state.to_vec())),
            ("memberSourceConv", Value::Nil),
            ("retentionPolicy", Value::Nil),
        ]);
        match rpc
            .call("chat.1.remote.newConversationRemote2", arg, CALL_TIMEOUT)
            .await
        {
            Ok(res) => {
                let id = msgpack::get(&res, "convID")
                    .and_then(|v| msgpack::as_bytes(v).ok())
                    .unwrap_or_default();
                // Only the id our triple derives: the description and join message go there.
                if !chat::derivable(&tlfid, TOPIC_CHAT, &conv.topic_id, &id) {
                    return Err(chat_err(
                        "newConversationRemote2 returned a conversation id that is not ours",
                    ));
                }
                return Ok(id);
            }
            // Team conversations: any of these means "try again with a new topic id/state".
            Err(Error::Api { status, endpoint })
                if matches!(
                    status.code,
                    SC_CHAT_COLLISION | SC_CHAT_STALE_PREVIOUS_STATE | SC_CHAT_CONV_EXISTS
                ) =>
            {
                last = Some(Error::Api { status, endpoint });
            }
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| chat_err("could not create the channel")))
}

/// `joinConversation` (we then post a JOIN message, as Go's `JoinConversation`).
pub async fn join(rpc: &Rpc, conv_id: &[u8]) -> Result<()> {
    let arg = msgpack::map([("convID", msgpack::bin(conv_id.to_vec()))]);
    rpc.call("chat.1.remote.joinConversation", arg, CALL_TIMEOUT)
        .await
        .map(drop)
}

/// `leaveConversation`: leaving a channel we are not an active member of (Go leaves active
/// memberships by posting a LEAVE message instead).
pub async fn leave_remote(rpc: &Rpc, conv_id: &[u8]) -> Result<()> {
    let arg = msgpack::map([("convID", msgpack::bin(conv_id.to_vec()))]);
    rpc.call("chat.1.remote.leaveConversation", arg, CALL_TIMEOUT)
        .await
        .map(drop)
}

/// `SetConversationStatus` (mute: [`STATUS_MUTED`], hide: [`STATUS_IGNORED`], back to normal:
/// [`STATUS_UNFILED`]).
pub async fn set_status(rpc: &Rpc, conv_id: &[u8], status: i64) -> Result<()> {
    let arg = msgpack::map([
        ("conversationID", msgpack::bin(conv_id.to_vec())),
        ("status", Value::from(status)),
    ]);
    rpc.call("chat.1.remote.SetConversationStatus", arg, CALL_TIMEOUT)
        .await
        .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic_names() {
        assert_eq!(check_topic_name("#Random-1_x").unwrap(), "Random-1_x");
        for bad in ["", "#", "has space", "a.b", "abcdefghijklmnopqrstu"] {
            assert!(check_topic_name(bad).is_err(), "{bad}");
        }
    }

    fn conv(id: u8, meta: Option<u64>) -> Conversation {
        Conversation {
            id: vec![id; 32],
            tlfid: vec![],
            topic_type: TOPIC_CHAT,
            topic_id: vec![],
            members_type: MEMBERS_TEAM,
            visibility: VISIBILITY_PRIVATE,
            status: 0,
            member_status: 0,
            read_msgid: 0,
            max_msgid: 0,
            mtime: 0, version: 0,
            reset_uids: vec![],
            finalized_by: None,
            supersedes: vec![],
            superseded_by: vec![],
            notifications: Default::default(),
            retention: Default::default(),
            expunge_upto: 0,
            summaries: meta
                .into_iter()
                .map(|m| chat::Summary {
                    msg_id: m,
                    typ: MT_METADATA,
                    tlf_name: String::new(),
                    ctime: 0,
                })
                .collect(),
        }
    }

    #[test]
    fn topic_name_state_is_go_encoding() {
        // go-codec: {"pairs": [{"convID": bin32, "msgID": uint}]} sorted by conv id.
        let a = topic_name_state(&[conv(2, Some(1)), conv(1, Some(7)), conv(3, None)]);
        let mut want = vec![0x81, 0xa5];
        want.extend(b"pairs");
        want.push(0x92);
        for (id, m) in [(1u8, 7u8), (2, 1)] {
            want.extend([0x82, 0xa6]);
            want.extend(b"convID");
            want.extend([0xc4, 32]);
            want.extend([id; 32]);
            want.extend([0xa5]);
            want.extend(b"msgID");
            want.push(m);
        }
        assert_eq!(a, sha256(&want));
        // No named channels yet: a nil list (go-codec encodes a nil slice as nil).
        let mut nil = vec![0x81, 0xa5];
        nil.extend(b"pairs");
        nil.push(0xc0);
        assert_eq!(topic_name_state(&[]), sha256(&nil));
    }

    #[test]
    fn participant_lists_accept_binary_uids_and_reject_malformed_or_oversized_results() {
        let response = |uids| msgpack::map([("hashMatch", false.into()), ("uids", uids)]);
        let array_uid = Value::Array((0..16).map(|_| Value::from(2)).collect());
        let parsed = parse_participant_uids(&response(Value::Array(vec![msgpack::bin(vec![1; 16]), array_uid]))).unwrap();
        assert_eq!(parsed, vec![hex::encode([1; 16]), hex::encode([2; 16])]);
        assert!(parse_participant_uids(&response(Value::Nil)).unwrap().is_empty());
        for invalid in [
            Value::from("not a list"),
            Value::Array(vec![msgpack::bin(vec![1; 15])]),
            Value::Array(vec![Value::Array(vec![Value::from(300); 16])]),
            Value::Array(vec![msgpack::bin(vec![1; 16]), msgpack::bin(vec![1; 16])]),
            Value::Array(vec![Value::Nil; MAX_PARTICIPANTS + 1]),
        ] { assert!(parse_participant_uids(&response(invalid)).is_err()); }
        assert!(parse_participant_uids(&msgpack::map([("hashMatch", true.into()), ("uids", Value::Nil)])).is_err());
        assert!(parse_participant_uids(&msgpack::map([("uids", Value::Nil)])).is_err());
        assert!(parse_participant_uids(&msgpack::map([("hashMatch", false.into())])).is_err());
    }

    #[tokio::test]
    async fn participant_read_uses_only_the_official_channel_scoped_rpc() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (rpc, mut server) = Rpc::test_connection();
        let task = tokio::spawn(async move { participant_uids(&rpc, &[7; 32]).await });
        let prefix = server.read_u8().await.unwrap();
        let length = match prefix { n @ 0..=127 => n as usize, 0xcc => server.read_u8().await.unwrap() as usize, 0xcd => server.read_u16().await.unwrap() as usize, _ => panic!("unexpected frame size") };
        let mut bytes = vec![0; length]; server.read_exact(&mut bytes).await.unwrap();
        let request = msgpack::decode(&bytes).unwrap();
        let request = request.as_array().unwrap();
        assert_eq!(request[0].as_i64(), Some(0));
        assert_eq!(request[2].as_str(), Some("chat.1.remote.refreshParticipantsRemote"));
        let args = request[3].as_array().unwrap(); assert_eq!(args.len(), 1);
        let args = &args[0]; assert_eq!(args.as_map().unwrap().len(), 2);
        assert_eq!(msgpack::get(args, "convID"), Some(&msgpack::bin(vec![7; 32])));
        assert_eq!(msgpack::get(args, "hash").and_then(Value::as_str), Some(""));
        let response = msgpack::encode(&Value::Array(vec![1.into(), request[1].clone(), Value::Nil,
            msgpack::map([("hashMatch", false.into()), ("uids", Value::Array(vec![msgpack::bin(vec![9; 16])]))]),
        ]));
        let mut framed = msgpack::encode(&Value::from(response.len() as u64)); framed.extend(response);
        server.write_all(&framed).await.unwrap();
        assert_eq!(task.await.unwrap().unwrap(), vec![hex::encode([9; 16])]);
        let (rpc, _server) = Rpc::test_connection();
        assert!(participant_uids(&rpc, &[7; 31]).await.is_err());
    }

}
