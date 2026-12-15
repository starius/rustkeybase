//! Bots (F9): advertised bot commands, which outgoing messages are keyed for a restricted bot,
//! and the teambot keys that let it read them (`go/chat/bots`, `go/teambot`).
//!
//! A bot advertises its commands by posting a JSON text into a conversation of topic type DEV
//! (public, per team, or per conversation) and registering it with `advertiseBotCommands`.
//! Clients ask `getBotInfo(convID)` which command conversations apply, read the newest text of
//! each (checking it is signed by the bot the server named), and merge them.
//!
//! A restricted bot gets no team keys: a member who sends something it should see (a `!command`
//! it advertises, an `@mention`, a trigger match; per the team's signed `bot_settings`) sets the
//! header's `botUID` and encrypts with the bot's teambot key, derived from the team's chat key.
//! The sender also posts that key, boxed for the bot's per-user key and signed with the team's
//! signing key (`teambot/key`). Every member can derive it, so such messages stay readable.

use crate::api::{Api, Auth};
use crate::crypto::{DhKey, NaclEncryptionInfo, SigningKey, derive_from_secret, teambot_key};
use crate::error::{Error, Result, decode_err};
use crate::msgpack::{self, Value};
use crate::rpc::{CALL_TIMEOUT, Rpc};
use crate::team::{BotSettings, Team};
use crate::user::PukPublic;
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};

/// `chat1.ClientBotInfoHashVers`.
const CLIENT_HASH_VERS: i64 = 2;
/// `BotCommandsAdvertisementTyp`: PUBLIC, TLFID_MEMBERS, TLFID_CONVS, CONV.
pub const AD_PUBLIC: i64 = 0;
/// `DeriveReasonTeambotKeyEncryption`.
const TEAMBOT_DH_REASON: &str = "Derived-Teambot-Key-NaCl-DH-1";
/// `SCTeambotKeyGenerationExists`: someone already posted this generation's key.
const SC_TEAMBOT_KEY_EXISTS: i64 = 3800;
const SC_OK: i64 = 0;

fn bot_err(m: impl std::fmt::Display) -> Error {
    decode_err(format!("bots: {m}"))
}

/// One advertised command, as the composer suggests it (`UserBotCommandOutput`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BotCommand {
    /// The bot's verified username and uid (hex).
    pub bot: String,
    pub bot_uid: String,
    pub name: String,
    pub description: String,
    pub usage: String,
    /// `extended_description`: title and desktop body (markdown), if any.
    pub extended: Option<(String, String)>,
}

impl BotCommand {
    /// `UserBotCommandOutput.Matches`: the text starts with `!name`.
    pub fn matches(&self, text: &str) -> bool {
        text.starts_with(&format!("!{}", self.name))
    }
}

/// The commands advertised into a conversation and the bots' display aliases.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BotCommands {
    /// Sorted by bot username, then name (as `ListCommands`).
    pub commands: Vec<BotCommand>,
    /// Bot username -> alias.
    pub aliases: BTreeMap<String, String>,
    /// Bots that may not hear commands in this conversation (restricted bots whose settings
    /// leave out commands or this conversation): "Bot disabled from listening".
    pub disabled: std::collections::BTreeSet<String>,
}

/// A command conversation the server lists for a conversation (`BotCommandConv`).
#[derive(Clone, Debug)]
pub struct CommandConv {
    /// The advertising bot (hex uid, server-claimed: checked against the signed text).
    pub uid: String,
    pub conv_id: Vec<u8>,
    pub typ: i64,
}

/// One bot's verified advertisement.
#[derive(Clone, Debug)]
pub struct Advertisement {
    pub username: String,
    pub uid: String,
    pub typ: i64,
    pub alias: Option<String>,
    pub commands: Vec<AdCommand>,
}

/// A command as advertised (`UserBotCommandInput`).
#[derive(Clone, Debug)]
pub struct AdCommand {
    pub name: String,
    pub description: String,
    pub usage: String,
    pub extended: Option<(String, String)>,
}

/// `getBotInfo`: the command conversations that apply to `conv_id` (no cached hash: always the
/// full list).
pub async fn get_bot_info(rpc: &Rpc, conv_id: &[u8]) -> Result<Vec<CommandConv>> {
    let arg = msgpack::map([
        ("convID", msgpack::bin(conv_id.to_vec())),
        ("infoHash", msgpack::bin(Vec::new())),
        ("clientHashVers", Value::from(CLIENT_HASH_VERS)),
    ]);
    let res = rpc
        .call("chat.1.remote.getBotInfo", arg, CALL_TIMEOUT)
        .await?;
    let resp = msgpack::get(&res, "response").ok_or_else(|| bot_err("no response"))?;
    if msgpack::get(resp, "typ").and_then(Value::as_i64) != Some(1) {
        return Ok(vec![]);
    }
    let convs = msgpack::get(resp, "info")
        .and_then(|i| msgpack::get(i, "commandConvs"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    Ok(convs
        .iter()
        .filter_map(|c| {
            let b = |k| match msgpack::get(c, k) {
                Some(Value::Binary(b)) => Some(b.clone()),
                _ => None,
            };
            Some(CommandConv {
                uid: hex::encode(b("uid")?),
                conv_id: b("convID")?,
                typ: msgpack::get(c, "typ").and_then(Value::as_i64).unwrap_or(0),
            })
        })
        .filter(|c| c.uid.len() == 32 && c.conv_id.len() == 32)
        .collect())
}

/// Parse an advertisement text (`userCommandAdvertisement` JSON).
pub fn parse_advertisement(
    username: &str,
    uid: &str,
    typ: i64,
    text: &str,
) -> Result<Advertisement> {
    let j: serde_json::Value = serde_json::from_str(text).map_err(bot_err)?;
    let s = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap_or_default().to_string();
    let commands = j["commands"]
        .as_array()
        .ok_or_else(|| bot_err("advertisement without commands"))?
        .iter()
        .filter(|c| !s(c, "name").is_empty())
        .map(|c| {
            let ext = &c["extended_description"];
            let ext = ext
                .is_object()
                .then(|| (s(ext, "title"), s(ext, "desktop_body")));
            AdCommand {
                name: s(c, "name"),
                description: s(c, "description"),
                usage: s(c, "usage"),
                extended: ext,
            }
        })
        .collect();
    Ok(Advertisement {
        username: username.to_lowercase(),
        uid: uid.into(),
        typ,
        alias: j["alias"]
            .as_str()
            .filter(|a| !a.is_empty())
            .map(String::from),
        commands,
    })
}

/// `ListCommands`: one entry per (bot, name), the most specific advertisement type winning,
/// sorted by bot then name.
pub fn merge(ads: Vec<Advertisement>) -> BotCommands {
    let mut out: BTreeMap<(String, String), (i64, BotCommand)> = BTreeMap::new();
    let mut aliases = BTreeMap::new();
    for ad in ads {
        if let Some(a) = &ad.alias {
            aliases.insert(ad.username.clone(), a.clone());
        }
        for AdCommand {
            name,
            description,
            usage,
            extended,
        } in ad.commands
        {
            let key = (ad.username.clone(), name.clone());
            if out.get(&key).is_some_and(|(t, _)| *t >= ad.typ) {
                continue;
            }
            let cmd = BotCommand {
                bot: ad.username.clone(),
                bot_uid: ad.uid.clone(),
                name,
                description,
                usage,
                extended,
            };
            out.insert(key, (ad.typ, cmd));
        }
    }
    BotCommands {
        commands: out.into_values().map(|(_, c)| c).collect(),
        aliases,
        disabled: Default::default(),
    }
}

/// What an outgoing message is, for [`keyed_bot`].
pub struct Outgoing<'a> {
    pub conv_hex: &'a str,
    pub typ: i64,
    /// `SearchableText`: the text of a text or edit.
    pub text: &'a str,
    /// The mentioned uids (raw).
    pub mentions: &'a [Vec<u8>],
}

/// Go's `ApplyTeamBotSettings` over the team's restricted bots (in uid order): the first bot a
/// message must be keyed for. `commands` is consulted for `!` texts only.
pub fn keyed_bot(team: &Team, o: &Outgoing, commands: Option<&BotCommands>) -> Option<String> {
    use crate::chat::*;
    let shown = |typ| {
        !matches!(
            typ,
            MT_METADATA | MT_TLFNAME | MT_HEADLINE | MT_JOIN | MT_LEAVE | MT_SYSTEM | 0
        )
    };
    team.bot_settings.iter().find_map(|(uv, s)| {
        let uid = uv.split('%').next().unwrap_or_default();
        bot_wants(s, uid, o, commands, shown(o.typ)).then(|| uid.to_string())
    })
}

fn bot_wants(
    s: &BotSettings,
    uid: &str,
    o: &Outgoing,
    commands: Option<&BotCommands>,
    shown: bool,
) -> bool {
    if !s.conv_allowed(o.conv_hex) {
        return false;
    }
    if o.typ == crate::chat::MT_DELETEHISTORY {
        return true;
    }
    if !shown {
        return false;
    }
    if s.mentions && o.mentions.iter().any(|m| hex::encode(m) == uid) {
        return true;
    }
    if s.triggers.iter().any(|t| trigger_matches(t, o.text)) {
        return true;
    }
    s.cmds
        && o.text.starts_with('!')
        && commands.is_some_and(|c| {
            c.commands
                .iter()
                .any(|c| c.bot_uid == uid && c.matches(o.text))
        })
}

/// The teambot key for `bot_uid` at `generation`, boxed for the bot's per-user key `puk` and
/// signed by the team's latest signing key (`prepareNewTeambotKey`): `(sig, box)`.
pub fn teambot_key_box(
    app_key: &[u8; 32],
    generation: u32,
    bot_uid: &str,
    puk: &PukPublic,
    team_signer: &SigningKey,
) -> Result<(String, String)> {
    let uid = hex::decode(bot_uid).map_err(bot_err)?;
    let seed = teambot_key(app_key, &uid, crate::chat::TEAM_APP_CHAT);
    let dh = DhKey::from_secret(&derive_from_secret(&seed, TEAMBOT_DH_REASON));
    // `TeambotKeyMetadata` as Go's json.Marshal writes it (field order).
    let metadata = format!(
        r#"{{"teambot_dh_public":"{}","generation":{generation},"uid":"{bot_uid}","puk_generation":{},"application":{}}}"#,
        dh.kid().to_hex(),
        puk.generation,
        crate::chat::TEAM_APP_CHAT,
    );
    let boxed = NaclEncryptionInfo::seal(&seed[..], &DhKey::generate(), &puk.enc_kid)?;
    let sig = team_signer.sign_info_v0(metadata.as_bytes()).to_armored();
    Ok((sig, boxed.to_armored()))
}

/// `postNewTeambotKey` (an already posted generation is fine).
pub async fn post_teambot_key(api: &Api, team_id: &str, sig: &str, boxed: &str) -> Result<()> {
    api.post_form(
        "teambot/key",
        &[
            ("team_id", team_id),
            ("sig", sig),
            ("box", boxed),
            ("is_ephemeral", "0"),
        ],
        Auth::Required,
        &[SC_OK, SC_TEAMBOT_KEY_EXISTS],
    )
    .await
    .map(drop)
}

// ---------------------------------------------------------------------------------------------
// Trigger matching: Go `regexp` syntax with `(?i)`, a common subset (literals, `.`, classes,
// `\d\w\s\b` and their negations, `^ $`, groups, `|`, `* + ? {n,m}`). A trigger we cannot parse
// never matches: the bot is then not keyed for the message (it does not see it).

#[derive(Debug)]
enum Node {
    Char(char),
    Any,
    /// Ranges, negated.
    Class(Vec<(char, char)>, bool),
    Start,
    End,
    WordBoundary(bool),
    Group(Vec<Vec<Node>>),
    Repeat(Box<Node>, usize, usize),
}

const STEP_BUDGET: usize = 200_000;

/// Whether case-insensitive Go regexp `pattern` matches somewhere in `text`.
pub fn trigger_matches(pattern: &str, text: &str) -> bool {
    let Some(re) = Parser::parse(&pattern.to_lowercase()) else {
        return false;
    };
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let steps = Cell::new(0);
    (0..=t.len()).any(|i| match_alt(&re, &t, i, &steps, &mut |_| true))
}

struct Parser<'a> {
    c: std::iter::Peekable<std::str::Chars<'a>>,
}

impl Parser<'_> {
    fn parse(p: &str) -> Option<Vec<Vec<Node>>> {
        let mut ps = Parser {
            c: p.chars().peekable(),
        };
        let alt = ps.alt()?;
        ps.c.next().is_none().then_some(alt)
    }

    fn alt(&mut self) -> Option<Vec<Vec<Node>>> {
        let mut alts = vec![self.seq()?];
        while self.c.peek() == Some(&'|') {
            self.c.next();
            alts.push(self.seq()?);
        }
        Some(alts)
    }

    fn seq(&mut self) -> Option<Vec<Node>> {
        let mut seq = Vec::new();
        while let Some(&c) = self.c.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let atom = self.atom()?;
            seq.push(self.quantified(atom)?);
        }
        Some(seq)
    }

    fn quantified(&mut self, atom: Node) -> Option<Node> {
        let (min, max) = match self.c.peek() {
            Some('*') => (0, usize::MAX),
            Some('+') => (1, usize::MAX),
            Some('?') => (0, 1),
            Some('{') => {
                self.c.next();
                let mut spec = String::new();
                loop {
                    match self.c.next()? {
                        '}' => break,
                        ch => spec.push(ch),
                    }
                }
                let (a, b) = match spec.split_once(',') {
                    None => (spec.parse().ok()?, spec.parse().ok()?),
                    Some((a, "")) => (a.parse().ok()?, usize::MAX),
                    Some((a, b)) => (a.parse().ok()?, b.parse().ok()?),
                };
                if a > b || a > 1000 {
                    return None;
                }
                if self.c.peek() == Some(&'?') {
                    self.c.next();
                }
                return Some(Node::Repeat(Box::new(atom), a, b));
            }
            _ => return Some(atom),
        };
        self.c.next();
        // Laziness does not change whether there is a match.
        if self.c.peek() == Some(&'?') {
            self.c.next();
        }
        if matches!(atom, Node::Start | Node::End | Node::WordBoundary(_)) {
            return None;
        }
        Some(Node::Repeat(Box::new(atom), min, max))
    }

    fn atom(&mut self) -> Option<Node> {
        Some(match self.c.next()? {
            '.' => Node::Any,
            '^' => Node::Start,
            '$' => Node::End,
            '(' => {
                if self.c.peek() == Some(&'?') {
                    // Only non-capturing groups `(?:...)`.
                    self.c.next();
                    if self.c.next()? != ':' {
                        return None;
                    }
                }
                let alt = self.alt()?;
                if self.c.next()? != ')' {
                    return None;
                }
                Node::Group(alt)
            }
            '[' => self.class()?,
            '\\' => self.escape(false)?,
            '*' | '+' | '?' | '{' | ')' => return None,
            c => Node::Char(c),
        })
    }

    /// After `\`: a class (`\d`...), an assertion (`\b`, outside classes) or a literal.
    fn escape(&mut self, in_class: bool) -> Option<Node> {
        let digit = vec![('0', '9')];
        let word = vec![('0', '9'), ('a', 'z'), ('A', 'Z'), ('_', '_')];
        let space = vec![(' ', ' '), ('\t', '\r')];
        Some(match self.c.next()? {
            'd' => Node::Class(digit, false),
            'D' => Node::Class(digit, true),
            'w' => Node::Class(word, false),
            'W' => Node::Class(word, true),
            's' => Node::Class(space, false),
            'S' => Node::Class(space, true),
            'b' if !in_class => Node::WordBoundary(true),
            'B' if !in_class => Node::WordBoundary(false),
            'n' => Node::Char('\n'),
            't' => Node::Char('\t'),
            c if c.is_ascii_punctuation() || c == ' ' => Node::Char(c),
            _ => return None,
        })
    }

    fn class(&mut self) -> Option<Node> {
        let mut negated = false;
        if self.c.peek() == Some(&'^') {
            self.c.next();
            negated = true;
        }
        let mut ranges = Vec::new();
        let mut first = true;
        loop {
            let c = self.c.next()?;
            if c == ']' && !first {
                break;
            }
            first = false;
            let lo = if c == '\\' {
                match self.escape(true)? {
                    Node::Char(ch) => ch,
                    Node::Class(r, false) => {
                        ranges.extend(r);
                        continue;
                    }
                    _ => return None,
                }
            } else if c == '[' && self.c.peek() == Some(&':') {
                return None; // POSIX classes
            } else {
                c
            };
            let mut it = self.c.clone();
            if it.next() == Some('-') && it.peek().is_some_and(|&n| n != ']') {
                self.c.next();
                let hi = match self.c.next()? {
                    '\\' => match self.escape(true)? {
                        Node::Char(ch) => ch,
                        _ => return None,
                    },
                    ch => ch,
                };
                if hi < lo {
                    return None;
                }
                ranges.push((lo, hi));
            } else {
                ranges.push((lo, lo));
            }
        }
        Some(Node::Class(ranges, negated))
    }
}

fn is_word(c: Option<&char>) -> bool {
    c.is_some_and(|c| c.is_alphanumeric() || *c == '_')
}

fn match_alt(
    alts: &[Vec<Node>],
    t: &[char],
    i: usize,
    steps: &Cell<usize>,
    k: &mut dyn FnMut(usize) -> bool,
) -> bool {
    alts.iter().any(|seq| match_seq(seq, t, i, steps, k))
}

fn match_seq(
    seq: &[Node],
    t: &[char],
    i: usize,
    steps: &Cell<usize>,
    k: &mut dyn FnMut(usize) -> bool,
) -> bool {
    steps.set(steps.get() + 1);
    if steps.get() > STEP_BUDGET {
        return false;
    }
    let Some((node, rest)) = seq.split_first() else {
        return k(i);
    };
    match node {
        Node::Repeat(inner, min, max) => repeat(inner, *min, *max, 0, rest, t, i, steps, k),
        _ => match_node(node, t, i, steps, &mut |j| match_seq(rest, t, j, steps, k)),
    }
}

#[allow(clippy::too_many_arguments)]
fn repeat(
    inner: &Node,
    min: usize,
    max: usize,
    count: usize,
    rest: &[Node],
    t: &[char],
    i: usize,
    steps: &Cell<usize>,
    k: &mut dyn FnMut(usize) -> bool,
) -> bool {
    // Greedy: one more (only if it consumes something), then the rest.
    if count < max
        && match_node(inner, t, i, steps, &mut |j| {
            j > i && repeat(inner, min, max, count + 1, rest, t, j, steps, k)
        })
    {
        return true;
    }
    count >= min && match_seq(rest, t, i, steps, k)
}

fn match_node(
    node: &Node,
    t: &[char],
    i: usize,
    steps: &Cell<usize>,
    k: &mut dyn FnMut(usize) -> bool,
) -> bool {
    let one = |ok: bool, k: &mut dyn FnMut(usize) -> bool| ok && k(i + 1);
    match node {
        Node::Char(c) => one(t.get(i) == Some(c), k),
        Node::Any => one(t.get(i).is_some_and(|c| *c != '\n'), k),
        Node::Class(ranges, neg) => one(
            t.get(i)
                .is_some_and(|c| ranges.iter().any(|(lo, hi)| lo <= c && c <= hi) != *neg),
            k,
        ),
        Node::Start => i == 0 && k(i),
        Node::End => i == t.len() && k(i),
        Node::WordBoundary(want) => {
            let at = is_word(i.checked_sub(1).and_then(|p| t.get(p))) != is_word(t.get(i));
            at == *want && k(i)
        }
        Node::Group(alts) => match_alt(alts, t, i, steps, k),
        Node::Repeat(inner, min, max) => repeat(inner, *min, *max, 0, &[], t, i, steps, k),
    }
}

/// Bot settings keyed by bot uid (for display: may the bot hear commands in `conv_hex`?).
pub fn listening(team: &Team, conv_hex: &str) -> HashMap<String, bool> {
    team.bot_settings
        .iter()
        .map(|(uv, s)| {
            let uid = uv.split('%').next().unwrap_or_default().to_string();
            (uid, s.cmds && s.conv_allowed(conv_hex))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triggers_like_go_regexp() {
        for (p, t, want) in [
            ("hello bot", "well, HELLO Bot!", true),
            ("hello bot", "hello", false),
            ("^!wx", "!wx today", true),
            ("^!wx", "say !wx", false),
            (r"\bcat\b", "a cat sat", true),
            (r"\bcat\b", "concatenate", false),
            ("colou?r", "COLOR", true),
            ("(foo|bar)+baz", "xx barfoobaz", true),
            ("a{2,3}b", "aab", true),
            ("a{2,3}b", "ab", false),
            (r"[0-9]+\.[0-9]+", "v1.25", true),
            ("[^a-z]x", "ax", false),
            ("(a*)*b", &"a".repeat(40), false),
            ("(unclosed", "unclosed", false),
            (r"(?=look)", "look", false),
            ("x$", "box", true),
        ] {
            assert_eq!(trigger_matches(p, t), want, "{p} on {t}");
        }
    }

    #[test]
    fn advertisements_merge_like_list_commands() {
        let a = parse_advertisement(
            "Bot1",
            "aa",
            AD_PUBLIC,
            r#"{"alias":"Helper","commands":[{"name":"ping","description":"p","usage":""},{"name":"z","description":"","usage":"<x>","extended_description":{"title":"T","desktop_body":"B","mobile_body":"m"}}]}"#,
        )
        .unwrap();
        let b = parse_advertisement(
            "bot1",
            "aa",
            3,
            r#"{"commands":[{"name":"ping","description":"conv-specific","usage":""}]}"#,
        )
        .unwrap();
        let m = merge(vec![b, a]);
        assert_eq!(m.aliases.get("bot1").map(String::as_str), Some("Helper"));
        let names: Vec<_> = m
            .commands
            .iter()
            .map(|c| (c.name.as_str(), c.description.as_str()))
            .collect();
        assert_eq!(names, [("ping", "conv-specific"), ("z", "")]);
        assert_eq!(m.commands[1].extended, Some(("T".into(), "B".into())));
        assert!(m.commands[0].matches("!ping me"));
        assert!(!m.commands[0].matches("ping"));
        assert!(parse_advertisement("x", "aa", 0, "not json").is_err());
    }

    #[test]
    fn keyed_for_the_first_interested_bot() {
        let mut team = Team::default();
        let bot = "11".repeat(16);
        team.bot_settings.insert(
            format!("{bot}%1"),
            BotSettings {
                cmds: true,
                mentions: true,
                triggers: vec!["weather".into()],
                convs: vec![],
            },
        );
        let cmds = BotCommands {
            commands: vec![BotCommand {
                bot: "b".into(),
                bot_uid: bot.clone(),
                name: "ping".into(),
                description: String::new(),
                usage: String::new(),
                extended: None,
            }],
            aliases: BTreeMap::new(),
            disabled: Default::default(),
        };
        let o = |typ, text, mentions| Outgoing {
            conv_hex: "c1",
            typ,
            text,
            mentions,
        };
        let uid = hex::decode(&bot).unwrap();
        use crate::chat::{MT_HEADLINE, MT_TEXT};
        assert_eq!(
            keyed_bot(&team, &o(MT_TEXT, "!ping", &[]), Some(&cmds)),
            Some(bot.clone())
        );
        assert_eq!(
            keyed_bot(&team, &o(MT_TEXT, "!pong", &[]), Some(&cmds)),
            None
        );
        assert_eq!(
            keyed_bot(&team, &o(MT_TEXT, "hi", std::slice::from_ref(&uid)), None),
            Some(bot.clone())
        );
        assert_eq!(
            keyed_bot(&team, &o(MT_TEXT, "Weather?", &[]), None),
            Some(bot.clone())
        );
        assert_eq!(
            keyed_bot(&team, &o(MT_HEADLINE, "weather", &[]), None),
            None
        );
        team.bot_settings
            .values_mut()
            .for_each(|s| s.convs = vec!["c2".into()]);
        assert_eq!(keyed_bot(&team, &o(MT_TEXT, "weather", &[]), None), None);
    }

    #[test]
    fn teambot_key_box_opens_for_the_bot() {
        let puk_dh = DhKey::generate();
        let signer = SigningKey::from_seed(&[3; 32]);
        let puk = PukPublic {
            generation: 4,
            sig_kid: signer.kid(),
            enc_kid: puk_dh.kid(),
            seqno: 1,
            signed_by: signer.kid(),
        };
        let bot = "22".repeat(16);
        let (sig, boxed) = teambot_key_box(&[9; 32], 7, &bot, &puk, &signer).unwrap();
        let seed = NaclEncryptionInfo::from_armored(&boxed)
            .unwrap()
            .open(&puk_dh)
            .unwrap();
        let want = teambot_key(&[9; 32], &hex::decode(&bot).unwrap(), 2);
        assert_eq!(&seed[..], &want[..]);
        let info = crate::crypto::NaclSigInfo::from_armored(&sig).unwrap();
        let payload = std::str::from_utf8(info.verify().unwrap())
            .unwrap()
            .to_string();
        assert!(
            payload.starts_with(r#"{"teambot_dh_public":"0121"#),
            "{payload}"
        );
        assert!(payload.ends_with(&format!(
            r#""generation":7,"uid":"{bot}","puk_generation":4,"application":2}}"#
        )));
    }
}
