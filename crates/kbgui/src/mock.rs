//! In-memory fake backend so the GUI is fully clickable without a network.
//!
//! `RUSTKEYBASE_MOCK=locked` starts with an existing vault (password
//! `password123`, user `you`) instead of the first-run flow.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iced::futures::{StreamExt, stream};

use crate::backend::*;

const LATENCY: Duration = Duration::from_millis(400);
const BROKEN_CONV: &str = "c5";

struct Conv {
    summary: ConvSummary,
    msgs: Vec<ChatMessage>,
}

#[derive(Default)]
struct State {
    password: Option<String>,
    account: Option<Account>,
    convs: BTreeMap<String, Conv>,
    /// Outbox ids already sent, so retries are idempotent.
    sent: HashMap<OutboxId, ChatMessage>,
    failed_once: HashSet<OutboxId>,
    next_id: MsgId,
}

#[derive(Clone)]
pub struct MockBackend {
    st: Arc<Mutex<State>>,
}

fn now() -> Timestamp {
    chrono::Utc::now().timestamp_millis()
}

fn fail<T>(msg: &str) -> Result<T, BackendError> {
    Err(BackendError(msg.into()))
}

impl MockBackend {
    pub fn new() -> Self {
        let mut st = State { next_id: 1000, ..Default::default() };
        if std::env::var("RUSTKEYBASE_MOCK").as_deref() == Ok("locked") {
            st.password = Some("password123".into());
            st.account = Some(Account { username: "you".into() });
            seed(&mut st);
        }
        Self { st: Arc::new(Mutex::new(st)) }
    }

    /// Run `f` on the state after simulated latency.
    fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T, BackendError> + Send + 'static,
    ) -> BoxFuture<T> {
        let st = self.st.clone();
        Box::pin(async move {
            tokio::time::sleep(LATENCY).await;
            f(&mut st.lock().unwrap())
        })
    }
}

impl Backend for MockBackend {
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
            Ok(())
        })
    }

    fn unlock(&self, password: Secret) -> BoxFuture<Option<Account>> {
        self.call(move |st| match &st.password {
            Some(p) if *p == *password => Ok(st.account.clone()),
            _ => fail("Incorrect password."),
        })
    }

    fn login(&self, username: String, paper_key: Secret) -> BoxFuture<Account> {
        self.call(move |st| {
            let username = username.trim().to_lowercase();
            if username.is_empty() {
                return fail("Please enter a username.");
            }
            if paper_key.split_whitespace().count() < 12 {
                return fail("A paper key has at least 12 words.");
            }
            let acct = Account { username };
            st.account = Some(acct.clone());
            seed(st);
            Ok(acct)
        })
    }

    fn lock(&self) -> BoxFuture<()> {
        Box::pin(async { Ok(()) })
    }

    fn inbox(&self) -> BoxFuture<Vec<ConvSummary>> {
        self.call(|st| Ok(st.convs.values().map(|c| c.summary.clone()).collect()))
    }

    fn thread(&self, conv: ConvId) -> BoxFuture<Vec<ChatMessage>> {
        let st = self.st.clone();
        Box::pin(async move {
            if conv.0 == BROKEN_CONV {
                tokio::time::sleep(LATENCY * 5).await;
                return fail("failed to load team keys: hidden chain verification failed (timeout)");
            }
            tokio::time::sleep(LATENCY).await;
            let st = st.lock().unwrap();
            st.convs.get(&conv.0).map(|c| c.msgs.clone()).ok_or(BackendError("unknown conversation".into()))
        })
    }

    fn send(&self, conv: ConvId, outbox_id: OutboxId, text: String) -> BoxFuture<ChatMessage> {
        self.call(move |st| {
            if let Some(m) = st.sent.get(&outbox_id) {
                return Ok(m.clone());
            }
            // Lets the "Failed to send / Retry" path be exercised by hand.
            if text.starts_with("/fail") && st.failed_once.insert(outbox_id) {
                return fail("simulated network error");
            }
            let me = st.account.as_ref().map(|a| a.username.clone()).unwrap_or_default();
            st.next_id += 1;
            let msg = ChatMessage {
                id: st.next_id,
                sender: me,
                sender_device: "paperkey".into(),
                ts: now(),
                body: Body::Text(text.clone()),
                edited: false,
                verification: Verification::Verified,
                reactions: Vec::new(),
            };
            let c = st.convs.get_mut(&conv.0).ok_or(BackendError("unknown conversation".into()))?;
            c.msgs.push(msg.clone());
            c.summary.snippet = text;
            c.summary.last_ts = msg.ts;
            st.sent.insert(outbox_id, msg.clone());
            Ok(msg)
        })
    }

    fn mark_read(&self, conv: ConvId, upto: MsgId) -> BoxFuture<()> {
        self.call(move |st| {
            if let Some(c) = st.convs.get_mut(&conv.0) {
                c.summary.unread = false;
                c.summary.read_upto = upto;
            }
            Ok(())
        })
    }

    fn events(&self) -> EventStream {
        let st = self.st.clone();
        let start = stream::iter([Event::Connection(Connection::Connecting)]);
        let connected = stream::once(async {
            tokio::time::sleep(Duration::from_millis(1200)).await;
            Event::Connection(Connection::Connected)
        });
        // Every 25 s, alice says something new.
        let incoming = stream::unfold((st, 0usize), |(st, n)| async move {
            tokio::time::sleep(Duration::from_secs(25)).await;
            let lines = ["are you there?", "ping", "ok, talk later 👋"];
            let ev = {
                let mut s = st.lock().unwrap();
                s.next_id += 1;
                let msg = text_msg(s.next_id, "alice", now(), lines[n % lines.len()]);
                let c = s.convs.get_mut("c1")?;
                c.msgs.push(msg.clone());
                c.summary.snippet = format!("alice: {}", lines[n % lines.len()]);
                c.summary.last_ts = msg.ts;
                if !c.summary.unread {
                    c.summary.read_upto = msg.id - 1;
                }
                c.summary.unread = true;
                vec![Event::NewMessage(ConvId("c1".into()), msg), Event::ConvUpdated(c.summary.clone())]
            };
            Some((stream::iter(ev), (st, n + 1)))
        })
        .flatten();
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

fn text_msg(id: MsgId, sender: &str, ts: Timestamp, text: &str) -> ChatMessage {
    ChatMessage {
        id,
        sender: sender.into(),
        sender_device: format!("{sender}-laptop"),
        ts,
        body: Body::Text(text.into()),
        edited: false,
        verification: Verification::Verified,
        reactions: Vec::new(),
    }
}

fn seed(st: &mut State) {
    let me = st.account.as_ref().map(|a| a.username.clone()).unwrap_or_default();
    let t = now();
    let (min, hour, day) = (60_000, 3_600_000, 86_400_000);
    let mut id = 0;
    let mut m = |sender: &str, ts: Timestamp, text: &str| {
        id += 1;
        text_msg(id, sender, ts, text)
    };

    let mut alice = vec![
        m("alice", t - 2 * day, "hey! did you get the new laptop set up?"),
        m(&me, t - 2 * day + 3 * min, "mostly. still moving my keys over"),
        m(&me, t - 2 * day + 4 * min, "paper key works great though"),
        m("alice", t - day - 2 * hour, "nice. send me the doc when you can"),
        m("alice", t - day - 2 * hour + min, "spec.pdf"),
        m(&me, t - day - hour, "here's the earlier draft, ignore the typos"),
        m("alice", t - day - hour + min, "thanks"),
        m(&me, t - 40 * min, "lunch tomorrow?"),
        m("alice", t - 12 * min, "sure! 12:30 at the usual place?"),
        m("alice", t - 11 * min, "also, I rotated my devices yesterday, so if you see a warning that's why"),
    ];
    alice[4].body = Body::Placeholder("Attachment: spec.pdf (attachments are not supported yet)".into());
    alice[5].edited = true;
    alice[6].body = Body::Deleted;
    alice[8].reactions = vec![("👍".into(), vec![me.clone()]), (":tada:".into(), vec!["bob".into(), "carol".into()])];
    alice[9].verification = Verification::Warning("signed by device alice-phone, revoked after this message was sent".into());

    let group = vec![
        m("bob", t - 5 * hour, "who's bringing the projector?"),
        m("carol", t - 5 * hour + 2 * min, "I can"),
        m("carol", t - 5 * hour + 3 * min, "but I need someone to carry the cables\nthere are a lot of them"),
        m(&me, t - 4 * hour, "I'll help 🙂"),
    ];
    let general = vec![
        m("max", t - 3 * day, "welcome to the team chat everyone"),
        m("chris", t - 3 * day + 10 * min, "👋"),
        m("max", t - 3 * hour, "reminder: release freeze starts Friday"),
        m("chris", t - 2 * hour, "noted. I'll get the changelog in before then"),
        m("max", t - 25 * min, "standup moved to 10:30 today"),
    ];
    let random = vec![m("chris", t - 6 * day, "anyone tried the new coffee place downstairs?")];
    let dave = vec![m("dave", t - 30 * day, "see you at the conference!")];

    let mut add = |id: &str, name: &str, team: bool, channel: Option<&str>, parts: &[&str], unread: usize, msgs: Vec<ChatMessage>| {
        let last = msgs.last().unwrap();
        let snippet = match &last.body {
            Body::Text(s) if parts.len() > 2 || team => format!("{}: {s}", last.sender),
            Body::Text(s) => s.clone(),
            Body::Placeholder(s) => s.clone(),
            Body::Deleted => "message deleted".into(),
        };
        let summary = ConvSummary {
            id: ConvId(id.into()),
            name: name.into(),
            snippet,
            unread: unread > 0,
            read_upto: msgs.len().checked_sub(unread + 1).map_or(0, |i| msgs[i].id),
            last_ts: last.ts,
            is_team: team,
            channel: channel.map(Into::into),
            participants: parts.iter().map(|s| s.to_string()).collect(),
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
    if let Some(c) = st.convs.get_mut("c7") {
        c.summary.error = Some("user mallory: sigchain verification failed (bad signature at seqno 12)".into());
    }
    st.next_id = 1000;
}
