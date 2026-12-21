//! Exercise the real dispatcher and event stream over in-memory RPC.
use super::*;
use crate::chat::tests::{Fixture, action_request, action_response, boxed, fixture, text};
use crate::msgpack::{bin, map};

struct Session {
    directory: PathBuf,
    online: Arc<Online>,
    events: broadcast::Receiver<Event>,
    pushes: mpsc::UnboundedSender<ConnEvent>,
    server: tokio::io::DuplexStream,
    chat: Fixture,
    dispatcher: tokio::task::JoinHandle<()>,
}

impl Session {
    fn new() -> Self {
        let (rpc, server) = Rpc::test_connection();
        let (directory, online, events) = tests::dispatcher_session(ChatConn::in_memory(rpc));
        let chat = fixture();
        let mut team = Team::default();
        team.id = hex::encode(&chat.conv.tlfid);
        team.public = true;
        online.teams.put(&team.id.clone(), Arc::new(team));
        for (uid, user) in &chat.users {
            online.users.put(uid, user.clone());
        }
        let (pushes, incoming) = mpsc::unbounded_channel();
        let dispatcher = start_dispatcher(&online, incoming, None);
        Self { directory, online, events, pushes, server, chat, dispatcher }
    }

    fn push(&self, boxed: Value) {
        self.pushes.send(ConnEvent::Activity(Activity::NewMessage {
            conv_id: self.chat.conv.id.clone(), boxed,
        })).unwrap();
    }

    fn message(&self, id: u64) -> Value {
        boxed(&self.chat, id, text(&format!("message {id}")), chat::MT_TEXT)
    }

    async fn request(&mut self, method: &str) -> Vec<Value> {
        let request = tokio::time::timeout(Duration::from_secs(10), action_request(&mut self.server))
            .await.expect("expected another RPC");
        assert_eq!(request[2].as_str(), Some(method));
        request
    }

    async fn inbox(&mut self, success: bool) {
        let request = self.request("chat.1.remote.getInboxRemote").await;
        self.reply_inbox(&request, success).await;
    }

    async fn reply_inbox(&mut self, request: &[Value], success: bool) {
        let c = &self.chat.conv;
        let triple = map([
            ("tlfid", bin(c.tlfid.clone())), ("topicType", c.topic_type.into()), ("topicID", bin(c.topic_id.clone())),
        ]);
        let md = map([
            ("conversationID", bin(c.id.clone())), ("idTriple", triple),
            ("membersType", chat::MEMBERS_TEAM.into()), ("visibility", c.visibility.into()),
        ]);
        let conversations = Value::Array(vec![map([("metadata", md)])]);
        let full = map([("conversations", conversations)]);
        let reply = if success { map([("inbox", map([("full", full)]))]) } else { Value::Nil };
        action_response(&mut self.server, request, reply).await;
    }

    async fn event(&mut self) -> Event {
        tokio::time::timeout(Duration::from_secs(10), self.events.recv())
            .await.expect("expected a chat event").unwrap()
    }

    async fn finish(self) {
        self.online.close();
        self.dispatcher.await.unwrap();
        drop(self.online);
        std::fs::remove_dir_all(self.directory).unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn failed_refresh_cannot_lose_message_or_let_the_next_push_pass_it() {
    let mut s = Session::new();
    s.push(s.message(101));
    s.inbox(false).await;
    s.push(s.message(102));
    for id in [101, 102] {
        s.inbox(true).await;
        let Event::NewMessage(_, message) = s.event().await else { panic!("missing message {id}") };
        assert_eq!(message.id, id);
        assert_eq!(message.body, MsgBody::Text(format!("message {id}")));
        assert!(matches!(s.event().await, Event::ConvUpdated(_)));
    }
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn lost_push_is_reported_before_later_activity_and_retries_stop() {
    let mut s = Session::new();
    s.push(s.message(101));
    // The first request times out while the session remains connected.
    s.request("chat.1.remote.getInboxRemote").await;
    s.push(s.message(102));
    tokio::time::advance(CONV_TIMEOUT).await;
    s.inbox(false).await;
    s.inbox(false).await;
    assert_eq!(s.event().await, Event::ThreadStale(s.chat.conv.id_hex()));
    s.inbox(true).await;
    assert!(matches!(s.event().await, Event::NewMessage(_, m) if m.id == 102));
    assert!(matches!(s.event().await, Event::ConvUpdated(_)));
    s.finish().await;
}

#[tokio::test]
async fn burst_behind_a_slow_refresh_replays_in_order_in_bounded_pages() {
    let mut s = Session::new();
    s.push(s.message(100));
    let first = s.request("chat.1.remote.getInboxRemote").await;
    // Keep the worker busy until the dispatcher has seen the entire burst.
    for id in 101..=225 { s.push(s.message(id)); }
    s.pushes.send(ConnEvent::State(ConnState::Offline)).unwrap();
    assert_eq!(s.event().await, Event::Connection(ConnState::Offline));
    s.reply_inbox(&first, true).await;
    assert!(matches!(s.event().await, Event::NewMessage(_, m) if m.id == 100));
    assert!(matches!(s.event().await, Event::ConvUpdated(_)));

    for page in [101..=200, 201..=225] {
        s.inbox(true).await;
        let request = s.request("chat.1.remote.getMessagesRemote").await;
        let arg = &request[3].as_array().unwrap()[0];
        let ids = crate::msgpack::get(arg, "messageIDs").unwrap();
        assert_eq!(ids, &Value::Array(page.clone().map(Value::from).collect()));
        // Server order need not match request order.
        let rows = page.clone().rev().map(|id| s.message(id)).collect();
        action_response(&mut s.server, &request, map([("msgs", Value::Array(rows))])).await;
        for id in page {
            let Event::NewMessage(_, m) = s.event().await else { panic!("missing message {id}") };
            assert_eq!(m.id, id);
            assert_eq!(m.body, MsgBody::Text(format!("message {id}")));
        }
        assert!(matches!(s.event().await, Event::ConvUpdated(_)));
    }
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_unrelated_retry_cannot_withhold_or_repeat_a_verified_history_cutoff() {
    let mut s = Session::new();
    let sender = s.chat.users.values().next().unwrap();
    let mut team = Team::default();
    team.id = hex::encode(&s.chat.conv.tlfid);
    team.public = true;
    team.members.insert(format!("{}%{}", sender.uid, sender.subchain_start), crate::team::Role::Admin);
    s.online.teams.put(&team.id.clone(), Arc::new(team));

    s.push(s.message(100));
    let first = s.request("chat.1.remote.getInboxRemote").await;
    let history = map([
        ("messageType", chat::MT_DELETEHISTORY.into()),
        ("deletehistory", map([("upto", 50.into())])),
    ]);
    s.push(boxed(&s.chat, 101, history, chat::MT_DELETEHISTORY));
    let edit = boxed(&s.chat, 102, chat::Draft::edit(80, "revised").body, chat::MT_EDIT);
    s.push(edit.clone());
    s.pushes.send(ConnEvent::State(ConnState::Offline)).unwrap();
    assert_eq!(s.event().await, Event::Connection(ConnState::Offline));
    s.reply_inbox(&first, true).await;
    assert!(matches!(s.event().await, Event::NewMessage(_, m) if m.id == 100));
    assert!(matches!(s.event().await, Event::ConvUpdated(_)));
    s.inbox(true).await;
    let request = s.request("chat.1.remote.getThreadRemote").await;
    assert_eq!(s.event().await, Event::HistoryDeleted(s.chat.conv.id_hex(), 50));
    action_response(&mut s.server, &request, Value::Nil).await;
    s.inbox(true).await;
    let request = s.request("chat.1.remote.getThreadRemote").await;
    let thread = map([("messages", Value::Array(vec![edit, s.message(80)]))]);
    action_response(&mut s.server, &request, map([("thread", thread)])).await;
    assert!(matches!(s.event().await, Event::Changed(_, m) if m.id == 80 && m.edited));
    assert!(matches!(s.event().await, Event::ConvUpdated(_)));
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn short_burst_shares_a_refresh_and_applies_an_edit_before_delivery() {
    let mut s = Session::new();
    s.push(s.message(100));
    let first = s.request("chat.1.remote.getInboxRemote").await;
    s.push(s.message(101));
    s.push(boxed(&s.chat, 102, chat::Draft::edit(101, "revised").body, chat::MT_EDIT));
    s.pushes.send(ConnEvent::Activity(Activity::ConvChanged {
        conv_id: s.chat.conv.id.clone(), action: String::new(),
    })).unwrap();
    s.push(s.message(103));
    s.pushes.send(ConnEvent::State(ConnState::Offline)).unwrap();
    assert_eq!(s.event().await, Event::Connection(ConnState::Offline));
    s.reply_inbox(&first, true).await;
    assert!(matches!(s.event().await, Event::NewMessage(_, m) if m.id == 100));
    assert!(matches!(s.event().await, Event::ConvUpdated(_)));
    s.inbox(true).await;
    let Event::NewMessage(_, m) = s.event().await else { panic!("missing revised message") };
    assert_eq!(m.id, 101);
    assert_eq!(m.body, MsgBody::Text("revised".into()));
    assert!(matches!(s.event().await, Event::NewMessage(_, m) if m.id == 103));
    assert!(matches!(s.event().await, Event::ConvUpdated(_)));
    s.finish().await;
}
