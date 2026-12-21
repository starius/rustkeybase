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
        action_response(&mut self.server, &request, reply).await;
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
