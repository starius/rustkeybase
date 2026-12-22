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
        self.reply_inbox_max(request, success, 0).await;
    }

    async fn reply_inbox_max(&mut self, request: &[Value], success: bool, max: u64) {
        let c = &self.chat.conv;
        let triple = map([
            ("tlfid", bin(c.tlfid.clone())), ("topicType", c.topic_type.into()), ("topicID", bin(c.topic_id.clone())),
        ]);
        let md = map([
            ("conversationID", bin(c.id.clone())), ("idTriple", triple),
            ("membersType", chat::MEMBERS_TEAM.into()), ("visibility", c.visibility.into()),
            ("status", c.status.into()), ("version", c.version.into()),
        ]);
        use crate::chat::notifications::NotificationMode;
        let notifications = map([("settings", Value::Map(vec![(0.into(), Value::Map(vec![
            (0.into(), (c.notifications.desktop == NotificationMode::AnyActivity).into()),
            (1.into(), (c.notifications.desktop == NotificationMode::Mentions).into()),
        ]))]))]);
        let conversations = Value::Array(vec![map([
            ("metadata", md), ("readerInfo", map([("maxMsgid", max.into())])),
            ("notifications", notifications),
        ])]);
        let full = map([("conversations", conversations)]);
        let reply = if success { map([("inbox", map([("full", full)]))]) } else { Value::Nil };
        action_response(&mut self.server, request, reply).await;
    }

    /// The next event other than the policy that precedes each delivered batch (checked
    /// by its own test).
    async fn event(&mut self) -> Event {
        loop {
            match self.any_event().await {
                Event::Policy { .. } => continue,
                event => return event,
            }
        }
    }

    async fn any_event(&mut self) -> Event {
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

#[tokio::test]
async fn short_pages_resume_at_the_last_received_id_when_the_tail_grows() {
    for around in [false, true] {
        let mut s = Session::new();
        let online = s.online.clone();
        let mut conv = s.chat.conv.clone();
        conv.max_msgid = 1000;
        online.convs.lock().unwrap().insert(conv.id.clone(), conv.clone());
        let first = (951..=1000).rev().map(|id| s.message(id)).collect();
        let arrived = s.message(1001);
        let load = async {
            let (page, next) = if around {
                let (page, _, next) = online.around(&conv.id, 1000).await.unwrap();
                (page, next)
            } else {
                online.newer(&conv.id, 950).await.unwrap()
            };
            assert_eq!(page.iter().map(|m| m.id).collect::<Vec<_>>(), (951..=1000).collect::<Vec<_>>());
            assert_eq!(next, Some(1000), "the refresh must not certify unfetched IDs");
            let (page, next) = online.newer(&conv.id, next.unwrap()).await.unwrap();
            assert_eq!(page.iter().map(|m| m.id).collect::<Vec<_>>(), vec![1001]);
            assert_eq!(next, None);
        };
        tokio::join!(load, async {
            s.thread_before(1051, first).await;
            // Message 1001 arrives only after the first page was sent.
            let request = s.request("chat.1.remote.getInboxRemote").await;
            s.reply_inbox_max(&request, true, 1001).await;
            s.thread_before(1101, vec![arrived]).await;
            let request = s.request("chat.1.remote.getInboxRemote").await;
            s.reply_inbox_max(&request, true, 1001).await;
        });
        drop(online);
        s.finish().await;
    }
}

#[tokio::test]
async fn empty_newer_pages_refetch_once_without_looping_or_claiming_a_live_tail() {
    for state in ["at_tail", "arrived", "still_empty"] {
        let mut s = Session::new();
        let online = s.online.clone();
        let mut conv = s.chat.conv.clone();
        conv.max_msgid = 1000;
        online.convs.lock().unwrap().insert(conv.id.clone(), conv.clone());
        let old = s.message(1000);
        let arrived = s.message(1001);
        let load = async {
            tokio::time::timeout(Duration::from_secs(10), online.newer(&conv.id, 1000))
                .await.expect("empty paging must finish after at most one refetch")
        };
        let (result, ()) = tokio::join!(load, async {
            // A raw page can contain only records at or below the requested cursor.
            s.thread_before(1101, vec![old]).await;
            let request = s.request("chat.1.remote.getInboxRemote").await;
            let max = if state == "at_tail" { 1000 } else { 1001 };
            s.reply_inbox_max(&request, true, max).await;
            if state != "at_tail" {
                s.thread_before(1101, if state == "arrived" { vec![arrived] } else { vec![] }).await;
                let request = s.request("chat.1.remote.getInboxRemote").await;
                s.reply_inbox_max(&request, true, 1001).await;
            }
        });
        if state == "still_empty" {
            assert!(matches!(result, Err(Error::Login(ref message)) if message.contains("Newer history did not advance")));
        } else {
            let (page, next) = result.unwrap();
            let expected = if state == "arrived" { vec![1001] } else { vec![] };
            assert_eq!(page.iter().map(|m| m.id).collect::<Vec<_>>(), expected);
            assert_eq!(next, None);
        }
        drop(online);
        s.finish().await;
    }
}

#[tokio::test]
async fn short_pages_anchor_expiry_before_the_inbox_refresh() {
    let mut s = Session::new();
    let online = s.online.clone();
    let conv = s.chat.conv.clone();
    online.convs.lock().unwrap().insert(conv.id.clone(), conv.clone());
    // Each page contains a different signed message to avoid reusing an earlier expiry.
    for id in [101, 102] {
        let message = chat::tests::expired_text(&s.chat, id);
        let load = async {
            if id == 101 {
                online.around(&conv.id, id).await.unwrap().0
            } else {
                online.newer(&conv.id, id - 1).await.unwrap().0
            }
        };
        let (shown, (before, refresh)) = tokio::join!(load, async {
            let before = chat::now_ms();
            s.thread(vec![message]).await;
            let request = s.request("chat.1.remote.getInboxRemote").await;
            let refresh = chat::now_ms();
            // The real expiry clock must tick while the inbox response is withheld.
            tokio::time::sleep(Duration::from_millis(5)).await;
            assert!(chat::now_ms() > refresh);
            s.reply_inbox(&request, true).await;
            (before, refresh)
        });
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].id, id);
        assert_eq!(shown[0].verification, Verification::Verified);
        assert!(matches!(shown[0].body, MsgBody::Exploded { .. }));
        assert!((before..=refresh).contains(&shown[0].explode.unwrap()));
    }
    drop(online);
    s.finish().await;
}

#[tokio::test]
async fn authenticated_expiry_survives_reunboxing_and_rejected_items_cannot_poison_it() {
    let s = Session::new();
    let mut team = Team::default();
    team.public = true;
    let source = s.message(101);
    let mut first = chat::unbox(&source, &s.chat.conv, &chat::Keys::Public, &s.chat.users);
    let earliest = chat::now_ms() + 60_000;
    first.explode = Some(chat::Explode { lifetime: 30, generation: 1, etime: earliest });
    let mut rejected = first.clone();
    rejected.msg = Err("synthetic authentication failure".into());
    rejected.explode.as_mut().unwrap().etime = 1;
    s.online.check_history(&s.chat.conv, &team, std::slice::from_mut(&mut rejected)).await;
    s.online.check_history(&s.chat.conv, &team, std::slice::from_mut(&mut first)).await;
    assert_eq!(first.explode.unwrap().etime, earliest);
    assert!(matches!(first.msg.as_ref().unwrap().body, Body::Text { .. }));
    let mut replay = first.clone();
    replay.explode.as_mut().unwrap().etime += 30_000;
    s.online.check_history(&s.chat.conv, &team, std::slice::from_mut(&mut replay)).await;
    assert_eq!(replay.explode.unwrap().etime, earliest, "a later unbox cannot relax a verified expiry");
    replay.explode.as_mut().unwrap().etime = 1;
    s.online.check_history(&s.chat.conv, &team, std::slice::from_mut(&mut replay)).await;
    let mut after_expiry = first;
    s.online.check_history(&s.chat.conv, &team, std::slice::from_mut(&mut after_expiry)).await;
    assert_eq!(after_expiry.msg.unwrap().body, Body::Exploded);
    s.finish().await;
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

#[tokio::test]
async fn pushed_messages_follow_their_refreshed_policy_unless_the_connection_changed() {
    use crate::chat::notifications::NotificationMode;
    let mut s = Session::new();
    let policy = |e: Event| match e {
        Event::Policy { muted, notifications, .. } => (muted, notifications.desktop),
        e => panic!("a pushed message must follow its refreshed policy, not {e:?}"),
    };
    // Muted (or set to Never) on another device: the policy arrives first, the slower
    // summary after the message.
    for muted in [true, false] {
        s.chat.conv.status = if muted { chat::CONV_STATUS_MUTED } else { 0 };
        s.chat.conv.notifications.desktop = if muted { NotificationMode::AnyActivity } else { NotificationMode::Never };
        let id = 100 + u64::from(muted);
        s.push(s.message(id));
        s.inbox(true).await;
        assert_eq!(policy(s.any_event().await), (muted, s.chat.conv.notifications.desktop));
        assert!(matches!(s.any_event().await, Event::NewMessage(_, m) if m.id == id));
        assert!(matches!(s.any_event().await, Event::ConvUpdated(_)));
    }
    // Fetched before a disconnect and delivered after the reconnect: the message is not
    // held back, but its policy may be older than the reconnect and is not sent.
    s.push(s.message(102));
    let request = s.request("chat.1.remote.getInboxRemote").await;
    for state in [ConnState::Offline, ConnState::Connected] {
        s.pushes.send(ConnEvent::State(state)).unwrap();
        assert_eq!(s.any_event().await, Event::Connection(state));
    }
    s.reply_inbox(&request, true).await;
    assert!(matches!(s.any_event().await, Event::NewMessage(_, m) if m.id == 102));
    // Nor is its summary: the client refetches the inbox after the reconnect.
    let late = tokio::time::timeout(Duration::from_millis(300), s.events.recv()).await;
    assert!(late.is_err(), "unexpected {late:?}");
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_newest_policy_by_server_version_decides_a_slow_batchs_alert() {
    // While the batch (fetched at version 5) waits for an old reaction, other reads
    // store the chat: this device's mute readback (newer), a bulk refresh started
    // earlier (older), or both, the older finishing last.
    let cases: [(bool, &[(bool, u64)]); 3] = [
        (false, &[(true, 6)]),
        (true, &[(false, 4)]),
        (false, &[(true, 6), (false, 4)]),
    ];
    for (fetched_muted, writes) in cases {
        let mut s = Session::new();
        s.chat.conv.version = 5;
        s.chat.conv.status = if fetched_muted { chat::CONV_STATUS_MUTED } else { 0 };
        let delete = s.delete(1201, vec![105]);
        s.push(delete.clone());
        s.inbox(true).await;
        s.thread(vec![delete]).await;
        let request = s.request("chat.1.remote.getMessagesRemote").await;
        for &(muted, version) in writes {
            let mut stored = s.chat.conv.clone();
            stored.status = if muted { chat::CONV_STATUS_MUTED } else { 0 };
            stored.version = version;
            s.online.install_conversation(&mut s.online.convs.lock().unwrap(), stored);
        }
        let reaction = s.reaction(105, 100);
        action_response(&mut s.server, &request, map([("msgs", Value::Array(vec![reaction]))])).await;
        s.targeted(100, s.message(100)).await;
        assert!(matches!(s.any_event().await, Event::Policy { muted: true, .. }), "{writes:?}");
        assert!(matches!(s.any_event().await, Event::Changed(_, m) if m.id == 100));
        assert!(matches!(s.any_event().await, Event::ConvUpdated(c) if c.muted));
        s.finish().await;
    }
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

impl Session {
    async fn client_with_cached_parent(&self) -> Client {
        let online = &self.online;
        let conv = &self.chat.conv;
        let sender = self.chat.users.values().next().unwrap();
        let mut team = Team::default();
        team.id = hex::encode(&conv.tlfid);
        team.public = true;
        team.members.insert(format!("{}%{}", sender.uid, sender.subchain_start), crate::team::Role::Admin);
        online.teams.put(&team.id.clone(), Arc::new(team));
        online.convs.lock().unwrap().insert(conv.id.clone(), conv.clone());
        online.store.update(|state| {
            state.uid = online.me().user.uid.clone();
            state.device_id = online.device_id.clone();
            Ok(true)
        }).await.unwrap();
        let client = Client::new(self.directory.join("vault.bin"));
        *client.shared.state.lock().await = Lock::Unlocked {
            store: online.store.clone(),
            session: Arc::new(OnceCell::new_with(Some(online.clone()))),
        };

        let initial = [self.message(79), self.message(80)];
        let u = online.unbox(conv, &initial).await.unwrap();
        online.cache_items(conv, &u.team, &u.items, &initial, Some((79, 80, false))).await;
        let (before, _) = client.thread_cached(&conv.id_hex()).await.unwrap().unwrap();
        assert_eq!(before[0].body, MsgBody::Text("message 79".into()));
        client
    }

    fn delete_cached_parent(&self) -> Value {
        let history = map([
            ("messageType", chat::MT_DELETEHISTORY.into()),
            ("deletehistory", map([("upto", 80.into())])),
        ]);
        boxed(&self.chat, 81, history, chat::MT_DELETEHISTORY)
    }

    async fn check_reopened_history(self, client: Client) {
        client.unlock("synthetic dispatcher password").await.unwrap();
        assert!(client.thread_cached(&self.chat.conv.id_hex()).await.unwrap().is_none(),
            "a restart must wait for current retention metadata before previewing");
        let (store, _, _) = client.current().await.unwrap();
        let cache = store.cache().await.unwrap();
        let page = cache.with(|e| Ok(cached::read_page(e, &self.chat.conv.id,
            cached::Want::Newest, 100, chat::now_ms()))).unwrap().unwrap();
        let after: Vec<_> = chat::render(&page.items, None, &HashMap::new()).into_iter().map(to_chat_message).collect();
        assert_eq!(after.iter().map(|m| m.id).collect::<Vec<_>>(), [80]);
        assert_eq!(after[0].body, MsgBody::Text("message 80".into()));
        client.lock().await;
        self.finish().await;
    }
}

#[tokio::test]
async fn current_cache_search_and_preview_apply_age_and_expunge_without_new_messages() {
    let s = Session::new();
    let client = s.client_with_cached_parent().await;
    let mut conv = s.chat.conv.clone();
    conv.max_msgid = 80;
    s.online.cache_commit(vec![crate::msgcache::Change::Drop(conv.id.clone())]).await;
    let boxes = [s.message(78), s.message(79), s.message(80)];
    let mut u = s.online.unbox(&conv, &boxes).await.unwrap();
    let now = chat::now_ms();
    for item in &mut u.items {
        item.ctime = now - if item.id == 79 { 25 * 60 * 60 * 1000 } else { 60 * 60 * 1000 };
        item.msg.as_mut().unwrap().ctime = item.ctime;
    }
    s.online.cache_items(&conv, &u.team, &u.items, &boxes, Some((78, 80, false))).await;
    // The high-water mark remains current, but an old message aged out and
    // another now falls below the freshly learned expunge cutoff.
    conv.retention.conv = Some(chat::retention::Policy::Expire(24 * 60 * 60));
    conv.expunge_upto = 79;
    s.online.convs.lock().unwrap().insert(conv.id.clone(), conv.clone());
    let (preview, _) = client.thread_cached(&conv.id_hex()).await.unwrap().unwrap();
    assert_eq!(preview.iter().map(|m| m.id).collect::<Vec<_>>(), [80]);
    let mut scan = client.scan(&conv.id_hex(), None).unwrap();
    let page = client.scan_cached_page(&mut scan).await.unwrap().unwrap();
    assert_eq!(page.messages.iter().map(|m| m.id).collect::<Vec<_>>(), [80]);
    assert_eq!(page.messages[0].body, MsgBody::Text("message 80".into()));
    client.lock().await;
    client.unlock("synthetic dispatcher password").await.unwrap();
    assert!(client.thread_cached(&conv.id_hex()).await.unwrap().is_none());
    let (store, _, _) = client.current().await.unwrap();
    let cache = store.cache().await.unwrap();
    let records = cache.with(|e| Ok(e.read_ids(&conv.id, &BTreeSet::from([78, 79, 80])))).unwrap();
    assert!(records.iter().any(|r| r.id == 80 && matches!(&r.kind,
        crate::msgcache::Kind::Msg(m) if matches!(m.body, Body::Text { .. }))));
    assert!(records.iter().filter(|r| r.id != 80).all(|r|
        matches!(&r.kind, crate::msgcache::Kind::Msg(m) if matches!(m.body, Body::Deleted))));
    client.lock().await;
    s.finish().await;
}

#[tokio::test]
async fn cached_tail_refetch_failure_or_omission_cannot_skip_a_required_message() {
    use tokio::io::AsyncWriteExt;
    for failure in ["rpc error", "omitted root", "expunged root"] {
        let mut s = Session::new();
        let client = s.client_with_cached_parent().await;
        let conv = s.chat.conv.clone();
        s.online.cache_commit(vec![crate::msgcache::Change::Drop(conv.id.clone())]).await;
        let boxes = [s.message(79), s.message(80)];
        let mut u = s.online.unbox(&conv, &boxes).await.unwrap();
        // Model the content-free cache record left by an authenticated exploding
        // item. Its bytes need a refetch even though tail coverage is current.
        u.items.iter_mut().find(|i| i.id == 79).unwrap().explode = Some(chat::Explode {
            lifetime: 60, generation: 1, etime: chat::now_ms() + 60_000,
        });
        if failure == "expunged root" {
            // Its unexpired applied edit must not cause a network request once
            // the only root that depended on it was removed by retention.
            u.items.iter_mut().find(|i| i.id == 79).unwrap().cached_edit = Some(81);
        }
        s.online.cache_items(&conv, &u.team, &u.items, &boxes, Some((79, 80, false))).await;
        let cache = s.online.store.cache().await.unwrap();
        let online = s.online.clone();
        if failure == "expunged root" {
            let mut current = conv.clone();
            current.expunge_upto = 80;
            online.convs.lock().unwrap().insert(current.id.clone(), current.clone());
            let (u, page) = tokio::time::timeout(Duration::from_secs(3),
                online.cached_page(&current, &cache, cached::Want::Newest, 100))
                .await.expect("an expunged stub must not require a network request").unwrap().unwrap();
            let shown = online.shown(&current, &u, &u.items).await.unwrap();
            assert_eq!(shown.iter().filter(|m| page.ids.contains(&m.id)).map(|m| m.id).collect::<Vec<_>>(), [80]);
            client.lock().await;
            s.finish().await;
            continue;
        }
        let load = online.cached_page(&conv, &cache, cached::Want::Newest, 100);
        let (result, ()) = tokio::join!(load, async {
            let request = s.request("chat.1.remote.getMessagesRemote").await;
            if failure == "rpc error" {
                let response = crate::msgpack::encode(&Value::Array(vec![1.into(), request[1].clone(),
                    "synthetic refetch failure".into(), Value::Nil]));
                let mut frame = crate::msgpack::encode(&Value::from(response.len() as u64));
                frame.extend(response);
                s.server.write_all(&frame).await.unwrap();
            } else {
                action_response(&mut s.server, &request, map([("msgs", Value::Array(vec![]))])).await;
            }
        });
        assert!(result.is_err(), "{failure}: a page with only message 80 must never look complete");
        let retry = online.cached_page(&conv, &cache, cached::Want::Newest, 100);
        let (result, ()) = tokio::join!(retry, async {
            let request = s.request("chat.1.remote.getMessagesRemote").await;
            let message = s.message(79);
            action_response(&mut s.server, &request, map([("msgs", Value::Array(vec![message]))])).await;
        });
        let (u, page) = result.unwrap().unwrap();
        let shown = online.shown(&conv, &u, &u.items).await.unwrap();
        assert_eq!(shown.iter().filter(|m| page.ids.contains(&m.id)).map(|m| m.id).collect::<Vec<_>>(), [79, 80]);
        client.lock().await;
        s.finish().await;
    }
}

#[tokio::test]
async fn an_incomplete_cached_page_yields_to_the_server_page_instead_of_failing() {
    // The server may stop returning a message a cache stub needs (an exploding
    // message is required for days after its explosion). History must then be
    // loaded from the server, not fail on every attempt.
    let mut s = Session::new();
    let client = s.client_with_cached_parent().await;
    let conv = s.chat.conv.clone();
    s.online.cache_commit(vec![crate::msgcache::Change::Drop(conv.id.clone())]).await;
    let boxes = [s.message(79), s.message(80)];
    let mut u = s.online.unbox(&conv, &boxes).await.unwrap();
    u.items.iter_mut().find(|i| i.id == 79).unwrap().explode = Some(chat::Explode {
        lifetime: 60, generation: 1, etime: chat::now_ms() - 60_000,
    });
    s.online.cache_items(&conv, &u.team, &u.items, &boxes, Some((79, 80, false))).await;
    let cache = s.online.store.cache().await.unwrap();
    let online = s.online.clone();
    let load = online.cached_page_or_server(&conv, &cache, cached::Want::Newest, 100);
    let (result, ()) = tokio::join!(load, async {
        let request = s.request("chat.1.remote.getMessagesRemote").await;
        action_response(&mut s.server, &request, map([("msgs", Value::Array(vec![]))])).await;
    });
    assert!(matches!(result, Ok(None)), "the caller must load this page from the server");
    client.lock().await;
    s.finish().await;
}

#[tokio::test]
async fn full_inbox_metadata_purges_unopened_cached_chats_even_if_badges_cannot_load() {
    let mut s = Session::new();
    let client = s.client_with_cached_parent().await;
    let conv = s.chat.conv.clone();
    s.online.cache_commit(vec![msgcache::Change::Drop(conv.id.clone())]).await;
    let boxes = [s.message(78), s.message(79), s.message(80)];
    let mut unboxed = s.online.unbox(&conv, &boxes).await.unwrap();
    let now = chat::now_ms();
    for item in &mut unboxed.items {
        item.ctime = now - if item.id == 79 { 25 * 60 * 60 * 1000 } else { 60_000 };
        item.msg.as_mut().unwrap().ctime = item.ctime;
    }
    s.online.cache_items(&conv, &unboxed.team, &unboxed.items, &boxes, Some((78, 80, false))).await;
    let (result, ()) = tokio::join!(client.inbox(), async {
        let request = s.request("chat.1.remote.getInboxRemote").await;
        let row = map([
            ("metadata", map([
                ("conversationID", bin(conv.id.clone())),
                ("idTriple", map([("tlfid", bin(conv.tlfid.clone())),
                    ("topicType", conv.topic_type.into()), ("topicID", bin(conv.topic_id.clone()))])),
                ("membersType", chat::MEMBERS_TEAM.into()), ("visibility", conv.visibility.into()),
            ])),
            ("readerInfo", map([("maxMsgid", 80.into())])),
            ("expunge", map([("upto", 79.into())])),
            ("convRetention", map([("typ", 2.into()), ("expire", map([("age", 86_400.into())]))])),
        ]);
        let full = map([("conversations", Value::Array(vec![row]))]);
        let inbox = map([("full", full)]);
        action_response(&mut s.server, &request, map([("inbox", inbox)])).await;
    });
    // This synthetic Online has no authenticated API session for syncAll. The
    // metadata was still received: even a later badge failure must not retain
    // stale plaintext in a chat that was never selected or searched.
    assert!(matches!(result, Err(Error::Login(ref message)) if message.contains("no session")));
    let cache = s.online.store.cache().await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let purged = cache.with(|engine| {
                let records = engine.read_ids(&conv.id, &BTreeSet::from([78, 79, 80]));
                Ok(records.len() == 3 && records.iter().all(|record| match &record.kind {
                    msgcache::Kind::Msg(message) if record.id < 80 => matches!(message.body, Body::Deleted),
                    msgcache::Kind::Msg(message) => matches!(message.body, Body::Text { .. }),
                    _ => false,
                }))
            }).unwrap();
            if purged { break; }
            tokio::task::yield_now().await;
        }
    }).await.expect("full inbox metadata must durably purge every cached conversation");
    client.lock().await;
    s.finish().await;
}


#[tokio::test]
async fn scheduled_reply_preflight_purges_cached_history_across_unlock() {
    let mut s = Session::new();
    let client = s.client_with_cached_parent().await;
    let id = s.chat.conv.id_hex();
    // The parent is on the recent page. Rejecting this reply never stores that page.
    let draft = ScheduledDraft {
        text: SecretString::new("scheduled reply".into()), reply_to: Some(79), lifetime: None,
    };
    let queued = client.schedule_message(&id, &draft, chat::now_ms() + 60_000).await.unwrap();
    client.send_scheduled_now(queued.id, queued.revision).await.unwrap();
    let page = vec![s.delete_cached_parent(), s.message(80), s.message(79)];
    *s.online.me_refreshed.lock().await = Some(Instant::now());
    let (poll, ()) = tokio::join!(client.poll_scheduled(), s.thread(page));
    assert!(poll.unwrap().sent.is_none());
    assert_eq!(client.scheduled_messages().await.unwrap()[0].status, ScheduledStatus::Review);
    assert_eq!(client.history_cutoffs().await, [(id, 80)]);

    client.lock().await;
    s.check_reopened_history(client).await;
}

#[tokio::test]
async fn locking_on_a_history_event_waits_for_the_purge_even_if_the_lookup_is_cancelled() {
    let mut s = Session::new();
    let client = s.client_with_cached_parent().await;
    let online = s.online.clone();
    let conv = s.chat.conv.clone();
    let page = [s.delete_cached_parent()];
    // Start with a cold cache. Hold the vault write until the lookup has
    // been dropped and close has signaled cancellation on this same task.
    online.store.cache.lock().unwrap().take().unwrap().close();
    let writer = online.store.writer.lock().await;
    let mut cancel = online.store.cancel.subscribe();
    tokio::select! {
        biased;
        _ = online.unbox(&conv, &page) => panic!("lookup finished before the purge could commit"),
        event = s.event() => assert_eq!(event, Event::HistoryDeleted(conv.id_hex(), 80)),
    }
    let mut closing = Box::pin(client.lock());
    tokio::select! {
        biased;
        () = &mut closing => panic!("lock did not wait for the pending write"),
        result = cancel.wait_for(|closed| *closed) => { result.unwrap(); }
    }
    drop(writer);
    closing.await;
    s.check_reopened_history(client).await;
}

#[tokio::test]
async fn tail_sync_retires_history_deleted_while_disconnected() {
    let mut s = Session::new();
    let sender = s.chat.users.values().next().unwrap();
    let mut team = Team::default();
    team.id = hex::encode(&s.chat.conv.tlfid);
    team.public = true;
    team.members.insert(format!("{}%{}", sender.uid, sender.subchain_start), crate::team::Role::Admin);
    s.online.teams.put(&team.id.clone(), Arc::new(team));

    // The dispatcher fixture normally has no cache. Give this account
    // a synthetic uid so a real tail refresh can extend the cached range.
    let online = s.online.clone();
    online.store.data.lock().unwrap().uid = sender.uid.clone();
    let cache = online.store.cache().await.unwrap();
    let conv = s.chat.conv.clone();
    let initial = [s.message(35)];
    let u = online.unbox(&conv, &initial).await.unwrap();
    online.remember(&conv.id, &u, true);
    online.cache_items(&conv, &u.team, &u.items, &initial, Some((35, 35, false))).await;

    let history = map([
        ("messageType", chat::MT_DELETEHISTORY.into()),
        ("deletehistory", map([("upto", 80.into())])),
    ]);
    let delete = boxed(&s.chat, 81, history, chat::MT_DELETEHISTORY);
    let page = vec![delete.clone(), s.message(80), s.message(35)];
    let (sync, ()) = tokio::join!(online.sync_tail(&conv, &cache), s.thread(page));
    assert!(sync.unwrap());
    assert_eq!(cache.with(|e| Ok(e.known_deletes(&conv.id, &BTreeSet::new()).purge_below)).unwrap(), 80);
    assert_eq!(s.events.try_recv().unwrap(), Event::HistoryDeleted(conv.id_hex(), 80));
    assert!(matches!(online.loaded.lock().unwrap()[&conv.id].items[&35].msg.as_ref().unwrap().body, Body::Deleted));

    // A later lookup or a retried push can return the same control record.
    online.unbox(&conv, &[delete]).await.unwrap();
    assert!(s.events.is_empty());

    // A replacement subscription missed the event and needs the same
    // cutoff, without a second broadcast or another history request.
    let client = Client::new(s.directory.join("vault.bin"));
    *client.shared.state.lock().await = Lock::Unlocked {
        store: online.store.clone(),
        session: Arc::new(OnceCell::new_with(Some(online.clone()))),
    };
    assert_eq!(client.history_cutoffs().await, [(conv.id_hex(), 80)]);
    client.lock().await;
    assert!(client.history_cutoffs().await.is_empty());
    drop(cache);
    drop(online);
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

impl Session {
    fn reaction(&self, id: u64, parent: u64) -> Value {
        let uid = self.chat.users.keys().next().unwrap();
        let body = chat::Draft::reaction(parent, ":+1:", uid).unwrap().body;
        boxed(&self.chat, id, body, chat::MT_REACTION)
    }

    fn delete(&self, id: u64, targets: Vec<u64>) -> Value {
        boxed(&self.chat, id, chat::Draft::delete(targets).body, chat::MT_DELETE)
    }

    async fn thread(&mut self, messages: Vec<Value>) {
        let request = self.request("chat.1.remote.getThreadRemote").await;
        let thread = map([("messages", Value::Array(messages))]);
        action_response(&mut self.server, &request, map([("thread", thread)])).await;
    }

    async fn thread_before(&mut self, before: u64, messages: Vec<Value>) {
        let request = self.request("chat.1.remote.getThreadRemote").await;
        let arg = &request[3].as_array().unwrap()[0];
        let pagination = crate::msgpack::get(arg, "pagination").unwrap();
        let cursor = crate::msgpack::as_bytes(crate::msgpack::get(pagination, "next").unwrap()).unwrap();
        assert_eq!(crate::msgpack::decode(&cursor).unwrap().as_u64(), Some(before));
        let thread = map([("messages", Value::Array(messages))]);
        action_response(&mut self.server, &request, map([("thread", thread)])).await;
    }

    async fn targeted(&mut self, id: u64, message: Value) {
        let request = self.request("chat.1.remote.getMessagesRemote").await;
        let arg = &request[3].as_array().unwrap()[0];
        let ids = crate::msgpack::get(arg, "messageIDs").unwrap();
        assert_eq!(ids, &Value::Array(vec![id.into()]));
        action_response(&mut self.server, &request, map([("msgs", Value::Array(vec![message]))])).await;
    }

    async fn expect_parent(&mut self, id: u64) {
        let Event::Changed(_, m) = self.event().await else { panic!("missing reaction parent refresh") };
        assert_eq!(m.id, id);
        assert_eq!(m.body, MsgBody::Text(format!("message {id}")));
        assert!(m.reactions.is_empty());
        assert!(matches!(self.event().await, Event::ConvUpdated(_)));
    }
}

#[tokio::test(start_paused = true)]
async fn incoming_reaction_delete_emits_the_updated_parent() {
    let mut s = Session::new();
    let delete = s.delete(102, vec![101]);
    s.push(delete.clone());
    s.inbox(true).await;
    s.thread(vec![delete, s.reaction(101, 100), s.message(100)]).await;
    s.expect_parent(100).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn stripped_reaction_still_refreshes_its_loaded_parent_outside_the_recent_page() {
    let mut s = Session::new();
    let parent = s.message(100);
    let mut reaction = s.reaction(1200, 100);
    let c = &s.chat.conv;
    let u = s.online.unbox(c, &[parent.clone(), reaction.clone()]).await.unwrap();
    let shown = s.online.shown(c, &u, &u.items).await.unwrap();
    assert_eq!(shown[0].reactions, vec![(":+1:".to_string(), vec!["alice".to_string()])]);
    s.online.remember(&c.id, &u, true);

    // Already removed from the server. Only the previously verified body
    // ties this hidden message to the row still showing its reaction.
    let Value::Map(fields) = &mut reaction else { unreachable!() };
    fields.retain(|(key, _)| key.as_str() != Some("bodyCiphertext"));
    let delete = s.delete(1201, vec![1200]);
    s.push(delete.clone());
    s.inbox(true).await;
    s.thread(vec![delete, reaction]).await;
    s.targeted(100, parent).await;
    s.expect_parent(100).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn old_unloaded_reaction_and_parent_are_resolved_by_id() {
    let mut s = Session::new();
    let delete = s.delete(1201, vec![105]);
    s.push(delete.clone());
    s.inbox(true).await;
    s.thread(vec![delete]).await;
    s.targeted(105, s.reaction(105, 100)).await;
    s.targeted(100, s.message(100)).await;
    s.expect_parent(100).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn reaction_delete_retry_keeps_the_parent_when_the_first_attempt_wipes_the_reaction() {
    let mut s = Session::new();
    let conv = &s.chat.conv;
    let mut loaded = s.online.unbox(conv, &[s.message(100), s.reaction(101, 100)]).await.unwrap();
    // Model the expiration metadata of a loaded reaction. The authorized
    // delete below really wipes its body on the first attempt.
    loaded.items.iter_mut().find(|item| item.id == 101).unwrap().explode =
        Some(chat::Explode { generation: 1, lifetime: 60, etime: chat::now_ms() + 60_000 });
    s.online.remember(&conv.id, &loaded, true);
    drop(loaded);
    let delete = s.delete(102, vec![101]);
    s.push(delete.clone());
    s.inbox(true).await;
    let request = s.request("chat.1.remote.getThreadRemote").await;
    assert!(matches!(s.online.loaded.lock().unwrap()[&s.chat.conv.id].items[&101]
        .msg.as_ref().unwrap().body, Body::Exploded));
    action_response(&mut s.server, &request, Value::Nil).await;
    s.inbox(true).await;
    s.thread(vec![delete, s.message(100)]).await;
    s.expect_parent(100).await;
    s.finish().await;
}

#[tokio::test]
async fn cached_delete_still_refreshes_the_remote_reaction_parent_without_restoring_its_body() {
    let mut s = Session::new();
    s.online.store.update(|state| {
        state.uid = "aa".repeat(15) + "19";
        Ok(true)
    }).await.unwrap();
    let page = [s.message(1200)];
    let conv = &s.chat.conv;
    let u = s.online.unbox(conv, &page).await.unwrap();
    s.online.cache_items(conv, &u.team, &u.items, &page, Some((1200, 1200, false))).await;
    let cache = s.online.cache_for(conv).await.unwrap();
    assert!(cache.with(|e| Ok(e.range(&conv.id).is_some())).unwrap());
    drop(cache);

    let delete = s.delete(1201, vec![105]);
    s.push(delete.clone());
    s.inbox(true).await;
    s.thread(vec![delete]).await;
    let reaction = s.reaction(105, 100);
    s.targeted(105, reaction.clone()).await;
    s.targeted(100, s.message(100)).await;
    s.expect_parent(100).await;
    // The verified relationship identifies the row, while the cache's
    // tombstone must still suppress the reaction's returned plaintext.
    let again = s.online.unbox(&s.chat.conv, &[reaction]).await.unwrap();
    assert!(matches!(again.items[0].msg.as_ref().unwrap().body, Body::Deleted));
    s.finish().await;
}

#[tokio::test]
async fn inbox_snippets_apply_verified_edits_and_deletes_without_leaking_originals() {
    for mode in ["edit", "attachment", "delete", "edit_then_delete", "missing", "invalid", "other_author", "wrong_target", "wrong_kind",
        "stripped", "self_link", "backward_chain", "edit_only_delete", "duplicate"] {
        let mut s = Session::new();
        let online = s.online.clone();
        let mut conv = s.chat.conv.clone();
        let typ = if mode == "attachment" { chat::MT_ATTACHMENT } else { chat::MT_TEXT };
        conv.summaries = vec![chat::Summary {
            msg_id: 80, typ, tlf_name: String::new(), ctime: 1_800_000_000_000,
        }];
        let body = if mode == "attachment" {
            crate::attachments::attachment_body(&crate::attachments::Asset {
                filename: "file.txt".into(), title: "sensitive original".into(),
                ..Default::default()
            }, None)
        } else {
            text("sensitive original")
        };
        let mut original = boxed(&s.chat, 80, body, typ);
        let Value::Map(fields) = &mut original else { unreachable!() };
        let header = fields.iter_mut().find(|(key, _)| key.as_str() == Some("serverHeader")).unwrap();
        let Value::Map(fields) = &mut header.1 else { unreachable!() };
        fields.push(("supersededBy".into(), if mode == "self_link" { 80.into() } else { 81.into() }));
        // Reactions cannot affect snippets; fetching them for every inbox item
        // would turn one large reacted-to message into many extra requests.
        fields.push(("r".into(), Value::Array(vec![200.into()])));

        let mut author = fixture();
        if mode == "other_author" {
            author.signer = crate::crypto::SigningKey::from_seed(&[8; 32]);
            let mut user = author.users.values().next().unwrap().clone();
            user.uid = "cc".repeat(15) + "19";
            user.username = "bob".into();
            let mut key = user.keys.values().next().unwrap().clone();
            key.kid = author.signer.kid();
            user.keys = BTreeMap::from([(key.kid.clone(), key)]);
            let device = user.devices.keys().next().unwrap().clone();
            user.kid_to_device = HashMap::from([(author.signer.kid(), device)]);
            online.users.put(&user.uid, user.clone());
            author.users = HashMap::from([(user.uid.clone(), user)]);
        }
        let mut change = if mode == "wrong_kind" {
            boxed(&author, 81, text("unrelated text"), chat::MT_TEXT)
        } else if mode == "delete" {
            boxed(&author, 81, chat::Draft::delete(vec![80]).body, chat::MT_DELETE)
        } else {
            boxed(&author, 81, chat::Draft::edit(if mode == "wrong_target" { 79 } else { 80 }, "corrected text").body, chat::MT_EDIT)
        };
        if mode == "invalid" {
            let Value::Map(fields) = &mut change else { unreachable!() };
            let cipher = fields.iter_mut().find(|(key, _)| key.as_str() == Some("headerCiphertext")).unwrap();
            let Value::Map(fields) = &mut cipher.1 else { unreachable!() };
            let sealed = fields.iter_mut().find(|(key, _)| key.as_str() == Some("e")).unwrap();
            let Value::Binary(bytes) = &mut sealed.1 else { unreachable!() };
            bytes[0] ^= 1;
        }
        if mode == "stripped" {
            let Value::Map(fields) = &mut change else { unreachable!() };
            fields.retain(|(key, _)| key.as_str() != Some("bodyCiphertext"));
        }
        if matches!(mode, "edit_then_delete" | "backward_chain" | "edit_only_delete") {
            let Value::Map(fields) = &mut change else { unreachable!() };
            let header = fields.iter_mut().find(|(key, _)| key.as_str() == Some("serverHeader")).unwrap();
            let Value::Map(fields) = &mut header.1 else { unreachable!() };
            fields.push(("supersededBy".into(), if mode == "backward_chain" { 80.into() } else { 82.into() }));
        }
        let delete = s.delete(82, if mode == "edit_only_delete" { vec![81] } else { vec![80, 81] });
        let load = async { online.summary(&conv).await };
        let (summary, ()) = tokio::join!(load, async {
            if mode == "duplicate" {
                let request = s.request("chat.1.remote.getMessagesRemote").await;
                action_response(&mut s.server, &request,
                    map([("msgs", Value::Array(vec![original.clone(), original]))])).await;
                return;
            }
            s.targeted(80, original).await;
            if mode == "self_link" { return; }
            if mode == "missing" {
                let request = s.request("chat.1.remote.getMessagesRemote").await;
                action_response(&mut s.server, &request, map([("msgs", Value::Array(vec![]))])).await;
            } else {
                s.targeted(81, change).await;
            }
            if matches!(mode, "edit_then_delete" | "edit_only_delete") {
                s.targeted(82, delete).await;
            }
        });
        if mode == "duplicate" {
            assert!(summary.error.unwrap().contains("duplicate inbox message IDs"));
            assert!(summary.snippet.is_empty());
            drop(online);
            s.finish().await;
            continue;
        }
        assert_eq!(summary.error, None, "{mode}");
        assert!(!summary.snippet.contains("sensitive original"), "{mode}: {}", summary.snippet);
        match mode {
            "edit" => assert_eq!(summary.snippet, "alice: corrected text"),
            "attachment" => assert_eq!(summary.snippet, "alice: [attachment: corrected text]"),
            "delete" | "edit_then_delete" => assert!(summary.snippet.is_empty()),
            "missing" | "invalid" | "other_author" | "wrong_target" | "wrong_kind"
            | "stripped" | "self_link" | "backward_chain" | "edit_only_delete" => {
                assert_eq!(summary.snippet, UNDECRYPTABLE_SNIPPET);
            }
            _ => unreachable!(),
        }
        drop(online);
        s.finish().await;
    }
}

#[tokio::test]
async fn fresh_metadata_scrubs_recovery_before_stale_gui_snapshots_can_restore_plaintext() {
    use crate::recovery as saved;
    for source in ["single conversation", "full inbox", "global search"] {
        let mut s = Session::new();
        let client = s.client_with_cached_parent().await;
        // This older dispatcher fixture installs its session directly. Bind the
        // same exact Store to the recovery lifecycle as a normal unlock does.
        {
            let state = client.shared.state.lock().await;
            revoked::replacing(&client.shared, &state);
        }
        let online = s.online.clone();
        let conv = s.chat.conv.clone();
        let outbox = [9; 16];
        let work = saved::Conversation {
            draft: saved::Draft { text: SecretString::new("ordinary unsent draft".into()), compose: None },
            outgoing: vec![saved::Outgoing {
                id: outbox, text: SecretString::new("ordinary unconfirmed send".into()),
                reply_to: Some(79), rejected: false, reply_unavailable: false, cleared: false,
            }],
            ..Default::default()
        };
        let other = hex::encode([99; 32]);
        let stale = saved::Snapshot { conversations: BTreeMap::from([
            (conv.id_hex(), work.clone()), (other.clone(), work.clone()),
        ]) };
        client.checkpoint_recovery(stale.clone()).await.unwrap();
        let refresh = async {
            match source {
                "single conversation" => online.refresh_conversation(&conv.id).await.map(|_| ()),
                "full inbox" => client.inbox().await.map(|_| ()),
                _ => client.search_targets().await.map(|_| ()),
            }
        };
        let (result, ()) = tokio::join!(refresh, async {
            let request = s.request("chat.1.remote.getInboxRemote").await;
            let row = map([
                ("metadata", map([
                    ("conversationID", bin(conv.id.clone())),
                    ("idTriple", map([("tlfid", bin(conv.tlfid.clone())),
                        ("topicType", conv.topic_type.into()), ("topicID", bin(conv.topic_id.clone()))])),
                    ("membersType", chat::MEMBERS_TEAM.into()), ("visibility", conv.visibility.into()),
                ])),
                ("readerInfo", map([("maxMsgid", 80.into())])),
                ("convRetention", map([("typ", 4.into()), ("ephemeral", map([("age", 30.into())]))])),
            ]);
            let full = map([("conversations", Value::Array(vec![row]))]);
            action_response(&mut s.server, &request, map([("inbox", map([("full", full)]))])).await;
        });
        if source == "full inbox" {
            // Its metadata was installed before this fixture's deliberate lack
            // of an API session prevents the optional badge load.
            assert!(matches!(result, Err(Error::Login(ref message)) if message.contains("no session")));
        } else {
            result.unwrap();
        }
        drop(tokio::time::timeout(Duration::from_secs(3), online.store.recovery.fence.write())
            .await.expect("metadata scrub must finish without a GUI checkpoint"));
        let snapshot = client.recovered_work().unwrap();
        let cleared = &snapshot.conversations[&conv.id_hex()];
        assert!(cleared.draft.text.expose().is_empty() && cleared.cleared_exploding_work, "{source}");
        assert_eq!(cleared.outgoing[0].id, outbox);
        assert!(cleared.outgoing[0].cleared && cleared.outgoing[0].text.expose().is_empty());
        assert!(cleared.outgoing[0].reply_to.is_none());
        assert_eq!(snapshot.conversations[&other], work, "unrelated work must survive {source}");
        // A delayed old GUI task must not be able to restore the saved body.
        client.checkpoint_recovery(stale).await.unwrap();
        client.lock().await;
        client.unlock("synthetic dispatcher password").await.unwrap();
        let snapshot = client.recovered_work().unwrap();
        assert!(snapshot.conversations[&conv.id_hex()].outgoing[0].text.expose().is_empty());
        assert!(snapshot.conversations[&conv.id_hex()].draft.text.expose().is_empty());
        assert_eq!(snapshot.conversations[&other], work);
        client.lock().await;
        drop(online);
        s.finish().await;
    }
}
