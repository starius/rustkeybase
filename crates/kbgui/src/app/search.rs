//! Search in the open conversation (Ctrl+F, the official thread search).
//!
//! The official client searches its local message index; we keep no messages on disk, so a
//! search looks at the messages the open thread holds and then scans the conversation's history
//! back, a page at a time (each verified like any other), apart from the thread: the scanned
//! pages are not kept, only the hits (newest first, [`MAX_HITS`] at a time). Stopping drops the
//! page in flight at once; a stopped (or capped) search can be continued from where it stopped.
//! Selecting a hit scrolls the thread to it, loading the history around it if needed.

use std::collections::{HashMap, HashSet};

use kbcore::search::Query;

use super::*;

pub const SEARCH_ID: &str = "thread-search";
/// The scrollable list of hits.
pub const RESULTS_ID: &str = "thread-search-results";
/// A search pauses after this many (more) hits; it can be continued.
pub const MAX_HITS: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchStatus {
    /// Nothing searched yet (or the query was edited since).
    Idle,
    /// Scanning back through history.
    Running,
    /// The beginning (or the `after:` date) was reached.
    Done,
    /// Paused after [`MAX_HITS`] more hits.
    Limit,
    /// Stopped by the user.
    Stopped,
    /// Loading a page failed.
    Failed(String),
}

/// The search bar of one conversation.
#[derive(Debug)]
pub struct Search {
    context: u64,
    pub conv: ConvId,
    pub input: String,
    /// Dedicated sender selection; comma or whitespace separated usernames.
    pub from: String,
    pub from_open: bool,
    pub from_scroll: f32,
    pub validation_error: Option<String>,
    /// The submitted query (its text is highlighted).
    pub query: Option<Query>,
    /// The input `query` came from (Enter on the same text moves to the next hit).
    submitted: String,
    submitted_from: String,
    /// Matching messages, newest first (copies: the thread need not hold them).
    pub hits: Vec<ChatMessage>,
    hit_ids: HashSet<MsgId>,
    pub selected: Option<usize>,
    pub status: SearchStatus,
    /// Messages scanned and the oldest time reached (progress).
    pub scanned: usize,
    pub oldest: Option<Timestamp>,
    /// Where the scan goes on (`None`: from the newest message).
    resume: Option<MsgId>,
    /// Hits when the scan was (re)started, for pausing after [`MAX_HITS`] more.
    hits_at_start: usize,
    /// The running scan: dropping it stops it at once.
    run: Option<iced::task::Handle>,
    /// The running scan's request id (unique in the app; 0: none): pages of any other scan,
    /// of this conversation or another, are dropped.
    scan: u64,
    /// Messages of the conversation changed since the search started (`None`: deleted or
    /// exploded): they win over the pages scanned, which may predate them.
    changed: HashMap<MsgId, Option<ChatMessage>>,
    /// When the scan was (re)started (for the timing log).
    started: Option<std::time::Instant>,
}

impl Search {
    pub fn context(&self) -> u64 { self.context }

    /// Editing any search option invalidates its old pages, hits and continuation cursor.
    pub(super) fn invalidate(&mut self) {
        self.halt();
        self.query = None;
        self.submitted.clear();
        self.submitted_from.clear();
        self.hits.clear();
        self.hit_ids.clear();
        self.selected = None;
        self.status = SearchStatus::Idle;
        self.validation_error = None;
        (self.scanned, self.oldest, self.resume) = (0, None, None);
        self.changed.clear();
    }

    pub fn is_current_input(&self, regex: bool) -> bool {
        self.query.as_ref().is_some_and(|q| q.is_regex() == regex)
            && search_input(&self.input, regex) == self.submitted
            && self.from.trim() == self.submitted_from
    }

    pub(super) fn replace_query(&mut self, input: String, from: String, query: Query) {
        self.invalidate();
        self.submitted = search_input(&input, query.is_regex()).to_string();
        self.submitted_from = from.trim().to_string();
        self.input = input;
        self.from = from;
        self.query = Some(query);
    }

    /// The submitted matcher to highlight in hit `id`, if it is a hit.
    pub fn highlight(&self, id: MsgId) -> Option<&Query> {
        let q = self.query.as_ref()?;
        self.hit_ids.contains(&id).then_some(q)
    }

    pub fn selected_id(&self) -> Option<MsgId> {
        self.selected.and_then(|i| self.hits.get(i)).map(|m| m.id)
    }

    /// A stopped, paused or failed search can go on from where it stopped.
    pub fn can_continue(&self) -> bool {
        matches!(self.status, SearchStatus::Stopped | SearchStatus::Limit | SearchStatus::Failed(_))
    }

    fn add_hit(&mut self, m: ChatMessage) {
        if self.hit_ids.insert(m.id) {
            let at = self.hits.partition_point(|h| h.id > m.id);
            self.hits.insert(at, m);
            if let Some(selected) = &mut self.selected && at <= *selected {
                *selected += 1;
            }
        }
    }

    fn log(&self, what: &str) {
        let ms = self.started.map_or(0, |t| t.elapsed().as_millis());
        kbcore::log_debug!("thread search {what}: {} messages scanned, {} hits, {ms} ms", self.scanned, self.hits.len());
    }

    /// Stop the scan (the page in flight is dropped).
    fn halt(&mut self) {
        self.run = None;
        self.scan = 0;
        self.changed.clear();
    }

    /// Drop hit `id` (keeping the selection on the same hit if it stays).
    fn drop_hit(&mut self, id: MsgId) {
        if !self.hit_ids.remove(&id) {
            return;
        }
        let sel = self.selected_id();
        self.hits.retain(|h| h.id != id);
        self.selected = match sel {
            Some(s) if s != id => self.hits.iter().position(|h| h.id == s),
            _ => None,
        };
    }

    /// Message `m` as last seen: changed since, or gone.
    fn current(&self, m: ChatMessage) -> Option<ChatMessage> {
        match self.changed.get(&m.id) {
            Some(c) => c.clone(),
            None => Some(m),
        }
    }

    pub(super) fn purge_history(&mut self, upto: MsgId) {
        let selected = self.selected_id();
        self.hits.retain_mut(|m| keep_history(m, upto));
        self.hit_ids.retain(|id| *id >= upto);
        self.selected = selected.and_then(|id| self.hits.iter().position(|m| m.id == id));
        self.changed.retain(|id, change| {
            if let Some(m) = change { keep_history(m, upto); }
            *id >= upto
        });
    }

    pub(super) fn purge_parent(&mut self, parent: MsgId) {
        for message in &mut self.hits { forget_quoted_parent(message, parent); }
        for message in self.changed.values_mut().flatten() { forget_quoted_parent(message, parent); }
    }
}

#[derive(Debug, Clone)]
pub enum SearchMsg {
    /// Ctrl+F: open (or close) the search bar of the open conversation.
    Toggle,
    Close,
    Input(String),
    #[cfg(test)]
    From(String),
    ToggleFrom,
    CloseFrom,
    FromScrolled(String, f32),
    AddFrom(String),
    RemoveFrom(String),
    /// Enter / the Search button: search, or (same text) move to the next older hit.
    Submit,
    /// Stop scanning.
    Stop,
    /// Go on with a stopped or paused search.
    Continue,
    /// The rendered hit's message id, stable while other hits are added or removed.
    Select(MsgId),
    /// The next older (`true`) or newer hit, wrapping around.
    Step(bool),
}

impl Thread {
    /// A preview can predate an edit found by a fresh scan. Live changes
    /// received during the scan are tracked separately in both searches.
    pub(crate) fn synced_message(&self, id: MsgId) -> Option<&ChatMessage> {
        if !self.has_live_tail() { return None; }
        let rows = self.msgs.data.as_ref()?;
        rows.binary_search_by_key(&id, |m| m.id).ok().map(|i| &rows[i])
    }
}

impl App {
    /// Epoch for local search controls; captures no account names or query text.
    pub(crate) fn search_options_generation(&self) -> u64 { self.generation }

    pub(super) fn set_search_regex(&mut self, on: bool) {
        if self.ui.search_regex == on { return; }
        self.ui.search_regex = on;
        self.save_ui();
        if let Some(search) = &mut self.search { search.invalidate(); }
        self.all_from_open = false;
        self.all_from_scroll = 0.0;
        if let Some(search) = &mut self.search { search.from_open = false; search.from_scroll = 0.0; }
    }

    pub fn search_update(&mut self, m: SearchMsg) -> Task<Msg> {
        self.all_from_open = false;
        self.all_from_scroll = 0.0;
        match m {
            SearchMsg::Toggle => {
                let Some(conv) = self.selected.clone() else {
                    return Task::none();
                };
                self.text_selection = None;
                if self.search.as_ref().is_some_and(|s| s.conv == conv) {
                    self.search = None;
                    return operation::focus(COMPOSER_ID);
                }
                let context = self.req();
                self.search = Some(Search {
                    context,
                    conv,
                    input: String::new(),
                    from: String::new(),
                    from_open: false,
                    from_scroll: 0.0,
                    validation_error: None,
                    query: None,
                    submitted: String::new(),
                    submitted_from: String::new(),
                    hits: vec![],
                    hit_ids: HashSet::new(),
                    selected: None,
                    status: SearchStatus::Idle,
                    scanned: 0,
                    oldest: None,
                    resume: None,
                    hits_at_start: 0,
                    run: None,
                    scan: 0,
                    changed: HashMap::new(),
                    started: None,
                });
                return operation::focus(SEARCH_ID);
            }
            SearchMsg::Close => {
                self.text_selection = None;
                self.search = None;
                return operation::focus(COMPOSER_ID);
            }
            SearchMsg::Input(s) => {
                if let Some(x) = &mut self.search {
                    x.invalidate();
                    x.input = s;
                    x.from_open = false;
                    x.from_scroll = 0.0;
                }
            }
            #[cfg(test)]
            SearchMsg::From(from) => {
                if let Some(x) = &mut self.search {
                    x.invalidate();
                    x.from = from;
                    x.from_open = false;
                    x.from_scroll = 0.0;
                }
            }
            SearchMsg::ToggleFrom => {
                if let Some(search) = &mut self.search {
                    search.from_open = !search.from_open;
                    search.from_scroll = 0.0;
                }
            }
            SearchMsg::CloseFrom => {
                if let Some(search) = &mut self.search {
                    search.from_open = false;
                    search.from_scroll = 0.0;
                }
            }
            SearchMsg::FromScrolled(from, y) => {
                if let Some(search) = self.search.as_mut().filter(|s| s.from_open && s.from == from) {
                    search.from_scroll = if y.is_finite() { y.max(0.0) } else { 0.0 };
                }
            }
            SearchMsg::AddFrom(user) => {
                if let Some(x) = &mut self.search {
                    let from = append_sender(&x.from, &user);
                    if from != x.from {
                        x.invalidate();
                        x.from = from;
                        x.from_scroll = 0.0;
                    }
                }
            }
            SearchMsg::RemoveFrom(user) => {
                if let Some(search) = &mut self.search {
                    let from = remove_sender(&search.from, &user, &self.me);
                    if from != search.from {
                        search.invalidate();
                        search.from = from;
                        search.from_scroll = 0.0;
                    }
                }
            }
            SearchMsg::Submit => {
                let Some(s) = &mut self.search else {
                    return Task::none();
                };
                s.from_open = false;
                s.from_scroll = 0.0;
                if s.is_current_input(self.ui.search_regex) {
                    if !s.hits.is_empty() { return self.search_update(SearchMsg::Step(true)); }
                    if s.status == SearchStatus::Running { return Task::none(); }
                    if s.can_continue() { return self.search_scan(); }
                }
                let q = match Query::parse_with_options(&s.input, &self.me, self.ui.search_regex, &s.from) {
                    Ok(query) => query,
                    Err(error) => {
                        s.invalidate();
                        s.validation_error = Some(error);
                        return Task::none();
                    }
                };
                if q.is_empty() {
                    return Task::none();
                }
                s.replace_query(s.input.clone(), s.from.clone(), q);
                return self.search_start();
            }
            SearchMsg::Stop => {
                if let Some(s) = self.search.as_mut().filter(|s| s.status == SearchStatus::Running) {
                    s.halt();
                    s.status = SearchStatus::Stopped;
                    s.log("stopped");
                }
            }
            SearchMsg::Continue => {
                if self.search.as_ref().is_some_and(Search::can_continue) {
                    return self.search_scan();
                }
            }
            SearchMsg::Select(id) => {
                let Some(i) = self.search.as_ref().and_then(|s| s.hits.iter().position(|m| m.id == id)) else {
                    return Task::none();
                };
                return self.search_select(i);
            }
            SearchMsg::Step(older) => {
                let Some(s) = &self.search else {
                    return Task::none();
                };
                let n = s.hits.len();
                if n == 0 {
                    return Task::none();
                }
                let i = match (s.selected, older) {
                    (None, _) => 0,
                    (Some(i), true) => (i + 1) % n,
                    (Some(i), false) => (i + n - 1) % n,
                };
                return self.search_select(i);
            }
        }
        Task::none()
    }

    fn search_select(&mut self, i: usize) -> Task<Msg> {
        let Some(s) = &mut self.search else {
            return Task::none();
        };
        let Some(id) = s.hits.get(i).map(|m| m.id) else {
            return Task::none();
        };
        s.selected = Some(i);
        // Keep the chosen row of the hit list in view.
        let y = if s.hits.len() > 1 { i as f32 / (s.hits.len() - 1) as f32 } else { 0.0 };
        let follow = operation::snap_to(RESULTS_ID, scrollable::RelativeOffset { x: None, y: Some(y) });
        let conv = s.conv.clone();
        Task::batch([self.jump_to(conv, id, None), follow])
    }

    /// A new search: the messages the thread holds first (when it holds the newest ones), then
    /// the history before them.
    pub(super) fn search_start(&mut self) -> Task<Msg> {
        let Some(s) = &mut self.search else {
            return Task::none();
        };
        let (Some(q), Some(t)) = (&s.query, self.threads.get(&s.conv)) else {
            return Task::none();
        };
        let held = t.msgs.data.as_deref().filter(|_| t.has_live_tail() && !t.msgs.loading());
        if let Some(msgs) = held {
            for m in msgs.iter().rev().filter(|m| shows(q, m)) {
                if s.hit_ids.insert(m.id) {
                    s.hits.push(m.clone());
                }
            }
            s.scanned = msgs.len();
            s.oldest = msgs.first().map(|m| m.ts);
            s.resume = t.cursor.or(msgs.first().map(|m| m.id));
            let reached = s.oldest.is_some_and(|o| !q.reaches(o));
            if !t.more || reached {
                s.status = SearchStatus::Done;
                return self.search_first();
            }
        }
        let scan = self.search_scan();
        Task::batch([self.search_first(), scan])
    }

    /// Message `m` of `conv` changed (pushed, or returned by an edit or delete): the hits follow.
    pub(super) fn search_follow(&mut self, conv: &ConvId, m: &ChatMessage) {
        let Some(s) = self.search.as_mut().filter(|s| &s.conv == conv) else { return };
        let gone = matches!(m.body, Body::Deleted | Body::Exploded { .. });
        let Some(q) = s.query.clone() else { return };
        if s.status == SearchStatus::Running {
            // Only a matching ordinary message needs a retained override. In particular,
            // never keep exploding plaintext in this ledger outside the thread's expiry scan.
            s.changed.insert(m.id, shows(&q, m).then(|| m.clone()));
        }
        if !s.hit_ids.contains(&m.id) {
            // Changed to match, in history already scanned: a hit now.
            let scanned = s.status != SearchStatus::Idle && s.resume.is_none_or(|r| m.id >= r);
            if !gone && scanned && shows(&q, m) {
                s.add_hit(m.clone());
            }
            return;
        }
        if gone || !shows(&q, m) {
            s.drop_hit(m.id);
        } else if let Some(h) = s.hits.iter_mut().find(|h| h.id == m.id) {
            *h = m.clone();
        }
    }

    /// Message `id` of `conv` exploded: not a hit any more.
    pub(super) fn search_gone(&mut self, conv: &ConvId, id: MsgId) {
        if let Some(s) = self.search.as_mut().filter(|s| &s.conv == conv) {
            if s.status == SearchStatus::Running { s.changed.insert(id, None); }
            s.drop_hit(id);
        }
    }

    /// The first hit is selected as soon as there is one (as the official client does).
    fn search_first(&mut self) -> Task<Msg> {
        match &self.search {
            Some(s) if s.selected.is_none() && !s.hits.is_empty() => self.search_select(0),
            _ => Task::none(),
        }
    }

    /// Scan history back from where the search stands.
    fn search_scan(&mut self) -> Task<Msg> {
        let Some(sess) = &self.session else { return Task::none() };
        let g = sess.generation;
        let id = self.req();
        let Some(s) = &mut self.search else {
            return Task::none();
        };
        let Some(q) = s.query.clone() else { return Task::none() };
        s.halt();
        s.status = SearchStatus::Running;
        s.hits_at_start = s.hits.len();
        s.started = Some(std::time::Instant::now());
        s.scan = id;
        let (scan, conv) = (id, s.conv.clone());
        let stream = self.backend.search(s.conv.clone(), q, s.resume);
        let end = conv.clone();
        let pages = stream
            .map(move |p| Msg::Data(g, Box::new(Data::Search(conv.clone(), scan, Some(p)))))
            .chain(iced::futures::stream::once(async move { Msg::Data(g, Box::new(Data::Search(end, scan, None))) }));
        let (task, handle) = Task::stream(pages).abortable();
        s.run = Some(handle.abort_on_drop());
        task
    }

    /// A scanned page of `conv` (of scan `scan`), or the end of the scan (`None`).
    pub(super) fn search_page(&mut self, conv: ConvId, scan: u64, page: Option<Result<SearchPage, BackendError>>) -> Task<Msg> {
        let live = |s: &&mut Search| s.conv == conv && s.scan == scan && scan != 0 && s.status == SearchStatus::Running;
        let Some(s) = self.search.as_mut().filter(live) else {
            return Task::none();
        };
        let Some(q) = s.query.clone() else { return Task::none() };
        match page {
            None => {
                s.halt();
                s.status = SearchStatus::Done;
                s.log("done");
            }
            Some(Err(e)) => {
                s.halt();
                s.status = SearchStatus::Failed(e.0);
            }
            Some(Ok(p)) => {
                s.scanned += p.scanned;
                if let Some(o) = p.oldest {
                    s.oldest = Some(s.oldest.map_or(o, |x| x.min(o)));
                }
                // The scan comes from the server, maybe before a change: what was seen since
                // (pushes, explosions, deletes, the thread's own copy) wins.
                let thread = self.threads.get(&conv);
                for m in p.hits {
                    let m = super::settle(&self.exploded, &self.deleted, &conv, m);
                    let m = thread.and_then(|t| t.synced_message(m.id)).cloned().unwrap_or(m);
                    let Some(m) = s.current(m).filter(|m| shows(&q, m)) else { continue };
                    s.add_hit(m);
                }
                s.resume = p.next;
                let reached = s.oldest.is_some_and(|o| !q.reaches(o));
                if p.next.is_none() || reached {
                    s.halt();
                    s.status = SearchStatus::Done;
                    s.log("done");
                } else if s.hits.len() >= s.hits_at_start + MAX_HITS {
                    s.halt();
                    s.status = SearchStatus::Limit;
                    s.log("paused");
                }
            }
        }
        self.search_first()
    }
}

/// A regular expression is preserved exactly; literal search keeps the old trimming.
pub(super) fn search_input(text: &str, regex: bool) -> &str {
    if regex { text } else { text.trim() }
}

pub(super) fn append_sender(from: &str, username: &str) -> String {
    let mut users: Vec<String> = from.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty()).map(str::to_string).collect();
    if !users.iter().any(|u| u.trim_start_matches('@').eq_ignore_ascii_case(username)) {
        users.push(username.to_string());
    }
    users.join(", ")
}

pub(super) fn remove_sender(from: &str, username: &str, me: &str) -> String {
    let canonical = |name: &str| {
        let name = name.trim_start_matches('@');
        if name.eq_ignore_ascii_case("me") { me.to_ascii_lowercase() } else { name.to_ascii_lowercase() }
    };
    let selected = canonical(username);
    from.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty() && canonical(s) != selected)
        .collect::<Vec<_>>().join(", ")
}

/// Whether `m` is a hit of `q` (deleted and exploded messages never are).
fn shows(q: &Query, m: &ChatMessage) -> bool {
    !matches!(m.body, Body::Deleted | Body::Exploded { .. }) && search_matches(q, m)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Capture the message emitted by an actual rendered hit, before the next push arrives.
    fn click_rendered_hit(app: &App, sender: &str) -> Msg {
        use iced::advanced::widget::{Id, Operation};
        use iced::{Rectangle, Renderer, Size, Theme, mouse};
        use iced_runtime::user_interface::{Cache, UserInterface};

        struct SenderLabel<'a> { sender: &'a str, bounds: Option<Rectangle> }
        impl Operation for SenderLabel<'_> {
            fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) { visit(self); }
            fn text(&mut self, _: Option<&Id>, bounds: Rectangle, value: &str) {
                if value == self.sender && self.bounds.is_none_or(|old| bounds.y < old.y) {
                    self.bounds = Some(bounds);
                }
            }
        }
        let mut renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        let mut ui: UserInterface<'_, Msg, Theme, Renderer> = UserInterface::build(
            app.view(), Size::new(1100.0, 720.0), Cache::new(), &mut renderer,
        );
        let mut label = SenderLabel { sender, bounds: None };
        ui.operate(&renderer, &mut label);
        let bounds = label.bounds.expect("the hit's author is visible");
        let events = [iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))];
        let mut messages = Vec::new();
        let _ = ui.update(&events, mouse::Cursor::Available(bounds.center()), &mut renderer,
            &mut iced::advanced::clipboard::Null, &mut messages);
        fn hit_action(message: &Msg) -> bool {
            match message {
                Msg::Search(SearchMsg::Select(_)) => true,
                Msg::InConversation(_, message) | Msg::InSearch(_, message) => hit_action(message),
                _ => false,
            }
        }
        messages.into_iter().find(hit_action).expect("clicking a result emits its scoped selection action")
    }

    fn msg(id: MsgId, text: &str) -> ChatMessage {
        ChatMessage {
            id,
            sender: "alice".into(),
            sender_device: String::new(),
            outbox_id: None,
            ts: id as i64 * 1000,
            body: Body::Text(text.into()),
            edited: false,
            verification: Verification::Verified,
            reactions: vec![],
            reply_to: None,
            explode: None,
            sender_is_bot: false,
            bot: None,
        }
    }

    fn app_with_thread(more: bool) -> (App, ConvId) {
        let (mut a, _) = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        let _ = a.enter_main(Account { username: "me".into() });
        let conv = ConvId("c".into());
        let mut t = Thread::default();
        t.msgs.data = Some(vec![
            msg(5, "Hello there"),
            msg(6, "nothing"),
            msg(7, "hello again"),
        ]);
        t.more = more;
        t.cursor = Some(5);
        a.threads.insert(conv.clone(), t);
        a.selected = Some(conv.clone());
        (a, conv)
    }

    #[test]
    fn raw_search_shortcuts_only_change_the_visible_chat() {
        let (mut app, _) = app_with_thread(false);
        search(&mut app, "hello");
        let context = app.search.as_ref().unwrap().context();
        assert_eq!(app.search.as_ref().unwrap().selected, Some(0));
        for tab in [Tab::Chat, Tab::Devices, Tab::Settings, Tab::Scheduled] {
            app.people.tab = tab;
            app.about = tab == Tab::Chat;
            app.filter_active = true;
            for shortcut in [SearchMsg::Step(true), SearchMsg::Step(false), SearchMsg::Toggle] {
                drop(app.update(Msg::OnWindow(app.main_window, Box::new(Msg::Search(shortcut)))));
                let search = app.search.as_ref().unwrap();
                assert_eq!((search.context(), search.selected), (context, Some(0)));
                assert_eq!(search.input, "hello");
                assert!(app.filter_active);
            }
        }
        app.people.tab = Tab::Chat;
        app.about = false;
        drop(app.update(Msg::OnWindow(app.main_window, Box::new(Msg::Search(SearchMsg::Step(true))))));
        assert_eq!(app.search.as_ref().unwrap().selected, Some(1));
        assert!(!app.filter_active);
        drop(app.update(Msg::OnWindow(app.main_window, Box::new(Msg::Search(SearchMsg::Toggle)))));
        assert!(app.search.is_none());
    }

    fn ids(a: &App) -> Vec<MsgId> {
        a.search.as_ref().unwrap().hits.iter().map(|m| m.id).collect()
    }

    fn page(a: &mut App, hits: Vec<ChatMessage>, scanned: usize, next: Option<MsgId>) {
        let scan = a.search.as_ref().unwrap().scan;
        let oldest = hits.first().map(|m| m.ts);
        let p = SearchPage { hits, scanned, oldest, next };
        let _ = a.on_data(Data::Search(ConvId("c".into()), scan, Some(Ok(p))));
    }

    #[test]
    fn enter_does_not_restart_a_running_query_while_its_first_match_is_still_older() {
        let (mut app, conv) = app_with_thread(true);
        search(&mut app, "absent");
        page(&mut app, vec![], 100, Some(3));
        let scan = app.search.as_ref().unwrap().scan;
        assert_eq!(app.search.as_ref().unwrap().status, SearchStatus::Running);
        assert!(ids(&app).is_empty());
        assert_eq!(app.search_update(SearchMsg::Submit).units(), 0);
        let search = app.search.as_ref().unwrap();
        assert_eq!((search.scan, search.scanned, search.resume), (scan, 103, Some(3)));
        drop(app.search_page(conv, scan, Some(Ok(SearchPage {
            hits: vec![msg(2, "absent from recent history")], scanned: 2, oldest: Some(2000), next: None,
        }))));
        assert_eq!(ids(&app), [2], "the original in-flight result must still be accepted");
    }

    #[test]
    fn enter_continues_zero_hit_stopped_or_failed_queries_from_their_saved_cursor() {
        for failed in [false, true] {
            let (mut app, conv) = app_with_thread(true);
            search(&mut app, "absent");
            page(&mut app, vec![], 100, Some(3));
            let old = app.search.as_ref().unwrap().scan;
            if failed {
                drop(app.search_page(conv.clone(), old, Some(Err(BackendError("offline".into())))));
            } else { drop(app.search_update(SearchMsg::Stop)); }
            drop(app.search_update(SearchMsg::Submit));
            let current = app.search.as_ref().unwrap();
            assert_ne!(current.scan, old);
            assert_eq!(current.status, SearchStatus::Running);
            assert_eq!((current.scanned, current.resume), (103, Some(3)));
            drop(app.search_page(conv.clone(), old, Some(Ok(SearchPage {
                hits: vec![msg(4, "absent stale result")], scanned: 1, oldest: None, next: None,
            }))));
            assert!(ids(&app).is_empty());
            page(&mut app, vec![msg(2, "absent older match")], 2, None);
            assert_eq!(ids(&app), [2]);
            assert_eq!(app.search.as_ref().unwrap().scanned, 105);
        }
    }

    #[test]
    fn a_failed_cached_preview_cannot_hide_a_fresh_local_hit() {
        let (mut app, conv) = app_with_thread(false);
        app.inbox.data = Some(vec![super::super::tests::summary(&conv)]);
        app.threads.remove(&conv);
        drop(app.load_thread(conv.clone()));
        let request = app.threads[&conv].msgs.in_flight.unwrap();
        drop(app.on_data(Data::ThreadCached(conv.clone(), request, Ok(Some((vec![msg(5, "red")], None))))));
        drop(app.on_data(Data::Thread(conv.clone(), request, Err(BackendError("offline".into())))));
        search(&mut app, "blue");
        let s = app.search.as_ref().unwrap();
        assert_eq!((s.status.clone(), s.resume), (SearchStatus::Running, None));
        let mut fresh = msg(5, "blue");
        fresh.sender = "search_result".into();
        page(&mut app, vec![fresh], 1, None);
        assert_eq!(ids(&app), [5]);
        drop(click_rendered_hit(&app, "search_result"));
    }

    #[test]
    fn a_retained_detached_window_cannot_hide_a_fresh_local_hit_after_resync() {
        let (mut app, conv) = app_with_thread(false);
        app.inbox.data = Some(vec![super::super::tests::summary(&conv)]);
        let thread = app.threads.get_mut(&conv).unwrap();
        thread.msgs.data = Some(vec![msg(5, "red")]);
        thread.newer = true;
        drop(app.on_event(Event::Resync));
        let request = app.threads[&conv].msgs.in_flight.unwrap();
        drop(app.on_data(Data::Thread(conv.clone(), request, Err(BackendError("offline".into())))));
        drop(app.load_newer(conv.clone()));
        let newer = app.threads[&conv].newer_req;
        drop(app.on_data(Data::Newer(conv.clone(), newer, Ok((vec![msg(8, "unrelated later row")], None)))));
        search(&mut app, "blue");
        assert_eq!(app.search.as_ref().unwrap().status, SearchStatus::Running);
        page(&mut app, vec![msg(5, "blue")], 1, None);
        assert_eq!(ids(&app), [5]);
    }

    #[test]
    fn history_deletion_retires_local_hits_and_filters_late_results() {
        let (mut app, conv) = app_with_thread(true);
        search(&mut app, "hello");
        assert_eq!(ids(&app), [7, 5]);
        drop(app.on_event(Event::Changed(conv.clone(), msg(5, "hello edited"))));
        drop(app.on_event(Event::HistoryDeleted(conv.clone(), 7)));
        assert_eq!(ids(&app), [7]);
        page(&mut app, vec![msg(5, "hello edited"), msg(2, "hello old")], 2, None);
        assert_eq!(ids(&app), [7]);
        assert_eq!(app.search.as_ref().unwrap().selected_id(), Some(7));
    }

    #[test]
    fn a_local_hit_chosen_before_the_thread_arrives_is_shown_after_sync() {
        for explicit in [false, true] {
            let (mut a, conv) = app_with_thread(true);
            a.threads.remove(&conv);
            drop(a.load_thread(conv.clone()));
            let request = a.threads[&conv].msgs.in_flight.unwrap();
            search(&mut a, "hello");
            page(&mut a, vec![msg(4, "hello first"), msg(2, "hello older")], 7, None);
            if explicit { drop(a.search_update(SearchMsg::Select(2))); }
            let chosen = if explicit { 2 } else { 4 };
            assert_eq!(a.search.as_ref().unwrap().selected_id(), Some(chosen));
            assert!(a.threads[&conv].around.is_none());
            let synced = Data::Thread(conv.clone(), request, Ok((vec![msg(7, "recent")], Some(7))));
            drop(a.update(Msg::Data(a.generation, Box::new(synced))));
            assert_eq!(a.threads[&conv].around.map(|(_, id)| id), Some(chosen));
            assert!(a.pending_jump.is_none());
        }
    }

    #[test]
    fn selecting_a_loaded_hit_supersedes_a_pending_jump_to_an_older_result() {
        for failed in [false, true] {
            let (mut a, conv) = app_with_thread(true);
            search(&mut a, "hello");
            page(&mut a, vec![msg(2, "hello from history")], 4, None);
            drop(a.search_update(SearchMsg::Select(2)));
            let (request, target) = a.threads[&conv].around.expect("jump to history");
            assert_eq!(target, 2);
            drop(a.on_data(Data::Event(Event::Changed(conv.clone(), msg(6, "edited while loading")))));
            drop(a.on_data(Data::Event(Event::Changed(conv.clone(), msg(4, "older edit")))));
            drop(a.on_data(Data::Event(Event::NewMessage(conv.clone(), msg(8, "recent push")))));
            assert!(!a.threads[&conv].during.is_empty());
            drop(a.search_update(SearchMsg::Select(5)));
            assert_eq!(a.search.as_ref().unwrap().selected_id(), Some(5));
            let late = if failed {
                Err(BackendError("stale fetch failed".into()))
            } else {
                Ok((vec![msg(2, "hello from history")], None, Some(2)))
            };
            drop(a.on_data(Data::Around(conv.clone(), request, late)));
            assert!(a.banner.is_none(), "a superseded failure should not interrupt the new selection");
            assert_eq!(a.search.as_ref().unwrap().selected_id(), Some(5));
            assert!(a.msg(&conv, 5).is_some(), "the thread must still show the chosen hit");
            assert_eq!(a.msg(&conv, 6).unwrap().body, Body::Text("edited while loading".into()));
            assert_eq!(a.msg(&conv, 8).unwrap().body, Body::Text("recent push".into()));
            let t = &a.threads[&conv];
            assert_eq!(t.below[&4].body, Body::Text("older edit".into()));
            assert!(t.around.is_none() && t.during.is_empty() && !t.newer);
            assert_eq!(t.cursor, Some(5));
        }
    }

    #[test]
    fn a_loaded_hit_keeps_pushes_held_for_an_unrelated_newer_page() {
        let (mut a, conv) = app_with_thread(true);
        let t = a.threads.get_mut(&conv).unwrap();
        t.newer = true;
        t.newer_cursor = Some(7);
        search(&mut a, "hello");
        page(&mut a, vec![msg(7, "hello again"), msg(5, "Hello there")], 3, None);
        drop(a.load_newer(conv.clone()));
        let request = a.threads[&conv].newer_req;
        drop(a.on_data(Data::Event(Event::NewMessage(conv.clone(), msg(8, "recent push")))));
        drop(a.search_update(SearchMsg::Select(5)));
        drop(a.on_data(Data::Newer(conv.clone(), request, Ok((vec![msg(8, "stale page")], None)))));
        assert_eq!(a.msg(&conv, 8).unwrap().body, Body::Text("recent push".into()));
    }

    #[test]
    fn searches_held_messages_then_history_apart_from_the_thread() {
        let (mut a, conv) = app_with_thread(true);
        let _ = a.search_update(SearchMsg::Toggle);
        let _ = a.search_update(SearchMsg::Input("HELLO".into()));
        let _ = a.search_update(SearchMsg::Submit);
        let s = a.search.as_ref().unwrap();
        assert_eq!(ids(&a), [7, 5]);
        assert_eq!(s.selected, Some(0));
        assert_eq!(s.resume, Some(5));
        // Older history may hold more: the scan runs.
        assert_eq!(s.status, SearchStatus::Running);
        // A scanned page with another hit; the next one is the beginning.
        page(&mut a, vec![msg(2, "hello from the start")], 100, Some(1));
        assert_eq!(ids(&a), [7, 5, 2]);
        assert_eq!(a.search.as_ref().unwrap().scanned, 103);
        let _ = a.on_data(Data::Search(conv.clone(), a.search.as_ref().unwrap().scan, None));
        let s = a.search.as_ref().unwrap();
        assert_eq!(s.status, SearchStatus::Done);
        assert_eq!(s.selected, Some(0));
        assert_eq!(s.highlight(2).map(Query::text), Some("hello"));
        assert_eq!(s.highlight(6), None);
        // The thread holds only what it held.
        assert_eq!(a.threads[&conv].msgs.data.as_ref().unwrap().len(), 3);
        // Enter on the same text moves to older hits, wrapping around; Step(false) goes back.
        let _ = a.search_update(SearchMsg::Submit);
        assert_eq!(a.search.as_ref().unwrap().selected_id(), Some(5));
        let _ = a.search_update(SearchMsg::Step(true));
        let _ = a.search_update(SearchMsg::Step(true));
        assert_eq!(a.search.as_ref().unwrap().selected_id(), Some(7));
        let _ = a.search_update(SearchMsg::Step(false));
        assert_eq!(a.search.as_ref().unwrap().selected_id(), Some(2));
        // Without older history, what is held is all.
        let (mut a, _) = app_with_thread(false);
        let _ = a.search_update(SearchMsg::Toggle);
        let _ = a.search_update(SearchMsg::Input("hello".into()));
        let _ = a.search_update(SearchMsg::Submit);
        assert_eq!(a.search.as_ref().unwrap().status, SearchStatus::Done);
    }

    #[test]
    fn regex_and_sender_selection_filter_held_results_and_keep_pattern_whitespace() {
        let (mut a, conv) = app_with_thread(false);
        let messages = a.threads.get_mut(&conv).unwrap().msgs.data.as_mut().unwrap();
        messages[0] = msg(5, " hello12 ");
        messages[1] = msg(6, " hello34 ");
        messages[1].sender = "bob".into();
        messages[2] = msg(7, " hello56 ");
        messages[2].sender = "carol".into();
        drop(a.update(Msg::SearchRegex(true)));
        drop(a.search_update(SearchMsg::Toggle));
        drop(a.search_update(SearchMsg::Input(r" hello\d+ ".into())));
        drop(a.search_update(SearchMsg::From("@alice, bob".into())));
        drop(a.search_update(SearchMsg::Submit));
        assert_eq!(ids(&a), [6, 5]);
        let search = a.search.as_ref().unwrap();
        assert_eq!(search.input, r" hello\d+ ");
        assert!(search.is_current_input(true));
        assert!(!search.is_current_input(false));
        drop(a.search_update(SearchMsg::Input("[".into())));
        assert!(a.search.as_ref().unwrap().hits.is_empty());
        drop(a.search_update(SearchMsg::Submit));
        let search = a.search.as_ref().unwrap();
        assert!(search.validation_error.is_some());
        assert!(search.query.is_none() && !search.can_continue());
        assert!(search.run.is_none());
        assert_eq!(search.input, "[");
        drop(a.search_update(SearchMsg::Input("hello".into())));
        assert!(a.search.as_ref().unwrap().validation_error.is_none());
    }

    #[test]
    fn editing_local_filters_drops_stale_pages_and_local_regex_keeps_global_settings() {
        let (mut a, _) = app_with_thread(true);
        search(&mut a, "hello");
        let old = a.search.as_ref().unwrap().scan;
        drop(a.search_update(SearchMsg::From("bob".into())));
        let current = a.search.as_ref().unwrap();
        assert!(current.run.is_none() && current.query.is_none() && current.hits.is_empty());
        assert_eq!(current.status, SearchStatus::Idle);
        let stale = SearchPage { hits: vec![msg(2, "hello")], scanned: 1, oldest: None, next: None };
        drop(a.on_data(Data::Search(ConvId("c".into()), old, Some(Ok(stale)))));
        assert!(ids(&a).is_empty());

        drop(a.update(Msg::Filter("global".into())));
        drop(a.all_update(AllMsg::From("alice".into())));
        drop(a.all_update(AllMsg::Start));
        assert!(a.search.is_none());
        let global = a.all.as_ref().unwrap().query.clone();
        let context = a.all.as_ref().unwrap().context();
        drop(a.search_update(SearchMsg::Toggle));
        drop(a.search_update(SearchMsg::Input("hello".into())));
        drop(a.search_update(SearchMsg::From("bob".into())));
        drop(a.search_update(SearchMsg::Submit));
        drop(a.update(Msg::SearchRegex(true)));
        assert!(a.ui.search_regex && !a.ui.all_search_regex);
        assert_eq!(a.all.as_ref().unwrap().query, global);
        assert_eq!(a.all.as_ref().unwrap().context(), context);
        assert_eq!((a.filter.as_str(), a.all_from.as_str()), ("global", "alice"));
        let search = a.search.as_ref().unwrap();
        assert!(search.query.is_none() && search.hits.is_empty());
        assert_eq!((search.input.as_str(), search.from.as_str()), ("hello", "bob"));
    }

    #[test]
    fn left_search_changes_abort_local_search_and_old_controls_cannot_touch_a_new_panel() {
        let (mut a, conv) = app_with_thread(true);
        for change in [Msg::Filter("left".into()), Msg::All(AllMsg::Start),
            Msg::All(AllMsg::From("alice".into())), Msg::AllRegex(true), Msg::All(AllMsg::Close)] {
            a.search = None;
            search(&mut a, "hello");
            let old = a.search.as_ref().unwrap().context();
            let scan = a.search.as_ref().unwrap().scan;
            let (pending, observer) = Task::done(Msg::Ignore).abortable();
            a.search.as_mut().unwrap().run = Some(observer.clone().abort_on_drop());
            assert!(!observer.is_aborted());
            drop(a.update(change));
            assert!(a.search.is_none() && observer.is_aborted());
            drop(a.search_update(SearchMsg::Toggle));
            let current = a.search.as_ref().unwrap().context();
            assert_ne!(old, current);
            let callbacks = [Msg::Search(SearchMsg::Input("stale".into())),
                Msg::Search(SearchMsg::AddFrom("old_sender".into())), Msg::SearchRegex(true),
                Msg::Search(SearchMsg::Close)];
            for callback in callbacks { drop(a.update(Msg::InSearch(old, Box::new(callback)))); }
            let local = a.search.as_ref().unwrap();
            assert_eq!(local.context(), current);
            assert!(local.input.is_empty() && local.from.is_empty() && local.query.is_none());
            let stale = SearchPage { hits: vec![msg(2, "hello")], scanned: 1, oldest: None, next: None };
            drop(a.on_data(Data::Search(conv.clone(), scan, Some(Ok(stale)))));
            assert!(ids(&a).is_empty());
            drop(pending);
        }
    }

    #[test]
    fn sender_picker_appends_without_repeating_an_existing_username() {
        let (mut a, _) = app_with_thread(false);
        drop(a.search_update(SearchMsg::Toggle));
        drop(a.search_update(SearchMsg::From("@Alice".into())));
        drop(a.search_update(SearchMsg::AddFrom("alice".into())));
        drop(a.search_update(SearchMsg::AddFrom("bob".into())));
        assert_eq!(a.search.as_ref().unwrap().from, "@Alice, bob");
    }

    #[test]
    fn sender_chip_actions_keep_the_menu_open_reset_scroll_and_remove_aliases() {
        let (mut a, _) = app_with_thread(false);
        drop(a.search_update(SearchMsg::Toggle));
        drop(a.search_update(SearchMsg::From("@Alice, @me, bob".into())));
        drop(a.search_update(SearchMsg::ToggleFrom));
        drop(a.search_update(SearchMsg::FromScrolled("@Alice, @me, bob".into(), 96.0)));
        assert_eq!(a.search.as_ref().unwrap().from_scroll, 96.0);
        drop(a.search_update(SearchMsg::RemoveFrom("alice".into())));
        let local = a.search.as_ref().unwrap();
        assert!(local.from_open && local.from_scroll == 0.0);
        assert_eq!(local.from, "@me, bob");
        drop(a.search_update(SearchMsg::FromScrolled("@Alice, @me, bob".into(), 96.0)));
        assert_eq!(a.search.as_ref().unwrap().from_scroll, 0.0, "old selection's queued scroll is ignored");
        drop(a.search_update(SearchMsg::RemoveFrom(a.me.clone())));
        drop(a.search_update(SearchMsg::AddFrom("carol".into())));
        assert_eq!(a.search.as_ref().unwrap().from, "bob, carol");
        assert!(a.search.as_ref().unwrap().from_open);
        drop(a.update(Msg::CancelCompose));
        assert!(a.search.is_some() && !a.search.as_ref().unwrap().from_open);
        drop(a.search_update(SearchMsg::FromScrolled("bob, carol".into(), 320.0)));
        assert_eq!(a.search.as_ref().unwrap().from_scroll, 0.0);
        drop(a.search_update(SearchMsg::ToggleFrom));
        drop(a.search_update(SearchMsg::FromScrolled("bob, carol".into(), f32::NAN)));
        assert_eq!(a.search.as_ref().unwrap().from_scroll, 0.0);
        drop(a.search_update(SearchMsg::Input("changed".into())));
        assert!(!a.search.as_ref().unwrap().from_open);
    }

    #[test]
    fn opening_a_modal_closes_the_local_sender_menu_without_changing_its_query() {
        let (mut a, _) = app_with_thread(false);
        search(&mut a, "hello");
        drop(a.search_update(SearchMsg::ToggleFrom));
        let query = a.search.as_ref().unwrap().query.clone();
        assert!(a.search.as_ref().unwrap().from_open);
        drop(a.update(Msg::NewChat(true)));
        assert!(a.has_modal());
        let local = a.search.as_ref().unwrap();
        assert!(!local.from_open && local.from_scroll == 0.0);
        assert_eq!(local.query, query);
    }

    #[test]
    fn stop_drops_the_page_in_flight_and_continue_goes_on() {
        let (mut a, _) = app_with_thread(true);
        let _ = a.search_update(SearchMsg::Toggle);
        let _ = a.search_update(SearchMsg::Input("from:alice".into()));
        let _ = a.search_update(SearchMsg::Submit);
        assert_eq!(ids(&a).len(), 3);
        let stale = a.search.as_ref().unwrap().scan;
        let _ = a.search_update(SearchMsg::Stop);
        let s = a.search.as_ref().unwrap();
        assert_eq!(s.status, SearchStatus::Stopped);
        assert!(s.run.is_none() && s.can_continue());
        // A page of the stopped scan that still arrives is dropped.
        let p = SearchPage { hits: vec![msg(3, "x")], scanned: 100, oldest: None, next: Some(2) };
        let _ = a.on_data(Data::Search(ConvId("c".into()), stale, Some(Ok(p))));
        assert_eq!(ids(&a).len(), 3);
        // Continue: from where it stopped.
        let _ = a.search_update(SearchMsg::Continue);
        let s = a.search.as_ref().unwrap();
        assert_eq!((s.status.clone(), s.resume), (SearchStatus::Running, Some(5)));
        page(&mut a, vec![msg(3, "x")], 100, Some(2));
        assert_eq!(ids(&a), [7, 6, 5, 3]);
        // A failure ends the scan; it can be continued.
        let scan = a.search.as_ref().unwrap().scan;
        let _ = a.on_data(Data::Search(ConvId("c".into()), scan, Some(Err(BackendError("offline".into())))));
        let s = a.search.as_ref().unwrap();
        assert_eq!(s.status, SearchStatus::Failed("offline".into()));
        assert!(s.can_continue());
        // Many hits pause the scan.
        let _ = a.search_update(SearchMsg::Continue);
        let many: Vec<ChatMessage> = (1000..1000 + MAX_HITS as u64).map(|i| msg(i, "x")).collect();
        page(&mut a, many, 300, Some(1));
        assert_eq!(a.search.as_ref().unwrap().status, SearchStatus::Limit);
        // Toggle closes it.
        let _ = a.search_update(SearchMsg::Toggle);
        assert!(a.search.is_none());
    }

    fn search(a: &mut App, text: &str) {
        let _ = a.search_update(SearchMsg::Toggle);
        let _ = a.search_update(SearchMsg::Input(text.into()));
        let _ = a.search_update(SearchMsg::Submit);
    }

    #[test]
    fn pages_of_another_search_or_conversation_are_dropped() {
        let (mut a, conv) = app_with_thread(true);
        search(&mut a, "hello");
        let old = a.search.as_ref().unwrap().scan;
        assert_ne!(old, 0);
        // Closed and reopened (on another conversation, then this one again): a new scan id.
        let _ = a.search_update(SearchMsg::Toggle);
        let other = ConvId("d".into());
        a.threads.insert(other.clone(), {
            let mut t = Thread::default();
            t.msgs.data = Some(vec![msg(1, "hello")]);
            t.more = true;
            t
        });
        a.selected = Some(other.clone());
        search(&mut a, "hello");
        let d_scan = a.search.as_ref().unwrap().scan;
        assert_ne!(d_scan, old);
        // The old scan of "c" (same id space) neither adds hits nor ends this one.
        let p = SearchPage { hits: vec![msg(3, "hello")], scanned: 100, oldest: None, next: None };
        let _ = a.on_data(Data::Search(conv.clone(), old, Some(Ok(p))));
        let _ = a.on_data(Data::Search(conv.clone(), old, None));
        // Nor does a page with this scan's id for another conversation.
        let p = SearchPage { hits: vec![msg(4, "hello")], scanned: 100, oldest: None, next: None };
        let _ = a.on_data(Data::Search(conv, d_scan, Some(Ok(p))));
        let s = a.search.as_ref().unwrap();
        assert_eq!(ids(&a), [1]);
        assert_eq!(s.status, SearchStatus::Running);
    }

    #[test]
    fn new_matching_messages_keep_the_selected_search_hit() {
        let (mut a, conv) = app_with_thread(true);
        search(&mut a, "hello");
        drop(a.search_update(SearchMsg::Select(5)));
        assert_eq!(a.search.as_ref().unwrap().selected_id(), Some(5));
        drop(a.on_event(Event::Changed(conv.clone(), msg(8, "hello, new message"))));
        assert_eq!(ids(&a), [8, 7, 5]);
        assert_eq!(a.search.as_ref().unwrap().selected_id(), Some(5));
        drop(a.on_event(Event::Changed(conv, msg(6, "hello, edited to match"))));
        assert_eq!(ids(&a), [8, 7, 6, 5]);
        assert_eq!(a.search.as_ref().unwrap().selected_id(), Some(5));
    }

    #[test]
    fn rendered_hit_clicks_keep_their_message_after_insertions_removals_or_target_deletion() {
        for change in ["insert-before", "remove-before", "delete-target"] {
            let (mut app, conv) = app_with_thread(false);
            app.inbox.data = Some(vec![super::super::tests::summary(&conv)]);
            let mut chosen = msg(7, "hello chosen message");
            chosen.sender = "chosen_result".into();
            app.threads.get_mut(&conv).unwrap().msgs.data = Some(vec![
                msg(5, "hello older message"), chosen, msg(9, "hello newer message"),
            ]);
            search(&mut app, "hello");
            assert_eq!(ids(&app), [9, 7, 5]);
            let callback = click_rendered_hit(&app, "chosen_result");

            let mut message = match change {
                "insert-before" => msg(11, "hello inserted match"),
                "remove-before" => msg(9, ""),
                _ => msg(7, ""),
            };
            if change != "insert-before" { message.body = Body::Deleted; }
            drop(app.on_event(Event::Changed(conv, message)));
            let expected = if change == "delete-target" { Some(9) } else { Some(7) };
            drop(app.update(callback));
            assert_eq!(app.search.as_ref().unwrap().selected_id(), expected, "{change}");
        }
    }

    #[test]
    fn a_held_local_result_button_cannot_select_its_replacement_after_a_push() {
        use super::super::press_test_util::PointerUi;
        use iced::mouse;
        fn selected(messages: &[Msg]) -> Vec<MsgId> {
            fn id(message: &Msg) -> Option<MsgId> {
                match message {
                    Msg::Search(SearchMsg::Select(id)) => Some(*id),
                    Msg::InConversation(_, inner) | Msg::InSearch(_, inner) => id(inner),
                    _ => None,
                }
            }
            messages.iter().filter_map(id).collect()
        }
        let (mut app, conv) = app_with_thread(false);
        app.inbox.data = Some(vec![super::super::tests::summary(&conv)]);
        let mut pressed = msg(7, "hello chosen");
        pressed.sender = "pressed_result".into();
        app.threads.get_mut(&conv).unwrap().msgs.data = Some(vec![msg(5, "hello older"), pressed, msg(9, "hello newer")]);
        search(&mut app, "hello");
        let mut ui = PointerUi::new();
        let point = ui.label(&app, "pressed_result");
        let messages = ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point);
        assert!(selected(&messages).is_empty());
        let mut deleted = msg(9, "");
        deleted.body = Body::Deleted;
        drop(app.on_data(Data::Event(Event::Changed(conv, deleted))));
        assert_eq!(ids(&app), [7, 5]);

        let messages = ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point);
        assert!(selected(&messages).is_empty(), "the old press must not select a new row: {:?}", selected(&messages));
        let _ = ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point);
        let messages = ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point);
        assert_eq!(selected(&messages), [5], "a fresh click still selects the displayed hit");
    }

    #[test]
    fn hits_follow_edits_deletes_and_explosions() {
        let (mut a, conv) = app_with_thread(true);
        search(&mut a, "hello");
        assert_eq!(ids(&a), [7, 5]);
        // An edit that keeps matching updates the hit; one that does not drops it.
        let _ = a.on_event(Event::Changed(conv.clone(), msg(7, "hello, edited")));
        assert_eq!(a.search.as_ref().unwrap().hits[0].body, Body::Text("hello, edited".into()));
        let _ = a.on_event(Event::Changed(conv.clone(), msg(5, "bye")));
        assert_eq!(ids(&a), [7]);
        // Deleted and exploded messages are no hits; pages fetched before do not bring them back.
        let mut del = msg(7, "");
        del.body = Body::Deleted;
        let _ = a.on_event(Event::Changed(conv.clone(), del));
        assert!(ids(&a).is_empty());
        a.purge_exploded(&conv, 3);
        page(&mut a, vec![msg(3, "hello boom"), msg(2, "hello old"), msg(1, "hello")], 100, Some(1));
        assert_eq!(ids(&a), [2, 1]);
        // A stale page with the deleted message 7 (and an edit since seen) shows the latest.
        let _ = a.on_event(Event::Changed(conv.clone(), msg(1, "hello, newer")));
        assert_eq!(a.search.as_ref().unwrap().hits[1].body, Body::Text("hello, newer".into()));
        page(&mut a, vec![msg(7, "hello again")], 100, Some(1));
        assert_eq!(ids(&a), [2, 1]);
        // Selection stays on its hit when another goes.
        let _ = a.search_update(SearchMsg::Select(1));
        let _ = a.on_event(Event::Changed(conv, msg(2, "nothing")));
        assert_eq!(a.search.as_ref().unwrap().selected_id(), Some(1));
    }

    #[test]
    fn gone_parent_quotes_are_removed_from_search_hits_and_running_edit_overrides() {
        for deleted in [true, false] {
            let (mut app, conv) = app_with_thread(true);
            let mut reply = msg(7, "hello reply body");
            reply.reply_to = Some(ReplyRef { id: 5, parent: Some(("alice".into(), "parent plaintext".into())), warnings: vec![] });
            app.threads.get_mut(&conv).unwrap().msgs.push(reply.clone());
            search(&mut app, "hello");
            drop(app.on_data(Data::Event(Event::Changed(conv.clone(), reply.clone()))));
            assert!(app.search.as_ref().unwrap().changed[&7].as_ref().unwrap().reply_to.as_ref().unwrap().parent.is_some());
            let mut gone = msg(5, "");
            gone.body = if deleted { Body::Deleted } else { Body::Exploded { by: None } };

            drop(app.on_data(Data::Event(Event::Changed(conv.clone(), gone))));

            let search = app.search.as_ref().unwrap();
            assert!(search.hits[0].reply_to.as_ref().unwrap().parent.is_none());
            assert!(search.changed[&7].as_ref().unwrap().reply_to.as_ref().unwrap().parent.is_none());
            app.threads.remove(&conv);
            page(&mut app, vec![reply], 1, None);
            assert!(app.search.as_ref().unwrap().hits[0].reply_to.as_ref().unwrap().parent.is_none());
        }
    }

    #[test]
    fn inactive_searches_follow_hits_without_retaining_a_change_ledger() {
        for status in [SearchStatus::Idle, SearchStatus::Done, SearchStatus::Stopped,
            SearchStatus::Limit, SearchStatus::Failed("offline".into())]
        {
            let (mut a, conv) = app_with_thread(true);
            drop(a.search_update(SearchMsg::Toggle));
            if status != SearchStatus::Idle {
                drop(a.search_update(SearchMsg::Input("hello".into())));
                drop(a.search_update(SearchMsg::Submit));
            }
            let search = a.search.as_mut().unwrap();
            search.halt();
            search.status = status;
            let mut secret = msg(3, "hello, exploding content outside the held thread");
            secret.explode = Some(1_800_000_000_000);
            a.search_follow(&conv, &secret);
            a.search_follow(&conv, &msg(7, "hello, latest edit"));
            a.search_gone(&conv, 3);
            assert!(a.search.as_ref().unwrap().changed.is_empty());
            if a.search.as_ref().unwrap().query.is_some() {
                assert_eq!(a.search.as_ref().unwrap().hits[0].body, Body::Text("hello, latest edit".into()));
                a.search_gone(&conv, 7);
                assert!(!ids(&a).contains(&7));
            }
        }
    }

    #[test]
    fn running_search_keeps_only_matching_ordinary_overrides_and_blocks_stale_pages() {
        let (mut a, conv) = app_with_thread(true);
        search(&mut a, "hello");
        let mut secret = msg(3, "hello, ephemeral plaintext must not be copied");
        secret.explode = Some(1_800_000_000_000);
        a.search_follow(&conv, &secret);
        a.search_follow(&conv, &msg(2, "unrelated private text"));
        a.search_follow(&conv, &msg(1, "hello, current edit"));
        let changes = &a.search.as_ref().unwrap().changed;
        assert!(matches!(changes.get(&3), Some(None)));
        assert!(matches!(changes.get(&2), Some(None)));
        assert!(changes.get(&1).unwrap().is_some());
        page(&mut a, vec![msg(1, "hello, old edit"), msg(2, "hello, old match"), msg(3, "hello, old plaintext")], 3, Some(1));
        assert_eq!(ids(&a), [7, 5, 1]);
        assert_eq!(a.search.as_ref().unwrap().hits[2].body, Body::Text("hello, current edit".into()));
    }

    #[test]
    fn stopping_finishing_failing_and_capping_scans_discard_their_overrides() {
        for end in 0..5 {
            let (mut a, conv) = app_with_thread(true);
            search(&mut a, "hello");
            a.search_follow(&conv, &msg(1, "hello, latest edit"));
            assert!(!a.search.as_ref().unwrap().changed.is_empty());
            let scan = a.search.as_ref().unwrap().scan;
            match end {
                0 => drop(a.search_update(SearchMsg::Stop)),
                1 => drop(a.search_page(conv.clone(), scan, None)),
                2 => drop(a.search_page(conv.clone(), scan, Some(Err(BackendError("offline".into()))))),
                3 => page(&mut a, vec![], 3, None),
                _ => page(&mut a, (100..100 + MAX_HITS as u64).map(|id| msg(id, "hello")).collect(), MAX_HITS, Some(1)),
            }
            let search = a.search.as_ref().unwrap();
            assert!(search.changed.is_empty() && search.run.is_none());
            assert_eq!(search.scan, 0);
            drop(a.search_page(conv.clone(), scan, Some(Ok(SearchPage {
                hits: vec![msg(2, "hello, stale late page")], scanned: 1, oldest: None, next: None,
            }))));
            assert!(!ids(&a).contains(&2));
        }
    }
}
