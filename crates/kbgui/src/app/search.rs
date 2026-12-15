//! Search in the open conversation (Ctrl+F, the official thread search).
//!
//! The official client searches its local message index; we keep no messages on disk, so a
//! search looks at the messages the open thread holds and then scans the conversation's history
//! back, a page at a time (each verified like any other), apart from the thread: the scanned
//! pages are not kept, only the hits (newest first, [`MAX_HITS`] at a time). Stopping drops the
//! page in flight at once; a stopped (or capped) search can be continued from where it stopped.
//! Selecting a hit scrolls the thread to it, loading the history around it if needed.

use std::collections::HashSet;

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
    pub conv: ConvId,
    pub input: String,
    /// The submitted query (its text is highlighted).
    pub query: Option<Query>,
    /// The input `query` came from (Enter on the same text moves to the next hit).
    submitted: String,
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
    /// Scan generation: pages of an earlier scan are dropped.
    scan: u64,
    /// When the scan was (re)started (for the timing log).
    started: Option<std::time::Instant>,
}

impl Search {
    /// Lowercase text to highlight in hit `id`, if it is a hit.
    pub fn highlight(&self, id: MsgId) -> Option<&str> {
        let q = self.query.as_ref()?;
        self.hit_ids.contains(&id).then_some(q.text.as_str())
    }

    /// The text the current query came from.
    pub fn submitted(&self) -> &str {
        &self.submitted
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
        }
    }

    fn log(&self, what: &str) {
        let ms = self.started.map_or(0, |t| t.elapsed().as_millis());
        kbcore::log_debug!("thread search {what}: {} messages scanned, {} hits, {ms} ms", self.scanned, self.hits.len());
    }

    /// Stop the scan (the page in flight is dropped).
    fn halt(&mut self) {
        self.run = None;
        self.scan += 1;
    }
}

#[derive(Debug, Clone)]
pub enum SearchMsg {
    /// Ctrl+F: open (or close) the search bar of the open conversation.
    Toggle,
    Close,
    Input(String),
    /// Enter / the Search button: search, or (same text) move to the next older hit.
    Submit,
    /// Stop scanning.
    Stop,
    /// Go on with a stopped or paused search.
    Continue,
    Select(usize),
    /// The next older (`true`) or newer hit, wrapping around.
    Step(bool),
}

impl App {
    pub fn search_update(&mut self, m: SearchMsg) -> Task<Msg> {
        match m {
            SearchMsg::Toggle => {
                let Some(conv) = self.selected.clone() else {
                    return Task::none();
                };
                if self.search.as_ref().is_some_and(|s| s.conv == conv) {
                    self.search = None;
                    return operation::focus(COMPOSER_ID);
                }
                self.search = Some(Search {
                    conv,
                    input: String::new(),
                    query: None,
                    submitted: String::new(),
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
                    started: None,
                });
                return operation::focus(SEARCH_ID);
            }
            SearchMsg::Close => {
                self.search = None;
                return operation::focus(COMPOSER_ID);
            }
            SearchMsg::Input(s) => {
                if let Some(x) = &mut self.search {
                    x.input = s;
                }
            }
            SearchMsg::Submit => {
                let Some(s) = &mut self.search else {
                    return Task::none();
                };
                if s.input.trim() == s.submitted && s.query.is_some() && !s.hits.is_empty() {
                    return self.search_update(SearchMsg::Step(true));
                }
                let q = Query::parse(&s.input, &self.me);
                if q.is_empty() {
                    return Task::none();
                }
                s.halt();
                s.submitted = s.input.trim().to_string();
                s.query = Some(q);
                s.hits.clear();
                s.hit_ids.clear();
                s.selected = None;
                (s.scanned, s.oldest, s.resume) = (0, None, None);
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
            SearchMsg::Select(i) => return self.search_select(i),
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
    fn search_start(&mut self) -> Task<Msg> {
        let Some(s) = &mut self.search else {
            return Task::none();
        };
        let (Some(q), Some(t)) = (&s.query, self.threads.get(&s.conv)) else {
            return Task::none();
        };
        let held = t.msgs.data.as_deref().filter(|_| !t.newer && !t.msgs.loading());
        if let Some(msgs) = held {
            for m in msgs.iter().rev().filter(|m| search_matches(q, m)) {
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
        let Some(s) = &mut self.search else {
            return Task::none();
        };
        let Some(q) = s.query.clone() else { return Task::none() };
        s.halt();
        s.status = SearchStatus::Running;
        s.hits_at_start = s.hits.len();
        s.started = Some(std::time::Instant::now());
        let scan = s.scan;
        let stream = self.backend.search(s.conv.clone(), q, s.resume);
        let pages = stream
            .map(move |p| Msg::Data(g, Box::new(Data::Search(scan, Some(p)))))
            .chain(iced::futures::stream::once(async move { Msg::Data(g, Box::new(Data::Search(scan, None))) }));
        let (task, handle) = Task::stream(pages).abortable();
        s.run = Some(handle.abort_on_drop());
        task
    }

    /// A scanned page (of scan generation `scan`), or the end of the scan (`None`).
    pub(super) fn search_page(&mut self, scan: u64, page: Option<Result<SearchPage, BackendError>>) -> Task<Msg> {
        let Some(s) = self.search.as_mut().filter(|s| s.scan == scan && s.status == SearchStatus::Running) else {
            return Task::none();
        };
        let Some(q) = s.query.clone() else { return Task::none() };
        match page {
            None => {
                s.run = None;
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
                // The scan comes back from the server: the thread's own state of a message
                // wins (it follows pushes).
                for m in p.hits {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(id: MsgId, text: &str) -> ChatMessage {
        ChatMessage {
            id,
            sender: "alice".into(),
            sender_device: String::new(),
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

    fn ids(a: &App) -> Vec<MsgId> {
        a.search.as_ref().unwrap().hits.iter().map(|m| m.id).collect()
    }

    fn page(a: &mut App, hits: Vec<ChatMessage>, scanned: usize, next: Option<MsgId>) {
        let scan = a.search.as_ref().unwrap().scan;
        let oldest = hits.first().map(|m| m.ts);
        let p = SearchPage { hits, scanned, oldest, next };
        let _ = a.on_data(Data::Search(scan, Some(Ok(p))));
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
        let _ = a.on_data(Data::Search(a.search.as_ref().unwrap().scan, None));
        let s = a.search.as_ref().unwrap();
        assert_eq!(s.status, SearchStatus::Done);
        assert_eq!(s.selected, Some(0));
        assert_eq!(s.highlight(2), Some("hello"));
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
        let _ = a.on_data(Data::Search(stale, Some(Ok(p))));
        assert_eq!(ids(&a).len(), 3);
        // Continue: from where it stopped.
        let _ = a.search_update(SearchMsg::Continue);
        let s = a.search.as_ref().unwrap();
        assert_eq!((s.status.clone(), s.resume), (SearchStatus::Running, Some(5)));
        page(&mut a, vec![msg(3, "x")], 100, Some(2));
        assert_eq!(ids(&a), [7, 6, 5, 3]);
        // A failure ends the scan; it can be continued.
        let scan = a.search.as_ref().unwrap().scan;
        let _ = a.on_data(Data::Search(scan, Some(Err(BackendError("offline".into())))));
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
}
