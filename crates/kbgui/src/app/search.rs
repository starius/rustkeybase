//! Search in the open conversation (Ctrl+F, the official thread search).
//!
//! The official client searches its local message index; we keep no messages on disk, so a
//! search scans the verified messages loaded in memory and then pages back through the
//! conversation's history (the thread's own older pages, verified like any other) until it has
//! [`MAX_HITS`] hits or reaches the beginning. It can be stopped at any time. Hits are newest
//! first; selecting one scrolls the thread to it.

use iced::Rectangle;
use iced::advanced::widget::{Id, Operation, operation::Outcome};
use iced::widget::operation;
use kbcore::search::Query;

use super::*;

pub const SEARCH_ID: &str = "thread-search";
/// The scrollable list of hits.
pub const RESULTS_ID: &str = "thread-search-results";
/// Stop paging back once there are this many hits.
pub const MAX_HITS: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchStatus {
    /// Nothing searched yet (or the query was edited since).
    Idle,
    /// Paging back through history.
    Running,
    /// Searched everything loaded, back to the beginning or up to [`MAX_HITS`].
    Done,
    /// Stopped by the user before the beginning was reached.
    Stopped,
    /// Loading an older page failed.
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
    /// Matching message ids, newest first.
    pub hits: Vec<MsgId>,
    pub selected: Option<usize>,
    pub status: SearchStatus,
    /// Messages scanned and the oldest time reached (progress).
    pub scanned: usize,
    pub oldest: Option<Timestamp>,
}

impl Search {
    /// Lowercase text to highlight in hit `id`, if it is a hit.
    pub fn highlight(&self, id: MsgId) -> Option<&str> {
        let q = self.query.as_ref()?;
        self.hits.contains(&id).then_some(q.text.as_str())
    }

    pub fn selected_id(&self) -> Option<MsgId> {
        self.selected.and_then(|i| self.hits.get(i)).copied()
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
    /// Stop paging back.
    Stop,
    Select(usize),
    /// The next older (`true`) or newer hit, wrapping around.
    Step(bool),
    /// Where the selected message is: (message, viewport, content) bounds.
    Located(MsgId, Rectangle, Rectangle, Rectangle),
}

/// The widget id of a message row (for scrolling to it).
pub fn msg_widget_id(id: MsgId) -> Id {
    Id::from(format!("msg-{id}"))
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
                    selected: None,
                    status: SearchStatus::Idle,
                    scanned: 0,
                    oldest: None,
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
                s.submitted = s.input.trim().to_string();
                s.query = Some(q);
                s.hits.clear();
                s.selected = None;
                s.status = SearchStatus::Running;
                return self.search_scan();
            }
            SearchMsg::Stop => {
                if let Some(s) = self
                    .search
                    .as_mut()
                    .filter(|s| s.status == SearchStatus::Running)
                {
                    s.status = SearchStatus::Stopped;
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
            SearchMsg::Located(id, msg, view, content) => {
                if self.search.as_ref().and_then(Search::selected_id) != Some(id) {
                    return Task::none();
                }
                // Bottom-anchored: the offset is the distance from the bottom. Center the
                // message in the viewport.
                let top = (msg.y - content.y) + msg.height / 2.0 - view.height / 2.0;
                let max = (content.height - view.height).max(0.0);
                let from_bottom = (content.height - view.height - top).clamp(0.0, max);
                let to = scrollable::AbsoluteOffset {
                    x: None,
                    y: Some(from_bottom),
                };
                return operation::scroll_to(THREAD_ID, to);
            }
        }
        Task::none()
    }

    fn search_select(&mut self, i: usize) -> Task<Msg> {
        let Some(s) = &mut self.search else {
            return Task::none();
        };
        let Some(&id) = s.hits.get(i) else {
            return Task::none();
        };
        s.selected = Some(i);
        // Keep the chosen row of the hit list in view.
        let y = if s.hits.len() > 1 { i as f32 / (s.hits.len() - 1) as f32 } else { 0.0 };
        let follow = operation::snap_to(RESULTS_ID, scrollable::RelativeOffset { x: None, y: Some(y) });
        Task::batch([locate(id), follow])
    }

    /// Rescan the loaded thread for the running search; page back if more hits may exist.
    fn search_scan(&mut self) -> Task<Msg> {
        let Some(s) = &mut self.search else {
            return Task::none();
        };
        let (Some(q), Some(t)) = (&s.query, self.threads.get(&s.conv)) else {
            return Task::none();
        };
        let msgs = t.msgs.data.as_deref().unwrap_or_default();
        let before = s.selected_id();
        s.hits = msgs
            .iter()
            .rev()
            .filter(|m| matches(q, m))
            .map(|m| m.id)
            .collect();
        s.scanned = msgs.len();
        s.oldest = msgs.first().map(|m| m.ts);
        s.selected = before.and_then(|b| s.hits.iter().position(|h| *h == b));
        let first_hit = s.selected.is_none() && !s.hits.is_empty();
        if s.status == SearchStatus::Running {
            let reached = s.oldest.is_some_and(|o| !q.reaches(o));
            if s.hits.len() >= MAX_HITS || !t.more || reached {
                s.status = SearchStatus::Done;
            }
        }
        let running = s.status == SearchStatus::Running;
        let conv = s.conv.clone();
        // The first hit is selected as soon as there is one (as the official client does).
        let jump = if first_hit {
            self.search_select(0)
        } else {
            Task::none()
        };
        let more = if running {
            self.load_older(conv)
        } else {
            Task::none()
        };
        Task::batch([jump, more])
    }

    /// The thread of `conv` changed (an older page or a reload): continue a running search.
    pub(crate) fn search_thread_changed(&mut self, conv: &ConvId) -> Task<Msg> {
        let Some(s) = &mut self.search else {
            return Task::none();
        };
        if &s.conv != conv || s.query.is_none() {
            return Task::none();
        }
        if let Some(e) = self.threads.get(conv).and_then(|t| t.older_error.clone())
            && s.status == SearchStatus::Running
        {
            s.status = SearchStatus::Failed(e);
            return Task::none();
        }
        self.search_scan()
    }
}

/// The search's matching on GUI messages (a text, or an attachment's caption or filename).
fn matches(q: &Query, m: &ChatMessage) -> bool {
    // Exploding messages are never results (their text must not outlive them in the list).
    if m.explode.is_some() {
        return false;
    }
    let text = match &m.body {
        Body::Text(t) => t.as_str(),
        Body::Attachment(a) if a.title.is_empty() => a.filename.as_str(),
        Body::Attachment(a) => a.title.as_str(),
        _ => return false,
    };
    q.matches_text(&m.sender, m.ts, text)
}

/// Find message `id`'s row in the thread and report where it is.
fn locate(id: MsgId) -> Task<Msg> {
    struct Locate {
        target: Id,
        scroll: Id,
        msg: Option<Rectangle>,
        view: Option<(Rectangle, Rectangle)>,
    }
    impl Operation<(Rectangle, Rectangle, Rectangle)> for Locate {
        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn Operation<(Rectangle, Rectangle, Rectangle)>),
        ) {
            operate(self);
        }
        fn container(&mut self, id: Option<&Id>, bounds: Rectangle) {
            if id == Some(&self.target) {
                self.msg = Some(bounds);
            }
        }
        fn scrollable(
            &mut self,
            id: Option<&Id>,
            bounds: Rectangle,
            content: Rectangle,
            _translation: iced::Vector,
            _state: &mut dyn iced::advanced::widget::operation::Scrollable,
        ) {
            if id == Some(&self.scroll) {
                self.view = Some((bounds, content));
            }
        }
        fn finish(&self) -> Outcome<(Rectangle, Rectangle, Rectangle)> {
            match (self.msg, self.view) {
                (Some(m), Some((v, c))) => Outcome::Some((m, v, c)),
                _ => Outcome::None,
            }
        }
    }
    let op = Locate {
        target: msg_widget_id(id),
        scroll: Id::new(THREAD_ID),
        msg: None,
        view: None,
    };
    iced::advanced::widget::operate(op)
        .map(move |(m, v, c)| Msg::Search(SearchMsg::Located(id, m, v, c)))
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
        a.me = "me".into();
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
    fn searches_loaded_messages_then_pages_back_until_done() {
        let (mut a, conv) = app_with_thread(true);
        let _ = a.search_update(SearchMsg::Toggle);
        let _ = a.search_update(SearchMsg::Input("HELLO".into()));
        let _ = a.search_update(SearchMsg::Submit);
        let s = a.search.as_ref().unwrap();
        assert_eq!(s.hits, vec![7, 5]);
        assert_eq!(s.selected, Some(0));
        // Older history may hold more: still running (an older page is requested by the
        // thread pager when there is a session).
        assert_eq!(s.status, SearchStatus::Running);
        // An older page arrives with another hit and the beginning.
        let t = a.threads.get_mut(&conv).unwrap();
        t.msgs
            .data
            .as_mut()
            .unwrap()
            .insert(0, msg(2, "hello from the start"));
        t.more = false;
        let _ = a.search_thread_changed(&conv);
        let s = a.search.as_ref().unwrap();
        assert_eq!(s.hits, vec![7, 5, 2]);
        assert_eq!(s.status, SearchStatus::Done);
        assert_eq!(s.selected, Some(0));
        assert_eq!(s.highlight(5), Some("hello"));
        assert_eq!(s.highlight(6), None);
        // Enter on the same text moves to older hits, wrapping around; Step(false) goes back.
        let _ = a.search_update(SearchMsg::Submit);
        assert_eq!(a.search.as_ref().unwrap().selected_id(), Some(5));
        let _ = a.search_update(SearchMsg::Step(true));
        let _ = a.search_update(SearchMsg::Step(true));
        assert_eq!(a.search.as_ref().unwrap().selected_id(), Some(7));
        let _ = a.search_update(SearchMsg::Step(false));
        assert_eq!(a.search.as_ref().unwrap().selected_id(), Some(2));
    }

    #[test]
    fn stop_and_failures_end_paging() {
        let (mut a, conv) = app_with_thread(true);
        let _ = a.search_update(SearchMsg::Toggle);
        let _ = a.search_update(SearchMsg::Input("from:alice".into()));
        let _ = a.search_update(SearchMsg::Submit);
        assert_eq!(a.search.as_ref().unwrap().hits.len(), 3);
        let _ = a.search_update(SearchMsg::Stop);
        assert_eq!(a.search.as_ref().unwrap().status, SearchStatus::Stopped);
        // A page that still arrives is scanned, but paging does not go on.
        let _ = a.search_thread_changed(&conv);
        assert_eq!(a.search.as_ref().unwrap().status, SearchStatus::Stopped);
        // A new search that fails to page back reports it.
        let _ = a.search_update(SearchMsg::Input("again".into()));
        let _ = a.search_update(SearchMsg::Submit);
        a.threads.get_mut(&conv).unwrap().older_error = Some("offline".into());
        let _ = a.search_thread_changed(&conv);
        assert_eq!(
            a.search.as_ref().unwrap().status,
            SearchStatus::Failed("offline".into())
        );
        // Toggle closes it.
        let _ = a.search_update(SearchMsg::Toggle);
        assert!(a.search.is_none());
    }
}
