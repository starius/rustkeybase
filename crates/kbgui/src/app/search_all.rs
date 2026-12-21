//! Search across all conversations, from the inbox's search box (the official inbox search:
//! conversation names as you type, and below them the messages). Enter (or "Search messages
//! for …") runs `Backend::search_all`: the message cache first, then the server, a few
//! conversations at a time (`kbcore::search::all`). Hits stream in, grouped per conversation
//! (newest first; conversations by their newest hit). Only a short excerpt of each hit is
//! kept, wiped when the results go. Stop drops the search at once; Continue goes on from where
//! every conversation stood (also after the hit limit). Esc or clearing the box returns to the
//! inbox. Clicking a hit opens its conversation at the message.

use std::collections::{HashMap, VecDeque};

use kbcore::search::Query;
use kbcore::search::all::TOTAL;

use super::*;

/// Characters of a hit's excerpt (about two lines of the inbox column; the match starts in
/// its first quarter).
const SNIPPET: usize = 64;
/// Changes remembered while a search runs (the oldest go first).
const MAX_CHANGED: usize = 1000;

/// What a message changed into while a search ran, as the search shows it: no text beyond a
/// hit's excerpt.
#[derive(Debug, Clone)]
enum Changed {
    /// Deleted or exploded.
    Gone,
    /// No longer a hit.
    NoHit,
    Hit(AllHit),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllStatus {
    Running(AllPhase),
    /// Every conversation searched.
    Done,
    /// Paused at the hit limit.
    Limit,
    Stopped,
    /// The search could not start.
    Failed(String),
}

/// A hit: what its row shows, no more (the excerpt is wiped when dropped).
#[derive(Debug, Clone)]
pub struct AllHit {
    pub id: MsgId,
    pub sender: String,
    pub ts: Timestamp,
    pub snippet: Zeroizing<String>,
    /// Visible intersections of original matches, in the excerpt's UTF-8 bytes.
    pub ranges: Vec<(usize, usize)>,
    /// Stable widget identity within this query, independent of streamed row order.
    pub selection_key: u32,
    pub warning: Option<String>,
}

/// One conversation's hits, newest first.
#[derive(Debug, Clone)]
pub struct AllGroup {
    pub conv: ConvId,
    pub hits: Vec<AllHit>,
    /// Searching it failed (why).
    pub failed: Option<String>,
}

impl AllGroup {
    fn newest(&self) -> Timestamp {
        self.hits.first().map_or(0, |h| h.ts)
    }
}

#[derive(Debug)]
pub struct AllSearch {
    /// The text searched for (the inbox box, trimmed).
    pub text: String,
    /// Dedicated sender selection captured with this query.
    pub from: String,
    pub query: Query,
    /// Stable for this query, including stopped/completed scans and continuations.
    context: u64,
    pub selected: Option<(ConvId, MsgId)>,
    next_hit_key: u32,
    /// Conversations with hits (or a failure), by their newest hit.
    pub groups: Vec<AllGroup>,
    pub status: AllStatus,
    /// Every conversation and where it stands (empty until the search has its list).
    pub plan: AllPlan,
    /// Messages searched, and (online) the oldest time reached.
    pub scanned: usize,
    pub oldest: Option<Timestamp>,
    /// Hits after which the running search pauses.
    limit: usize,
    /// Messages changed while the search runs: they win over pages fetched before the change
    /// (kept only while it runs, at most [`MAX_CHANGED`], in `changed_order`).
    changed: HashMap<(ConvId, MsgId), Changed>,
    changed_order: VecDeque<(ConvId, MsgId)>,
    /// More changes came than are remembered: the running search is restarted from where it
    /// stands (pages fetched before are dropped with it), see [`App::all_rescan`].
    rescan: bool,
    run: Option<iced::task::Handle>,
    /// The running search's request id (0: none): events of any other are dropped.
    id: u64,
    started: std::time::Instant,
}

impl AllSearch {
    pub(crate) fn context(&self) -> u64 { self.context }

    pub fn hits(&self) -> usize {
        self.groups.iter().map(|g| g.hits.len()).sum()
    }

    pub fn running(&self) -> bool {
        matches!(self.status, AllStatus::Running(_))
    }

    /// Stopped, paused, or with conversations that failed: it can go on.
    pub fn can_continue(&self) -> bool {
        match self.status {
            AllStatus::Stopped | AllStatus::Limit => true,
            AllStatus::Done => self.plan.convs.iter().any(|c| c.failed),
            _ => false,
        }
    }

    /// The conversation stopped at [`PER_CONV`] hits (more are found in it).
    pub fn capped(&self, conv: &ConvId) -> bool {
        self.plan.convs.iter().any(|c| c.conv == conv.0 && c.capped)
    }

    /// (conversations searched, all) in the current phase.
    pub fn progress(&self) -> (usize, usize) {
        let phase = match self.status {
            AllStatus::Running(p) => p,
            _ => AllPhase::Online,
        };
        (self.plan.searched(phase), self.plan.convs.len())
    }

    /// The search stops running: what it remembered of changes goes (a continued search
    /// fetches its pages afresh).
    fn halt(&mut self) {
        self.run = None;
        self.id = 0;
        self.changed.clear();
        self.changed_order.clear();
    }

    /// Remember a change while the search runs. Past [`MAX_CHANGED`] none is forgotten:
    /// the search is to be restarted instead, so no page fetched before a forgotten change
    /// can bring back what it changed.
    fn note(&mut self, key: (ConvId, MsgId), c: Changed) {
        if !self.running() || self.rescan {
            return;
        }
        if self.changed.insert(key.clone(), c).is_none() {
            self.changed_order.push_back(key);
            if self.changed_order.len() > MAX_CHANGED {
                self.changed.clear();
                self.changed_order.clear();
                self.rescan = true;
            }
        }
    }

    fn group(&mut self, conv: &ConvId) -> &mut AllGroup {
        let i = match self.groups.iter().position(|g| &g.conv == conv) {
            Some(i) => i,
            None => {
                self.groups.push(AllGroup { conv: conv.clone(), hits: Vec::new(), failed: None });
                self.groups.len() - 1
            }
        };
        &mut self.groups[i]
    }

    fn add(&mut self, conv: &ConvId, mut h: AllHit) {
        if self.groups.iter().filter(|g| &g.conv == conv).flat_map(|g| &g.hits).any(|hit| hit.id == h.id) {
            return;
        }
        let Some(next) = self.next_hit_key.checked_add(1) else { return };
        h.selection_key = self.next_hit_key;
        self.next_hit_key = next;
        let g = self.group(conv);
        if let Err(at) = g.hits.binary_search_by(|x| h.id.cmp(&x.id)) {
            g.hits.insert(at, h);
        }
    }

    pub(super) fn purge_history(&mut self, conv: &ConvId, upto: MsgId) {
        self.selected.take_if(|(c, id)| c == conv && *id < upto);
        self.changed.retain(|(c, id), _| c != conv || *id >= upto);
        self.changed_order.retain(|(c, id)| c != conv || *id >= upto);
        if let Some(g) = self.groups.iter_mut().find(|g| &g.conv == conv) {
            g.hits.retain(|hit| hit.id >= upto);
        }
        self.groups.retain(|g| !g.hits.is_empty() || g.failed.is_some());
    }

    fn remove(&mut self, conv: &ConvId, id: MsgId) {
        if self.selected.as_ref().is_some_and(|(c, selected)| c == conv && *selected == id) {
            self.selected = None;
        }
        if let Some(g) = self.groups.iter_mut().find(|g| &g.conv == conv) {
            g.hits.retain(|h| h.id != id);
        }
        self.groups.retain(|g| !g.hits.is_empty() || g.failed.is_some());
    }

    /// Conversations by their newest hit; failed ones without hits last.
    fn sort(&mut self) {
        self.groups.sort_by_key(|g| std::cmp::Reverse(g.newest()));
    }

    fn log(&self, what: &str) {
        let (n, all) = self.progress();
        kbcore::log_debug!(
            "search across conversations {what}: {n}/{all} conversations, {} messages, {} hits, {} ms",
            self.scanned,
            self.hits(),
            self.started.elapsed().as_millis()
        );
    }
}

/// The row of hit `m` (its text kept only as an excerpt around the match).
fn hit(q: &Query, m: &ChatMessage) -> AllHit {
    let text = match &m.body {
        Body::Text(t) => t.as_str(),
        Body::Attachment(a) if a.title.is_empty() => a.filename.as_str(),
        Body::Attachment(a) => a.title.as_str(),
        _ => "",
    };
    let excerpt = q.excerpt(text, SNIPPET);
    AllHit {
        id: m.id,
        sender: m.sender.clone(),
        ts: m.ts,
        snippet: Zeroizing::new(excerpt.text),
        ranges: excerpt.ranges,
        selection_key: 0,
        warning: match &m.verification {
            Verification::Warning(w) => Some(w.clone()),
            Verification::Verified => None,
        },
    }
}

/// Whether `m` is a hit of `q` (deleted and exploded messages never are).
fn shows(q: &Query, m: &ChatMessage) -> bool {
    !matches!(m.body, Body::Deleted | Body::Exploded { .. }) && search_matches(q, m)
}

#[derive(Debug, Clone)]
pub enum AllMsg {
    /// Rendered results retain the query that produced them, even after its scan ends.
    ForSearch(u64, Box<AllMsg>),
    /// Enter in the inbox search box, or "Search messages for …".
    Start,
    From(String),
    ToggleFrom,
    CloseFrom,
    FromScrolled(String, f32),
    AddFrom(String),
    RemoveFrom(String),
    Stop,
    Continue,
    /// Open a hit: its conversation, at the message.
    Open(ConvId, MsgId),
    /// More hits of a conversation: its own search, with this query.
    More(ConvId),
    /// Back to the inbox (Esc).
    Close,
}

impl App {
    pub(crate) fn all_input_current(&self, search: &AllSearch) -> bool {
        search.text == super::search::search_input(&self.filter, self.ui.all_search_regex)
            && search.from == self.all_from.trim()
            && search.query.is_regex() == self.ui.all_search_regex
    }

    pub(crate) fn all_text_is_empty(&self) -> bool {
        super::search::search_input(&self.filter, self.ui.all_search_regex).is_empty()
    }

    pub(crate) fn has_all_input(&self) -> bool {
        self.all_options_open || !self.all_text_is_empty() || !self.all_from.trim().is_empty() || self.all.is_some() || self.all_error.is_some()
    }

    pub(crate) fn all_options_visible(&self) -> bool {
        self.all_options_open || self.all.is_some() || self.all_error.is_some()
    }

    /// Both search scopes use this context to paint matches in the open conversation.
    pub(crate) fn message_search_query(&self, conv: &ConvId, id: MsgId) -> Option<&Query> {
        if let Some(search) = self.search.as_ref().filter(|s| &s.conv == conv) {
            return search.highlight(id);
        }
        let all = self.all.as_ref()?;
        if !all.selected.as_ref().is_some_and(|(selected, _)| selected == conv) { return None; }
        all.groups.iter().filter(|g| &g.conv == conv).flat_map(|g| &g.hits)
            .any(|h| h.id == id).then_some(&all.query)
    }

    pub(crate) fn message_search_selected(&self, conv: &ConvId, id: MsgId) -> bool {
        if let Some(search) = self.search.as_ref().filter(|s| &s.conv == conv) {
            return search.selected_id() == Some(id);
        }
        self.all.as_ref().and_then(|a| a.selected.as_ref())
            .is_some_and(|(selected, hit)| selected == conv && *hit == id)
    }

    /// The header's clear action also works before a message search is submitted.
    pub(crate) fn all_clear_message(&self) -> Option<Msg> {
        (!self.filter.is_empty() || !self.all_from.is_empty() || self.all_options_visible())
            .then(|| Msg::SearchOptions(self.search_options_generation(), Box::new(Msg::All(AllMsg::Close))))
    }

    /// Changing the left search always ends the separate conversation search.
    fn close_local_for_global(&mut self) {
        self.search = None;
        self.filter_active = true;
    }

    pub(super) fn set_all_search_regex(&mut self, on: bool) {
        if self.ui.all_search_regex == on { return; }
        self.close_local_for_global();
        self.ui.all_search_regex = on;
        self.save_ui();
        self.all = None;
        self.all_error = None;
        self.all_from_open = false;
        self.all_from_scroll = 0.0;
    }

    fn change_all_senders(&mut self, from: String) -> Task<Msg> {
        if from == self.all_from { return Task::none(); }
        let open = self.all_from_open;
        let task = self.all_update(AllMsg::From(from));
        self.all_from_open = open;
        self.all_from_scroll = 0.0;
        task
    }

    pub fn all_update(&mut self, m: AllMsg) -> Task<Msg> {
        match m {
            AllMsg::From(from) => {
                self.close_local_for_global();
                self.all_from_open = false;
                self.all_from_scroll = 0.0;
                self.all = None;
                self.all_error = None;
                self.all_from = from;
                self.filter_active = true;
            }
            AllMsg::ToggleFrom => {
                self.filter_active = true;
                self.close_local_for_global();
                self.all_from_open = !self.all_from_open;
                self.all_from_scroll = 0.0;
            }
            AllMsg::CloseFrom => {
                self.all_from_open = false;
                self.all_from_scroll = 0.0;
            }
            AllMsg::FromScrolled(from, y) => {
                if self.all_from_open && self.all_from == from { self.all_from_scroll = if y.is_finite() { y.max(0.0) } else { 0.0 }; }
            }
            AllMsg::AddFrom(user) => {
                let from = super::search::append_sender(&self.all_from, &user);
                return self.change_all_senders(from);
            }
            AllMsg::RemoveFrom(user) => {
                let from = super::search::remove_sender(&self.all_from, &user, &self.me);
                return self.change_all_senders(from);
            }
            AllMsg::ForSearch(context, message)
                if !self.secret_clip.closing && matches!(self.screen, Screen::Main)
                    && self.session.is_some() && self.all.as_ref().is_some_and(|a| a.context == context) => {
                return self.all_update(*message);
            }
            AllMsg::ForSearch(..) => {},
            AllMsg::Start => {
                self.close_local_for_global();
                self.all_from_open = false;
                self.all_from_scroll = 0.0;
                self.all_options_open = true;
                self.filter_active = true;
                let text = super::search::search_input(&self.filter, self.ui.all_search_regex).to_string();
                let q = match Query::parse_with_options(&text, &self.me, self.ui.all_search_regex, &self.all_from) {
                    Ok(query) => query,
                    Err(error) => {
                        self.all = None;
                        self.all_error = Some(error);
                        return Task::none();
                    }
                };
                self.all_error = None;
                if q.is_empty() {
                    return Task::none();
                }
                if self.all.as_ref().is_some_and(|a| self.all_input_current(a) && (a.running() || a.can_continue())) {
                    return match self.all.as_ref().is_some_and(AllSearch::running) {
                        true => Task::none(),
                        false => self.all_update(AllMsg::Continue),
                    };
                }
                let context = self.req();
                self.all = Some(AllSearch {
                    text,
                    from: self.all_from.trim().to_string(),
                    query: q,
                    context,
                    selected: None,
                    next_hit_key: 0,
                    groups: Vec::new(),
                    status: AllStatus::Running(AllPhase::Cached),
                    plan: AllPlan::default(),
                    scanned: 0,
                    oldest: None,
                    limit: TOTAL,
                    changed: HashMap::new(),
                    changed_order: VecDeque::new(),
                    rescan: false,
                    run: None,
                    id: 0,
                    started: std::time::Instant::now(),
                });
                return self.all_run(None);
            }
            AllMsg::Stop => {
                if let Some(a) = self.all.as_mut().filter(|a| a.running()) {
                    a.halt();
                    a.status = AllStatus::Stopped;
                    a.log("stopped");
                }
            }
            AllMsg::Continue => {
                self.close_local_for_global();
                let Some(a) = self.all.as_mut().filter(|a| a.can_continue()) else { return Task::none() };
                a.limit = a.plan.hits().max(a.hits()) + TOTAL;
                // Failed conversations are tried again.
                for g in &mut a.groups {
                    g.failed = None;
                }
                a.groups.retain(|g| !g.hits.is_empty());
                let plan = (!a.plan.convs.is_empty()).then(|| a.plan.clone());
                return self.all_run(plan);
            }
            AllMsg::Open(conv, id) => {
                let Some(context) = self.all.as_ref().filter(|a| a.groups.iter().any(|g| g.conv == conv && g.hits.iter().any(|h| h.id == id)))
                    .map(|a| a.context) else { return Task::none() };
                if self.conv(&conv).is_none() {
                    return self.show_toast("Not in your conversations");
                }
                self.pending_jump = Some((conv.clone(), links::Landing::Message(id)));
                let generation = self.session.as_ref().map(|s| s.generation);
                let select = self.update(Msg::Select(conv.clone()));
                if self.secret_clip.closing || !matches!(self.screen, Screen::Main)
                    || self.session.as_ref().map(|s| s.generation) != generation || generation.is_none()
                    || self.selected.as_ref() != Some(&conv)
                    || self.all.as_ref().is_none_or(|a| a.context != context) {
                    return select;
                }
                // This explicit global-result selection supersedes an older local query.
                self.search = None;
                self.all.as_mut().expect("context checked above").selected = Some((conv, id));
                return Task::batch([select, self.try_pending_jump()]);
            }
            AllMsg::More(conv) => {
                let Some((text, from, query)) = self.all.as_ref().filter(|a| self.all_input_current(a))
                    .map(|a| (a.text.clone(), a.from.clone(), a.query.clone())) else { return Task::none() };
                if self.conv(&conv).is_none() {
                    return self.show_toast("Not in your conversations");
                }
                let select = self.update(Msg::SelectForSearch(conv.clone()));
                if self.session.is_none() || !matches!(self.screen, Screen::Main)
                    || self.secret_clip.closing || self.selected.as_ref() != Some(&conv) {
                    return select;
                }
                let focus = if self.search.as_ref().is_none_or(|s| s.conv != conv) {
                    self.search_update(SearchMsg::Toggle)
                } else {
                    operation::focus(SEARCH_ID)
                };
                self.filter_active = false;
                self.set_search_regex(query.is_regex());
                let Some(search) = &mut self.search else { return select };
                search.replace_query(text, from, query);
                let run = self.search_start();
                return Task::batch([select, focus, run]);
            }
            AllMsg::Close => {
                self.close_local_for_global();
                self.filter.clear();
                self.all_from.zeroize();
                self.all_from_open = false;
                self.all_from_scroll = 0.0;
                self.all_error = None;
                self.all_options_open = false;
                self.all = None;
                self.filter_active = false;
            }
        }
        Task::none()
    }

    /// Restart a search that saw more changes than it remembers: its stream (and every page
    /// fetched before) is dropped, and it goes on from where each conversation stands.
    pub(super) fn all_rescan(&mut self) -> Task<Msg> {
        let Some(a) = self.all.as_mut().filter(|a| a.rescan) else { return Task::none() };
        a.rescan = false;
        if !a.running() {
            return Task::none();
        }
        kbcore::log_debug!("search across conversations: restarted after many changes");
        let plan = (!a.plan.convs.is_empty()).then(|| a.plan.clone());
        self.all_run(plan)
    }

    /// The inbox search box changed: a message search for another text goes.
    pub(super) fn all_filter_changed(&mut self) {
        self.close_local_for_global();
        self.all_from_open = false;
        self.all_from_scroll = 0.0;
        self.filter_active = true;
        self.all_error = None;
        if self.all.as_ref().is_some_and(|a| !self.all_input_current(a)) {
            self.all = None;
        }
    }

    /// Run (or go on with) the search.
    fn all_run(&mut self, plan: Option<AllPlan>) -> Task<Msg> {
        let Some(sess) = &self.session else { return Task::none() };
        let g = sess.generation;
        let id = self.req();
        let Some(a) = &mut self.all else { return Task::none() };
        a.halt();
        a.id = id;
        a.status = AllStatus::Running(AllPhase::Cached);
        a.started = std::time::Instant::now();
        let stream = self.backend.search_all(a.query.clone(), plan, a.limit);
        let events = stream
            .map(move |e| Msg::Data(g, Box::new(Data::All(id, Some(e)))))
            .chain(iced::futures::stream::once(async move { Msg::Data(g, Box::new(Data::All(id, None))) }));
        let (task, handle) = Task::stream(events).abortable();
        a.run = Some(handle.abort_on_drop());
        task
    }

    /// An event of search `id` (`None`: its stream ended).
    pub(super) fn all_event(&mut self, id: u64, ev: Option<AllEvent>) {
        let (exploded, deleted) = (&self.exploded, &self.deleted);
        let threads = &self.threads;
        let Some(a) = self.all.as_mut().filter(|a| a.id == id && id != 0) else { return };
        match ev {
            None => {
                if a.running() {
                    // Ended without saying how: as stopped (it can go on).
                    a.halt();
                    a.status = AllStatus::Stopped;
                }
            }
            Some(AllEvent::Plan(p)) => a.plan = p,
            Some(AllEvent::Phase(p)) => {
                if p == AllPhase::Online {
                    a.log("cached phase done");
                }
                a.status = AllStatus::Running(p);
            }
            Some(AllEvent::Conv { state, hits, scanned, oldest }) => {
                a.plan.update(&state);
                a.scanned += scanned;
                if a.status == AllStatus::Running(AllPhase::Online)
                    && let Some(o) = oldest
                {
                    a.oldest = Some(a.oldest.map_or(o, |x| x.min(o)));
                }
                let conv = ConvId(state.conv.clone());
                let q = a.query.clone();
                for m in hits {
                    let mut m = super::settle(exploded, deleted, &conv, m);
                    // What was seen since (the open thread's copy, a change) wins.
                    let held = threads.get(&conv).and_then(|t| t.synced_message(m.id));
                    let h = match a.changed.get(&(conv.clone(), m.id)) {
                        Some(Changed::Hit(h)) => Some(h.clone()),
                        Some(Changed::Gone | Changed::NoHit) => None,
                        None => held.or(Some(&m)).filter(|c| shows(&q, c)).map(|c| hit(&q, c)),
                    };
                    if let Some(h) = h {
                        a.add(&conv, h);
                    }
                    window::wipe(&mut m);
                }
                a.sort();
            }
            Some(AllEvent::Failed { state, error }) => {
                a.plan.update(&state);
                let conv = ConvId(state.conv.clone());
                a.group(&conv).failed = Some(error);
                a.sort();
            }
            Some(AllEvent::End { paused }) => {
                a.halt();
                a.status = if paused { AllStatus::Limit } else { AllStatus::Done };
                a.log(if paused { "paused" } else { "done" });
            }
            Some(AllEvent::Error(e)) => {
                a.halt();
                a.status = AllStatus::Failed(e);
            }
        }
    }

    /// Message `m` of `conv` changed (pushed, or returned by an edit or delete): its hit
    /// follows (gone when deleted or no longer matching).
    pub(super) fn all_follow(&mut self, conv: &ConvId, m: &ChatMessage) {
        let Some(a) = self.all.as_mut() else { return };
        let gone = matches!(m.body, Body::Deleted | Body::Exploded { .. });
        let c = if gone {
            Changed::Gone
        } else if shows(&a.query, m) {
            Changed::Hit(hit(&a.query, m))
        } else {
            Changed::NoHit
        };
        a.note((conv.clone(), m.id), c);
        let had = a.groups.iter().any(|g| &g.conv == conv && g.hits.iter().any(|h| h.id == m.id));
        if !had {
            return;
        }
        if gone || !shows(&a.query, m) {
            a.remove(conv, m.id);
        } else {
            let h = hit(&a.query, m);
            if let Some(x) = a.groups.iter_mut().filter(|g| &g.conv == conv).flat_map(|g| g.hits.iter_mut()).find(|x| x.id == m.id) {
                *x = AllHit { selection_key: x.selection_key, ..h };
            }
        }
    }

    /// Message `id` of `conv` exploded: not a hit.
    pub(super) fn all_gone(&mut self, conv: &ConvId, id: MsgId) {
        if let Some(a) = self.all.as_mut() {
            a.note((conv.clone(), id), Changed::Gone);
            a.remove(conv, id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kbcore::search::all::ConvState;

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

    fn app() -> App {
        let (mut a, _) = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        let _ = a.enter_main(Account { username: "me".into() });
        a
    }

    fn with_threads(mut a: App) -> App {
        a.inbox.data = Some(["x", "y"].into_iter().map(|name| {
            let conv = ConvId(name.into());
            let mut thread = Thread::default();
            thread.msgs.data = Some(vec![msg(1, "hello first"), msg(2, "hello second")]);
            a.threads.insert(conv.clone(), thread);
            super::super::tests::summary(&conv)
        }).collect());
        a
    }

    fn start(a: &mut App, text: &str) -> u64 {
        let _ = a.update(Msg::Filter(text.into()));
        let _ = a.all_update(AllMsg::Start);
        a.all.as_ref().unwrap().id
    }

    fn observe_run(a: &mut App) -> (Task<Msg>, iced::task::Handle) {
        let (task, observer) = Task::done(Msg::Ignore).abortable();
        // Keep a Manual observer: cloning the installed AbortOnDrop handle would keep
        // its shared owner alive and prevent the drop these tests need to observe.
        a.all.as_mut().unwrap().run = Some(observer.clone().abort_on_drop());
        (task, observer)
    }

    fn state(conv: &str, cursor: AllCursor, hits: usize) -> ConvState {
        ConvState { conv: conv.into(), cursor, hits, capped: false, cached: true, failed: false, carry: Vec::new() }
    }

    fn conv_ev(conv: &str, cursor: AllCursor, hits: Vec<ChatMessage>) -> AllEvent {
        let n = hits.len();
        AllEvent::Conv { state: state(conv, cursor, n), hits, scanned: 100, oldest: Some(1000) }
    }

    fn ids(a: &App) -> Vec<(String, Vec<MsgId>)> {
        a.all.as_ref().unwrap().groups.iter().map(|g| (g.conv.0.clone(), g.hits.iter().map(|h| h.id).collect())).collect()
    }

    fn plan(convs: &[&str]) -> AllEvent {
        AllEvent::Plan(AllPlan { convs: convs.iter().map(|c| ConvState::new(c.to_string())).collect() })
    }

    #[test]
    fn an_online_global_hit_wins_over_a_failed_preview_but_not_a_live_change() {
        let mut a = with_threads(app());
        let conv = ConvId("x".into());
        a.threads.remove(&conv);
        drop(a.load_thread(conv.clone()));
        let request = a.threads[&conv].msgs.in_flight.unwrap();
        let stale = vec![msg(1, "red"), msg(2, "red")];
        drop(a.on_data(Data::ThreadCached(conv.clone(), request, Ok(Some((stale, None))))));
        drop(a.on_data(Data::Thread(conv.clone(), request, Err(BackendError("offline".into())))));
        let run = start(&mut a, "blue");
        a.all_event(run, Some(AllEvent::Phase(AllPhase::Online)));
        drop(a.on_event(Event::Changed(conv, msg(2, "green"))));
        a.all_event(run, Some(conv_ev("x", AllCursor::Done, vec![msg(1, "blue"), msg(2, "blue")])));
        assert_eq!(ids(&a), [("x".into(), vec![1])]);
    }

    #[test]
    fn a_retained_detached_window_cannot_hide_a_fresh_global_hit_after_resync() {
        let mut a = with_threads(app());
        let conv = ConvId("x".into());
        a.selected = Some(conv.clone());
        let thread = a.threads.get_mut(&conv).unwrap();
        thread.msgs.data = Some(vec![msg(1, "red")]);
        thread.newer = true;
        drop(a.on_event(Event::Resync));
        let request = a.threads[&conv].msgs.in_flight.unwrap();
        drop(a.on_data(Data::Thread(conv.clone(), request, Err(BackendError("offline".into())))));
        drop(a.load_newer(conv.clone()));
        let newer = a.threads[&conv].newer_req;
        drop(a.on_data(Data::Newer(conv.clone(), newer, Ok((vec![msg(8, "unrelated later row")], None)))));
        let run = start(&mut a, "blue");
        a.all_event(run, Some(AllEvent::Phase(AllPhase::Online)));
        a.all_event(run, Some(conv_ev("x", AllCursor::Done, vec![msg(1, "blue")])));
        assert_eq!(ids(&a), [("x".into(), vec![1])]);
    }

    #[test]
    fn reconnect_retires_global_hits_and_late_pages_without_losing_search_preferences() {
        for state in ["running", "stopped", "done", "limit"] {
            let mut a = with_threads(app());
            let selected = ConvId("x".into());
            let other = ConvId("y".into());
            a.selected = Some(selected.clone());
            a.threads.remove(&other);
            a.set_draft(&selected, "unfinished message");
            let initial = a.inbox.in_flight.unwrap();
            let inbox = a.inbox.data.clone().unwrap();
            drop(a.on_data(Data::Inbox(initial, Ok(inbox))));
            drop(a.on_event(Event::Connection(Connection::Connected)));
            a.ui.all_search_regex = true;
            a.all_from = "alice".into();
            let run = start(&mut a, "hello");
            a.all_event(run, Some(conv_ev("y", AllCursor::Done, vec![msg(1, "hello deleted history")])));
            let context = a.all.as_ref().unwrap().context();
            assert_eq!(ids(&a), [("y".into(), vec![1])]);
            let (_task, observer) = observe_run(&mut a);
            match state {
                "stopped" => drop(a.all_update(AllMsg::Stop)),
                "done" => a.all_event(run, Some(AllEvent::End { paused: false })),
                "limit" => a.all_event(run, Some(AllEvent::End { paused: true })),
                _ => {}
            }
            // The missed history deletion belongs to a chat with no loaded thread.
            drop(a.on_event(Event::Connection(Connection::Offline)));
            drop(a.on_event(Event::Connection(Connection::Connected)));
            assert!(a.all.is_none(), "retained hits need re-verification: {state}");
            assert!(observer.is_aborted(), "resync also stops an old search stream");
            assert_eq!(a.filter, "hello");
            assert_eq!(a.all_from, "alice");
            assert!(a.ui.all_search_regex && !a.ui.search_regex);
            assert_eq!(a.drafts[&selected].text().trim_end(), "unfinished message");
            assert_eq!(a.selected.as_ref(), Some(&selected));
            assert!(!a.threads.contains_key(&other));
            assert!(a.threads[&selected].msgs.loading(), "selected-thread recovery still runs");

            a.all_event(run, Some(conv_ev("y", AllCursor::Done, vec![msg(1, "hello stale page")])));
            assert!(a.all.is_none());
            let fresh = start(&mut a, "hello");
            assert_ne!(fresh, run);
            a.all_event(run, Some(conv_ev("y", AllCursor::Done, vec![msg(1, "hello stale page")])));
            assert!(ids(&a).is_empty());
            assert_eq!(a.all_update(AllMsg::ForSearch(context, Box::new(AllMsg::Open(other, 1)))).units(), 0);
            assert_eq!(a.selected.as_ref(), Some(&selected), "old rendered actions cannot navigate");
            a.all_event(fresh, Some(conv_ev("x", AllCursor::Done, vec![msg(3, "hello fresh history")])));
            assert_eq!(ids(&a), [("x".into(), vec![3])]);
        }
    }

    #[test]
    fn history_deletion_retires_global_hits_without_a_loaded_thread() {
        let mut a = app();
        let run = start(&mut a, "hello");
        for name in ["x", "y"] {
            a.all_event(run, Some(conv_ev(name, AllCursor::Done, vec![msg(1, "hello")])));
        }
        let conv = ConvId("x".into());
        drop(a.on_event(Event::HistoryDeleted(conv.clone(), 5)));
        assert_eq!(ids(&a), [("y".into(), vec![1])]);
        a.all_event(run, Some(conv_ev("x", AllCursor::Done, vec![msg(2, "hello stale"), msg(5, "hello new")])));
        assert_eq!(ids(&a), [("x".into(), vec![5]), ("y".into(), vec![1])]);
    }

    #[test]
    fn leaving_and_reopening_a_loading_chat_retires_its_old_global_search_jump() {
        let mut a = with_threads(app());
        let (x, y) = (ConvId("x".into()), ConvId("y".into()));
        a.threads.remove(&x);
        let id = start(&mut a, "hello");
        a.all_event(id, Some(conv_ev("x", AllCursor::Done, vec![msg(1, "hello first")])));
        drop(a.all_update(AllMsg::Open(x.clone(), 1)));
        let request = a.threads[&x].msgs.in_flight.unwrap();
        assert!(a.link_jump_to(&x));
        drop(a.update(Msg::Select(y)));
        drop(a.update(Msg::Select(x.clone())));
        let synced = Data::Thread(x.clone(), request, Ok((vec![msg(9, "recent")], Some(9))));
        drop(a.update(Msg::Data(a.generation, Box::new(synced))));
        assert!(a.threads[&x].around.is_none(), "ordinary navigation superseded the old search result");
        assert!(a.pending_jump.is_none());
    }

    #[test]
    fn selecting_global_hit_reuses_the_query_and_scopes_the_selected_message_to_its_chat() {
        let mut a = with_threads(app());
        let id = start(&mut a, "hello");
        for conv in ["x", "y"] {
            a.all_event(id, Some(conv_ev(conv, AllCursor::Done, vec![msg(1, "hello first"), msg(2, "hello second")])));
        }
        a.all_event(id, Some(AllEvent::End { paused: false }));
        let context = a.all.as_ref().unwrap().context();
        let (x, y) = (ConvId("x".into()), ConvId("y".into()));
        drop(a.all_update(AllMsg::ForSearch(context, Box::new(AllMsg::Open(x.clone(), 1)))));
        assert_eq!(a.selected.as_ref(), Some(&x));
        assert!(a.message_search_selected(&x, 1));
        assert!(!a.message_search_selected(&x, 2));
        assert!(!a.message_search_selected(&y, 1));
        assert_eq!(a.message_search_query(&x, 2).unwrap().ranges("HELLO second"), [(0, 5)]);
        assert!(a.message_search_query(&y, 1).is_none());
        drop(a.all_update(AllMsg::ForSearch(context, Box::new(AllMsg::Open(y.clone(), 2)))));
        assert!(a.message_search_selected(&y, 2));
        assert!(!a.message_search_selected(&x, 1));
        a.all_gone(&y, 2);
        assert!(a.all.as_ref().unwrap().selected.is_none());
    }

    #[test]
    fn a_held_global_result_button_cannot_open_its_replacement_after_a_push() {
        use super::super::press_test_util::PointerUi;
        use iced::mouse;
        fn opened(messages: &[Msg]) -> Vec<MsgId> {
            fn id(message: &AllMsg) -> Option<MsgId> {
                match message { AllMsg::Open(_, id) => Some(*id), AllMsg::ForSearch(_, inner) => id(inner), _ => None }
            }
            messages.iter().filter_map(|message| match message { Msg::All(message) => id(message), _ => None }).collect()
        }
        let mut app = with_threads(app());
        let run = start(&mut app, "hello");
        let mut pressed = msg(7, "hello chosen");
        pressed.sender = "pressed_result".into();
        app.all_event(run, Some(conv_ev("x", AllCursor::Done, vec![msg(9, "hello newer"), pressed, msg(5, "hello older")])));
        app.all_event(run, Some(AllEvent::End { paused: false }));
        let mut ui = PointerUi::new();
        let point = ui.label(&app, "pressed_result");
        let messages = ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point);
        assert!(opened(&messages).is_empty());
        let mut deleted = msg(9, "");
        deleted.body = Body::Deleted;
        drop(app.on_data(Data::Event(Event::Changed(ConvId("x".into()), deleted))));
        assert_eq!(ids(&app), [("x".into(), vec![7, 5])]);

        let messages = ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point);
        assert!(opened(&messages).is_empty(), "the old press must not open a new row: {:?}", opened(&messages));
        let _ = ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point);
        let messages = ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point);
        assert_eq!(opened(&messages), [5], "a fresh click still opens the displayed hit");
    }

    #[test]
    fn a_held_more_button_cannot_switch_to_a_reordered_conversation() {
        use super::super::press_test_util::PointerUi;
        use iced::mouse;
        fn more(message: &AllMsg) -> Option<&str> {
            match message {
                AllMsg::More(id) => Some(&id.0),
                AllMsg::ForSearch(_, inner) => more(inner),
                _ => None,
            }
        }
        let destinations = |messages: &[Msg]| messages.iter().filter_map(|message| match message {
            Msg::All(message) => more(message).map(str::to_owned), _ => None,
        }).collect::<Vec<_>>();
        let mut app = with_threads(app());
        let run = start(&mut app, "hello");
        app.all_event(run, Some(plan(&["x", "y"])));
        app.all_event(run, Some(conv_ev("x", AllCursor::Done, vec![msg(2, "hello newest")])));
        app.all_event(run, Some(conv_ev("y", AllCursor::Done, vec![msg(1, "hello older")])));
        app.all_event(run, Some(AllEvent::End { paused: false }));
        for conv in &mut app.all.as_mut().unwrap().plan.convs { conv.capped = true; }
        let mut ui = PointerUi::new();
        let point = ui.label_nth(&app, "More in this conversation…", 0);
        drop(ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point));
        app.all.as_mut().unwrap().groups.reverse();
        assert!(destinations(&ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point)).is_empty());
        drop(ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point));
        assert_eq!(destinations(&ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point)), ["y"]);
    }

    #[tokio::test]
    async fn more_cannot_reopen_a_conversation_removed_since_the_global_results() {
        let mut a = with_threads(app());
        let run = start(&mut a, "hello");
        a.all_event(run, Some(plan(&["x"])));
        a.all_event(run, Some(conv_ev("x", AllCursor::Done, vec![msg(1, "hello first")])));
        a.all.as_mut().unwrap().plan.convs[0].capped = true;
        a.all_event(run, Some(AllEvent::End { paused: false }));
        let (left, current) = (ConvId("x".into()), ConvId("y".into()));
        a.selected = Some(current.clone());
        drop(a.search_update(SearchMsg::Toggle));
        drop(a.search_update(SearchMsg::Input("local draft".into())));
        let local = a.search.as_ref().unwrap().context();
        let mut summary = a.conv(&left).unwrap().clone();
        summary.left = true;
        a.apply_summary(summary);
        assert!(a.all.as_ref().unwrap().capped(&left));
        assert_eq!(a.all.as_ref().unwrap().hits(), 1);

        drop(a.all_update(AllMsg::More(left)));

        assert_eq!(a.selected.as_ref(), Some(&current));
        assert_eq!(a.search.as_ref().unwrap().context(), local);
        assert_eq!(a.search.as_ref().unwrap().input, "local draft");
        assert_eq!(a.toast.as_ref().map(|(text, _)| *text), Some("Not in your conversations"));
    }

    #[test]
    fn callbacks_from_replaced_searches_cannot_navigate_or_stop_the_current_query() {
        let mut a = with_threads(app());
        let old = start(&mut a, "hello");
        a.all_event(old, Some(conv_ev("x", AllCursor::Done, vec![msg(1, "hello")])));
        let context = a.all.as_ref().unwrap().context();
        let current = start(&mut a, "first");
        a.all_event(current, Some(conv_ev("y", AllCursor::Done, vec![msg(1, "hello first")])));
        assert_eq!(a.all_update(AllMsg::ForSearch(context, Box::new(AllMsg::Open(ConvId("x".into()), 1)))).units(), 0);
        assert_eq!(a.all_update(AllMsg::ForSearch(context, Box::new(AllMsg::Stop))).units(), 0);
        assert!(a.selected.is_none());
        assert!(a.all.as_ref().unwrap().running());
        let context = a.all.as_ref().unwrap().context();
        a.end_session();
        drop(a.enter_main(Account { username: "successor".into() }));
        assert_eq!(a.all_update(AllMsg::ForSearch(context, Box::new(AllMsg::Open(ConvId("y".into()), 1)))).units(), 0);
        assert!(a.all.is_none() && a.selected.is_none());
    }

    #[test]
    fn a_nested_revocation_while_opening_a_result_cannot_restore_search_selection() {
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
        let (mut a, _) = App::new(Handle(backend.clone()));
        drop(a.enter_main(Account { username: "me".into() }));
        let mut a = with_threads(a);
        let id = start(&mut a, "hello");
        a.all_event(id, Some(conv_ev("x", AllCursor::Done, vec![msg(1, "hello")])));
        backend.revoke_for_test(7);
        drop(a.all_update(AllMsg::Open(ConvId("x".into()), 1)));
        assert!(matches!(a.screen, Screen::Revoked(_)));
        assert!(a.all.is_none() && a.search.is_none() && a.pending_jump.is_none());
    }

    #[test]
    fn global_excerpt_highlights_keep_the_original_regex_matches_after_truncation() {
        let query = Query::parse_with_options(r"\ASTART(?s:.*)END\z", "me", true, "").unwrap();
        let message = msg(1, &format!("START\n{} END", "é".repeat(100)));
        let shown = hit(&query, &message);
        assert!(shown.snippet.ends_with('…'));
        assert_eq!(shown.ranges, [(0, shown.snippet.len() - '…'.len_utf8())]);
        assert!(query.ranges(&shown.snippet).is_empty());
    }

    #[test]
    fn identical_result_snippets_keep_distinct_stable_keys_as_groups_reorder() {
        let mut a = app();
        let id = start(&mut a, "hello");
        for conv in ["x", "y"] {
            a.all_event(id, Some(conv_ev(conv, AllCursor::Done, vec![msg(1, "hello")])));
        }
        let keys = |a: &App| a.all.as_ref().unwrap().groups.iter()
            .flat_map(|g| g.hits.iter().map(|h| ((g.conv.clone(), h.id), h.selection_key)))
            .collect::<HashMap<_, _>>();
        let original = keys(&a);
        assert_ne!(original[&(ConvId("x".into()), 1)], original[&(ConvId("y".into()), 1)]);
        a.all_event(id, Some(conv_ev("y", AllCursor::Done, vec![msg(9, "hello"), msg(1, "hello")])));
        a.all_follow(&ConvId("x".into()), &msg(1, "hello edited"));
        let current = keys(&a);
        for (hit, key) in original { assert_eq!(current[&hit], key); }
        assert_eq!(current.values().collect::<std::collections::HashSet<_>>().len(), current.len());
    }

    #[test]
    fn hits_group_per_conversation_newest_first() {
        let mut a = app();
        let id = start(&mut a, "hello");
        a.all_event(id, Some(plan(&["x", "y"])));
        a.all_event(id, Some(conv_ev("x", AllCursor::Below(50), vec![msg(60, "hello"), msg(90, "Hello x")])));
        a.all_event(id, Some(conv_ev("y", AllCursor::Below(10), vec![msg(95, "say hello")])));
        // Older pages of x add older hits below.
        a.all_event(id, Some(conv_ev("x", AllCursor::Done, vec![msg(5, "hello old")])));
        assert_eq!(ids(&a), [("y".to_string(), vec![95]), ("x".to_string(), vec![90, 60, 5])]);
        let s = a.all.as_ref().unwrap();
        assert_eq!(s.scanned, 300);
        assert_eq!(&*s.groups[1].hits[0].snippet, "Hello x");
        // Both had their cached part searched; online, only x is done.
        assert_eq!(s.progress(), (2, 2));
        a.all_event(id, Some(AllEvent::Phase(AllPhase::Online)));
        assert_eq!(a.all.as_ref().unwrap().progress(), (1, 2));
        a.all_event(id, Some(AllEvent::End { paused: false }));
        assert_eq!(a.all.as_ref().unwrap().status, AllStatus::Done);
        // Esc returns to the inbox.
        let _ = a.update(Msg::CancelCompose);
        assert!(a.all.is_none() && a.filter.is_empty());
    }

    #[test]
    fn stop_drops_events_and_continue_goes_on_from_the_plan() {
        let mut a = app();
        let id = start(&mut a, "hello");
        a.all_event(id, Some(plan(&["x", "y"])));
        a.all_event(id, Some(conv_ev("x", AllCursor::Below(40), vec![msg(60, "hello")])));
        let _ = a.all_update(AllMsg::Stop);
        let s = a.all.as_ref().unwrap();
        assert_eq!(s.status, AllStatus::Stopped);
        assert!(s.run.is_none() && s.can_continue());
        // An event of the stopped search that still arrives is dropped.
        a.all_event(id, Some(conv_ev("y", AllCursor::Done, vec![msg(7, "hello")])));
        assert_eq!(ids(&a).len(), 1);
        // Continue: a new run from the plan as it stood, with a higher limit.
        let _ = a.all_update(AllMsg::Continue);
        let s = a.all.as_ref().unwrap();
        assert!(s.running() && s.id != id);
        assert_eq!(s.plan.convs[0].cursor, AllCursor::Below(40));
        assert_eq!(s.limit, 1 + TOTAL);
        // Enter on the same text while it runs does not restart it.
        let running = s.id;
        let _ = a.all_update(AllMsg::Start);
        assert_eq!(a.all.as_ref().unwrap().id, running);
        // Editing the text drops the results; the inbox filter keeps working.
        let _ = a.update(Msg::Filter("hell".into()));
        assert!(a.all.is_none());
        assert_eq!(a.filter, "hell");
        // Paused at the limit: Continue too.
        let id = start(&mut a, "hello");
        a.all_event(id, Some(AllEvent::End { paused: true }));
        assert_eq!(a.all.as_ref().unwrap().status, AllStatus::Limit);
        assert!(a.all.as_ref().unwrap().can_continue());
    }

    #[test]
    fn hits_follow_edits_deletes_and_explosions() {
        let mut a = app();
        let id = start(&mut a, "hello");
        let x = ConvId("x".into());
        a.all_event(id, Some(conv_ev("x", AllCursor::Below(1), vec![msg(5, "hello"), msg(6, "hello six"), msg(7, "hello 7")])));
        // An edit that keeps matching updates the excerpt; one that does not drops the hit.
        a.changed(&x, &msg(7, "hello, edited"));
        assert_eq!(&*a.all.as_ref().unwrap().groups[0].hits[0].snippet, "hello, edited");
        a.changed(&x, &msg(6, "bye"));
        let mut del = msg(5, "");
        del.body = Body::Deleted;
        a.changed(&x, &del);
        assert_eq!(ids(&a), [("x".to_string(), vec![7])]);
        a.purge_exploded(&x, 7);
        assert!(ids(&a).is_empty());
        // Pages searched before those changes do not bring them back.
        a.all_event(id, Some(conv_ev("x", AllCursor::Done, vec![msg(5, "hello"), msg(6, "hello six"), msg(7, "hello 7")])));
        assert!(ids(&a).is_empty());
        // Exploding messages are never hits.
        let mut boom = msg(9, "hello boom");
        boom.explode = Some(i64::MAX);
        a.all_event(id, Some(conv_ev("y", AllCursor::Done, vec![boom])));
        assert!(ids(&a).is_empty());
    }

    /// Changes are remembered only while the search runs, text-free (a hit's excerpt at most),
    /// and only so many.
    #[test]
    fn remembered_changes_are_bounded_and_go_when_the_search_stops() {
        let mut a = app();
        let id = start(&mut a, "hello");
        let x = ConvId("x".into());
        for i in 0..MAX_CHANGED as u64 {
            a.changed(&x, &msg(10_000 + i, "unrelated private words"));
        }
        let s = a.all.as_ref().unwrap();
        assert_eq!((s.changed.len(), s.changed_order.len()), (MAX_CHANGED, MAX_CHANGED));
        assert!(s.changed.values().all(|c| matches!(c, Changed::NoHit)), "no text of non-hits is kept");
        // One more: nothing is forgotten, the search restarts (pages of the old run dropped).
        a.all_event(id, Some(plan(&["x"])));
        a.changed(&x, &msg(5, "hello, edited away"));
        assert!(a.all.as_ref().unwrap().rescan);
        let _ = a.update(Msg::Ignore);
        let s = a.all.as_ref().unwrap();
        assert!(!s.rescan && s.changed.is_empty() && s.running());
        let new = s.id;
        assert_ne!(new, id);
        a.all_event(id, Some(conv_ev("x", AllCursor::Below(1), vec![msg(5, "hello, the original")])));
        assert!(ids(&a).is_empty(), "a page of the old run is dropped");
        a.changed(&x, &msg(5, "hello there"));
        assert!(matches!(a.all.as_ref().unwrap().changed.get(&(x.clone(), 5)), Some(Changed::Hit(h)) if &*h.snippet == "hello there"));
        // An exploding message (of any conversation, opened or not) keeps no text here.
        let mut boom = msg(8, "hello boom");
        boom.explode = Some(i64::MAX);
        a.changed(&ConvId("unopened".into()), &boom);
        assert!(matches!(a.all.as_ref().unwrap().changed.get(&(ConvId("unopened".into()), 8)), Some(Changed::NoHit)));
        let _ = a.all_update(AllMsg::Stop);
        assert!(a.all.as_ref().unwrap().changed.is_empty());
        // Not running: nothing is remembered.
        a.changed(&x, &msg(6, "hello"));
        assert!(a.all.as_ref().unwrap().changed.is_empty());
        // Done ends it too.
        let id = start(&mut a, "other");
        a.changed(&x, &msg(7, "other"));
        a.all_event(id, Some(AllEvent::End { paused: false }));
        assert!(a.all.as_ref().unwrap().changed.is_empty());
    }

    #[test]
    fn global_sender_menu_is_exclusive_ephemeral_and_esc_closes_only_the_menu() {
        let mut a = app();
        drop(a.all_update(AllMsg::Start));
        drop(a.all_update(AllMsg::ToggleFrom));
        assert!(a.all_from_open && a.all_options_visible());
        drop(a.all_update(AllMsg::FromScrolled(String::new(), 128.0)));
        assert_eq!(a.all_from_scroll, 128.0);
        drop(a.all_update(AllMsg::AddFrom("alice".into())));
        assert!(a.all_from_open && a.all_from_scroll == 0.0);
        assert_eq!(a.all_from, "alice");
        drop(a.all_update(AllMsg::FromScrolled(String::new(), 128.0)));
        assert_eq!(a.all_from_scroll, 0.0, "old selection's queued scroll is ignored");
        drop(a.all_update(AllMsg::RemoveFrom("@ALICE".into())));
        assert!(a.all_from.is_empty() && a.all_from_open);
        drop(a.update(Msg::CancelCompose));
        assert!(!a.all_from_open && a.all_options_visible());
        drop(a.all_update(AllMsg::FromScrolled(String::new(), 128.0)));
        assert_eq!(a.all_from_scroll, 0.0);
        drop(a.all_update(AllMsg::ToggleFrom));
        a.selected = Some(ConvId("x".into()));
        drop(a.search_update(SearchMsg::Toggle));
        assert!(!a.all_from_open && a.search.is_some());
        drop(a.search_update(SearchMsg::ToggleFrom));
        assert!(a.search.as_ref().unwrap().from_open);
        drop(a.all_update(AllMsg::ToggleFrom));
        assert!(a.all_from_open && a.search.is_none());
        a.end_session();
        assert!(!a.all_from_open && a.all_from_scroll == 0.0 && a.search.is_none());
    }

    #[test]
    fn opening_a_modal_closes_the_global_sender_menu_but_keeps_global_settings() {
        let mut a = app();
        let id = start(&mut a, "hello");
        drop(a.all_update(AllMsg::ToggleFrom));
        let query = a.all.as_ref().unwrap().query.clone();
        assert!(a.all_from_open);
        drop(a.update(Msg::NewChat(true)));
        assert!(a.has_modal() && !a.all_from_open && a.all_from_scroll == 0.0);
        assert!(a.all_options_visible());
        assert_eq!(a.all.as_ref().unwrap().id, id);
        assert_eq!(a.all.as_ref().unwrap().query, query);
    }

    #[test]
    fn captured_search_controls_are_ignored_while_a_modal_is_open() {
        let mut a = app();
        let id = start(&mut a, "global");
        let generation = a.search_options_generation();
        let conv = ConvId("x".into());
        a.selected = Some(conv.clone());
        a.threads.insert(conv, Thread::default());
        drop(a.search_update(SearchMsg::Toggle));
        drop(a.search_update(SearchMsg::Input("local".into())));
        let context = a.search.as_ref().unwrap().context();
        let header = [Msg::All(AllMsg::ToggleFrom), Msg::All(AllMsg::From("bob".into())), Msg::AllRegex(true)];
        let panel = [Msg::Search(SearchMsg::ToggleFrom), Msg::Search(SearchMsg::Input("stale".into())), Msg::SearchRegex(true)];
        drop(a.update(Msg::NewChat(true)));
        assert!(a.has_modal());
        for callback in header { drop(a.update(Msg::SearchOptions(generation, Box::new(callback)))); }
        for callback in panel { drop(a.update(Msg::InSearch(context, Box::new(callback)))); }
        assert!(!a.all_from_open && a.all_from.is_empty() && !a.ui.all_search_regex);
        assert_eq!(a.all.as_ref().unwrap().id, id);
        assert_eq!(a.filter, "global");
        let local = a.search.as_ref().unwrap();
        assert!(!local.from_open && !a.ui.search_regex);
        assert_eq!(local.input, "local");
    }

    #[test]
    fn full_text_filters_stay_hidden_until_explicit_submission_then_survive_edits() {
        let mut a = app();
        assert!(!a.all_options_visible() && !a.has_all_input());
        drop(a.update(Msg::Filter("alice".into())));
        assert!(!a.all_options_visible(), "conversation-name filtering does not reveal message options");
        drop(a.update(Msg::Filter(String::new())));
        drop(a.all_update(AllMsg::Start));
        assert!(a.all_options_visible() && a.has_all_input());
        assert!(a.all.is_none(), "blank intent reveals From without fetching an empty query");
        drop(a.all_update(AllMsg::From("alice".into())));
        drop(a.all_update(AllMsg::Start));
        assert!(a.all.is_some());
        drop(a.update(Msg::Filter("revised".into())));
        assert!(a.all.is_none() && a.all_options_visible());
        drop(a.update(Msg::AllRegex(true)));
        drop(a.update(Msg::Filter("[".into())));
        drop(a.all_update(AllMsg::Start));
        assert!(a.all_options_visible() && a.all_error.is_some());
        drop(a.all_update(AllMsg::Close));
        assert!(!a.has_all_input() && !a.all_options_visible());
    }

    #[test]
    fn opening_local_search_keeps_global_settings_and_more_only_seeds_the_local_mode() {
        let mut a = app();
        drop(a.update(Msg::AllRegex(true)));
        drop(a.all_update(AllMsg::From("alice".into())));
        let id = start(&mut a, r"hello\d+");
        a.all_event(id, Some(conv_ev("x", AllCursor::Done, vec![msg(1, "hello42")])));
        let global = a.all.as_ref().unwrap().query.clone();
        let global_context = a.all.as_ref().unwrap().context();
        let conv = ConvId("x".into());
        a.inbox.data = Some(vec![super::super::tests::summary(&conv)]);
        a.selected = Some(conv.clone());
        let mut thread = Thread::default();
        thread.msgs.data = Some(vec![msg(1, "hello42")]);
        a.threads.insert(conv.clone(), thread);
        drop(a.search_update(SearchMsg::Toggle));
        assert!(!a.ui.search_regex && a.ui.all_search_regex);
        drop(a.update(Msg::SearchRegex(true)));
        drop(a.update(Msg::SearchRegex(false)));
        drop(a.search_update(SearchMsg::Input("local".into())));
        drop(a.search_update(SearchMsg::From("bob".into())));
        assert_eq!(a.all.as_ref().unwrap().query, global);
        assert_eq!(a.all.as_ref().unwrap().context(), global_context);
        assert_eq!((a.filter.as_str(), a.all_from.as_str()), (r"hello\d+", "alice"));
        drop(a.all_update(AllMsg::More(conv)));
        assert!(!a.filter_active, "More hands keyboard focus and Escape to the local search");
        assert!(a.ui.search_regex && a.ui.all_search_regex);
        assert_eq!(a.search.as_ref().unwrap().query.as_ref(), Some(&global));
        assert_eq!(a.all.as_ref().unwrap().query, global);
    }

    #[test]
    fn regex_and_multiple_senders_apply_to_global_events_and_invalid_patterns_stop() {
        let mut a = app();
        drop(a.update(Msg::AllRegex(true)));
        drop(a.all_update(AllMsg::From("@alice, bob".into())));
        let id = start(&mut a, r"hello\d+");
        let mut bob = msg(2, "HELLO42");
        bob.sender = "bob".into();
        let mut carol = msg(3, "hello42");
        carol.sender = "carol".into();
        a.all_event(id, Some(conv_ev("x", AllCursor::Done, vec![msg(1, "hello7"), bob, carol])));
        assert_eq!(ids(&a), [("x".into(), vec![2, 1])]);
        drop(a.update(Msg::Filter("[".into())));
        assert!(a.all.is_none());
        drop(a.all_update(AllMsg::Start));
        assert!(a.all.is_none() && a.all_error.is_some());
        assert_eq!(a.filter, "[");
        a.all_event(id, Some(conv_ev("x", AllCursor::Done, vec![msg(4, "hello9")])));
        assert!(a.all.is_none());
    }

    #[test]
    fn sender_only_global_search_and_more_preserve_the_explicit_query() {
        let mut a = app();
        drop(a.all_update(AllMsg::Start));
        drop(a.all_update(AllMsg::From("alice, @bob".into())));
        assert!(a.filter.is_empty() && a.has_all_input() && a.all_options_visible());
        drop(a.all_update(AllMsg::Start));
        assert!(a.all.as_ref().unwrap().query.matches_text("bob", 0, "anything"));
        drop(a.update(Msg::AllRegex(true)));
        let input = r" hello\d+ ";
        let id = start(&mut a, input);
        let query = a.all.as_ref().unwrap().query.clone();
        let conv = ConvId("x".into());
        a.inbox.data = Some(vec![super::super::tests::summary(&conv)]);
        a.selected = Some(conv.clone());
        let mut thread = Thread::default();
        thread.msgs.data = Some(vec![msg(3, " hello12 ")]);
        a.threads.insert(conv.clone(), thread);
        a.all_event(id, Some(conv_ev("x", AllCursor::Done, vec![msg(3, " hello12 ")])));
        drop(a.all_update(AllMsg::More(conv)));
        let search = a.search.as_ref().unwrap();
        assert_eq!(search.query.as_ref(), Some(&query));
        assert_eq!(search.input, input);
        assert_eq!(search.from, "alice, @bob");
        assert_eq!(search.hits.iter().map(|message| message.id).collect::<Vec<_>>(), [3]);
    }

    #[test]
    fn controls_are_session_bound_and_sender_selections_do_not_survive_logout() {
        let mut a = app();
        let previous = a.search_options_generation();
        drop(a.update(Msg::SearchOptions(previous, Box::new(Msg::AllRegex(true)))));
        drop(a.update(Msg::SearchOptions(previous, Box::new(Msg::All(AllMsg::From("alice".into()))))));
        assert_eq!(a.all_from, "alice");
        a.end_session();
        assert!(a.all_from.is_empty() && a.all_error.is_none() && !a.all_options_open);
        assert!(a.ui.all_search_regex, "only the non-secret regex preference survives");
        drop(a.enter_main(Account { username: "successor".into() }));
        drop(a.update(Msg::SearchOptions(previous, Box::new(Msg::All(AllMsg::From("alice".into()))))));
        drop(a.update(Msg::SearchOptions(previous, Box::new(Msg::AllRegex(false)))));
        assert!(a.all_from.is_empty() && a.ui.all_search_regex);
        drop(a.all_update(AllMsg::From("bob".into())));
        drop(a.all_update(AllMsg::Close));
        assert!(a.all_from.is_empty() && !a.has_all_input());
    }

    #[test]
    fn clearing_global_search_aborts_its_run_and_resets_thread_search_but_keeps_preferences() {
        let mut a = app();
        a.ui.all_search_regex = true;
        a.ui.search_regex = true;
        let conv = ConvId("x".into());
        a.selected = Some(conv.clone());
        let mut thread = Thread::default();
        thread.msgs.data = Some(vec![msg(7, "local42")]);
        a.threads.insert(conv.clone(), thread);
        drop(a.all_update(AllMsg::Start));
        drop(a.all_update(AllMsg::From("alice".into())));
        let id = start(&mut a, r"global\d+");
        a.all_event(id, Some(conv_ev("x", AllCursor::Below(1), vec![msg(9, "global42")])));
        let (_stream, handle) = observe_run(&mut a);
        assert!(!handle.is_aborted());
        drop(a.search_update(SearchMsg::Toggle));
        drop(a.search_update(SearchMsg::Input(r"local\d+".into())));
        drop(a.search_update(SearchMsg::From("alice".into())));
        drop(a.search_update(SearchMsg::Submit));
        assert_eq!(a.search.as_ref().unwrap().hits.len(), 1);

        drop(a.update(a.all_clear_message().unwrap()));

        assert!(handle.is_aborted(), "the clear button cancels the running stream");
        assert!(a.filter.is_empty() && a.all_from.is_empty() && a.all.is_none());
        assert!(a.all_error.is_none() && !a.all_options_open && !a.filter_active);
        assert!(a.all_clear_message().is_none());
        assert!(a.ui.all_search_regex);
        assert_eq!(a.selected.as_ref(), Some(&conv));
        assert!(a.search.is_none(), "clearing the left search also resets its local search");
        assert!(a.ui.search_regex && a.ui.all_search_regex);
        a.all_event(id, Some(conv_ev("x", AllCursor::Done, vec![msg(10, "global99")])));
        assert!(a.all.is_none(), "a late event cannot recreate cleared results");
    }

    #[test]
    fn clear_is_available_for_unsubmitted_inputs_filters_and_validation_errors() {
        let mut a = app();
        assert!(a.all_clear_message().is_none());
        drop(a.update(Msg::Filter(" ".into())));
        drop(a.update(a.all_clear_message().unwrap()));
        assert!(a.filter.is_empty());
        drop(a.all_update(AllMsg::Start));
        drop(a.update(a.all_clear_message().unwrap()));
        assert!(!a.all_options_open);
        drop(a.all_update(AllMsg::From("alice".into())));
        drop(a.update(a.all_clear_message().unwrap()));
        assert!(a.all_from.is_empty());
        a.ui.all_search_regex = true;
        drop(a.update(Msg::Filter("[".into())));
        drop(a.all_update(AllMsg::Start));
        assert!(a.all_error.is_some() && a.all.is_none());
        drop(a.update(a.all_clear_message().unwrap()));
        assert!(a.filter.is_empty() && a.all_error.is_none() && a.ui.all_search_regex);
        assert!(a.all_clear_message().is_none());
    }

    #[test]
    fn stale_account_and_quit_callbacks_cannot_clear_a_global_search() {
        let mut a = app();
        drop(a.update(Msg::Filter("old query".into())));
        let old_clear = a.all_clear_message().unwrap();
        a.end_session();
        drop(a.enter_main(Account { username: "successor".into() }));
        drop(a.all_update(AllMsg::From("bob".into())));
        let id = start(&mut a, "new query");
        let (_stream, handle) = observe_run(&mut a);
        drop(a.update(old_clear));
        assert_eq!(a.filter, "new query");
        assert_eq!(a.all_from, "bob");
        assert_eq!(a.all.as_ref().unwrap().id, id);
        assert!(!handle.is_aborted());
        let current_clear = a.all_clear_message().unwrap();
        a.secret_clip.closing = true;
        drop(a.update(current_clear.clone()));
        assert_eq!(a.all.as_ref().unwrap().id, id);
        assert!(!handle.is_aborted());
        a.secret_clip.closing = false;
        drop(a.update(current_clear));
        assert!(a.all.is_none() && handle.is_aborted());
    }

    #[test]
    fn failed_conversations_are_marked_and_retried() {
        let mut a = app();
        let id = start(&mut a, "hello");
        a.all_event(id, Some(plan(&["x", "bad"])));
        let mut st = ConvState::new("bad".into());
        st.failed = true;
        a.all_event(id, Some(AllEvent::Failed { state: st, error: "offline".into() }));
        a.all_event(id, Some(conv_ev("x", AllCursor::Done, vec![msg(3, "hello")])));
        a.all_event(id, Some(AllEvent::End { paused: false }));
        let s = a.all.as_ref().unwrap();
        assert_eq!(s.groups.iter().map(|g| g.conv.0.as_str()).collect::<Vec<_>>(), ["x", "bad"]);
        assert_eq!(s.groups[1].failed.as_deref(), Some("offline"));
        assert!(s.can_continue(), "a failed conversation can be tried again");
    }
}
