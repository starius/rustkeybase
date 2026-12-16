//! Search across all conversations (the inbox search's "Messages", as the official client's
//! inbox search). Nothing is indexed: each conversation's history is scanned as the search in
//! one conversation scans it (`super::search_history`), in two phases:
//!
//! 1. **Cached:** every conversation whose message cache reaches its newest message is read
//!    from the cache (no network for its messages; chunks decrypted on the shared pool of
//!    blocking workers, wiped after matching), a few conversations at once.
//! 2. **Online:** then, conversation by conversation, what the cache does not hold: from below
//!    each one's cached range back through the server's history (each page verified as any
//!    other), [`ONLINE_AT_ONCE`] conversations at a time. A conversation whose cache is behind
//!    (or that is not cached, or with the cache off) is searched entirely here, from its newest
//!    message.
//!
//! Conversations go in the official client's priority order (recent activity and unread
//! messages first, `utils.GetConvPriorityScore`). Each conversation keeps at most
//! [`PER_CONV`] hits (the newest; more are found by the search in that conversation), and the
//! search pauses once it holds `limit` hits. Where every conversation stands is a [`Plan`]:
//! a stopped or paused search goes on from it, and a conversation that failed is tried again.
//! A conversation that fails does not stop the others.

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use futures_util::StreamExt;

use super::Query;

/// Hits kept per conversation.
pub const PER_CONV: usize = 50;
/// Hits after which a search pauses (a continued search raises it by as much).
pub const TOTAL: usize = 500;
/// Conversations read from the cache at once (the chunk decryption pool has 4 workers).
pub const CACHED_AT_ONCE: usize = 4;
/// Conversations searched through the server at once.
pub const ONLINE_AT_ONCE: usize = 3;

/// Where one conversation's search stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cursor {
    /// Not searched yet: from its newest message.
    Start,
    /// Searched down to here: what is below it is left.
    Below(u64),
    /// Searched to its beginning (or to the `after:` date).
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Cached,
    Online,
}

/// One conversation of a search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConvState {
    /// Its id (hex for the real client).
    pub conv: String,
    pub cursor: Cursor,
    /// Hits found in it so far.
    pub hits: usize,
    /// It has [`PER_CONV`] hits: the global search does not go further in it.
    pub capped: bool,
    /// Its cached part was searched (or it has none to search first).
    pub cached: bool,
    /// Searching it failed (it is tried again when the search goes on).
    pub failed: bool,
    /// The superseders (edits, deletes, history deletes) seen above `cursor` that can still
    /// change the messages below it: no text, their ids and what they target. A scan reopened
    /// at `cursor` (the next phase, a continued search) fetches and verifies them again before
    /// any page, and hides their targets if that fails, so what was deleted or edited stays so,
    /// and no scan (with its plaintext) is kept between phases.
    pub carry: Vec<Carried>,
}

impl ConvState {
    pub fn new(conv: String) -> ConvState {
        ConvState { conv, cursor: Cursor::Start, hits: 0, capped: false, cached: false, failed: false, carry: Vec::new() }
    }

    /// Nothing more to do here for the global search.
    pub fn finished(&self) -> bool {
        self.cursor == Cursor::Done || self.capped
    }
}

/// A superseder carried from one scan of a conversation to the next (no text).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Carried {
    /// Its id (0: none; its targets are hidden: it could not be verified again).
    pub id: u64,
    /// The messages it edits or deletes.
    pub targets: Vec<u64>,
    /// A history delete: everything below this goes (0: not one).
    pub upto: u64,
    /// Its (signed) header hash: what is fetched again must be this very message.
    pub hash: [u8; 32],
}

/// The conversations of a search, in the order they are searched, and where each stands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub convs: Vec<ConvState>,
}

impl Plan {
    /// Hits found so far.
    pub fn hits(&self) -> usize {
        self.convs.iter().map(|c| c.hits).sum()
    }

    /// Conversations whose part of `phase` is over (searched, capped or failed).
    pub fn searched(&self, phase: Phase) -> usize {
        self.convs
            .iter()
            .filter(|c| c.finished() || c.failed || (phase == Phase::Cached && c.cached))
            .count()
    }

    /// Every conversation was searched to its beginning (or capped).
    pub fn complete(&self) -> bool {
        self.convs.iter().all(ConvState::finished)
    }

    /// Replace the state of `s.conv`.
    pub fn update(&mut self, s: &ConvState) {
        if let Some(c) = self.convs.iter_mut().find(|c| c.conv == s.conv) {
            *c = s.clone();
        }
    }
}

/// A conversation to search and its priority.
#[derive(Clone, Debug, PartialEq)]
pub struct Target {
    pub conv: String,
    pub priority: f64,
}

/// The official client's conversation priority (`utils.GetConvPriorityScore`): recently
/// active conversations with unread messages first. Times in ms.
pub fn priority(now: i64, mtime: i64, max_msgid: u64, read_msgid: u64) -> f64 {
    let hours = (now - mtime).abs() as f64 / 3_600_000.0;
    let unread = max_msgid.saturating_sub(read_msgid) as f64;
    100.0 / (hours + unread).sqrt()
}

/// Targets in search order: highest priority first (ties: as given).
pub fn order(mut targets: Vec<Target>) -> Vec<String> {
    targets.sort_by(|a, b| b.priority.total_cmp(&a.priority));
    targets.into_iter().map(|t| t.conv).collect()
}

/// A page of one conversation: its hits (oldest first, as pages are), how many messages it
/// held, the time of its oldest message, and where the next page starts (`None`: this was the
/// beginning).
#[derive(Clone, Debug)]
pub struct Page<M> {
    pub hits: Vec<M>,
    pub scanned: usize,
    pub oldest: Option<i64>,
    pub next: Option<u64>,
}

/// The next cached page of a conversation, or `Server`: the rest needs the server (the cache
/// does not hold it, or is behind the conversation's newest message).
pub enum Step<M> {
    Page(Page<M>),
    Server,
}

/// Where the messages come from: the client (cache and server), or the GUI's mock.
pub trait Source: Sync {
    type Msg: Send;
    type Scan: Send;
    /// The conversations to search.
    fn targets(&self) -> impl Future<Output = crate::Result<Vec<Target>>> + Send;
    /// Start scanning `conv` from `cursor` (`Start` or `Below`), with the superseders named by
    /// `carry` (see [`ConvState::carry`]) applying to its pages.
    fn open(&self, conv: &str, cursor: Cursor, carry: &[Carried]) -> crate::Result<Self::Scan>;
    /// The ids of the superseders a scan carries for its older pages.
    fn carry(&self, scan: &Self::Scan) -> Vec<Carried>;
    /// The next page from the cache only (phase 1).
    fn cached(&self, scan: &mut Self::Scan, q: &Query) -> impl Future<Output = crate::Result<Step<Self::Msg>>> + Send;
    /// The next page, from the cache or the server (phase 2); `None` past the beginning.
    fn online(&self, scan: &mut Self::Scan, q: &Query) -> impl Future<Output = crate::Result<Option<Page<Self::Msg>>>> + Send;
}

/// What a running search reports.
#[derive(Clone, Debug)]
pub enum Event<M> {
    /// The conversations to search, in order (a new search, before anything else).
    Plan(Plan),
    /// A phase begins.
    Phase(Phase),
    /// A page of a conversation was searched: its hits (newest first), what it scanned, and
    /// where the conversation stands now.
    Conv { state: ConvState, hits: Vec<M>, scanned: usize, oldest: Option<i64> },
    /// Searching a conversation failed (`error`: for the user, not logged).
    Failed { state: ConvState, error: String },
    /// The search ended: every conversation searched, or (`paused`) the hit limit reached.
    End { paused: bool },
    /// The search could not start.
    Error(String),
}

impl<M> Event<M> {
    /// The same event with its hits converted.
    pub fn map<N>(self, f: impl Fn(M) -> N) -> Event<N> {
        match self {
            Event::Plan(p) => Event::Plan(p),
            Event::Phase(p) => Event::Phase(p),
            Event::Conv { state, hits, scanned, oldest } => {
                Event::Conv { state, hits: hits.into_iter().map(f).collect(), scanned, oldest }
            }
            Event::Failed { state, error } => Event::Failed { state, error },
            Event::End { paused } => Event::End { paused },
            Event::Error(e) => Event::Error(e),
        }
    }
}

pub type Sender<M> = tokio::sync::mpsc::UnboundedSender<Event<M>>;

/// Run a search for `q` over `plan` (`None`: a new search of every conversation `src`
/// names) until it holds `limit` hits or every conversation is searched, reporting on `tx`.
/// Dropping the future stops it at once; the last [`Event::Conv`] of each conversation says
/// where to go on from.
pub async fn run<S: Source>(src: &S, q: &Query, plan: Option<Plan>, limit: usize, tx: &Sender<S::Msg>) {
    let mut plan = match plan {
        Some(p) => p,
        None => match src.targets().await {
            Ok(t) => {
                let p = Plan { convs: order(t).into_iter().map(ConvState::new).collect() };
                let _ = tx.send(Event::Plan(p.clone()));
                p
            }
            Err(e) => {
                let _ = tx.send(Event::Error(e.to_string()));
                return;
            }
        },
    };
    // A continued search tries failed conversations again.
    for c in &mut plan.convs {
        c.failed = false;
    }
    let total = AtomicUsize::new(plan.hits());
    let full = || total.load(Relaxed) >= limit;

    // Phase 1: the cache.
    let _ = tx.send(Event::Phase(Phase::Cached));
    let todo: Vec<ConvState> = plan.convs.iter().filter(|c| !c.finished() && !c.cached).cloned().collect();
    let states: Vec<ConvState> = futures_util::stream::iter(todo)
        .map(|st| cached_conv(src, q, st, limit, &total, tx))
        .buffer_unordered(CACHED_AT_ONCE)
        .collect()
        .await;
    for st in states {
        plan.update(&st);
    }

    // Phase 2: the server, in priority order.
    if !full() {
        let _ = tx.send(Event::Phase(Phase::Online));
        let todo: Vec<ConvState> = plan.convs.iter().filter(|c| !c.finished()).cloned().collect();
        let done: Vec<ConvState> = futures_util::stream::iter(todo)
            .map(|st| online_conv(src, q, st, limit, &total, tx))
            .buffer_unordered(ONLINE_AT_ONCE)
            .collect()
            .await;
        for st in done {
            plan.update(&st);
        }
    }
    let _ = tx.send(Event::End { paused: !plan.complete() && full() });
}

/// Keep the newest hits of a page that fit in the conversation's allowance; whether it is
/// now capped.
fn take<M>(st: &mut ConvState, mut hits: Vec<M>) -> Vec<M> {
    hits.reverse();
    let room = PER_CONV.saturating_sub(st.hits);
    if hits.len() >= room {
        hits.truncate(room);
        st.capped = true;
    }
    st.hits += hits.len();
    hits
}

/// After a page: where the conversation stands (with what its scan carries), and its hits
/// counted.
fn advance<M>(st: &mut ConvState, q: &Query, page: Page<M>, carry: Vec<Carried>, total: &AtomicUsize) -> Event<M> {
    st.carry = carry;
    let hits = take(st, page.hits);
    total.fetch_add(hits.len(), Relaxed);
    let reached = page.oldest.is_some_and(|o| !q.reaches(o));
    st.cursor = match page.next {
        Some(n) if !reached => Cursor::Below(n),
        _ => Cursor::Done,
    };
    if st.finished() {
        st.carry.clear();
    }
    Event::Conv { state: st.clone(), hits, scanned: page.scanned, oldest: page.oldest }
}

/// Phase 1 for one conversation: its cached pages. Returns its state: phase 2 goes on from
/// there, reopening the scan with what it carried (ids only: the scan itself, with the text it
/// holds, is dropped here, so phase 1 keeps at most a few scans at once).
async fn cached_conv<S: Source>(
    src: &S,
    q: &Query,
    mut st: ConvState,
    limit: usize,
    total: &AtomicUsize,
    tx: &Sender<S::Msg>,
) -> ConvState {
    if total.load(Relaxed) >= limit {
        return st;
    }
    let mut scan = match src.open(&st.conv, st.cursor, &st.carry) {
        Ok(s) => s,
        Err(_) => {
            // Tried again (and reported) online.
            st.cached = true;
            return st;
        }
    };
    loop {
        match src.cached(&mut scan, q).await {
            Ok(Step::Page(page)) => {
                let carry = src.carry(&scan);
                let mut ev = advance(&mut st, q, page, carry, total);
                if st.finished() {
                    st.cached = true;
                    if let Event::Conv { state, .. } = &mut ev {
                        state.cached = true;
                    }
                }
                let _ = tx.send(ev);
                if st.finished() || total.load(Relaxed) >= limit {
                    return st;
                }
            }
            Ok(Step::Server) | Err(_) => {
                st.cached = true;
                st.carry = src.carry(&scan);
                let ev = Event::Conv { state: st.clone(), hits: Vec::new(), scanned: 0, oldest: None };
                let _ = tx.send(ev);
                return st;
            }
        }
    }
}

/// Phase 2 for one conversation: on from where it stands, through the server.
async fn online_conv<S: Source>(
    src: &S,
    q: &Query,
    mut st: ConvState,
    limit: usize,
    total: &AtomicUsize,
    tx: &Sender<S::Msg>,
) -> ConvState {
    if total.load(Relaxed) >= limit {
        return st;
    }
    let mut scan = match src.open(&st.conv, st.cursor, &st.carry) {
        Ok(s) => s,
        Err(e) => return failed(st, e, tx),
    };
    loop {
        match src.online(&mut scan, q).await {
            Ok(Some(page)) => {
                let carry = src.carry(&scan);
                let ev = advance(&mut st, q, page, carry, total);
                let _ = tx.send(ev);
                if st.finished() || total.load(Relaxed) >= limit {
                    return st;
                }
            }
            Ok(None) => {
                st.cursor = Cursor::Done;
                st.carry.clear();
                let _ = tx.send(Event::Conv { state: st.clone(), hits: Vec::new(), scanned: 0, oldest: None });
                return st;
            }
            Err(e) => return failed(st, e, tx),
        }
    }
}

fn failed<M>(mut st: ConvState, e: crate::Error, tx: &Sender<M>) -> ConvState {
    crate::log::failed(module_path!(), "searching a conversation", &e);
    st.failed = true;
    let _ = tx.send(Event::Failed { state: st.clone(), error: e.to_string() });
    st
}

/// A short excerpt of `text` from a little before the first match of (lowercase) `needle`
/// (so the match is near its start, in view even where only its first lines show), on one
/// line: at most `width` characters, with `…` where it was cut.
pub fn snippet(text: &str, needle: &str, width: usize) -> String {
    let at = super::find_ranges(text, needle).first().map_or(0, |r| r.0);
    let lead = width / 4;
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let pos = chars.partition_point(|(i, _)| *i < at);
    let start = pos.saturating_sub(lead);
    let end = (start + width).min(chars.len());
    let mut out = String::new();
    if start > 0 {
        out.push('…');
    }
    out.extend(chars[start..end].iter().map(|(_, c)| if c.is_whitespace() { ' ' } else { *c }));
    if end < chars.len() {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests;
