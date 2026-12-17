//! Read markers: marking read, "Mark as unread", and what the inbox shows meanwhile.
//!
//! Per conversation there is at most one *intent*: the latest read-marker update the user
//! caused (read up to, or unread from, a message). Updates go to the server one at a time in
//! that order (the latest waiting one replaces older waiting ones). Summaries (inbox fetches and
//! pushes) carry the server's view; while an intent exists, the shown read state comes from it
//! and the server's view by [`shown`]. The intent goes when the server confirms it (its read
//! marker is the target, nothing under way) or when an inbox fetch requested after its update
//! finished arrives; never because of older data. A failed update drops it, is shown, and the
//! inbox is fetched again.

use super::*;

/// A read-marker update: read up to, or unread from, a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadMarker {
    Read(MsgId),
    Unread(MsgId),
}

impl ReadMarker {
    /// The read marker it sets.
    pub fn target(self) -> MsgId {
        match self {
            ReadMarker::Read(upto) => upto,
            ReadMarker::Unread(from) => from.saturating_sub(1),
        }
    }
}

/// The server's read state of a conversation, from its last summary (marker and count from the
/// same observation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerRead {
    pub read_upto: MsgId,
    /// The newest visible message: what decides unread.
    pub max_id: MsgId,
    pub unread: bool,
    pub count: u32,
    pub total: Option<u32>,
}

impl ServerRead {
    fn of(c: &ConvSummary) -> Self {
        ServerRead { read_upto: c.read_upto, max_id: c.max_id, unread: c.unread, count: c.unread_count, total: c.unread_total }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Intent {
    pub op: ReadMarker,
    /// The request counter when its update finished: inbox fetches requested later show it.
    pub done: Option<u64>,
}

#[derive(Debug)]
pub struct ReadState {
    pub intent: Option<Intent>,
    pub server: ServerRead,
    /// When `server` was observed: the request counter when its inbox fetch was requested, or
    /// when its push arrived. Only observations after the intent's update finished confirm it.
    pub server_at: u64,
    /// An update is under way.
    pub busy: bool,
    /// The update to send after it.
    pub next: Option<ReadMarker>,
}

impl ReadState {
    fn idle(&self) -> bool {
        !self.busy && self.next.is_none()
    }
}

/// What to show, as `(read_upto, unread, count)`: the server's view, or with an intent, its
/// read marker over the server's view. Unread is decided by the server's newest visible message.
/// The server's count is shown only as it is: its relation to a marker is unknown (counts and
/// markers come apart), so with an intent the count is the loaded messages past the marker
/// (`loaded(lo, hi)`: those in `lo+1..=hi`, possibly none), at least 1 when unread.
pub fn shown(intent: Option<ReadMarker>, s: ServerRead, loaded: impl Fn(MsgId, MsgId) -> u32) -> (MsgId, bool, u32) {
    let (read, max) = match intent {
        None => return (s.read_upto, s.unread, s.count),
        // Reads only move the server's marker forward.
        Some(ReadMarker::Read(upto)) => (upto.max(s.read_upto), s.max_id),
        // It was marked from a visible message.
        Some(op @ ReadMarker::Unread(from)) => (op.target(), s.max_id.max(from)),
    };
    let unread = max > read;
    let count = if unread { loaded(read, max).max(1) } else { 0 };
    (read, unread, count)
}

impl App {
    /// A total-only push has no corresponding read marker. While an optimistic read intent
    /// is active, wait for a complete summary instead of mixing observations.
    pub(super) fn unread_total_update(&mut self, id: &ConvId, total: Option<u32>) {
        if self.reads.contains_key(id) {
            if let Some(st) = self.reads.get_mut(id) { st.server.total = None; }
            self.show_read(id);
        } else if let Some(c) = self.conv_mut(id) {
            c.unread_total = total;
        }
    }
    /// Make `op` the conversation's intent and send it (after the update under way).
    pub(super) fn set_read_marker(&mut self, id: ConvId, op: ReadMarker) -> Task<Msg> {
        let Some(server) = self.conv(&id).map(ServerRead::of) else { return Task::none() };
        let st = self.reads.entry(id.clone()).or_insert(ReadState { intent: None, server, server_at: 0, busy: false, next: None });
        st.intent = Some(Intent { op, done: None });
        let task = if st.busy {
            st.next = Some(op);
            Task::none()
        } else {
            self.send_read_marker(id.clone(), op)
        };
        self.show_read(&id);
        task
    }

    fn send_read_marker(&mut self, id: ConvId, op: ReadMarker) -> Task<Msg> {
        if let Some(st) = self.reads.get_mut(&id) {
            st.busy = true;
        }
        let fut = match op {
            ReadMarker::Read(upto) => self.backend.mark_read(id.clone(), upto),
            ReadMarker::Unread(from) => self.backend.mark_unread(id.clone(), from),
        };
        self.spawn(fut, move |r| Data::ReadMarker(id, op, r))
    }

    pub(super) fn read_marker_done(&mut self, id: ConvId, op: ReadMarker, r: Res<()>) -> Task<Msg> {
        let done = self.req();
        let Some(st) = self.reads.get_mut(&id) else { return Task::none() };
        st.busy = false;
        if let Some(next) = st.next.take() {
            // A later update is due: it decides, whatever this one did.
            return self.send_read_marker(id, next);
        }
        match r {
            Ok(()) => {
                if let Some(i) = &mut st.intent {
                    i.done = Some(done);
                }
                self.settle_read(&id, None);
                Task::none()
            }
            Err(e) => {
                // Back to the server's view, fetched again.
                self.drop_read_state(&id);
                let refetch = self.load_inbox();
                match op {
                    ReadMarker::Unread(_) => {
                        kbcore::log_warn!("mark as unread failed");
                        self.banner = Some(format!("Couldn't mark as unread: {}", e.0));
                        self.kept_unread.take_if(|(k, _)| *k == id);
                        if let Some(t) = self.threads.get_mut(&id)
                            && t.marked_unread
                        {
                            (t.new_after, t.marked_unread) = (None, false);
                        }
                        Task::batch([refetch, self.mark_read()])
                    }
                    ReadMarker::Read(_) => {
                        kbcore::log_warn!("mark read failed");
                        refetch
                    }
                }
            }
        }
    }

    /// A summary of `id` was just applied: the server's view (`req`: the inbox fetch it came
    /// with, `None` for pushes).
    pub(crate) fn read_summary(&mut self, id: &ConvId, req: Option<u64>) {
        let Some(server) = self.conv(id).map(ServerRead::of) else { return };
        if !self.reads.contains_key(id) {
            return;
        }
        let at = req.unwrap_or_else(|| self.req());
        let st = self.reads.get_mut(id).expect("checked above");
        (st.server, st.server_at) = (server, at);
        self.settle_read(id, req);
    }

    /// Drop the intent once the server shows it: confirmed (its marker, observed after its update
    /// finished, nothing under way), or in an inbox fetch requested after its update finished.
    fn settle_read(&mut self, id: &ConvId, req: Option<u64>) {
        let Some(st) = self.reads.get_mut(id) else { return };
        let idle = st.idle();
        if let Some(i) = st.intent {
            let confirmed = idle
                && i.done.is_some_and(|d| st.server_at > d)
                && match i.op {
                    ReadMarker::Unread(_) => st.server.read_upto == i.op.target(),
                    ReadMarker::Read(upto) => st.server.read_upto >= upto,
                };
            let fresh = matches!((req, i.done), (Some(r), Some(d)) if r > d);
            if confirmed || fresh {
                st.intent = None;
            }
        }
        if st.intent.is_none() && idle {
            self.drop_read_state(id);
        } else {
            self.show_read(id);
        }
    }

    /// A pushed unread count or new message.
    pub(super) fn read_server_update(&mut self, id: &ConvId, max_id: Option<MsgId>) {
        let Some(st) = self.reads.get_mut(id) else { return };
        // A newest message is a bound, whatever the marker. A pushed count is not combined with
        // the marker seen earlier (it counts from the server's current one): the next summary
        // brings both.
        if let Some(m) = max_id {
            st.server.max_id = st.server.max_id.max(m);
        }
        self.show_read(id);
    }

    /// Forget the intent: show the server's view.
    fn drop_read_state(&mut self, id: &ConvId) {
        let Some(st) = self.reads.remove(id) else { return };
        if let Some(c) = self.conv_mut(id) {
            (c.read_upto, c.unread, c.unread_count, c.max_id) = (st.server.read_upto, st.server.unread, st.server.count, st.server.max_id);
            c.unread_total = st.server.total;
        }
    }

    fn show_read(&mut self, id: &ConvId) {
        let Some(st) = self.reads.get(id) else { return };
        let msgs = self.threads.get(id).and_then(|t| t.msgs.data.as_deref()).unwrap_or(&[]);
        let loaded = |lo: MsgId, hi: MsgId| msgs.iter().filter(|m| m.id > lo && m.id <= hi && m.body != Body::Deleted).count() as u32;
        let (read, unread, count) = shown(st.intent.map(|i| i.op), st.server, loaded);
        let max_id = st.server.max_id;
        let total = match st.intent {
            None => st.server.total,
            Some(_) if !unread => Some(0),
            Some(_) => None,
        };
        if let Some(c) = self.conv_mut(id) {
            (c.read_upto, c.unread, c.unread_count, c.max_id) = (read, unread, count, max_id);
            c.unread_total = total;
        }
    }
}

#[cfg(test)]
mod total_tests {
    use super::*;

    #[test]
    fn total_count_never_overrides_an_optimistic_read_with_an_unrelated_push() {
        let mut a = crate::app::tests::app();
        let id = ConvId("total".into());
        let mut c = crate::app::tests::summary(&id);
        c.max_id = 10;
        c.unread = true;
        c.unread_total = Some(10);
        a.inbox.data = Some(vec![c]);
        drop(a.set_read_marker(id.clone(), ReadMarker::Read(10)));
        assert_eq!(a.conv(&id).unwrap().unread_total, Some(0));
        a.unread_total_update(&id, Some(10));
        assert_eq!(a.conv(&id).unwrap().unread_total, Some(0));
        // A failed optimistic read returns to an unknown total until fresh metadata
        // associates the server's total with its current read marker.
        drop(a.read_marker_done(id.clone(), ReadMarker::Read(10), Err(BackendError("synthetic refusal".into()))));
        assert_eq!(a.conv(&id).unwrap().unread_total, None);
        a.unread_total_update(&id, Some(10));
        assert_eq!(a.conv(&id).unwrap().unread_total, Some(10));
    }
}
