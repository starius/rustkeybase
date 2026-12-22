//! The thread as a virtual list, and the window of history it holds.
//!
//! Only the messages in and near the viewport are laid out; spacers stand for the others,
//! with their measured heights (cached per message) or an estimate (from the text length,
//! line breaks, previews, reactions). The scrollable is bottom-anchored, so positions are
//! distances from the bottom of the content: history prepended at the top never moves the
//! view, and when a message below the viewport turns out taller or shorter than assumed, the
//! offset moves by the difference so what is on screen stays put.
//!
//! A thread holds a window of at most [`MAX_LOADED`] messages: reading far back drops the
//! newest ones (the window is then "detached" and pages down again when scrolled there),
//! jumping to a message that is not loaded replaces the window with the page around it, and a
//! thread that is not open keeps only its newest [`BACKGROUND_KEEP`] messages.

use std::collections::HashMap;
use std::ops::Range;

use iced::Task;
use iced::widget::{operation, scrollable};
use zeroize::Zeroize;

use super::{App, Data, Merge, Msg, PAGE_AT_PX, Res, STICK_PX, links::Landing, thread_id, Tab, Thread, to_bottom};
use crate::backend::{Body, ChatMessage, ConvId, MsgId};

/// Rows this far above and below the viewport are laid out too (measured before they show).
pub const MARGIN_PX: f32 = 800.0;
/// At most this many messages are held per thread; reading further drops far-away ones.
pub const MAX_LOADED: usize = 1500;
/// A thread that is not open keeps this many of its newest messages.
pub const BACKGROUND_KEEP: usize = 50;
/// Pages are loaded when the viewport is within this many viewport heights of the end of
/// what is loaded (prefetch while scrolling).
pub const PREFETCH_SCREENS: f32 = 2.0;
/// Assumed viewport size before the first scroll notification.
pub const DEFAULT_VIEW: (f32, f32) = (680.0, 600.0);

/// What lies below the rows (unsent messages, uploads) reports its height under this id.
pub const TAIL_ID: MsgId = MsgId::MAX;
/// The thread column's bottom padding.
const PAD_BOTTOM: f32 = 8.0;

/// A scroll to a message: where its row goes (its top this far below the viewport's top, or
/// centered), and the offset last asked for.
#[derive(Debug, Clone, Copy)]
pub struct Jump {
    id: MsgId,
    from_top: Option<f32>,
    at: f32,
}

/// One message row of the list (deleted messages have none) with what decides its look.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Row {
    pub id: MsgId,
    /// A day separator above it.
    pub new_day: bool,
    /// The orange "NEW" line above it.
    pub orange: bool,
    /// Avatar and name above it.
    pub show_author: bool,
    /// Estimated height (used until it is measured).
    pub est: f32,
}

impl Row {
    /// What a measured height depends on besides the message itself.
    pub fn key(&self) -> u8 {
        u8::from(self.new_day) | u8::from(self.orange) << 1 | u8::from(self.show_author) << 2
    }
}

/// Measured heights by message id, with the row key they were measured with.
#[derive(Debug, Default)]
pub struct Heights(HashMap<MsgId, (u8, f32)>);

impl Heights {
    /// The height of `r`: measured, else estimated.
    pub fn of(&self, r: &Row) -> f32 {
        match self.0.get(&r.id) {
            Some((k, h)) if *k == r.key() => *h,
            _ => r.est,
        }
    }

    /// Record a measured height; returns the previous height of the row.
    pub fn set(&mut self, r: &Row, h: f32) -> f32 {
        let old = self.of(r);
        self.0.insert(r.id, (r.key(), h));
        old
    }

    /// Forget the heights of messages not kept.
    pub fn retain(&mut self, keep: impl Fn(MsgId) -> bool) {
        self.0.retain(|id, _| keep(*id));
    }
}

/// Positions in the list, measured from the bottom of the content: `base` is what lies below
/// the rows (padding, unsent messages, uploads).
pub struct Positions<'a> {
    rows: &'a [Row],
    heights: &'a Heights,
    /// `bottom[i]`: distance of row `i`'s bottom edge from the content's bottom.
    bottom: Vec<f32>,
}

impl<'a> Positions<'a> {
    pub fn new(rows: &'a [Row], heights: &'a Heights, base: f32) -> Self {
        let mut bottom = vec![0.0; rows.len()];
        let mut at = base;
        for i in (0..rows.len()).rev() {
            bottom[i] = at;
            at += heights.of(&rows[i]);
        }
        Positions { rows, heights, bottom }
    }

    pub fn height(&self, i: usize) -> f32 {
        self.heights.of(&self.rows[i])
    }

    pub fn bottom(&self, i: usize) -> f32 {
        self.bottom[i]
    }

    pub fn top(&self, i: usize) -> f32 {
        self.bottom[i] + self.height(i)
    }

    /// Height of the rows in `r`.
    pub fn span(&self, r: Range<usize>) -> f32 {
        match r.end.min(self.rows.len()) {
            end if end > r.start => self.top(r.start) - self.bottom(end - 1),
            _ => 0.0,
        }
    }

    /// The rows overlapping `(lo, hi)` (distances from the bottom).
    pub fn range(&self, lo: f32, hi: f32) -> Range<usize> {
        // Rows are ordered oldest (highest) first: bottoms and tops decrease with the index.
        let start = self.bottom.partition_point(|&b| b >= hi);
        let (mut a, mut b) = (start, self.rows.len());
        while a < b {
            let mid = (a + b) / 2;
            if self.top(mid) > lo {
                a = mid + 1;
            } else {
                b = mid;
            }
        }
        start..a
    }

    /// The rows to lay out for a viewport `view_h` tall at offset `from_bottom`.
    pub fn visible(&self, from_bottom: f32, view_h: f32, margin: f32) -> Range<usize> {
        self.range(from_bottom - margin, from_bottom + view_h + margin)
    }

    /// The row at distance `y` from the bottom (the nearest one if none is there).
    #[cfg(test)]
    pub fn index_at(&self, y: f32) -> Option<usize> {
        if self.rows.is_empty() {
            return None;
        }
        let i = self.bottom.partition_point(|&b| b > y);
        Some(i.min(self.rows.len() - 1))
    }

    /// The offset that shows row `i` with its top `from_top` below the viewport's top (centered
    /// if `None`), not below the bottom.
    pub fn offset_for(&self, i: usize, view_h: f32, from_top: Option<f32>) -> f32 {
        let d = match from_top {
            Some(t) => self.top(i) + t - view_h,
            None => self.bottom(i) + self.height(i) / 2.0 - view_h / 2.0,
        };
        d.max(0.0)
    }
}

/// The rows of `msgs` (oldest first): who sent what when decides the separators and headers;
/// `new_after` places the "NEW" line above the first newer message (by someone else, unless
/// `marked`: marked unread by hand).
pub fn rows(msgs: &[ChatMessage], new_after: Option<MsgId>, marked: bool, me: &str, width: f32) -> Vec<Row> {
    let mut out = Vec::with_capacity(msgs.len());
    let tz = jiff::tz::TimeZone::system();
    let mut prev: Option<(&ChatMessage, jiff::civil::Date)> = None;
    let mut orange_done = false;
    for m in msgs.iter().filter(|m| m.body != Body::Deleted) {
        let day = crate::view::local_date(&tz, m.ts);
        let new_day = prev.is_none_or(|(_, d)| d != day);
        let orange = !orange_done && new_after.is_some_and(|n| m.id > n) && (marked || m.sender != me);
        orange_done |= orange;
        let show_author =
            new_day || orange || prev.is_none_or(|(q, _)| q.sender != m.sender || m.ts - q.ts > 10 * 60_000);
        let mut r = Row { id: m.id, new_day, orange, show_author, est: 0.0 };
        r.est = estimate(m, &r, width);
        out.push(r);
        prev = Some((m, day));
    }
    out
}

/// Line height of 14px text.
const LINE: f32 = 19.0;

/// A guess at the height of message row `r` at viewport width `width`, from its content.
pub fn estimate(m: &ChatMessage, r: &Row, width: f32) -> f32 {
    let mut h = if r.show_author { 10.0 + 18.0 } else { 4.0 };
    if r.new_day {
        h += 32.0;
    }
    if r.orange {
        h += 18.0;
    }
    // Avatar column, side padding and the actions' space.
    let text_w = (width - 56.0 - 16.0 - 168.0).max(120.0);
    let per_line = (text_w / 7.4).max(10.0);
    let text_h = |s: &str| -> f32 {
        let mut lines = 0.0;
        let mut code = false;
        for l in s.lines() {
            // Code blocks: padded, and not wrapped.
            if l.starts_with("```") {
                lines += 0.4;
                code = !code;
                continue;
            }
            lines += if code { 1.0 } else { (l.chars().count() as f32 / per_line).ceil().max(1.0) };
        }
        lines.max(1.0) * LINE
    };
    h += match &m.body {
        Body::Text(s) => text_h(s),
        Body::Attachment(a) => {
            let mut x = 40.0;
            if !a.title.is_empty() {
                x += LINE + 4.0;
            }
            if a.ready && a.preview.is_some() {
                let (_, ph) = a
                    .preview
                    .flatten()
                    .or(a.dims)
                    .map_or((0.0, crate::view::MAX_PREVIEW * 0.6), |(w, h)| crate::view::fit(w, h));
                x += ph + 4.0;
            }
            x
        }
        Body::Exploded { .. } => 24.0,
        _ => LINE,
    };
    if m.reply_to.is_some() {
        h += 46.0;
    }
    if !m.reactions.is_empty() {
        h += 28.0;
    }
    if matches!(m.verification, crate::backend::Verification::Warning(_)) {
        h += 22.0;
    }
    h
}

fn scroll_to(conv: &ConvId, from_bottom: f32) -> Task<Msg> {
    operation::scroll_to(thread_id(conv), scrollable::AbsoluteOffset { x: None, y: Some(from_bottom) })
}

/// Move the view up by `dy` (down if negative). Relative, so it composes with a wheel scroll
/// not reported yet (an absolute offset would undo it).
fn scroll_by(conv: &ConvId, dy: f32) -> Task<Msg> {
    operation::scroll_by(thread_id(conv), scrollable::AbsoluteOffset { x: 0.0, y: dy })
}

/// Wipe the plaintext of a message dropped from memory.
pub fn wipe(m: &mut ChatMessage) {
    match &mut m.body {
        Body::Text(t) | Body::Placeholder(t) => t.zeroize(),
        Body::Attachment(a) => {
            a.title.zeroize();
            a.filename.zeroize();
        }
        _ => {}
    }
    if let Some((_, t)) = m.reply_to.as_mut().and_then(|r| r.parent.as_mut()) {
        t.zeroize();
    }
}

impl Thread {
    /// Rebuild the rows if what they derive from changed.
    pub fn sync_rows(&mut self, me: &str) {
        let w = if self.view_w > 0.0 { self.view_w } else { DEFAULT_VIEW.0 };
        let boundary = match (self.new_after, self.scheduled_after) { (Some(a), Some(b)) => Some(a.min(b)), (a, b) => a.or(b) };
        let marked = self.marked_unread || self.scheduled_after.is_some();
        let key = (self.msgs.version, boundary, marked, (w / 40.0) as u32);
        if self.rows_key == Some(key) {
            return;
        }
        self.rows_key = Some(key);
        let msgs = self.msgs.data.as_deref().unwrap_or_default();
        self.rows = rows(msgs, boundary, marked, me, w);
    }

    pub fn positions(&self) -> Positions<'_> {
        Positions::new(&self.rows, &self.heights, PAD_BOTTOM + self.tail_h)
    }

    pub fn viewport_h(&self) -> f32 {
        if self.view_h > 0.0 { self.view_h } else { DEFAULT_VIEW.1 }
    }

    /// The rows to lay out now.
    pub fn render_range(&self) -> Range<usize> {
        self.positions().visible(self.from_bottom, self.viewport_h(), MARGIN_PX)
    }

    /// The message shown by row `i`.
    pub fn row_msg(&self, i: usize) -> Option<&ChatMessage> {
        let id = self.rows.get(i)?.id;
        let d = self.msgs.data.as_ref()?;
        d.binary_search_by_key(&id, |m| m.id).ok().map(|k| &d[k])
    }

    fn row_index(&self, id: MsgId) -> Option<usize> {
        self.rows.binary_search_by_key(&id, |r| r.id).ok()
    }

    /// Scroll (again) to the message being jumped to, as positioned now.
    fn aim(&mut self, conv: &ConvId) -> Task<Msg> {
        let Some(j) = self.jump else { return Task::none() };
        if self.rows.is_empty() {
            return Task::none();
        }
        // A message without a row (deleted): the next one.
        let i = self.rows.partition_point(|r| r.id < j.id).min(self.rows.len() - 1);
        let at = self.positions().offset_for(i, self.viewport_h(), j.from_top);
        if (at - j.at).abs() < 0.5 && (self.from_bottom - at).abs() < 0.5 {
            return Task::none();
        }
        self.jump = Some(Jump { at, ..j });
        self.from_bottom = at;
        scroll_to(conv, at)
    }

    /// Drop messages (wiping them); returns their ids.
    fn drop_msgs(&mut self, gone: impl Fn(MsgId) -> bool) -> Vec<MsgId> {
        let Some(d) = self.msgs.data.as_mut() else { return vec![] };
        let mut ids = Vec::new();
        d.retain_mut(|m| {
            if gone(m.id) {
                wipe(m);
                ids.push(m.id);
                false
            } else {
                true
            }
        });
        if !ids.is_empty() {
            let kept: std::collections::HashSet<MsgId> = d.iter().map(|m| m.id).collect();
            self.heights.retain(|id| kept.contains(&id));
            self.msgs.touch();
        }
        ids
    }

    fn first_last(&self) -> Option<(MsgId, MsgId)> {
        let d = self.msgs.data.as_ref()?;
        Some((d.first()?.id, d.last()?.id))
    }
}

impl App {
    /// Fetching the last page keeps the viewport above its new rows. Only acknowledge
    /// them when the user reaches the live end of this conversation.
    fn read_visible_tail(&mut self, id: &ConvId) -> Task<Msg> {
        let Some(t) = self.threads.get(id) else { return Task::none() };
        if self.selected.as_ref() != Some(id) || t.newer || t.around.is_some() || t.msgs.loading() {
            return Task::none();
        }
        // A newer server summary can still report unread messages past the loaded tail.
        // Repeated viewport notifications must not queue the same marker again.
        if let Some(intent) = self.reads.get(id).and_then(|state| state.intent)
            && t.msgs.data.as_ref().and_then(|rows| rows.last()).is_some_and(|last| intent.op == super::ReadMarker::Read(last.id))
        {
            return Task::none();
        }
        self.mark_read()
    }

    pub(super) fn scrolled(&mut self, id: ConvId, vp: scrollable::Viewport) -> Task<Msg> {
        let Some(t) = self.threads.get_mut(&id) else { return Task::none() };
        let d = vp.absolute_offset().y;
        if d < t.from_bottom - 1.5 && self.pending_page_up == Some(t.older_req) { self.pending_page_up = None; }
        (t.view_h, t.view_w, t.content_h) = (vp.bounds().height, vp.bounds().width, vp.content_bounds().height);
        // Scrolled away from a jump: it is over.
        if t.jump.is_some_and(|j| (j.at - d).abs() > 1.5) {
            t.jump = None;
        }
        t.from_bottom = d;
        let near = PAGE_AT_PX.max(PREFETCH_SCREENS * t.view_h);
        let to_top = t.content_h - t.view_h - d;
        let older = to_top < near && t.more && !t.older_loading && t.older_error.is_none();
        let newer = d < near && t.newer && !t.newer_loading && t.newer_error.is_none();
        let mut tasks = Vec::new();
        if d == 0.0 {
            tasks.push(self.read_visible_tail(&id));
        }
        if older {
            tasks.push(self.load_older(id.clone()));
        }
        if newer {
            tasks.push(self.load_newer(id));
        }
        Task::batch(tasks)
    }

    /// A row was laid out: keep its height, and keep what is on screen in place if it is
    /// below the viewport (or re-aim a jump).
    pub(super) fn measured(&mut self, id: ConvId, msg: MsgId, key: u8, h: f32) -> Task<Msg> {
        // A queued layout event from the chat or tab we just left must not move
        // the shared thread scroll widget in the newly selected conversation.
        if self.selected.as_ref() != Some(&id) || self.people.tab != Tab::Chat {
            return Task::none();
        }
        let Some(t) = self.threads.get_mut(&id) else { return Task::none() };
        let (delta, below) = if msg == TAIL_ID {
            let old = std::mem::replace(&mut t.tail_h, h);
            (h - old, true)
        } else {
            let Some(i) = t.row_index(msg) else { return Task::none() };
            let r = t.rows[i];
            // Laid out with another look (a separator came or went): a new measure follows.
            if r.key() != key {
                return Task::none();
            }
            let old = t.heights.set(&r, h);
            (h - old, t.positions().bottom(i) < t.from_bottom)
        };
        if delta.abs() < 0.5 {
            return Task::none();
        }
        if t.jump.is_some() {
            return t.aim(&id);
        }
        if below && t.from_bottom > STICK_PX {
            t.from_bottom += delta;
            return scroll_by(&id, delta);
        }
        Task::none()
    }

    /// Scroll to message `msg` of `conv` (its top `from_top` below the viewport's top, or
    /// centered), loading the history around it if it is not loaded.
    pub(super) fn jump_to(&mut self, conv: ConvId, msg: MsgId, from_top: Option<f32>) -> Task<Msg> {
        let me = self.me.clone();
        let Some(t) = self.threads.get_mut(&conv) else { return Task::none() };
        if t.msgs.loading() && self.selected.as_ref() == Some(&conv) {
            // Aim in the preview when possible, then reapply the choice to the synced page.
            self.pending_jump = Some((conv.clone(), Landing::Message(msg)));
        }
        if self.pending_page_up == Some(t.older_req) { self.pending_page_up = None; }
        let loaded = t.first_last().is_some_and(|(a, b)| a <= msg && msg <= b)
            || (t.first_last().is_some_and(|(_, b)| msg > b) && t.has_live_tail())
            || (t.first_last().is_some_and(|(a, _)| msg < a) && !t.more);
        // A hit from a fresh scan can have different text in a failed preview.
        // Fetch its current window even if the cached row has the same ID.
        if loaded && (!t.previewed || t.msgs.loading()) {
            // A newer choice in this window supersedes a pending jump elsewhere.
            // Only discard that request's extra copies, never a newer page's pushes.
            if t.around.take().is_some() { t.clear_during(); }
            t.sync_rows(&me);
            t.jump = Some(Jump { id: msg, from_top, at: -1.0 });
            return t.aim(&conv);
        }
        if t.msgs.loading() || t.around.is_some_and(|(_, m)| m == msg) {
            return Task::none();
        }
        let req = self.req();
        let t = self.threads.get_mut(&conv).expect("checked above");
        t.around = Some((req, msg));
        t.jump = None;
        t.clear_during();
        // Pages in flight belong to the window being replaced; no others start meanwhile.
        (t.older_req, t.older_loading, t.newer_req, t.newer_loading) = (req, false, req, false);
        self.spawn(self.backend.around(conv.clone(), msg), move |r| Data::Around(conv, req, r))
    }

    /// The page around a message jumped to replaces the window.
    pub(super) fn around_page(
        &mut self,
        conv: ConvId,
        req: u64,
        r: Res<(Vec<ChatMessage>, Option<MsgId>, Option<MsgId>)>,
    ) -> Task<Msg> {
        let me = self.me.clone();
        let Some(t) = self.threads.get_mut(&conv) else { return Task::none() };
        let Some((_, msg)) = t.around.filter(|(q, _)| *q == req) else { return Task::none() };
        t.around = None;
        let (msgs, older, newer) = match r {
            Ok(x) => x,
            Err(e) => {
                t.clear_during();
                self.banner = Some(format!("Couldn't load that part of the conversation: {e}"));
                return Task::none();
            }
        };
        // Nothing there (history deleted, or beyond what the server keeps): the window stays.
        if msgs.is_empty() {
            t.clear_during();
            self.banner = Some("That message is not available.".into());
            return Task::none();
        }
        let msgs = self.install(&conv, msgs, newer.is_none());
        let t = self.threads.get_mut(&conv).expect("checked above");
        let ids: std::collections::HashSet<MsgId> = msgs.iter().map(|m| m.id).collect();
        let gone = t.drop_msgs(|id| !ids.contains(&id));
        t.msgs.data = Some(msgs);
        t.previewed &= newer.is_some();
        t.msgs.touch();
        t.below.clear();
        // Paging restarts from the new window (any page of the old one is dropped).
        let req = self.req();
        let t = self.threads.get_mut(&conv).expect("checked above");
        (t.older_req, t.newer_req, t.older_loading, t.newer_loading) = (req, req, false, false);
        (t.more, t.cursor, t.older_error) = (older.is_some(), older, None);
        (t.newer, t.newer_cursor, t.newer_error) = (newer.is_some(), newer, None);
        // Aim at the message, or where it would be (it may be gone): never fetch again.
        t.sync_rows(&me);
        t.jump = Some(Jump { id: msg, from_top: None, at: -1.0 });
        let aim = t.aim(&conv);
        for id in gone {
            self.drop_preview(&conv, id);
        }
        let trim = self.trim_backend(&conv);
        Task::batch([aim, trim])
    }

    /// A page for the window of `conv` as last seen: messages seen exploded or deleted stay so,
    /// and the pushes that arrived while it was fetched win (and are added if they fall in it:
    /// within it, or after it if it reaches the newest message).
    fn install(&mut self, conv: &ConvId, msgs: Vec<ChatMessage>, reaches_newest: bool) -> Vec<ChatMessage> {
        let (exploded, deleted) = (&self.exploded, &self.deleted);
        let mut msgs: Vec<ChatMessage> = msgs.into_iter().map(|m| super::settle(exploded, deleted, conv, m)).collect();
        let Some(t) = self.threads.get_mut(conv) else { return msgs };
        let (first, last) = (msgs.first().map_or(0, |m| m.id), msgs.last().map_or(0, |m| m.id));
        for (id, mut m) in t.during.drain() {
            if (first..=last).contains(&id) || (reaches_newest && id > last) {
                ChatMessage::merge(&mut msgs, super::settle(exploded, deleted, conv, m));
            } else {
                wipe(&mut m);
            }
        }
        msgs
    }

    pub(super) fn load_newer(&mut self, conv: ConvId) -> Task<Msg> {
        let Some(t) = self.threads.get(&conv) else { return Task::none() };
        if !t.newer || t.newer_loading || t.msgs.loading() || t.around.is_some() {
            return Task::none();
        }
        let Some(after) = t.newer_cursor.or(t.first_last().map(|(_, b)| b)) else { return Task::none() };
        let req = self.req();
        let t = self.threads.get_mut(&conv).expect("checked above");
        (t.newer_loading, t.newer_error, t.newer_req) = (true, None, req);
        self.spawn(self.backend.newer(conv.clone(), after), move |r| Data::Newer(conv, req, r))
    }

    /// A newer page arrives below the viewport: the view stays where it is.
    pub(super) fn newer_page(&mut self, conv: ConvId, req: u64, r: Res<(Vec<ChatMessage>, Option<MsgId>)>) -> Task<Msg> {
        let me = self.me.clone();
        let Some(t) = self.threads.get_mut(&conv) else { return Task::none() };
        if t.newer_req != req || !t.newer_loading {
            return Task::none();
        }
        t.newer_loading = false;
        let (msgs, next) = match r {
            Ok(x) => x,
            Err(e) => {
                t.clear_during();
                t.newer_error = Some(e.0);
                return Task::none();
            }
        };
        let last = t.first_last().map_or(0, |(_, b)| b);
        let msgs = self.install(&conv, msgs, next.is_none());
        let t = self.threads.get_mut(&conv).expect("checked above");
        if let Some(d) = &mut t.msgs.data {
            for m in msgs {
                ChatMessage::merge(d, m);
            }
        }
        (t.newer, t.newer_cursor) = (next.is_some(), next);
        t.msgs.touch();
        t.sync_rows(&me);
        let p = t.positions();
        let added: f32 = (0..t.rows.len()).filter(|&i| t.rows[i].id > last).map(|i| p.height(i)).sum();
        t.from_bottom += added;
        if let Some(j) = &mut t.jump {
            j.at += added;
        }
        let keep = scroll_by(&conv, added);
        Task::batch([keep, self.cap_window(&conv, true)])
    }

    /// Hold at most [`MAX_LOADED`] messages: drop the far side of what was just loaded at the
    /// other end (`newer`: newer messages came, the oldest go) or else the other side, never
    /// what is laid out.
    pub(super) fn cap_window(&mut self, conv: &ConvId, newer: bool) -> Task<Msg> {
        self.cap_window_with_page_up(conv, newer, false)
    }

    pub(super) fn cap_window_with_page_up(&mut self, conv: &ConvId, newer: bool, page_up: bool) -> Task<Msg> {
        let me = self.me.clone();
        let Some(t) = self.threads.get_mut(conv) else { return Task::none() };
        // The widget knows the newly laid-out content height. The model still has the old
        // viewport, so let its normal Scrolled event record the actual clamped position.
        let mut task = if page_up { scroll_by(conv, 0.9 * t.viewport_h()) } else { Task::none() };
        let len = t.msgs.data.as_ref().map_or(0, Vec::len);
        if len <= MAX_LOADED {
            return task;
        }
        t.sync_rows(&me);
        let excess = len - MAX_LOADED;
        let p = t.positions();
        let n = t.rows.len();
        // How many of the oldest rows are above what is laid out, and of the newest below it.
        let above = t.from_bottom + t.viewport_h() + MARGIN_PX;
        let old_k = (0..n).take(excess).take_while(|&i| p.bottom(i) > above).count();
        let below = t.from_bottom - MARGIN_PX;
        let new_k = (0..n).rev().take(excess).take_while(|&i| p.top(i) < below).count().min(n.saturating_sub(1));
        // The far side of what was just loaded; the other side if nothing can go there (reading
        // the oldest rows while messages arrive: the window lets go of the live end, and "Jump
        // to recent messages" reloads it).
        let drop_oldest = match (newer, old_k, new_k) {
            (_, 0, 0) => return task,
            (true, 0, _) => false,
            (false, _, 0) => true,
            (side, _, _) => side,
        };
        let gone = if drop_oldest {
            let cut = t.rows[old_k].id;
            let gone = t.drop_msgs(|id| id < cut);
            (t.more, t.cursor) = (true, Some(cut));
            gone
        } else {
            // The view moves down with them.
            let keep_last = n - new_k - 1;
            let removed = p.bottom(keep_last) - p.bottom(n - 1);
            let cut = t.rows[keep_last].id;
            let gone = t.drop_msgs(|id| id > cut);
            (t.newer, t.newer_cursor) = (true, Some(cut));
            t.from_bottom -= removed;
            if let Some(j) = &mut t.jump {
                j.at -= removed;
            }
            task = if page_up { scroll_to(conv, t.from_bottom).chain(task) } else { scroll_by(conv, -removed) };
            gone
        };
        kbcore::log_debug!("thread window: dropped {} messages", gone.len());
        for id in gone {
            self.drop_preview(conv, id);
        }
        Task::batch([task, self.trim_backend(conv)])
    }

    /// After a message was added to `conv` (pushed or sent): the open thread stays within
    /// [`MAX_LOADED`], another within [`BACKGROUND_KEEP`].
    pub(super) fn bound(&mut self, conv: &ConvId) -> Task<Msg> {
        if self.selected.as_ref() == Some(conv) {
            self.cap_window(conv, true)
        } else {
            self.background(conv.clone())
        }
    }

    /// Tell the backend which messages of `conv` are still held.
    fn trim_backend(&self, conv: &ConvId) -> Task<Msg> {
        let keep = self.threads.get(conv).and_then(Thread::first_last);
        let keep = keep.map(|(a, b)| (a, if self.threads[conv].newer { b } else { MsgId::MAX }));
        self.spawn(self.backend.trim(conv.clone(), keep), |_| Data::Done)
    }

    /// `conv` is no longer open: keep only its newest messages, or drop a detached window.
    pub(super) fn background(&mut self, conv: ConvId) -> Task<Msg> {
        let Some(t) = self.threads.get_mut(&conv) else { return Task::none() };
        if self.pending_page_up == Some(t.older_req) { self.pending_page_up = None; }
        t.jump = None;
        let gone = if !t.has_live_tail() || t.around.is_some() {
            let mut t = self.threads.remove(&conv).expect("checked above");
            let ids = t.drop_msgs(|_| true);
            for id in &ids {
                self.drop_preview(&conv, *id);
            }
            return self.spawn(self.backend.trim(conv, None), |_| Data::Done);
        } else {
            let len = t.msgs.data.as_ref().map_or(0, Vec::len);
            if len <= BACKGROUND_KEEP || t.msgs.loading() {
                return Task::none();
            }
            let cut = t.msgs.data.as_ref().expect("non-empty")[len - BACKGROUND_KEEP].id;
            let gone = t.drop_msgs(|id| id < cut);
            (t.more, t.cursor, t.older_loading, t.older_error) = (true, Some(cut), false, None);
            gone
        };
        let req = self.req();
        if let Some(t) = self.threads.get_mut(&conv) {
            t.older_req = req;
        }
        for id in gone {
            self.drop_preview(&conv, id);
        }
        self.trim_backend(&conv)
    }

    /// Show the newest messages: reload them if the window does not hold them.
    pub(super) fn go_recent(&mut self, conv: ConvId) -> Task<Msg> {
        let Some(t) = self.threads.get_mut(&conv) else { return to_bottom(&conv) };
        if t.msgs.loading() && self.selected.as_ref() == Some(&conv) {
            self.pending_jump = Some((conv.clone(), Landing::Recent));
        }
        if self.pending_page_up == Some(t.older_req) { self.pending_page_up = None; }
        t.jump = None;
        t.from_bottom = 0.0;
        if t.newer || t.around.is_some() || (t.previewed && !t.msgs.loading()) {
            return Task::batch([self.load_thread(conv.clone()), to_bottom(&conv)]);
        }
        Task::batch([to_bottom(&conv), self.read_visible_tail(&conv)])
    }

    /// A thread just loaded: show its first unread message near the top (or the bottom if
    /// everything unread fits).
    pub(super) fn show_unread(&mut self, conv: &ConvId) -> Task<Msg> {
        let me = self.me.clone();
        let Some(t) = self.threads.get_mut(conv) else { return Task::none() };
        t.sync_rows(&me);
        let quarter = t.viewport_h() / 4.0;
        match t.rows.iter().find(|r| r.orange).map(|r| r.id) {
            Some(id) => self.jump_to(conv.clone(), id, Some(quarter)),
            None => to_bottom(conv),
        }
    }

    /// Message `id` was appended below a viewport scrolled up: keep what is on screen.
    pub(super) fn keep_view_below(&mut self, conv: &ConvId, id: MsgId) -> Task<Msg> {
        let me = self.me.clone();
        let Some(t) = self.threads.get_mut(conv) else { return Task::none() };
        t.sync_rows(&me);
        let Some(i) = t.row_index(id) else { return Task::none() };
        let h = t.positions().height(i);
        t.from_bottom += h;
        if let Some(j) = &mut t.jump {
            j.at += h;
        }
        scroll_by(conv, h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: MsgId, est: f32) -> Row {
        Row { id, new_day: false, orange: false, show_author: false, est }
    }

    #[test]
    fn positions_from_the_bottom() {
        let rows: Vec<Row> = (1..=5).map(|i| row(i, 10.0)).collect();
        let mut h = Heights::default();
        // Row 4 measured taller than estimated.
        h.set(&rows[3], 30.0);
        let p = Positions::new(&rows, &h, 8.0);
        // Newest (5) at the bottom, above the base.
        assert_eq!(p.bottom(4), 8.0);
        assert_eq!(p.bottom(3), 18.0);
        assert_eq!(p.top(3), 48.0);
        assert_eq!(p.bottom(0), 68.0);
        assert_eq!(p.span(0..5), 70.0);
        assert_eq!(p.span(3..4), 30.0);
        assert_eq!(p.span(4..4), 0.0);
        // Offset <-> index.
        assert_eq!(p.index_at(0.0), Some(4));
        assert_eq!(p.index_at(8.0), Some(4));
        assert_eq!(p.index_at(17.9), Some(4));
        assert_eq!(p.index_at(18.0), Some(3));
        assert_eq!(p.index_at(47.0), Some(3));
        assert_eq!(p.index_at(48.0), Some(2));
        assert_eq!(p.index_at(1000.0), Some(0));
        // A 20px viewport at offset 20 shows rows 3 (and nothing else).
        assert_eq!(p.visible(20.0, 20.0, 0.0), 3..4);
        // With a margin it spans its neighbours.
        assert_eq!(p.visible(20.0, 20.0, 5.0), 3..5);
        assert_eq!(p.visible(20.0, 20.0, 15.0), 2..5);
        assert_eq!(p.visible(0.0, 1000.0, 0.0), 0..5);
        assert_eq!(p.visible(500.0, 10.0, 0.0), 0..0);
        // Centering row 3 (bottom 18, height 30) in a 20px viewport: offset 23.
        assert_eq!(p.offset_for(3, 20.0, None), 23.0);
        // Its top 5px below the viewport's top.
        assert_eq!(p.offset_for(3, 20.0, Some(5.0)), 33.0);
        // Never below the bottom.
        assert_eq!(p.offset_for(4, 100.0, None), 0.0);
    }

    #[test]
    fn unmeasured_rows_use_estimates_then_measurements() {
        let rows = [row(1, 50.0), row(2, 50.0)];
        let mut h = Heights::default();
        assert_eq!(h.of(&rows[0]), 50.0);
        assert_eq!(h.set(&rows[0], 80.0), 50.0);
        assert_eq!(h.of(&rows[0]), 80.0);
        // A measurement is for the row's look: with a day separator now, it is estimated again.
        let changed = Row { new_day: true, est: 90.0, ..rows[0] };
        assert_eq!(h.of(&changed), 90.0);
        h.retain(|id| id != 1);
        assert_eq!(h.of(&rows[0]), 50.0);
    }

    #[test]
    fn prepending_keeps_the_position() {
        let mut rows: Vec<Row> = (10..=20).map(|i| row(i, 25.0)).collect();
        let h = Heights::default();
        let d = 130.0;
        let before = {
            let p = Positions::new(&rows, &h, 8.0);
            rows[p.index_at(d).unwrap()].id
        };
        // An older page arrives at the top: bottom-anchored, the offset stays.
        let mut older: Vec<Row> = (1..10).map(|i| row(i, 40.0)).collect();
        older.append(&mut rows);
        let rows = older;
        let p = Positions::new(&rows, &h, 8.0);
        assert_eq!(rows[p.index_at(d).unwrap()].id, before);
    }

    #[test]
    fn dropping_the_newest_moves_the_offset_by_their_height() {
        let rows: Vec<Row> = (1..=20).map(|i| row(i, 10.0 + i as f32)).collect();
        let h = Heights::default();
        let d = 200.0;
        let p = Positions::new(&rows, &h, 8.0);
        let at = rows[p.index_at(d).unwrap()].id;
        let gone: f32 = rows[15..].iter().map(|r| h.of(r)).sum();
        let kept = &rows[..15];
        let p = Positions::new(kept, &h, 8.0);
        assert_eq!(kept[p.index_at(d - gone).unwrap()].id, at);
    }

    #[test]
    fn separators_headers_and_the_new_line() {
        use crate::backend::Verification;
        let day = 86_400_000;
        let m = |id: MsgId, who: &str, ts: i64| ChatMessage {
            id,
            sender: who.into(),
            sender_device: String::new(),
            outbox_id: None,
            ts,
            body: Body::Text("hello".into()),
            edited: false,
            verification: Verification::Verified,
            reactions: vec![],
            reply_to: None,
            explode: None,
            sender_is_bot: false,
            bot: None,
        };
        let t0 = 1_700_000_000_000 / day * day + day / 2;
        let mut msgs = vec![m(1, "a", t0), m(2, "a", t0 + 60_000), m(3, "b", t0 + 120_000), m(4, "b", t0 + 2 * day)];
        msgs.push(ChatMessage { body: Body::Deleted, ..m(5, "b", t0 + 2 * day + 1) });
        msgs.push(m(6, "b", t0 + 2 * day + 2));
        let r = rows(&msgs, Some(4), false, "me", 680.0);
        assert_eq!(r.iter().map(|r| r.id).collect::<Vec<_>>(), [1, 2, 3, 4, 6]);
        assert!(r[0].new_day && r[0].show_author);
        assert!(!r[1].new_day && !r[1].show_author);
        assert!(r[2].show_author);
        assert!(r[3].new_day && !r[3].orange);
        assert!(r[4].orange && r[4].show_author);
        // Longer texts are estimated taller.
        let long = ChatMessage { body: Body::Text("word ".repeat(200)), ..m(7, "b", t0) };
        assert!(estimate(&long, &r[1], 680.0) > 4.0 * estimate(&msgs[1], &r[1], 680.0));
    }
}

#[cfg(test)]
mod app_tests {
    use super::super::*;
    use super::{BACKGROUND_KEEP, MAX_LOADED};
    use crate::backend::{Body, ChatMessage, ConvId, MsgId, Verification};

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

    /// The open thread `c` holding messages 900..=1000, with older history on the server.
    fn app() -> (App, ConvId) {
        let (mut a, _) = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        let _ = a.enter_main(Account { username: "me".into() });
        let conv = ConvId("c".into());
        let mut t = Thread::default();
        t.msgs.data = Some((900..=1000).map(|i| msg(i, "x")).collect());
        (t.more, t.cursor) = (true, Some(900));
        a.threads.insert(conv.clone(), t);
        a.selected = Some(conv.clone());
        (a, conv)
    }

    fn around_req(a: &App, conv: &ConvId) -> u64 {
        a.threads[conv].around.expect("a jump in flight").0
    }

    fn ids(a: &App, conv: &ConvId) -> Vec<MsgId> {
        a.threads[conv].msgs.data.as_ref().unwrap().iter().map(|m| m.id).collect()
    }

    /// Wheel the same bottom-anchored scrollable as the thread, first up and then
    /// back to the bottom. Keep the actual viewport payloads for delayed callbacks.
    fn scroll_viewports() -> [iced::widget::scrollable::Viewport; 2] {
        use iced::{Renderer, Size, Theme, mouse};
        use iced_runtime::user_interface::{Cache, UserInterface};
        let mut renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        let view = iced::widget::scrollable(iced::widget::space().height(2000))
            .anchor_bottom().height(300).width(600).on_scroll(|vp| vp);
        let mut ui: UserInterface<'_, _, Theme, Renderer> = UserInterface::build(
            view, Size::new(600.0, 300.0), Cache::new(), &mut renderer,
        );
        let events = [200.0, -200.0].map(|y| iced::Event::Mouse(mouse::Event::WheelScrolled {
            delta: mouse::ScrollDelta::Pixels { x: 0.0, y },
        }));
        let mut viewports = Vec::new();
        let _ = ui.update(&events, mouse::Cursor::Available(iced::Point::new(45.0, 90.0)), &mut renderer,
            &mut iced::advanced::clipboard::Null, &mut viewports);
        assert_eq!(viewports[0].absolute_offset().y, 200.0);
        assert_eq!(viewports[1].absolute_offset().y, 0.0);
        [viewports[0], viewports[1]]
    }

    fn unread_window() -> (App, ConvId) {
        let (mut a, conv) = app();
        let mut summary = super::super::tests::summary(&conv);
        (summary.read_upto, summary.max_id, summary.unread, summary.unread_total) = (900, 1000, true, Some(1));
        a.inbox.data = Some(vec![summary]);
        a.foreground = true;
        a.focused = true;
        a.notify = Some(NotifyLevel::Off);
        (a, conv)
    }

    #[test]
    fn navigation_from_a_cached_preview_survives_the_first_synced_page() {
        for action in ["quote", "older quote", "end", "link", "background send", "normal"] {
            let (mut a, conv) = unread_window();
            a.threads.remove(&conv);
            a.selected = None;
            a.new_chat = None;
            a.conv_mut(&conv).unwrap().participants = vec!["alice".into(), "me".into()];
            let url = if action == "normal" { "keybase://chat/alice" } else { "keybase://chat/alice,me/100" };
            drop(a.open_chat_link(url));
            let link_request = a.link_request.as_ref().unwrap().id;
            let summary = a.conv(&conv).unwrap().clone();
            drop(a.link_resolved(link_request, Ok(Some(summary))));
            let request = a.threads[&conv].msgs.in_flight.unwrap();
            let page = || ((900..=1000).map(|id| msg(id, "message")).collect(), Some(900));
            let cached = Data::ThreadCached(conv.clone(), request, Ok(Some(page())));
            drop(a.update(Msg::Data(a.generation, Box::new(cached))));
            assert!(a.threads[&conv].previewed && a.threads[&conv].msgs.loading());
            match action {
                "quote" => {
                    drop(a.update(Msg::JumpTo(930)));
                    assert_eq!(a.threads[&conv].jump.unwrap().id, 930);
                }
                "older quote" => drop(a.update(Msg::JumpTo(200))),
                "end" => drop(a.update(Msg::ChatScroll(ChatScrollMsg::Apply(ScrollKey::End)))),
                "background send" => {
                    // A background send must not replace the viewed chat's landing choice.
                    let other = ConvId("other".into());
                    drop(a.load_thread(other.clone()));
                    drop(a.send_text_with_id(other, OutboxId([1; 16]), "test".into(), None));
                    assert_eq!(a.selected.as_ref(), Some(&conv));
                }
                _ => {}
            }
            let synced = Data::Thread(conv.clone(), request, Ok(page()));
            drop(a.update(Msg::Data(a.generation, Box::new(synced))));
            let t = &a.threads[&conv];
            assert!(a.pending_jump.is_none());
            let fetch = match action { "link" | "background send" => Some(100), "older quote" => Some(200), _ => None };
            assert_eq!(t.around.map(|(_, id)| id), fetch, "{action}");
            let landing = match action { "quote" => Some(930), "normal" => Some(901), _ => None };
            assert_eq!(t.jump.map(|jump| jump.id), landing, "{action}");
            if action == "end" { assert_eq!(t.from_bottom, 0.0); }
        }
    }

    #[tokio::test]
    async fn paging_to_the_live_end_marks_read_only_when_scrolled_to_the_new_rows() {
        let [above, bottom] = scroll_viewports();
        for end_key in [false, true] {
            let (mut a, conv) = unread_window();
            drop(a.jump_to(conv.clone(), 100, None));
            let around = around_req(&a, &conv);
            drop(a.on_data(Data::Around(conv.clone(), around, Ok((
                vec![msg(100, "first"), msg(150, "last")], Some(93), Some(160),
            )))));
            drop(a.update(Msg::Scrolled(conv.clone(), bottom)));
            let t = &a.threads[&conv];
            assert!(t.newer_loading && !a.reads.contains_key(&conv));
            let req = t.newer_req;
            drop(a.on_data(Data::Newer(conv.clone(), req, Ok((vec![msg(1000, "newest")], None)))));
            assert!(!a.threads[&conv].newer);
            assert!(a.threads[&conv].from_bottom > 0.0);
            drop(a.update(Msg::Scrolled(conv.clone(), above)));
            assert!(a.conv(&conv).unwrap().unread && !a.reads.contains_key(&conv));
            if end_key {
                drop(a.update(Msg::ChatScroll(ChatScrollMsg::Apply(ScrollKey::End))));
            } else {
                drop(a.update(Msg::Scrolled(conv.clone(), bottom)));
            }
            assert_eq!(a.conv(&conv).unwrap().read_upto, 1000);
            assert!(!a.conv(&conv).unwrap().unread);
            assert_eq!(a.reads[&conv].intent.unwrap().op, ReadMarker::Read(1000));
            // A newer summary and a duplicate callback cannot queue the same write again.
            a.read_server_update(&conv, Some(1001));
            assert!(a.conv(&conv).unwrap().unread);
            drop(a.update(Msg::Scrolled(conv.clone(), bottom)));
            assert_eq!(a.reads[&conv].next, None);
        }
    }

    #[tokio::test]
    async fn a_bottom_callback_cannot_mark_a_hidden_unsettled_or_explicitly_unread_thread() {
        let [_, bottom] = scroll_viewports();
        let (mut a, conv) = unread_window();
        let check = |a: &mut App| {
            drop(a.update(Msg::Scrolled(conv.clone(), bottom)));
            assert_eq!(a.conv(&conv).unwrap().read_upto, 900);
            assert!(a.reads.is_empty());
        };
        a.foreground = false;
        check(&mut a);
        a.foreground = true;
        a.focused = false;
        check(&mut a);
        a.focused = true;
        a.people.tab = Tab::Devices;
        check(&mut a);
        a.people.tab = Tab::Chat;
        a.about = true;
        check(&mut a);
        a.about = false;
        let other = ConvId("also-unread".into());
        let mut summary = a.conv(&conv).unwrap().clone();
        summary.id = other.clone();
        a.inbox.data.as_mut().unwrap().push(summary);
        a.threads.entry(other.clone()).or_default().msgs.data = Some(vec![msg(1000, "another chat")]);
        a.selected = Some(other);
        check(&mut a);
        a.selected = Some(conv.clone());
        a.kept_unread = Some((conv.clone(), 1000));
        check(&mut a);
        a.kept_unread = None;
        drop(a.jump_to(conv.clone(), 100, None));
        check(&mut a);
        drop(a.load_thread(conv.clone()));
        check(&mut a);
    }

    #[test]
    fn delayed_layout_measurements_cannot_scroll_another_chat_or_tab() {
        let (mut a, conv) = app();
        let t = a.threads.get_mut(&conv).unwrap();
        t.from_bottom = 200.0;
        t.tail_h = 10.0;
        a.selected = Some(ConvId("another-chat".into()));
        let task = a.measured(conv.clone(), super::TAIL_ID, 0, 50.0);
        assert_eq!(task.units(), 0);
        assert_eq!(a.threads[&conv].from_bottom, 200.0);
        assert_eq!(a.threads[&conv].tail_h, 10.0);

        a.selected = Some(conv.clone());
        a.people.tab = Tab::Settings;
        let task = a.measured(conv.clone(), super::TAIL_ID, 0, 50.0);
        assert_eq!(task.units(), 0);
        assert_eq!(a.threads[&conv].from_bottom, 200.0);
        assert_eq!(a.threads[&conv].tail_h, 10.0);

        a.people.tab = Tab::Chat;
        let task = a.measured(conv.clone(), super::TAIL_ID, 0, 50.0);
        assert!(task.units() > 0);
        assert_eq!(a.threads[&conv].from_bottom, 240.0);
        assert_eq!(a.threads[&conv].tail_h, 50.0);
    }

    #[test]
    fn pushes_during_a_jump_win_over_its_page() {
        let (mut a, conv) = app();
        let _ = a.jump_to(conv.clone(), 50, None);
        let req = around_req(&a, &conv);
        // Meanwhile: 51 is edited, 52 deleted, 53 explodes, and a new message arrives.
        let _ = a.on_event(Event::Changed(conv.clone(), msg(51, "edited")));
        let mut del = msg(52, "");
        del.body = Body::Deleted;
        let _ = a.on_event(Event::Changed(conv.clone(), del));
        a.purge_exploded(&conv, 53);
        let _ = a.on_event(Event::NewMessage(conv.clone(), msg(1001, "new")));
        // The page was fetched before all that, and reaches the newest message.
        let page: Vec<ChatMessage> = (1..=100).map(|i| msg(i, "secret")).collect();
        let _ = a.on_data(Data::Around(conv.clone(), req, Ok((page, None, None))));
        let t = &a.threads[&conv];
        let d = t.msgs.data.as_ref().unwrap();
        let get = |id: MsgId| d.iter().find(|m| m.id == id).unwrap();
        assert_eq!(get(51).body, Body::Text("edited".into()));
        assert_eq!(get(52).body, Body::Deleted);
        assert_eq!(get(53).body, Body::Exploded { by: None });
        // The new message is after the page, which reaches the newest message: it is added.
        assert_eq!(d.last().unwrap().id, 1001);
        assert!(t.during.is_empty());
        // A later page of the same history (a newer page, an older page) cannot bring the
        // deleted or exploded message back either.
        let mut t2 = Thread::default();
        t2.msgs.data = Some(vec![msg(200, "x")]);
        t2.more = true;
        a.threads.insert(conv.clone(), t2);
        let _ = a.load_older_for_test(&conv);
        let req = a.threads[&conv].older_req;
        let _ = a.on_data(Data::Older(conv.clone(), req, Ok((vec![msg(52, "secret"), msg(53, "secret")], None))));
        let d = a.threads[&conv].msgs.data.as_ref().unwrap();
        assert_eq!(d[0].body, Body::Deleted);
        assert_eq!(d[1].body, Body::Exploded { by: None });
    }

    #[test]
    fn an_empty_jump_page_keeps_the_window_and_is_not_refetched() {
        let (mut a, conv) = app();
        let _ = a.jump_to(conv.clone(), 50, None);
        let req = around_req(&a, &conv);
        let _ = a.on_data(Data::Around(conv.clone(), req, Ok((vec![], None, None))));
        let t = &a.threads[&conv];
        assert!(t.around.is_none());
        assert_eq!(ids(&a, &conv).len(), 101);
        assert!(a.banner.as_deref().is_some_and(|b| b.contains("not available")));
        // A page without the message itself (deleted): aimed at where it would be, no refetch.
        let _ = a.jump_to(conv.clone(), 50, None);
        let req = around_req(&a, &conv);
        let page: Vec<ChatMessage> = (40..=60).filter(|&i| i != 50).map(|i| msg(i, "x")).collect();
        let _ = a.on_data(Data::Around(conv.clone(), req, Ok((page, Some(40), Some(60)))));
        assert!(a.threads[&conv].around.is_none());
        let _ = a.jump_to(conv.clone(), 50, None);
        assert!(a.threads[&conv].around.is_none(), "within the window: no new request");
    }

    #[test]
    fn a_failed_refresh_keeps_the_detached_window_and_cannot_mark_a_gap_read() {
        let (mut a, conv) = app();
        drop(a.jump_to(conv.clone(), 100, None));
        let around = around_req(&a, &conv);
        drop(a.on_data(Data::Around(conv.clone(), around, Ok((
            vec![msg(100, "first"), msg(150, "last")], Some(93), Some(160),
        )))));
        let mut summary = super::super::tests::summary(&conv);
        (summary.read_upto, summary.max_id, summary.unread, summary.unread_total) = (150, 1000, true, Some(1));
        a.inbox.data = Some(vec![summary]);
        a.foreground = true;
        a.focused = true;
        a.notify = Some(NotifyLevel::Off);
        assert!(a.viewing_chat(&conv));
        drop(a.load_newer(conv.clone()));
        let superseded = a.threads[&conv].newer_req;
        drop(a.on_event(Event::Changed(conv.clone(), msg(100, "edit"))));
        assert!(!a.threads[&conv].during.is_empty());

        drop(a.go_recent(conv.clone()));
        let request = a.threads[&conv].msgs.in_flight.unwrap();
        drop(a.on_event(Event::NewMessage(conv.clone(), msg(1001, "new"))));
        assert_eq!(ids(&a, &conv), [100, 150]);
        assert_eq!(a.conv(&conv).unwrap().read_upto, 150);
        drop(a.on_data(Data::Thread(conv.clone(), request, Err(BackendError("offline".into())))));
        drop(a.on_data(Data::Newer(conv.clone(), superseded, Ok((vec![msg(161, "stale")], None)))));
        let t = &a.threads[&conv];
        assert!(t.newer && t.more && t.during.is_empty());
        assert_eq!((t.cursor, t.newer_cursor), (Some(93), Some(160)));
        assert_eq!(ids(&a, &conv), [100, 150]);
        assert_eq!(a.conv(&conv).unwrap().read_upto, 150);
        drop(a.load_newer(conv.clone()));
        assert!(a.threads[&conv].newer_loading);

        // The retry merges intervening pushes into the new page, never the old one.
        drop(a.go_recent(conv.clone()));
        let retry = a.threads[&conv].msgs.in_flight.unwrap();
        drop(a.on_event(Event::NewMessage(conv.clone(), msg(1002, "during retry"))));
        assert_eq!(ids(&a, &conv), [100, 150]);
        drop(a.on_data(Data::Thread(conv.clone(), retry, Ok((vec![msg(1001, "new")], Some(995))))));
        let t = &a.threads[&conv];
        assert_eq!(ids(&a, &conv), [1001, 1002]);
        assert_eq!((t.cursor, t.newer_cursor), (Some(995), None));
        assert!(!t.newer);
        assert_eq!(a.conv(&conv).unwrap().read_upto, 1002, "the fresh live tail can be marked read");
    }

    #[test]
    fn reconnect_retains_rows_without_authorizing_read_until_the_live_end_is_replaced() {
        for (initialized, detached) in [(false, false), (false, true), (true, false), (true, true)] {
            let (mut a, conv) = unread_window();
            a.threads.get_mut(&conv).unwrap().newer = detached;
            // This models an already initialized account before a real reconnect.
            if initialized {
                let request = a.inbox.in_flight.unwrap();
                a.focused = false;
                let inbox = a.inbox.data.clone().unwrap();
                drop(a.on_data(Data::Inbox(request, Ok(inbox))));
                a.focused = true;
            }
            drop(a.set_connection(Connection::Connected));
            a.focused = false;
            drop(a.on_event(Event::Connection(Connection::Offline)));
            a.focused = true;
            drop(a.on_event(Event::Connection(Connection::Connected)));
            let repair = a.threads[&conv].msgs.in_flight.unwrap();
            assert!(a.threads[&conv].previewed, "every retained window is unsynchronized");
            drop(a.on_data(Data::Thread(conv.clone(), repair, Err(BackendError("offline".into())))));
            drop(a.on_event(Event::NewMessage(conv.clone(), msg(1002, "later"))));
            drop(a.mark_read());
            assert_eq!(ids(&a, &conv), (900..=1000).collect::<Vec<_>>());
            assert_eq!(a.conv(&conv).unwrap().read_upto, 900);
            assert!(!a.reads.contains_key(&conv));
            drop(a.go_recent(conv.clone()));
            let repair = a.threads[&conv].msgs.in_flight.unwrap();
            let rows = (1000..=1002).map(|id| msg(id, "fresh")).collect();
            drop(a.on_data(Data::Thread(conv.clone(), repair, Ok((rows, Some(1000))))));
            assert!(a.threads[&conv].has_live_tail());
            assert_eq!(a.conv(&conv).unwrap().read_upto, 1002, "successful replacement permits reading the live tail");
        }
    }

    #[test]
    fn detached_windows_wait_for_the_live_end_before_reading_or_overriding_scans() {
        let (mut a, conv) = unread_window();
        let t = a.threads.get_mut(&conv).unwrap();
        t.newer = true;
        t.newer_cursor = Some(1000);
        drop(a.mark_read());
        assert!(!a.reads.contains_key(&conv));
        assert!(a.threads[&conv].synced_message(1000).is_none());
        drop(a.on_event(Event::ThreadStale(conv.clone())));
        assert!(a.threads[&conv].previewed);
        assert!(!a.threads[&conv].msgs.loading(), "keep the detached viewport");
        drop(a.load_newer(conv.clone()));
        let request = a.threads[&conv].newer_req;
        drop(a.on_data(Data::Newer(conv.clone(), request, Ok((vec![msg(1001, "fresh")], None)))));
        assert!(!a.threads[&conv].has_live_tail(), "appending pages cannot repair missed edits in retained rows");
        assert!(a.threads[&conv].synced_message(1000).is_none());
        drop(a.go_recent(conv.clone()));
        let repair = a.threads[&conv].msgs.in_flight.unwrap();
        drop(a.on_data(Data::Thread(conv.clone(), repair, Ok((vec![msg(1000, "edited while offline"), msg(1001, "fresh")], Some(999))))));
        assert!(a.threads[&conv].has_live_tail());
    }

    #[test]
    fn lagged_subscription_cannot_append_or_mark_read_across_a_failed_resync() {
        let (mut a, conv) = unread_window();
        drop(a.on_event(Event::Resync));
        let repair = a.threads[&conv].msgs.in_flight.unwrap();
        drop(a.on_event(Event::NewMessage(conv.clone(), msg(1002, "during sync"))));
        drop(a.on_data(Data::Thread(conv.clone(), repair, Err(BackendError("offline".into())))));
        drop(a.on_event(Event::NewMessage(conv.clone(), msg(1003, "after failure"))));
        assert_eq!(ids(&a, &conv), (900..=1000).collect::<Vec<_>>());
        assert_eq!(a.conv(&conv).unwrap().read_upto, 900);
        assert!(!a.reads.contains_key(&conv));
    }

    #[test]
    fn lost_push_invalidates_only_that_tail_until_a_fresh_page_arrives() {
        let (mut a, conv) = unread_window();
        let other = ConvId("other".into());
        a.threads.entry(other.clone()).or_default().msgs.data = Some(vec![msg(1, "other")]);
        drop(a.load_thread(conv.clone()));
        let stale = a.threads[&conv].msgs.in_flight.unwrap();
        drop(a.on_event(Event::ThreadStale(conv.clone())));
        let repair = a.threads[&conv].msgs.in_flight.unwrap();
        assert_ne!(repair, stale);
        drop(a.on_event(Event::NewMessage(conv.clone(), msg(1002, "later"))));
        drop(a.on_data(Data::Thread(conv.clone(), stale, Ok((vec![msg(1000, "old")], None)))));
        drop(a.on_data(Data::Thread(conv.clone(), repair, Err(BackendError("offline".into())))));
        drop(a.on_event(Event::NewMessage(conv.clone(), msg(1003, "after failure"))));
        assert_eq!(ids(&a, &conv), (900..=1000).collect::<Vec<_>>());
        assert_eq!(a.conv(&conv).unwrap().read_upto, 900);
        assert!(a.threads[&conv].previewed && !a.reads.contains_key(&conv));
        assert_eq!(ids(&a, &other), [1]);

        drop(a.load_thread(conv.clone()));
        let retry = a.threads[&conv].msgs.in_flight.unwrap();
        drop(a.on_event(Event::NewMessage(conv.clone(), msg(1004, "during retry"))));
        let rows = (1000..=1003).map(|id| msg(id, "fresh")).collect();
        drop(a.on_data(Data::Thread(conv.clone(), retry, Ok((rows, Some(1000))))));
        assert_eq!(ids(&a, &conv), [1000, 1001, 1002, 1003, 1004]);
        assert_eq!(a.conv(&conv).unwrap().read_upto, 1004, "successful replacement includes the later push");
        drop(a.on_event(Event::ThreadStale(other.clone())));
        assert!(!a.threads.contains_key(&other));
        assert!(a.threads[&conv].has_live_tail());
    }

    #[test]
    fn pushes_cannot_mark_a_gap_read_on_either_side_of_a_failed_preview_sync() {
        for timing in ["before preview", "during sync", "after failure"] {
            let (mut a, conv) = unread_window();
            a.threads.remove(&conv);
            drop(a.load_thread(conv.clone()));
            let request = a.threads[&conv].msgs.in_flight.unwrap();
            let push = || Event::NewMessage(conv.clone(), msg(1001, "live"));
            if timing == "before preview" { drop(a.on_event(push())); }
            drop(a.on_data(Data::ThreadCached(conv.clone(), request, Ok(Some((
                vec![msg(900, "cached")], Some(899),
            ))))));
            if timing == "during sync" { drop(a.on_event(push())); }
            drop(a.on_data(Data::Thread(conv.clone(), request, Err(BackendError("offline".into())))));
            if timing == "after failure" { drop(a.on_event(push())); }
            drop(a.on_event(Event::Changed(conv.clone(), msg(1001, "edit"))));
            drop(a.settle_sent_message(&conv, msg(1002, "sent")));
            drop(a.mark_read());
            assert_eq!(ids(&a, &conv), [900], "{timing}");
            assert_eq!(a.conv(&conv).unwrap().read_upto, 900);
            assert!(!a.reads.contains_key(&conv));

            drop(a.load_thread(conv.clone()));
            let request = a.threads[&conv].msgs.in_flight.unwrap();
            drop(a.on_event(Event::NewMessage(conv.clone(), msg(1003, "during retry"))));
            assert_eq!(ids(&a, &conv), [900]);
            let rows = (901..=1002).map(|id| msg(id, "synced")).collect();
            drop(a.on_data(Data::Thread(conv.clone(), request, Ok((rows, Some(901))))));
            assert_eq!(ids(&a, &conv), (901..=1003).collect::<Vec<_>>());
            assert_eq!(a.conv(&conv).unwrap().read_upto, 1003);
        }
    }

    #[test]
    fn a_failed_cached_page_keeps_its_paging_cursor_but_search_starts_at_the_tail() {
        for cursor in [Some(93), None] {
            let (mut a, conv) = app();
            a.threads.remove(&conv);
            drop(a.load_thread(conv.clone()));
            let request = a.threads[&conv].msgs.in_flight.unwrap();
            drop(a.on_data(Data::ThreadCached(conv.clone(), request, Ok(Some((
                vec![msg(100, "cached")], cursor,
            ))))));
            drop(a.load_older_for_test(&conv));
            assert!(!a.threads[&conv].older_loading, "paging waits for the sync");
            drop(a.on_data(Data::Thread(conv.clone(), request, Err(BackendError("offline".into())))));
            let t = &a.threads[&conv];
            assert!(t.previewed);
            assert_eq!(t.cursor, cursor);
            assert_eq!(t.more, cursor.is_some());
            drop(a.search_update(SearchMsg::Toggle));
            drop(a.search_update(SearchMsg::Input("not on this page".into())));
            drop(a.search_update(SearchMsg::Submit));
            assert_eq!(a.search.as_ref().unwrap().status, SearchStatus::Running);
            assert_eq!(a.search.as_ref().unwrap().scanned, 0);
            drop(a.load_older_for_test(&conv));
            assert_eq!(a.threads[&conv].older_loading, cursor.is_some());
        }
    }

    #[test]
    fn old_changes_during_an_initial_load_do_not_bridge_a_gap_in_the_newest_page() {
        let (mut a, conv) = app();
        a.threads.remove(&conv);
        drop(a.load_thread(conv.clone()));
        let request = a.threads[&conv].msgs.in_flight.unwrap();
        drop(a.on_event(Event::Changed(conv.clone(), msg(100, "before preview"))));
        drop(a.on_data(Data::ThreadCached(conv.clone(), request, Ok(Some((
            vec![msg(900, "cached")], Some(890),
        ))))));
        assert_eq!(ids(&a, &conv), [900]);
        drop(a.on_event(Event::Changed(conv.clone(), msg(100, "latest edit"))));
        drop(a.on_event(Event::Changed(conv.clone(), msg(900, "on page"))));
        assert_eq!(ids(&a, &conv), [900]);
        drop(a.on_data(Data::Thread(conv.clone(), request, Ok((
            vec![msg(900, "stale"), msg(910, "tail")], Some(900),
        )))));
        assert_eq!(ids(&a, &conv), [900, 910]);
        assert_eq!(a.msg(&conv, 900).unwrap().body, Body::Text("on page".into()));

        // A lone reaction on message 100 cannot make message 500 look loaded.
        drop(a.jump_to(conv.clone(), 500, None));
        let around = around_req(&a, &conv);
        drop(a.on_data(Data::Around(conv.clone(), around, Ok((vec![], None, None)))));
        drop(a.load_older_for_test(&conv));
        let older = a.threads[&conv].older_req;
        drop(a.on_data(Data::Older(conv.clone(), older, Ok((vec![msg(100, "old body")], None)))));
        assert_eq!(a.msg(&conv, 100).unwrap().body, Body::Text("latest edit".into()));
        assert!(a.threads[&conv].below.is_empty());
    }

    #[test]
    fn old_changes_wait_for_the_window_that_survives_a_reload() {
        for failed in [false, true] {
            let (mut a, conv) = app();
            drop(a.load_thread(conv.clone()));
            let request = a.threads[&conv].msgs.in_flight.unwrap();
            drop(a.on_event(Event::Changed(conv.clone(), msg(100, "edited"))));
            assert!(a.msg(&conv, 100).is_none());
            if failed {
                drop(a.on_data(Data::Thread(conv.clone(), request, Err(BackendError("offline".into())))));
                assert!(a.msg(&conv, 100).is_none());
                drop(a.load_older_for_test(&conv));
                let older = a.threads[&conv].older_req;
                drop(a.on_data(Data::Older(conv.clone(), older, Ok((vec![msg(100, "old")], None)))));
            } else {
                // A full-history result has no lower cursor and permits all pending changes.
                drop(a.on_data(Data::Thread(conv.clone(), request, Ok((vec![msg(100, "old")], None)))));
            }
            assert_eq!(a.msg(&conv, 100).unwrap().body, Body::Text("edited".into()));
        }
    }

    #[test]
    fn a_successful_full_reload_clears_the_previous_pages_error_and_restores_paging() {
        let (mut a, conv) = app();
        drop(a.load_older_for_test(&conv));
        let older = a.threads[&conv].older_req;
        drop(a.on_data(Data::Older(conv.clone(), older, Err(BackendError("offline".into())))));
        assert!(a.threads[&conv].older_error.is_some());
        drop(a.load_thread(conv.clone()));
        let request = a.threads[&conv].msgs.in_flight.unwrap();
        drop(a.on_data(Data::Thread(conv.clone(), request, Ok((vec![msg(1050, "fresh")], Some(1040))))));
        let t = &a.threads[&conv];
        assert!(t.older_error.is_none() && t.more);
        assert_eq!(t.cursor, Some(1040));
    }

    #[test]
    fn history_deletion_is_respected_by_in_flight_older_newer_and_around_pages() {
        let (mut a, conv) = app();
        drop(a.load_older_for_test(&conv));
        let req = a.threads[&conv].older_req;
        drop(a.on_event(Event::HistoryDeleted(conv.clone(), 850)));
        drop(a.on_data(Data::Older(conv.clone(), req, Ok((vec![msg(810, "old"), msg(850, "kept")], Some(810))))));
        assert!(a.msg(&conv, 810).is_none() && a.msg(&conv, 850).is_some());

        drop(a.jump_to(conv.clone(), 800, None));
        let req = around_req(&a, &conv);
        drop(a.on_event(Event::HistoryDeleted(conv.clone(), 860)));
        drop(a.on_data(Data::Around(conv.clone(), req, Ok((
            vec![msg(820, "old"), msg(860, "kept")], Some(820), Some(870),
        )))));
        assert_eq!(ids(&a, &conv), [860]);
        drop(a.load_newer(conv.clone()));
        let req = a.threads[&conv].newer_req;
        drop(a.on_event(Event::HistoryDeleted(conv.clone(), 890)));
        drop(a.on_data(Data::Newer(conv.clone(), req, Ok((vec![msg(880, "old"), msg(890, "kept")], None)))));
        assert_eq!(ids(&a, &conv), [890]);
    }

    #[test]
    fn paging_waits_for_a_jump_and_old_pages_are_dropped() {
        let (mut a, conv) = app();
        // An older page of the old window is in flight when the jump starts.
        let _ = a.load_older_for_test(&conv);
        let stale = a.threads[&conv].older_req;
        let _ = a.jump_to(conv.clone(), 50, None);
        let req = around_req(&a, &conv);
        // No paging while the window is being replaced.
        let _ = a.load_older_for_test(&conv);
        let _ = a.load_newer(conv.clone());
        let t = &a.threads[&conv];
        assert!(!t.older_loading && !t.newer_loading);
        let page: Vec<ChatMessage> = (40..=60).map(|i| msg(i, "x")).collect();
        let _ = a.on_data(Data::Around(conv.clone(), req, Ok((page, Some(40), Some(60)))));
        // The old window's page arrives late: dropped, cursors untouched.
        let _ = a.on_data(Data::Older(conv.clone(), stale, Ok((vec![msg(899, "old")], Some(800)))));
        let t = &a.threads[&conv];
        assert_eq!(t.cursor, Some(40));
        assert_eq!(ids(&a, &conv), (40..=60).collect::<Vec<_>>());
        // Paging goes on from the new window.
        let _ = a.load_older_for_test(&conv);
        assert!(a.threads[&conv].older_loading);
    }

    #[tokio::test]
    async fn viewing_the_live_tail_clears_an_unread_backlog_larger_than_one_raw_page() {
        for sparse in [false, true] {
            let (mut a, conv) = unread_window();
            a.new_chat = None;
            a.focused = false;
            a.selected = None;
            a.threads.remove(&conv);
            let summary = a.conv_mut(&conv).unwrap();
            (summary.read_upto, summary.max_id, summary.unread, summary.unread_count, summary.unread_total) =
                (100, 5000, true, 4900, Some(4900));
            drop(a.update(Msg::Select(conv.clone())));
            let request = a.threads[&conv].msgs.in_flight.unwrap();
            // Raw pages contain edits, reactions and deletes too. A busy chat
            // can have just a few visible messages in its newest 100 records.
            let rows = (4901..=5000).filter(|id| !sparse || id % 20 == 0)
                .map(|id| msg(id, "newest messages")).collect();
            drop(a.on_data(Data::Thread(conv.clone(), request, Ok((rows, Some(4901))))));
            assert_eq!(a.conv(&conv).unwrap().read_upto, 100, "unfocused loading is not reading");
            assert!(a.reads.is_empty());
            assert!(a.threads[&conv].has_live_tail());

            a.focused = true;
            drop(a.update(Msg::JumpRecent(conv.clone())));
            let summary = a.conv(&conv).unwrap();
            assert_eq!(summary.read_upto, 5000);
            assert!(!summary.unread && summary.unread_count == 0 && summary.unread_total == Some(0));
            assert!(!a.chat_has_attention(summary) && !a.account_has_attention());
            assert_eq!(a.reads[&conv].intent.unwrap().op, ReadMarker::Read(5000));

            // Marking the viewed tail read does not discard older history.
            assert_eq!(a.threads[&conv].cursor, Some(4901));
            drop(a.load_older_for_test(&conv));
            let older = a.threads[&conv].older_req;
            assert!(a.threads[&conv].older_loading);
            drop(a.on_data(Data::Older(conv.clone(), older,
                Ok((vec![msg(4801, "older history"), msg(4900, "older history")], Some(4801))))));
            assert_eq!(ids(&a, &conv).first(), Some(&4801));
            assert_eq!(ids(&a, &conv).last(), Some(&5000));
            assert_eq!(a.conv(&conv).unwrap().read_upto, 5000);
        }
    }

    #[test]
    fn pushes_keep_threads_bounded() {
        let (mut a, conv) = app();
        // A background thread keeps its newest messages only.
        let bg = ConvId("bg".into());
        let mut t = Thread::default();
        t.msgs.data = Some((1..=BACKGROUND_KEEP as u64).map(|i| msg(i, "x")).collect());
        a.threads.insert(bg.clone(), t);
        let _ = a.on_event(Event::NewMessage(bg.clone(), msg(1000, "new")));
        assert_eq!(ids(&a, &bg).len(), BACKGROUND_KEEP);
        assert_eq!(*ids(&a, &bg).last().unwrap(), 1000);
        // The open thread at its cap drops its oldest (far above the view) when one arrives.
        let t = a.threads.get_mut(&conv).unwrap();
        t.msgs.data = Some((1..=MAX_LOADED as u64).map(|i| msg(i, "x")).collect());
        let _ = a.on_event(Event::NewMessage(conv.clone(), msg(5000, "new")));
        assert!(ids(&a, &conv).len() <= MAX_LOADED);
    }

    #[test]
    fn reading_the_oldest_rows_lets_go_of_the_live_end() {
        let (mut a, conv) = app();
        let t = a.threads.get_mut(&conv).unwrap();
        t.msgs.data = Some((1..=MAX_LOADED as u64).map(|i| msg(i, "x")).collect());
        // Scrolled to the very top.
        t.from_bottom = 1e9;
        for i in 0..10 {
            let _ = a.on_event(Event::NewMessage(conv.clone(), msg(5000 + i, "new")));
        }
        let t = &a.threads[&conv];
        assert!(ids(&a, &conv).len() <= MAX_LOADED);
        assert_eq!(ids(&a, &conv)[0], 1, "the rows read stay");
        assert!(t.newer, "detached from the newest messages");
        // Later pushes are not kept in the window either.
        let _ = a.on_event(Event::NewMessage(conv.clone(), msg(6000, "new")));
        assert!(ids(&a, &conv).len() <= MAX_LOADED);
    }

    #[test]
    fn pushes_kept_for_a_jump_explode_on_time() {
        let (mut a, conv) = app();
        let _ = a.jump_to(conv.clone(), 50, None);
        let req = around_req(&a, &conv);
        let mut m = msg(51, "secret");
        m.explode = Some(1);
        let _ = a.on_event(Event::Changed(conv.clone(), m));
        let _ = a.update(Msg::Tick);
        let kept = &a.threads[&conv].during[&51];
        assert_eq!(kept.body, Body::Exploded { by: None });
        let page: Vec<ChatMessage> = (40..=60).map(|i| msg(i, "x")).collect();
        let _ = a.on_data(Data::Around(conv.clone(), req, Ok((page, Some(40), Some(60)))));
        let d = a.threads[&conv].msgs.data.as_ref().unwrap();
        assert_eq!(d.iter().find(|m| m.id == 51).unwrap().body, Body::Exploded { by: None });
    }

    #[test]
    fn an_exploding_message_without_a_key_here_explodes_into_a_plain_ash_line() {
        let (mut a, conv) = app();
        let unavailable = kbcore::ephemeral::UNAVAILABLE;
        let unreadable = |id, why: String, warning: &str| ChatMessage {
            body: Body::Placeholder(format!("{unavailable}{why}")),
            verification: Verification::Warning(warning.into()),
            explode: Some(1),
            ..msg(id, "")
        };
        let not_opened = kbcore::client::NOT_OPENED_HERE;
        let both = format!("{not_opened}; unauthorized upload by bob ignored");
        let mut forged = msg(1002, "");
        (forged.body, forged.verification, forged.explode) =
            (Body::Placeholder("[unable to decrypt or verify this message]".into()), Verification::Warning("invalid pairwise MAC".into()), Some(1));
        let shown = [
            unreadable(1001, " to this device".into(), not_opened),
            forged,
            unreadable(1003, " to this device".into(), &both),
            unreadable(1004, " (ephemeral key: bad statement signature)".into(), not_opened),
        ];
        for m in shown {
            let _ = a.on_event(Event::NewMessage(conv.clone(), m));
        }
        let _ = a.update(Msg::Tick);
        let get = |a: &App, id| a.threads[&conv].msgs.data.as_ref().unwrap().iter().find(|m| m.id == id).unwrap().clone();
        assert!((1001..=1004).all(|id| get(&a, id).body == Body::Exploded { by: None }));
        assert_eq!(get(&a, 1001).verification, Verification::Verified);
        // Failed checks and other warnings are still shown once it exploded.
        assert_eq!(get(&a, 1002).verification, Verification::Warning("invalid pairwise MAC".into()));
        assert_eq!(get(&a, 1003).verification, Verification::Warning("unauthorized upload by bob ignored".into()));
        assert_eq!(get(&a, 1004).verification, Verification::Warning(not_opened.into()));
        // A page fetched before the explosion is settled the same way.
        let late = crate::app::settle(&a.exploded, &a.deleted, &conv, unreadable(1001, " to this device".into(), not_opened));
        assert_eq!((late.body, late.verification), (Body::Exploded { by: None }, Verification::Verified));
    }
}

