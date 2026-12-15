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

use super::{App, Data, Merge, Msg, PAGE_AT_PX, Res, STICK_PX, THREAD_ID, Thread, to_bottom};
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

fn scroll_to(from_bottom: f32) -> Task<Msg> {
    operation::scroll_to(THREAD_ID, scrollable::AbsoluteOffset { x: None, y: Some(from_bottom) })
}

/// Move the view up by `dy` (down if negative). Relative, so it composes with a wheel scroll
/// not reported yet (an absolute offset would undo it).
fn scroll_by(dy: f32) -> Task<Msg> {
    operation::scroll_by(THREAD_ID, scrollable::AbsoluteOffset { x: 0.0, y: dy })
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
        let key = (self.msgs.version, self.new_after, self.marked_unread, (w / 40.0) as u32);
        if self.rows_key == Some(key) {
            return;
        }
        self.rows_key = Some(key);
        let msgs = self.msgs.data.as_deref().unwrap_or_default();
        self.rows = rows(msgs, self.new_after, self.marked_unread, me, w);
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
    fn aim(&mut self) -> Task<Msg> {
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
        scroll_to(at)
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
    pub(super) fn scrolled(&mut self, id: ConvId, vp: scrollable::Viewport) -> Task<Msg> {
        let Some(t) = self.threads.get_mut(&id) else { return Task::none() };
        let d = vp.absolute_offset().y;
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
            return t.aim();
        }
        if below && t.from_bottom > STICK_PX {
            t.from_bottom += delta;
            return scroll_by(delta);
        }
        Task::none()
    }

    /// Scroll to message `msg` of `conv` (its top `from_top` below the viewport's top, or
    /// centered), loading the history around it if it is not loaded.
    pub(super) fn jump_to(&mut self, conv: ConvId, msg: MsgId, from_top: Option<f32>) -> Task<Msg> {
        let me = self.me.clone();
        let Some(t) = self.threads.get_mut(&conv) else { return Task::none() };
        let loaded = t.first_last().is_some_and(|(a, b)| a <= msg && msg <= b)
            || (t.first_last().is_some_and(|(_, b)| msg > b) && !t.newer)
            || (t.first_last().is_some_and(|(a, _)| msg < a) && !t.more);
        if loaded {
            t.sync_rows(&me);
            t.jump = Some(Jump { id: msg, from_top, at: -1.0 });
            return t.aim();
        }
        if t.msgs.loading() {
            return Task::none();
        }
        let req = self.req();
        let t = self.threads.get_mut(&conv).expect("checked above");
        t.around = Some((req, msg));
        t.jump = None;
        // Pages in flight belong to the window being replaced.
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
        let Some(t) = self.threads.get_mut(&conv) else { return Task::none() };
        let Some((want, msg)) = t.around.filter(|(q, _)| *q == req) else { return Task::none() };
        t.around = None;
        let (msgs, older, newer) = match r {
            Ok(x) => x,
            Err(e) => {
                self.banner = Some(format!("Couldn't load that part of the conversation: {e}"));
                return Task::none();
            }
        };
        let _ = want;
        let ids: std::collections::HashSet<MsgId> = msgs.iter().map(|m| m.id).collect();
        let gone = t.drop_msgs(|id| !ids.contains(&id));
        t.msgs.data = Some(msgs);
        t.msgs.touch();
        t.below.clear();
        (t.more, t.cursor, t.older_error) = (older.is_some(), older, None);
        (t.newer, t.newer_cursor, t.newer_error) = (newer.is_some(), newer, None);
        for id in gone {
            self.drop_preview(&conv, id);
        }
        let trim = self.trim_backend(&conv);
        Task::batch([self.jump_to(conv, msg, None), trim])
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
                t.newer_error = Some(e.0);
                return Task::none();
            }
        };
        let last = t.first_last().map_or(0, |(_, b)| b);
        if let Some(d) = &mut t.msgs.data {
            for m in msgs {
                if d.binary_search_by_key(&m.id, |x| x.id).is_err() {
                    ChatMessage::merge(d, m);
                }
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
        let keep = scroll_by(added);
        Task::batch([keep, self.cap_window(&conv, true)])
    }

    /// Hold at most [`MAX_LOADED`] messages: drop the far side of what was just loaded at the
    /// other end (`newer`: a newer page came, the oldest go), never what is laid out.
    pub(super) fn cap_window(&mut self, conv: &ConvId, newer: bool) -> Task<Msg> {
        let me = self.me.clone();
        let Some(t) = self.threads.get_mut(conv) else { return Task::none() };
        let len = t.msgs.data.as_ref().map_or(0, Vec::len);
        if len <= MAX_LOADED {
            return Task::none();
        }
        t.sync_rows(&me);
        let excess = len - MAX_LOADED;
        let p = t.positions();
        let n = t.rows.len();
        let mut task = Task::none();
        let gone = if newer {
            // The oldest rows above what is laid out.
            let limit = t.from_bottom + t.viewport_h() + MARGIN_PX;
            let k = (0..n).take(excess).take_while(|&i| p.bottom(i) > limit).count();
            if k == 0 {
                return Task::none();
            }
            let cut = t.rows[k].id;
            let gone = t.drop_msgs(|id| id < cut);
            (t.more, t.cursor) = (true, Some(cut));
            gone
        } else {
            // The newest rows below what is laid out; the view moves down with them.
            let limit = t.from_bottom - MARGIN_PX;
            let k = (0..n).rev().take(excess).take_while(|&i| p.top(i) < limit).count();
            if k == 0 || k >= n {
                return Task::none();
            }
            let keep_last = n - k - 1;
            let removed = p.bottom(keep_last) - p.bottom(n - 1);
            let cut = t.rows[keep_last].id;
            let gone = t.drop_msgs(|id| id > cut);
            (t.newer, t.newer_cursor) = (true, Some(cut));
            t.from_bottom -= removed;
            if let Some(j) = &mut t.jump {
                j.at -= removed;
            }
            task = scroll_by(-removed);
            gone
        };
        kbcore::log_debug!("thread window: dropped {} messages", gone.len());
        for id in gone {
            self.drop_preview(conv, id);
        }
        Task::batch([task, self.trim_backend(conv)])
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
        t.jump = None;
        let gone = if t.newer || t.around.is_some() {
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
        let Some(t) = self.threads.get_mut(&conv) else { return to_bottom() };
        t.jump = None;
        t.from_bottom = 0.0;
        if t.newer || t.around.is_some() {
            return Task::batch([self.load_thread(conv), to_bottom()]);
        }
        to_bottom()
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
            None => to_bottom(),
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
        scroll_by(h)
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
