//! The emoji picker (reactions): every standard emoji by category, search, recently used ones
//! first and a skin tone, after the official client (shared/chat/emoji-picker).
//!
//! The grid holds ~1,900 emoji, so it is virtual: every row has the same height and only the
//! rows in view (and one more on each side) are built; empty space stands for the rest.

use super::*;
use crate::emoji::{self, Cat, EMOJI, Idx};

pub const REACJI_GRID_ID: &str = "emoji-grid";
/// Emoji per row, and the height of every row (headers too).
pub const COLS: usize = 9;
pub const ROW_H: f32 = 36.0;
/// The official client's default top reacji (go/chat/storage/reacjis.go).
const DEFAULT_RECENT: [&str; 5] = ["+1", "-1", "joy", "sunglasses", "tada"];
/// Recently used: two rows.
const MAX_RECENT: usize = 2 * COLS;

#[derive(Debug)]
pub struct Reacji {
    /// The grid's scroll offset.
    pub scroll: f32,
    /// The emoji under the mouse (shown with its name).
    pub hover: Option<Idx>,
    /// Skin tone, 1..=5, or 0 for none.
    pub tone: u8,
    /// Recently used (this session), most recent first.
    pub recent: Vec<Idx>,
    /// Search results for the picker's query.
    pub results: Vec<Idx>,
}

impl Default for Reacji {
    fn default() -> Self {
        let recent = DEFAULT_RECENT.iter().filter_map(|n| emoji::by_name(n)).collect();
        Reacji { scroll: 0.0, hover: None, tone: 0, recent, results: Vec::new() }
    }
}

#[derive(Debug, Clone)]
pub enum ReacjiMsg {
    /// The grid scrolled to this offset.
    Scrolled(f32),
    /// A category tab: scroll to its header.
    Jump(usize),
    Hover(Idx),
    Tone(u8),
    /// React to the message with this emoji.
    Pick(MsgId, Idx),
    /// Enter in the search box: the first result.
    Submit(MsgId),
}

/// A row of the grid.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum GridRow<'a> {
    Header(&'static str),
    Emoji(&'a [Idx]),
}

impl Reacji {
    /// The picker was opened, or its search changed: back to the top.
    pub fn reset(&mut self, query: &str) -> Task<Msg> {
        self.results = emoji::search(query);
        self.scroll = 0.0;
        self.hover = None;
        operation::scroll_to(REACJI_GRID_ID, scrollable::AbsoluteOffset { x: None, y: Some(0.0) })
    }

    /// The grid's rows: search results, or "Frequently used" and every category with headers.
    pub fn rows(&self, searching: bool) -> Vec<GridRow<'_>> {
        if searching {
            return self.results.chunks(COLS).map(GridRow::Emoji).collect();
        }
        let mut rows = vec![GridRow::Header("Frequently used")];
        rows.extend(self.recent.chunks(COLS).map(GridRow::Emoji));
        for (i, c) in Cat::PICKER.iter().enumerate() {
            rows.push(GridRow::Header(c.title()));
            rows.extend(emoji::picker(i).chunks(COLS).map(GridRow::Emoji));
        }
        rows
    }

    /// The first row of each section (its header) when not searching: "Frequently used",
    /// then [`Cat::PICKER`]'s.
    pub fn sections(&self) -> Vec<usize> {
        let mut at = 0;
        let mut out = Vec::with_capacity(Cat::PICKER.len() + 1);
        out.push(at);
        at += 1 + self.recent.len().div_ceil(COLS);
        for i in 0..Cat::PICKER.len() {
            out.push(at);
            at += 1 + emoji::picker(i).len().div_ceil(COLS);
        }
        out
    }

    /// The section shown at the top of the grid.
    pub fn active_section(&self) -> usize {
        let top = ((self.scroll + 1.0) / ROW_H) as usize;
        self.sections().iter().rposition(|&s| s <= top).unwrap_or(0)
    }

    fn used(&mut self, i: Idx) {
        self.recent.retain(|&r| r != i);
        self.recent.insert(0, i);
        self.recent.truncate(MAX_RECENT);
    }
}

impl App {
    pub(super) fn on_reacji(&mut self, m: ReacjiMsg) -> Task<Msg> {
        match m {
            ReacjiMsg::Scrolled(y) => self.reacji.scroll = y,
            ReacjiMsg::Jump(section) => {
                let y = self.reacji.sections().get(section).copied().unwrap_or(0) as f32 * ROW_H;
                self.reacji.scroll = y;
                return operation::scroll_to(REACJI_GRID_ID, scrollable::AbsoluteOffset { x: None, y: Some(y) });
            }
            ReacjiMsg::Hover(i) => self.reacji.hover = Some(i),
            ReacjiMsg::Tone(t) => self.reacji.tone = t.min(5),
            ReacjiMsg::Pick(target, i) => return self.pick_reacji(target, i),
            ReacjiMsg::Submit(target) => {
                if let Some(&i) = self.reacji.results.first() {
                    return self.pick_reacji(target, i);
                }
            }
        }
        Task::none()
    }

    fn pick_reacji(&mut self, target: MsgId, i: Idx) -> Task<Msg> {
        let Some(e) = EMOJI.get(i as usize) else { return Task::none() };
        self.reacji.used(i);
        self.update(Msg::React(target, e.code(self.reacji.tone)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_and_sections() {
        let mut r = Reacji::default();
        assert_eq!(r.recent.len(), 5);
        let rows = r.rows(false);
        let sections = r.sections();
        assert_eq!(sections.len(), 10);
        for (s, title) in sections.iter().zip(std::iter::once("Frequently used").chain(Cat::PICKER.iter().map(|c| c.title()))) {
            assert_eq!(rows[*s], GridRow::Header(title));
        }
        let shown: usize = rows.iter().map(|r| if let GridRow::Emoji(e) = r { e.len() } else { 0 }).sum();
        assert!(shown > 1800, "{shown}");
        r.scroll = sections[3] as f32 * ROW_H;
        assert_eq!(r.active_section(), 3);
        r.scroll = sections[3] as f32 * ROW_H - 2.0;
        assert_eq!(r.active_section(), 2);
        // Used ones go first, once.
        let eyes = emoji::by_name("eyes").unwrap();
        r.used(eyes);
        r.used(emoji::by_name("tada").unwrap());
        r.used(eyes);
        assert_eq!(r.recent[0], eyes);
        assert_eq!(r.recent.len(), 6);
        let _ = r.reset("eyes");
        assert_eq!(r.rows(true)[0], GridRow::Emoji(&r.results[..COLS.min(r.results.len())]));
        assert_eq!(EMOJI[r.results[0] as usize].n[0], "eyes");
    }
}
