//! Undo and redo for the multi-line editors (the composer, a scheduled message's body):
//! snapshots of the text and cursor before each group of edits. Typing a word (with the
//! spaces after it), a run of deletions, and every other change (a paste, a new line,
//! formatting, a completed mention) are one step each. Kept in memory only, and wiped when
//! dropped.

use iced::widget::text_editor::{Action, Content, Cursor, Edit, LineEnding, Position};
use unicode_segmentation::UnicodeSegmentation;
use zeroize::Zeroizing;

/// Steps kept per editor (the oldest go first).
const MAX_STEPS: usize = 100;

/// What an edit does, to group them into steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Type,
    Space,
    Erase,
    Other,
}

impl Kind {
    pub fn of(action: &Action) -> Kind {
        match action {
            Action::Edit(Edit::Insert(c)) if c.is_whitespace() => Kind::Space,
            Action::Edit(Edit::Insert(_)) => Kind::Type,
            Action::Edit(Edit::Backspace | Edit::Delete) => Kind::Erase,
            _ => Kind::Other,
        }
    }
}

/// Ctrl+Z, Ctrl+Y (or Ctrl+Shift+Z), and the word deletions (Ctrl+Backspace, Ctrl+W,
/// Ctrl+Delete) of a focused multi-line editor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorKey {
    Undo,
    Redo,
    /// Backward (`true`: Ctrl+Backspace, Ctrl+W) or forward (Ctrl+Delete).
    DeleteWord(bool),
}

struct Snapshot {
    text: Zeroizing<String>,
    /// The caret and the selection's anchor, as byte offsets in `text`: its lines can split
    /// differently when restored (a lone carriage return before a line feed reads back as one
    /// line ending), but the offsets stay on the same text.
    caret: usize,
    anchor: Option<usize>,
}

impl Snapshot {
    fn of(content: &Content) -> Snapshot {
        let cursor = cursor_of(content);
        let lines = line_lengths(content);
        let at = |p: Position| offset_of(&lines, p);
        Snapshot {
            text: Zeroizing::new(content.text()),
            caret: at(cursor.position),
            anchor: cursor.selection.map(at),
        }
    }

    fn restore(&self, content: &mut Content) {
        *content = Content::with_text(&self.text);
        let cursor = Cursor {
            position: position_at(content, self.caret),
            selection: self.anchor.map(|anchor| position_at(content, anchor)),
        };
        content.move_to(cursor);
    }
}

fn line_text(content: &Content, line: usize) -> Zeroizing<String> {
    Zeroizing::new(content.line(line).map(|line| line.text.into_owned()).unwrap_or_default())
}

/// The length of each line and of the line ending after it in the content's text, which joins
/// the lines with their endings (a line feed for a line without one).
fn line_lengths(content: &Content) -> Vec<(usize, usize)> {
    let mut lines: Vec<(usize, usize)> = content
        .lines()
        .map(|line| {
            let ending = if line.ending == LineEnding::None { LineEnding::default() } else { line.ending };
            (Zeroizing::new(line.text.into_owned()).len(), ending.as_str().len())
        })
        .collect();
    if let Some(last) = lines.last_mut() {
        last.1 = 0;
    }
    lines
}

fn offset_of(lines: &[(usize, usize)], p: Position) -> usize {
    lines.iter().take(p.line).map(|(text, ending)| text + ending).sum::<usize>() + p.column
}

/// Where byte `offset` of the content's text is: one within a line ending is at the end of
/// its line, one past the end at the end of the text.
fn position_at(content: &Content, offset: usize) -> Position {
    let lines = line_lengths(content);
    let mut start = 0;
    for (line, &(len, ending)) in lines.iter().enumerate() {
        if offset < start + len + ending || line + 1 == lines.len() {
            let text = line_text(content, line);
            let mut column = offset.saturating_sub(start).min(text.len());
            while !text.is_char_boundary(column) {
                column -= 1;
            }
            return Position { line, column };
        }
        start += len + ending;
    }
    Position { line: 0, column: 0 }
}

/// The cursor, with its selection as a plain range. iced reports a word or line selection
/// (double or triple click) with its anchor where it was clicked, not at its bounds. Those are
/// computed here as cosmic-text does for each kind of selection, and the kind is the one whose
/// bounds hold the selected text (lines joined by line feeds).
fn cursor_of(content: &Content) -> Cursor {
    let cursor = content.cursor();
    let plain = Cursor { position: cursor.position, selection: None };
    let Some(selected) = content.selection().map(Zeroizing::new) else { return plain };
    if selected.is_empty() {
        return plain;
    }
    let anchor = cursor.selection.unwrap_or(cursor.position);
    let forward = (anchor.line, anchor.column) <= (cursor.position.line, cursor.position.column);
    let (lo, hi) = if forward { (anchor, cursor.position) } else { (cursor.position, anchor) };
    let parts: Vec<&str> = selected.split('\n').collect();
    let (Some(first), Some(last)) = (parts.first().copied(), parts.last().copied()) else { return plain };
    if parts.len() != hi.line - lo.line + 1 {
        return plain;
    }
    let (top, bottom) = (line_text(content, lo.line), line_text(content, hi.line));
    // A word selection widens to the word starting before its start and the one ending after
    // its end (cosmic-text's `selection_bounds`); a line selection to whole lines.
    let word_start = top.unicode_word_indices().rev().map(|(i, _)| i).find(|&i| i < lo.column).unwrap_or(0);
    let word_end = bottom
        .unicode_word_indices()
        .map(|(i, word)| i + word.len())
        .find(|&i| i > hi.column)
        .unwrap_or(bottom.len());
    let holds_selection = |&(start, end): &(usize, usize)| {
        if lo.line == hi.line {
            top.get(start..end) == Some(first)
        } else {
            top.get(start..) == Some(first) && bottom.get(..end) == Some(last)
        }
    };
    let Some((start, end)) = [(lo.column, hi.column), (word_start, word_end), (0, bottom.len())]
        .into_iter()
        .find(holds_selection)
    else {
        return plain;
    };
    let (start, end) = (Position { line: lo.line, column: start }, Position { line: hi.line, column: end });
    if forward {
        Cursor { position: end, selection: Some(start) }
    } else {
        Cursor { position: start, selection: Some(end) }
    }
}

#[derive(Default)]
pub struct History {
    undo: Vec<Snapshot>,
    redo: Vec<Snapshot>,
    /// The kind of the last edit, while its step is still growing.
    last: Option<Kind>,
}

impl std::fmt::Debug for History {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "History({} undo, {} redo)", self.undo.len(), self.redo.len())
    }
}

impl History {
    /// Apply `edit` (of kind `kind`) to `content`, as a step of its own or as part of the
    /// current one. An edit that changes nothing is no step.
    pub fn edit(&mut self, content: &mut Content, kind: Kind, edit: impl FnOnce(&mut Content)) {
        let before = Snapshot::of(content);
        edit(content);
        if *Zeroizing::new(content.text()) == *before.text {
            // The cursor may have moved.
            self.last = None;
            return;
        }
        let new_step = match (self.last, kind) {
            (_, Kind::Other) | (None, _) => true,
            // A word and the spaces after it are one step.
            (Some(Kind::Type), Kind::Space) => false,
            (Some(last), kind) => last != kind,
        };
        if new_step {
            if self.undo.len() == MAX_STEPS {
                self.undo.remove(0);
            }
            self.undo.push(before);
        }
        self.redo.clear();
        self.last = (kind != Kind::Other).then_some(kind);
    }

    /// The cursor moved or the selection changed: the next edit starts a new step.
    pub fn pause(&mut self) {
        self.last = None;
    }

    /// Back to before the last step; whether there was one.
    pub fn undo(&mut self, content: &mut Content) -> bool {
        Self::step(&mut self.undo, &mut self.redo, content) && { self.last = None; true }
    }

    /// Forward again to after the step undone last; whether there was one.
    pub fn redo(&mut self, content: &mut Content) -> bool {
        Self::step(&mut self.redo, &mut self.undo, content) && { self.last = None; true }
    }

    fn step(from: &mut Vec<Snapshot>, to: &mut Vec<Snapshot>, content: &mut Content) -> bool {
        let Some(snapshot) = from.pop() else { return false };
        to.push(Snapshot::of(content));
        snapshot.restore(content);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced::widget::text_editor::Motion;

    fn typed(history: &mut History, content: &mut Content, text: &str) {
        for c in text.chars() {
            let action = Action::Edit(if c == '\n' { Edit::Enter } else { Edit::Insert(c) });
            history.edit(content, Kind::of(&action), |content| content.perform(action));
        }
    }

    #[test]
    fn words_deletions_and_other_changes_are_steps_and_redo_follows_undo() {
        let (mut h, mut c) = (History::default(), Content::new());
        typed(&mut h, &mut c, "hello big world");
        for _ in 0..3 {
            let backspace = Action::Edit(Edit::Backspace);
            h.edit(&mut c, Kind::of(&backspace), |c| c.perform(backspace));
        }
        assert_eq!(c.text(), "hello big wo");
        assert!(h.undo(&mut c));
        assert_eq!(c.text(), "hello big world");
        assert_eq!(c.cursor().position.column, "hello big world".len());
        assert!(h.undo(&mut c));
        assert_eq!(c.text(), "hello big ");
        assert!(h.undo(&mut c));
        assert_eq!(c.text(), "hello ");
        assert!(h.redo(&mut c));
        assert_eq!(c.text(), "hello big ");
        assert!(h.undo(&mut c) && h.undo(&mut c));
        assert_eq!(c.text(), "");
        assert!(!h.undo(&mut c), "nothing before the first step");
        assert!(h.redo(&mut c));
        assert_eq!(c.text(), "hello ");
        // A new edit forgets what could be redone.
        typed(&mut h, &mut c, "x");
        assert!(!h.redo(&mut c));
        assert_eq!(c.text(), "hello x");
        // Moving the cursor ends the step; a new line is a step of its own.
        h.pause();
        typed(&mut h, &mut c, "y\nz");
        assert!(h.undo(&mut c));
        assert_eq!(c.text(), "hello xy\n");
        assert!(h.undo(&mut c));
        assert_eq!(c.text(), "hello xy");
        assert!(h.undo(&mut c));
        assert_eq!(c.text(), "hello x");
        // An edit that changes nothing is no step.
        c.perform(Action::Move(Motion::DocumentStart));
        let backspace = Action::Edit(Edit::Backspace);
        h.edit(&mut c, Kind::of(&backspace), |c| c.perform(backspace));
        assert!(h.undo(&mut c));
        assert_eq!(c.text(), "hello ");
    }

    fn at(line: usize, column: usize) -> Position {
        Position { line, column }
    }

    #[test]
    fn a_double_or_triple_click_selection_comes_back_selected() {
        let (mut h, mut c) = (History::default(), Content::with_text("hello big world\nsecond line"));
        // A double click inside "big": iced reports the anchor at the caret.
        c.move_to(Cursor { position: at(0, 7), selection: None });
        c.perform(Action::SelectWord);
        h.pause(); // as the app does for a click or selection
        typed(&mut h, &mut c, "x");
        assert_eq!(c.text(), "hello x world\nsecond line");
        assert!(h.undo(&mut c));
        assert_eq!(c.selection().as_deref(), Some("big"));
        typed(&mut h, &mut c, "small");
        assert_eq!(c.text(), "hello small world\nsecond line");
        // A triple-clicked line.
        c.move_to(Cursor { position: at(1, 3), selection: None });
        c.perform(Action::SelectLine);
        h.pause();
        typed(&mut h, &mut c, "y");
        assert!(h.undo(&mut c));
        assert_eq!(c.selection().as_deref(), Some("second line"));
        // A selection over lines, made backwards, keeps its caret at its start.
        c.move_to(Cursor { position: at(0, 2), selection: Some(at(1, 6)) });
        h.pause();
        typed(&mut h, &mut c, "z");
        assert_eq!(c.text(), "hez line");
        assert!(h.undo(&mut c));
        assert_eq!(c.selection().as_deref(), Some("llo small world\nsecond"));
        assert_eq!(c.cursor().position, at(0, 2));
    }

    #[test]
    fn undo_keeps_the_cursor_within_lines_that_split_differently() {
        let (mut h, mut c) = (History::default(), Content::new());
        // A lone carriage return, then a new line typed after it: the text reads back as
        // "a\r\nb", which splits into two lines, not three.
        let paste = Action::Edit(Edit::Paste(std::sync::Arc::new("a\rb".to_owned())));
        h.edit(&mut c, Kind::of(&paste), |c| c.perform(paste));
        c.move_to(Cursor { position: at(1, 0), selection: None });
        h.pause();
        typed(&mut h, &mut c, "\nx");
        assert_eq!(c.line_count(), 3);
        assert!(h.undo(&mut c));
        let cursor = c.cursor().position;
        assert!(cursor.line < c.line_count(), "{cursor:?} in {} lines", c.line_count());
        // Editing there works.
        typed(&mut h, &mut c, "y");
        assert!(c.text().contains('y'));
    }

    #[test]
    fn a_selection_comes_back_on_its_text_when_line_endings_merge() {
        let (mut h, mut c) = (History::default(), Content::new());
        let paste = Action::Edit(Edit::Paste(std::sync::Arc::new("a\rb\nc".to_owned())));
        h.edit(&mut c, Kind::of(&paste), |c| c.perform(paste));
        c.move_to(Cursor { position: at(1, 0), selection: None });
        h.pause();
        typed(&mut h, &mut c, "\n");
        // "b", now on the third of four lines, selected and typed over.
        c.move_to(Cursor { position: at(2, 1), selection: Some(at(2, 0)) });
        h.pause();
        typed(&mut h, &mut c, "x");
        assert!(h.undo(&mut c));
        assert_eq!(c.selection().as_deref(), Some("b"));
        typed(&mut h, &mut c, "y");
        assert_eq!(c.text(), "a\r\ny\nc");
    }

    #[test]
    fn a_word_selection_comes_back_where_it_was_among_repeated_words() {
        let (mut h, mut c) = (History::default(), Content::with_text("go go go"));
        // A double click at the end of the middle word selects it and the next one.
        c.move_to(Cursor { position: at(0, 5), selection: None });
        c.perform(Action::SelectWord);
        h.pause();
        typed(&mut h, &mut c, "x");
        assert_eq!(c.text(), "go x");
        assert!(h.undo(&mut c));
        typed(&mut h, &mut c, "y");
        assert_eq!(c.text(), "go y");
    }

    #[test]
    fn only_the_newest_steps_are_kept() {
        let (mut h, mut c) = (History::default(), Content::new());
        for _ in 0..MAX_STEPS + 10 {
            h.pause();
            typed(&mut h, &mut c, "a");
        }
        let mut steps = 0;
        while h.undo(&mut c) { steps += 1; }
        assert_eq!(steps, MAX_STEPS);
        assert_eq!(c.text().len(), 10);
    }
}
