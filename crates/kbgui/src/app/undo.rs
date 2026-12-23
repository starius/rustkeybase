//! Undo and redo for the multi-line editors (the composer, a scheduled message's body):
//! snapshots of the text and cursor before each group of edits. Typing a word (with the
//! spaces after it), a run of deletions, and every other change (a paste, a new line,
//! formatting, a completed mention) are one step each. Kept in memory only, and wiped when
//! dropped.

use iced::widget::text_editor::{Action, Content, Cursor, Edit, Position};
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
    cursor: Cursor,
}

impl Snapshot {
    fn of(content: &Content) -> Snapshot {
        Snapshot { text: Zeroizing::new(content.text()), cursor: content.cursor() }
    }

    /// The text comes back exactly, but its lines can split differently (a lone carriage
    /// return before a line feed reads back as one line ending): the cursor is kept in them.
    fn restore(&self, content: &mut Content) {
        *content = Content::with_text(&self.text);
        let cursor = Cursor {
            position: within(content, self.cursor.position),
            selection: self.cursor.selection.map(|anchor| within(content, anchor)),
        };
        content.move_to(cursor);
    }
}

fn line_text(content: &Content, line: usize) -> Zeroizing<String> {
    Zeroizing::new(content.line(line).map(|line| line.text.into_owned()).unwrap_or_default())
}

/// `p`, at most on the last line and at most at the end of its line, on a character boundary.
fn within(content: &Content, p: Position) -> Position {
    let line = p.line.min(content.line_count().saturating_sub(1));
    let text = line_text(content, line);
    let mut column = p.column.min(text.len());
    while !text.is_char_boundary(column) {
        column -= 1;
    }
    Position { line, column }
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
