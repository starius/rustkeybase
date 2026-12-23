//! Undo and redo for the multi-line editors (the composer, a scheduled message's body):
//! snapshots of the text and cursor before each group of edits. Typing a word (with the
//! spaces after it), a run of deletions, and every other change (a paste, a new line,
//! formatting, a completed mention) are one step each. Kept in memory only, and wiped when
//! dropped.

use iced::widget::text_editor::{Action, Content, Cursor, Edit};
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

    fn restore(&self, content: &mut Content) {
        *content = Content::with_text(&self.text);
        content.move_to(self.cursor);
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
