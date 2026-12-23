//! Selection formatting uses Keybase's on-wire markers, without changing recipients or
//! sending a message. Applying the same shortcut again removes its markers.

use super::*;
use crate::markdown::{self, EmphasisPair};
use std::ops::Range;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Bold,
    Italic,
    Strike,
}

impl Format {
    fn marker(self) -> u8 {
        match self {
            Self::Bold => b'*',
            Self::Italic => b'_',
            Self::Strike => b'~',
        }
    }
}

struct Change {
    replace: Range<usize>,
    replacement: String,
    selected: Range<usize>,
}

fn position(text: &str, at: usize) -> text_editor::Position {
    let before = &text[..at];
    text_editor::Position {
        line: before.bytes().filter(|b| *b == b'\n').count(),
        column: before.rsplit_once('\n').map_or(at, |(_, tail)| tail.len()),
    }
}

fn offset(text: &str, at: text_editor::Position) -> Option<usize> {
    let start = if at.line == 0 {
        0
    } else {
        text.match_indices('\n').nth(at.line - 1)?.0 + 1
    };
    let end = text[start..].find('\n').map_or(text.len(), |n| start + n);
    let at = start.checked_add(at.column)?;
    (at <= end && text.is_char_boundary(at)).then_some(at)
}

fn remove_markers(text: &str, pairs: &[EmphasisPair], marker: u8) -> String {
    let mut remove = vec![false; text.len()];
    for p in pairs.iter().filter(|p| p.marker == marker) {
        remove[p.open..p.open + p.len].fill(true);
        remove[p.close..p.close + p.len].fill(true);
    }
    let bytes: Vec<_> = text
        .bytes()
        .enumerate()
        .filter_map(|(i, b)| (!remove[i]).then_some(b))
        .collect();
    String::from_utf8(bytes).expect("only ASCII marker bytes are removed")
}

fn fully_styled(text: &str, pairs: &[EmphasisPair], marker: u8) -> bool {
    let mut delimiters = vec![false; text.len()];
    let mut covered = vec![false; text.len()];
    for p in pairs {
        delimiters[p.open..p.open + p.len].fill(true);
        delimiters[p.close..p.close + p.len].fill(true);
        if p.marker == marker {
            covered[p.open + p.len..p.close].fill(true);
        }
    }
    let mut visible = false;
    for (i, c) in text
        .char_indices()
        .filter(|(i, c)| !c.is_whitespace() && !delimiters[*i])
    {
        visible = true;
        if !covered[i..i + c.len_utf8()].iter().all(|value| *value) {
            return false;
        }
    }
    visible
}

fn wrapped(text: &str, marker: u8) -> String {
    let start = text.len() - text.trim_start().len();
    let end = text.trim_end().len();
    if start >= end {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + 2);
    out.push_str(&text[..start]);
    out.push(marker as char);
    out.push_str(&text[start..end]);
    out.push(marker as char);
    out.push_str(&text[end..]);
    out
}

/// The selected content may sit inside several other complete formatting wrappers. In
/// that case remove only this style's enclosing wrapper, retaining the others unchanged.
fn covers_selection(
    text: &str,
    pair: &EmphasisPair,
    selected: &Range<usize>,
    pairs: &[EmphasisPair],
) -> bool {
    let mut left = pair.open + pair.len;
    let mut right = pair.close;
    while left < selected.start || right > selected.end {
        let Some(inner) = pairs
            .iter()
            .find(|p| p.open == left && p.close + p.len == right)
        else {
            return false;
        };
        left += inner.len;
        right -= inner.len;
    }
    left == selected.start && right == selected.end && !text[left..right].is_empty()
}

fn toggle(text: &str, selected: Range<usize>, format: Format) -> Option<Change> {
    if selected.is_empty()
        || selected.end > text.len()
        || !text.is_char_boundary(selected.start)
        || !text.is_char_boundary(selected.end)
        || text.len() > markdown::MAX_RENDER_BYTES
    {
        return None;
    }
    let marker = format.marker();
    let pairs = markdown::emphasis_pairs(text);
    if let Some(pair) = pairs.iter().rev().find(|p| {
        p.marker == marker
            && p.open + p.len <= selected.start
            && p.close >= selected.end
            && covers_selection(text, p, &selected, &pairs)
    }) {
        let replace = pair.open..pair.close + pair.len;
        let replacement = text[pair.open + pair.len..pair.close].to_string();
        return Some(Change {
            selected: selected.start - pair.len..selected.end - pair.len,
            replace,
            replacement,
        });
    }
    // Split an enclosing style around a partial selection. Other emphasis delimiters
    // remain in their original order, so overlapping italic/bold selections keep both
    // the selected and unselected text's other styles.
    if let Some(pair) = pairs
        .iter()
        .rev()
        .find(|p| p.marker == marker && p.open + p.len <= selected.start && p.close >= selected.end)
    {
        let inner = pair.open + pair.len..pair.close;
        let mut classes = vec![0u8; text.len()];
        for p in pairs
            .iter()
            .filter(|p| p.open >= inner.start && p.close < inner.end)
        {
            let class = if p.marker == marker { 1 } else { 2 };
            classes[p.open..p.open + p.len].fill(class);
            classes[p.close..p.close + p.len].fill(class);
        }
        let mut replacement = String::new();
        let mut at = inner.start;
        let mut start = None;
        let mut end = None;
        while at < inner.end {
            let class = classes[at];
            let inside = selected.contains(&at);
            let mut next = at + text[at..].chars().next().unwrap().len_utf8();
            while next < inner.end && classes[next] == class && selected.contains(&next) == inside {
                next += text[next..].chars().next().unwrap().len_utf8();
            }
            if inside && start.is_none() {
                start = Some(pair.open + replacement.len());
            }
            if class != 1 {
                let piece = &text[at..next];
                replacement.push_str(&if class == 0 && !inside {
                    wrapped(piece, marker)
                } else {
                    piece.to_string()
                });
            }
            if inside {
                end = Some(pair.open + replacement.len());
            }
            at = next;
        }
        return Some(Change {
            replace: pair.open..pair.close + pair.len,
            replacement,
            selected: start?..end?,
        });
    }
    let selected_text = &text[selected.clone()];
    let mut replacement = String::new();
    for line in selected_text.split_inclusive('\n') {
        let (body, ending) = line
            .strip_suffix('\n')
            .map_or((line, ""), |body| (body, "\n"));
        let line_pairs = markdown::emphasis_pairs(body);
        let already = fully_styled(body, &line_pairs, marker);
        let clean = remove_markers(body, &line_pairs, marker);
        replacement.push_str(&if already {
            clean
        } else {
            wrapped(&clean, marker)
        });
        replacement.push_str(ending);
    }
    // Keep the new markup selected. Whole-range selection means a second shortcut can
    // also toggle a multiline selection, whose individual lines must style separately.
    if replacement == selected_text {
        return None;
    }
    let end = selected.start + replacement.len();
    Some(Change {
        replace: selected.clone(),
        replacement,
        selected: selected.start..end,
    })
}

impl App {
    pub(super) fn format_selection(&mut self, format: Format) -> Task<Msg> {
        if !matches!(self.screen, Screen::Main)
            || self.people.tab != Tab::Chat
            || self.has_modal()
            || self.secret_clip.closing
            || self.session.is_none()
        {
            return Task::none();
        }
        let Some(id) = self.selected.clone() else {
            return Task::none();
        };
        let Some(content) = self.drafts.get_mut(&id) else {
            return Task::none();
        };
        let cursor = content.cursor();
        let Some(anchor) = cursor.selection else {
            return Task::none();
        };
        let text = content.text();
        let (Some(head), Some(anchor)) = (offset(&text, cursor.position), offset(&text, anchor))
        else {
            return Task::none();
        };
        let Some(change) = toggle(&text, head.min(anchor)..head.max(anchor), format) else {
            return Task::none();
        };
        // Formatting must not silently remove a recipient, or turn a closing
        // underscore into part of a different username in the protocol parser.
        let mut next = text.clone();
        next.replace_range(change.replace.clone(), &change.replacement);
        if kbcore::chat::parse_mentions(&text) != kbcore::chat::parse_mentions(&next) {
            self.banner = Some("Formatting would change who is mentioned. Leave @mentions outside formatting.".into());
            return Task::none();
        }
        // Calculate line/column positions from the intended text before the editor may
        // normalize pasted line endings. Positions remain valid for CRLF and LF alike.
        let (head, anchor) = if head < anchor {
            (change.selected.start, change.selected.end)
        } else {
            (change.selected.end, change.selected.start)
        };
        let cursor = text_editor::Cursor {
            position: position(&next, head),
            selection: Some(position(&next, anchor)),
        };
        // One undo step.
        self.undo.entry(id.clone()).or_default().edit(content, super::undo::Kind::Other, |content| {
            content.move_to(text_editor::Cursor {
                position: position(&text, change.replace.end),
                selection: Some(position(&text, change.replace.start)),
            });
            content.perform(text_editor::Action::Edit(text_editor::Edit::Paste(
                Arc::new(change.replacement),
            )));
            content.move_to(cursor);
        });
        self.filter_active = false;
        self.suggest_sel = 0;
        self.suggest_closed = None;
        let editing = matches!(self.compose.get(&id), Some(Compose::Edit(_)));
        if editing {
            Task::none()
        } else {
            self.typing_update(&id, true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply(text: &str, selected: Range<usize>, format: Format) -> (String, Range<usize>) {
        let Some(change) = toggle(text, selected.clone(), format) else {
            return (text.into(), selected);
        };
        let mut out = text.to_owned();
        out.replace_range(change.replace, &change.replacement);
        (out, change.selected)
    }

    #[test]
    fn each_shortcut_toggles_utf8_selections_twice_without_touching_other_text() {
        let text = "before café 猫 after";
        let start = text.find("café").unwrap();
        let range = start..start + "café 猫".len();
        for format in [Format::Bold, Format::Italic, Format::Strike] {
            let (on, selected) = apply(text, range.clone(), format);
            assert_ne!(on, text);
            let (off, selected) = apply(&on, selected, format);
            assert_eq!(off, text);
            assert_eq!(&off[selected], "café 猫");
        }
    }

    #[test]
    fn combinations_toggle_independently_and_existing_double_markers_can_be_removed() {
        let (bold, range) = apply("word", 0..4, Format::Bold);
        let (both, range) = apply(&bold, range, Format::Italic);
        assert_eq!(both, "_*word*_");
        let (italic, range) = apply(&both, range, Format::Bold);
        assert_eq!(italic, "_word_");
        let (plain, _) = apply(&italic, range, Format::Italic);
        assert_eq!(plain, "word");
        assert_eq!(apply("**word**", 2..6, Format::Bold).0, "word");
        assert_eq!(apply("*_word_*", 2..6, Format::Bold).0, "_word_");
    }

    #[test]
    fn partial_styled_selections_keep_unselected_words_and_crossing_styles_formatted() {
        assert_eq!(
            apply("*before word after*", 8..12, Format::Bold).0,
            "*before* word *after*"
        );
        assert_eq!(
            apply("*_word after_*", 2..6, Format::Bold).0,
            "_word *after*_"
        );
        assert_eq!(
            apply("*before _word after_ tail*", 9..13, Format::Bold).0,
            "*before* _word *after*_ *tail*"
        );
        assert_eq!(
            apply("*first* second", 0..14, Format::Bold).0,
            "*first second*"
        );
    }

    #[test]
    fn multiline_formatting_is_renderable_and_double_toggle_preserves_whitespace() {
        let text = "  first line\n\nsecond 猫  \nthird";
        for format in [Format::Bold, Format::Italic, Format::Strike] {
            let (on, range) = apply(text, 0..text.len(), format);
            assert_eq!(
                markdown::parse(&on, false)
                    .iter()
                    .flat_map(|b| match b {
                        markdown::Block::Para(inlines) | markdown::Block::Quote(inlines) => inlines
                            .iter()
                            .map(markdown::Inline::display_text)
                            .collect::<Vec<_>>(),
                        markdown::Block::Code(text) => vec![text.as_str().into()],
                    })
                    .collect::<String>()
                    .trim_end(),
                text.trim_end()
            );
            assert_eq!(apply(&on, range, format).0, text);
        }
        assert_eq!(apply("no selection", 2..2, Format::Bold).0, "no selection");
        assert_eq!(apply(" \n ", 0..3, Format::Bold).0, " \n ");
    }

    fn app(text: &str, range: Range<usize>, reverse: bool) -> (App, ConvId) {
        let (mut app, task) = App::new(Handle(Arc::new(crate::mock::MockBackend::new_account())));
        drop(task);
        drop(app.enter_main(Account {
            username: "format_test".into(),
        }));
        let conv = ConvId("format_conversation".into());
        app.selected = Some(conv.clone());
        let mut content = text_editor::Content::with_text(text);
        let (head, anchor) = if reverse {
            (range.start, range.end)
        } else {
            (range.end, range.start)
        };
        content.move_to(text_editor::Cursor {
            position: position(text, head),
            selection: Some(position(text, anchor)),
        });
        app.drafts.insert(conv.clone(), content);
        (app, conv)
    }

    #[test]
    fn actual_editor_keeps_a_reversible_selection_in_both_directions() {
        for reverse in [false, true] {
            for text in ["café 猫", "first\nsecond", "first\r\nsecond"] {
                let (mut app, conv) = app(text, 0..text.len(), reverse);
                drop(app.update(Msg::Format(Format::Bold)));
                assert!(app.drafts[&conv].selection().is_some());
                let cursor = app.drafts[&conv].cursor();
                let anchor = cursor.selection.unwrap();
                assert_eq!(
                    cursor.position.line < anchor.line
                        || cursor.position.line == anchor.line
                            && cursor.position.column < anchor.column,
                    reverse
                );
                drop(app.update(Msg::Format(Format::Bold)));
                assert_eq!(app.drafts[&conv].text(), text);
            }
        }
    }

    #[test]
    fn formatting_shortcuts_preserve_protocol_mention_recipients_before_sending() {
        for (text, selected, format) in [
            ("@bob please check", 0..4, Format::Bold),
            ("@bob please check", 0..4, Format::Strike),
            ("hello @bob", 0..10, Format::Italic),
        ] {
            let (mut app, conv) = app(text, selected, false);
            let selection = app.drafts[&conv].selection();
            drop(app.update(Msg::Format(format)));
            assert_eq!(app.drafts[&conv].text(), text);
            assert_eq!(app.drafts[&conv].selection(), selection);
            assert!(app.banner.as_deref().is_some_and(|text| text.contains("who is mentioned")));
        }
        for format in [Format::Bold, Format::Italic, Format::Strike] {
            let text = "hello @bob!";
            let (mut app, conv) = app(text, 0..text.len(), false);
            drop(app.update(Msg::Format(format)));
            let formatted = app.drafts[&conv].text();
            assert_ne!(formatted, text, "formatting that preserves recipients is allowed");
            assert_eq!(kbcore::chat::parse_mentions(&formatted), kbcore::chat::parse_mentions(text));
            assert!(app.banner.is_none());
        }
    }

    #[test]
    fn formatting_cannot_edit_the_composer_behind_a_dialog_or_credential_page() {
        let (mut app, conv) = app("selected", 0..8, false);
        app.about = true;
        drop(app.update(Msg::Format(Format::Bold)));
        assert_eq!(app.drafts[&conv].text(), "selected");
        app.about = false;
        app.screen = Screen::Loading;
        drop(app.update(Msg::Format(Format::Bold)));
        assert_eq!(app.drafts[&conv].text(), "selected");
    }

    #[test]
    fn focused_composer_binds_only_the_requested_format_shortcuts() {
        use iced::keyboard::{Modifiers, key};
        for (key, format) in [
            ("b", Format::Bold),
            ("i", Format::Italic),
            ("s", Format::Strike),
        ] {
            let press = text_editor::KeyPress {
                key: Key::Character(key.into()),
                modified_key: Key::Character(key.into()),
                physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
                modifiers: Modifiers::CTRL,
                text: None,
                status: text_editor::Status::Focused { is_hovered: false },
            };
            assert!(
                matches!(composer_keys(false,false,false,false)(press),Some(text_editor::Binding::Custom(Msg::Format(actual))) if actual==format)
            );
        }
    }

    #[test]
    fn composer_formatting_uses_non_latin_shortcuts_without_overriding_latin_layouts() {
        use iced::keyboard::{Modifiers, key};
        for (logical, physical, modifiers, focused, expected) in [
            ("и", key::Code::KeyB, Modifiers::CTRL, true, Some(Format::Bold)),
            ("ш", key::Code::KeyI, Modifiers::CTRL, true, Some(Format::Italic)),
            ("ы", key::Code::KeyS, Modifiers::CTRL, true, Some(Format::Strike)),
            ("b", key::Code::KeyQ, Modifiers::CTRL, true, Some(Format::Bold)),
            ("B", key::Code::KeyQ, Modifiers::CTRL, true, Some(Format::Bold)),
            ("q", key::Code::KeyB, Modifiers::CTRL, true, None),
            ("и", key::Code::KeyB, Modifiers::empty(), true, None),
            ("и", key::Code::KeyB, Modifiers::CTRL | Modifiers::ALT, true, None),
            ("и", key::Code::KeyB, Modifiers::CTRL, false, None),
        ] {
            let press = text_editor::KeyPress {
                key: Key::Character(logical.into()), modified_key: Key::Character(logical.into()),
                physical_key: key::Physical::Code(physical), modifiers, text: None,
                status: if focused { text_editor::Status::Focused { is_hovered: false } } else { text_editor::Status::Active },
            };
            let actual = match composer_keys(false, false, false, false)(press) {
                Some(text_editor::Binding::Custom(Msg::Format(format))) => Some(format),
                _ => None,
            };
            assert_eq!(actual, expected, "logical={logical}, physical={physical:?}");
        }
    }
}
