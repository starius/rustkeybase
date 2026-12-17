//! Background painting shared by thread markdown and both search result lists.

use iced::Color;
use iced::widget::text::Span;

/// Paint valid UTF-8 match ranges, retaining the caller's foreground, font, links and
/// decorations. Invalid, overlapping or out-of-order input cannot panic or repeat text.
/// Fragment count stays within the message renderer's existing work limit; excess
/// matches remain normal text instead of producing an unbounded number of widgets.
pub(super) fn paint_matches(
    text: &str,
    ranges: &[(usize, usize)],
    mut make: impl FnMut(&str, bool) -> Span<'static, String>,
    background: Color,
) -> Vec<Span<'static, String>> {
    let mut ranges: Vec<_> = ranges
        .iter()
        .copied()
        .take(crate::markdown::MAX_RENDER_ITEMS)
        .filter(|&(s, e)| {
            s < e && e <= text.len() && text.is_char_boundary(s) && text.is_char_boundary(e)
        })
        .collect();
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, e) in ranges {
        if let Some((_, end)) = merged.last_mut().filter(|(_, end)| s <= *end) {
            *end = (*end).max(e);
        } else {
            merged.push((s, e));
        }
    }
    let mut spans = Vec::new();
    let mut at = 0;
    for (s, e) in merged
        .into_iter()
        .take((crate::markdown::MAX_RENDER_ITEMS - 1) / 2)
    {
        if s > at {
            spans.push(make(&text[at..s], false));
        }
        spans.push(make(&text[s..e], true).background(background));
        at = e;
    }
    if at < text.len() || spans.is_empty() {
        spans.push(make(&text[at..], false));
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::style;
    use iced::widget::span;

    #[test]
    fn backgrounds_preserve_the_callers_foreground_and_link_styles() {
        let foreground = Color::from_rgb8(130, 170, 255);
        let background = Color::from_rgb8(90, 69, 21);
        let link = "https://example.test/whole-target";
        let spans = paint_matches(
            "one two",
            &[(4, 7)],
            |piece, _| {
                span(piece.to_string())
                    .font(style::BOLD)
                    .color(foreground)
                    .underline(true)
                    .link(link.to_string())
            },
            background,
        );
        assert_eq!(
            spans.iter().map(|s| s.text.as_ref()).collect::<String>(),
            "one two"
        );
        assert!(spans.iter().all(|s| s.color == Some(foreground)
            && s.font == Some(style::BOLD)
            && s.underline
            && s.link.as_deref() == Some(link)));
        assert!(spans[0].highlight.is_none());
        assert_eq!(
            spans[1].highlight.as_ref().unwrap().background,
            iced::Background::Color(background)
        );
    }

    #[test]
    fn invalid_or_overlapping_ranges_never_slice_inside_utf8_or_duplicate_content() {
        let text = "é one two";
        let spans = paint_matches(
            text,
            &[(6, 9), (0, 4), (2, 5), (1, 2), (9, 100), (3, 3), (6, 1)],
            |piece, _| span(piece.to_string()),
            Color::BLACK,
        );
        assert_eq!(
            spans.iter().map(|s| s.text.as_ref()).collect::<String>(),
            text
        );
        assert_eq!(spans.iter().filter(|s| s.highlight.is_some()).count(), 2);
        let empty = paint_matches(
            "",
            &[(0, 100)],
            |piece, _| span(piece.to_string()),
            Color::BLACK,
        );
        assert_eq!(empty.len(), 1);
    }

    #[test]
    fn excessive_match_fragmentation_keeps_all_text_with_bounded_painting() {
        let text = "ab".repeat(10_000);
        let ranges: Vec<_> = (0..10_000).map(|i| (i * 2, i * 2 + 1)).collect();
        let spans = paint_matches(
            &text,
            &ranges,
            |piece, _| span(piece.to_string()),
            Color::BLACK,
        );
        assert!(spans.len() <= crate::markdown::MAX_RENDER_ITEMS);
        assert_eq!(
            spans.iter().map(|s| s.text.as_ref()).collect::<String>(),
            text
        );
    }
}
