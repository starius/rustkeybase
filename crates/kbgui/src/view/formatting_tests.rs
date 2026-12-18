use super::*;

#[test]
fn user_mentions_open_profiles_while_channel_mentions_and_code_remain_plain() {
    for dark in [false, true] {
        let p = Pal::new(dark);
        let blocks = markdown::parse("@Alice @Me @Here @channel @everyone @team.subteam `@bob`", true);
        let [Block::Para(inlines)] = blocks.as_slice() else { panic!("expected one paragraph") };
        let links: Vec<_> = inlines.iter().filter_map(|inline| {
            inline_span(p, "me", false, p.black, inline).link
        }).collect();
        assert_eq!(links, ["@Alice", "@Me"]);
        for (link, user) in [("@Alice", "alice"), ("@Me", "me")] {
            assert!(matches!(inline_link_message(link.into()), Msg::People(PeopleMsg::OpenProfile(name)) if name == user));
        }
        assert!(matches!(inline_link_message("https://example.test/".into()), Msg::OpenUrl(url) if url == "https://example.test/"));
    }
}

#[test]
fn formatted_prose_and_links_keep_combined_font_and_strike_in_both_themes() {
    for dark in [false, true] {
        let p = Pal::new(dark);
        let style = markdown::Style {
            bold: true,
            italic: true,
            strike: true,
        };
        let plain = inline_span(
            p,
            "me",
            false,
            p.black,
            &Inline::Text("styled".into(), style),
        );
        assert_eq!(plain.text.as_ref(), "styled");
        assert_eq!(plain.font, Some(crate::style::BOLD_ITALIC));
        assert!(plain.strikethrough);
        assert_eq!(plain.color, Some(p.black));
        let link = inline_span(
            p,
            "me",
            false,
            p.black,
            &Inline::Link("https://example.test/".into(), style),
        );
        assert_eq!(link.font, plain.font);
        assert!(link.strikethrough && link.underline);
        assert_eq!(link.link.as_deref(), Some("https://example.test/"));
        assert_eq!(link.color, Some(p.blue_dark));
    }
}

#[test]
fn parsed_message_spans_show_formatted_text_instead_of_delimiters() {
    let (blocks, truncated) =
        markdown::parse_bounded("**bold** __italic__ ~~strike~~ **_combined_**", false);
    assert!(!truncated);
    let Block::Para(inlines) = &blocks[0] else {
        panic!("expected text");
    };
    let p = Pal::new(false);
    let spans: Vec<_> = inlines
        .iter()
        .map(|inline| inline_span(p, "me", false, p.black, inline))
        .collect();
    assert_eq!(
        spans
            .iter()
            .map(|span| span.text.as_ref())
            .collect::<String>(),
        "bold italic strike combined"
    );
    assert!(spans.iter().any(|span| span.font == Some(style::BOLD)));
    assert!(spans.iter().any(|span| span.font == Some(style::ITALIC)));
    assert!(spans.iter().any(|span| span.strikethrough));
    assert!(
        spans
            .iter()
            .any(|span| span.font == Some(style::BOLD_ITALIC))
    );
}
