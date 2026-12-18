use super::*;

#[test]
fn chat_mentions_use_follow_colors_without_changing_special_mentions_or_links() {
    for dark in [false, true] {
        let p = Pal::new(dark);
        let person = inline_span(p, "me", false, p.black, &Inline::Mention("Alice".into()), p.followed_username);
        assert_eq!(person.color, Some(p.followed_username));
        assert_eq!(person.link.as_deref(), Some("@Alice"));
        let ordinary = inline_span(p, "me", false, p.black, &Inline::Mention("bob".into()), p.blue_dark);
        assert_eq!(ordinary.color, Some(p.blue_dark));
        for name in ["me", "here", "channel", "everyone"] {
            let special = inline_span(p, "me", false, p.black, &Inline::Mention(name.into()), p.followed_username);
            assert_eq!(special.color, Some(p.black));
            assert_eq!(special.highlight.as_ref().map(|highlight| highlight.background), Some(p.yellow_alt.into()));
        }
    }
}

#[test]
fn followed_username_colors_meet_normal_text_contrast_on_chat_surfaces() {
    fn composite(fg: Color, bg: Color) -> Color {
        Color { r: fg.r * fg.a + bg.r * (1.0 - fg.a), g: fg.g * fg.a + bg.g * (1.0 - fg.a),
            b: fg.b * fg.a + bg.b * (1.0 - fg.a), a: 1.0 }
    }
    fn luminance(color: Color) -> f32 {
        let linear = |value: f32| if value <= 0.04045 { value / 12.92 } else { ((value + 0.055) / 1.055).powf(2.4) };
        0.2126 * linear(color.r) + 0.7152 * linear(color.g) + 0.0722 * linear(color.b)
    }
    for dark in [false, true] {
        let p = Pal::new(dark);
        for background in [p.white, p.blue_grey, p.blue_lighter2, p.search_match, p.search_selected] {
            let a = luminance(p.followed_username);
            let b = luminance(composite(background, p.white));
            let contrast = (a.max(b) + 0.05) / (a.min(b) + 0.05);
            assert!(contrast >= 4.5, "dark={dark}, contrast={contrast}");
        }
    }
}

#[test]
fn user_mentions_open_profiles_while_channel_mentions_and_code_remain_plain() {
    for dark in [false, true] {
        let p = Pal::new(dark);
        let blocks = markdown::parse("@Alice @Me @Here @channel @everyone @team.subteam `@bob`", true);
        let [Block::Para(inlines)] = blocks.as_slice() else { panic!("expected one paragraph") };
        let links: Vec<_> = inlines.iter().filter_map(|inline| {
            inline_span(p, "me", false, p.black, inline, p.blue_dark).link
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
            p.blue_dark,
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
            p.blue_dark,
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
        .map(|inline| inline_span(p, "me", false, p.black, inline, p.blue_dark))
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
