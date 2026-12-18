//! Repeating examples in the opt-in large mock conversation. No real messages are sent.

use super::*;

pub(super) fn vary(message: &mut ChatMessage, me: &str, now: Timestamp) {
    let id = message.id;
    let text = |value: &str| Body::Text(format!("[sample {id}] {value}"));
    match id % 32 {
        0 => message.body = text("scrolltest: a short plain message"),
        1 => message.body = text(&format!("longtext: {}", "A long paragraph with wrapping, punctuation and enough words to exercise text layout. ".repeat(48))),
        2 => message.body = text("formatting: *bold*, _italic_, ~strikethrough~, *bold _and italic_*, `inline code`, :tada: 👩🏽‍💻 🇺🇦"),
        3 => message.body = text("codesample:\n```rust\nfn main() {\n    for number in 0..10 {\n        println!(\"hello {number}\");\n    }\n}\n```\nText after the code block."),
        4 => message.body = text("quotesample:\n> A quoted line.\n> Another line with *bold* text.\n\nA paragraph after the quotation."),
        5 => message.body = text("linksample: https://keybase.io/docs and `@alice is code, not a mention`"),
        6 => message.body = text(&format!("mentionsample: @alice @bob @carol @{me}, can you check this?")),
        7..=10 => {
            let (filename, mime, dims, preview) = match id % 32 {
                7 => (format!("scrolltest-photo-{id}.jpg"), "image/jpeg", Some((1600, 1000)), Some(Some((640, 400)))),
                8 => (format!("scrolltest-notes-{id}.pdf"), "application/pdf", None, None),
                9 => (format!("scrolltest-clip-{id}.mp4"), "video/mp4", Some((1280, 720)), Some(Some((640, 360)))),
                _ => (format!("scrolltest-audio-{id}.ogg"), "audio/ogg", None, None),
            };
            message.body = Body::Attachment(Attachment {
                title: format!("scrolltest attachment {id}"),
                filename,
                size: 2_400_000,
                mime_type: mime.into(),
                dims,
                preview,
                ready: true,
            });
        }
        11 => {
            message.body = text("revokedsample: this historical message was signed before the device was revoked.");
            message.verification = Verification::Warning(format!("signed by device {}-phone, revoked after this message was sent", message.sender));
        }
        12 => {
            // A one-day lifetime: old history contains tombstones; recent history still
            // counts down. The real GUI performs expiration as its clock advances.
            message.explode = Some(message.ts + 86_400_000);
            message.body = if message.explode.is_some_and(|deadline| deadline > now) {
                text("explodingsample: this message has a one-day lifetime :bomb:")
            } else {
                Body::Exploded { by: None }
            };
        }
        13 => {
            message.explode = Some(message.ts + 86_400_000);
            message.body = Body::Exploded { by: Some(message.sender.clone()) };
        }
        14 => {
            message.explode = Some(message.ts + 60_000);
            message.body = Body::Exploded { by: None };
        }
        15 => message.body = Body::Deleted,
        16 => message.body = Body::Placeholder("An unsupported message type (synthetic example).".into()),
        17 => {
            message.body = text("editedsample: this is the edited version of the message.");
            message.edited = true;
        }
        18 => {
            message.body = text("reactionsample: reactions with several senders and a skin tone.");
            message.reactions = vec![
                (":+1:".into(), vec![me.into(), "alice".into(), "bob".into()]),
                (":+1::skin-tone-4:".into(), vec!["carol".into()]),
                (":tada:".into(), vec!["bob".into()]),
            ];
        }
        19 if id > 1 => {
            message.body = text("replysample: a reply to the preceding message.");
            message.reply_to = Some(ReplyRef {
                id: id - 1,
                parent: None, // Filled from the actual preceding row by seed_big.
                warnings: vec![],
            });
        }
        20 => message.body = text("unicodesample: Ελληνικά, 日本語, Українська, العربية. Emoji 🙂 👨‍👩‍👧‍👦 and punctuation — …"),
        21 => {
            message.body = text("multilinesample:\nFirst paragraph.\n\nSecond paragraph with *formatting*.\n\nThird paragraph.\nLast line.");
        }
        _ => {}
    }
    // Keep an easy sparse search target even if a generated row would be an attachment.
    if id.is_multiple_of(400) {
        message.body = text("needle: sparse search target in the long conversation");
    }
    if matches!(message.body, Body::Deleted | Body::Exploded { .. }) {
        message.reactions.clear();
        message.reply_to = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newest_page_contains_the_mixed_rendering_cases_and_search_targets() {
        let mut state = State { account: Some(Account { username: "you".into() }), ..Default::default() };
        seed_big(&mut state, 10_000);
        let conversation = &state.convs[BIG_CONV];
        let page = &conversation.msgs[conversation.msgs.len() - FIRST_PAGE..];
        assert!(page.iter().any(|message| matches!(message.body, Body::Text(ref text) if text.len() > 2_000)));
        for marker in ["codesample", "formatting", "quotesample", "mentionsample", "unicodesample"] {
            assert!(page.iter().any(|message| matches!(message.body, Body::Text(ref text) if text.contains(marker))), "missing {marker}");
        }
        for mime in ["image/jpeg", "application/pdf", "video/mp4", "audio/ogg"] {
            assert!(page.iter().any(|message| matches!(message.body, Body::Attachment(ref attachment) if attachment.mime_type == mime)));
        }
        assert!(page.iter().any(|message| matches!(message.verification, Verification::Warning(_))));
        assert!(page.iter().any(ChatMessage::live_exploding));
        assert!(page.iter().any(|message| matches!(message.body, Body::Exploded { .. })));
        assert!(page.iter().any(|message| matches!(message.body, Body::Deleted)));
        assert!(page.iter().any(|message| matches!(message.body, Body::Placeholder(_))));
        assert!(page.iter().any(|message| message.edited));
        assert!(page.iter().any(|message| !message.reactions.is_empty()));
        assert!(page.iter().any(|message| message.reply_to.is_some()));
        let query = Query::parse("needle", "you");
        assert_eq!(conversation.msgs.iter().filter(|message| search_matches(&query, message)).count(), 25);
        assert!(conversation.msgs.windows(2).all(|pair| pair[0].id < pair[1].id && pair[0].ts < pair[1].ts));
        assert!(state.next_id > conversation.summary.max_id);
    }
}
