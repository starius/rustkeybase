//! Chat markdown, after the official client (shared/common-adapters/markdown):
//! `*bold*`, `_italic_`, `~strike~`, `` `code` ``, fenced ```` ``` ```` blocks,
//! `> quotes`, links, @mentions, #channels and `:emoji:` shortcodes.
//!
//! Like simple-markdown there, inline styles open only after a boundary
//! (not inside a word), close at the first matching marker on the same line,
//! and `\` escapes a marker.

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Style {
    pub bold: bool,
    pub italic: bool,
    pub strike: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inline {
    Text(String, Style),
    Code(String),
    /// An http(s) or `keybase://` URL (display text and target are the same).
    Link(String, Style),
    /// `@name`, without the `@`.
    Mention(String),
    /// `#name`, without the `#`.
    Channel(String),
    /// A shortcode turned into its emoji.
    Emoji(String),
    LineBreak,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    Para(Vec<Inline>),
    Code(String),
    Quote(Vec<Inline>),
}

/// Parse a message. `channels`: whether `#name` is a channel (team chats).
pub fn parse(text: &str, channels: bool) -> Vec<Block> {
    let mut out = Vec::new();
    let mut rest = text;
    // Fenced code first: ``` … ``` anywhere (Go/JS: anyScopeRegex), the rest is prose.
    while let Some(start) = rest.find("```") {
        let after = &rest[start + 3..];
        let Some(end) = after.find("```") else { break };
        prose(&rest[..start], channels, &mut out);
        let code = after[..end].strip_prefix('\n').unwrap_or(&after[..end]);
        let code = code.strip_suffix('\n').unwrap_or(code);
        if !code.is_empty() {
            out.push(Block::Code(code.to_string()));
        }
        rest = &after[end + 3..];
        rest = rest.strip_prefix('\n').unwrap_or(rest);
    }
    prose(rest, channels, &mut out);
    out
}

/// At most this much of a message is rendered (bytes; the official client caps a message at
/// 10000 characters, but received text is arbitrary).
pub const MAX_RENDER_BYTES: usize = 16 * 1024;
/// At most this many rendered items (blocks and inline spans) per message.
pub const MAX_RENDER_ITEMS: usize = 2_000;

/// [`parse`] with the rendering work bounded: a message over [`MAX_RENDER_BYTES`] or
/// [`MAX_RENDER_ITEMS`] is shown as plain text, cut at [`MAX_RENDER_BYTES`]. The flag says the
/// display was truncated or simplified.
pub fn parse_bounded(text: &str, channels: bool) -> (Vec<Block>, bool) {
    if text.len() <= MAX_RENDER_BYTES {
        let blocks = parse(text, channels);
        let items: usize = blocks
            .iter()
            .map(|b| match b {
                Block::Para(i) | Block::Quote(i) => 1 + i.len(),
                Block::Code(_) => 1,
            })
            .sum();
        if items <= MAX_RENDER_ITEMS {
            return (blocks, false);
        }
    }
    let mut cut = text.len().min(MAX_RENDER_BYTES);
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    (vec![Block::Para(vec![Inline::Text(text[..cut].to_string(), Style::default())])], true)
}

/// Lines: runs of `>` lines are quotes, other runs paragraphs.
fn prose(text: &str, channels: bool, out: &mut Vec<Block>) {
    let text = text.trim_matches('\n');
    if text.trim().is_empty() {
        return;
    }
    let mut para: Vec<&str> = Vec::new();
    let mut quote: Vec<&str> = Vec::new();
    let flush = |lines: &mut Vec<&str>, quote: bool, out: &mut Vec<Block>| {
        if lines.is_empty() {
            return;
        }
        let inl = inlines(&lines.join("\n"), channels);
        out.push(if quote { Block::Quote(inl) } else { Block::Para(inl) });
        lines.clear();
    };
    for line in text.split('\n') {
        let t = line.trim_start_matches(' ');
        if let Some(q) = t.strip_prefix('>') {
            flush(&mut para, false, out);
            quote.push(q.strip_prefix(' ').unwrap_or(q));
        } else {
            flush(&mut quote, true, out);
            para.push(line);
        }
    }
    flush(&mut para, false, out);
    flush(&mut quote, true, out);
}

pub fn inlines(text: &str, channels: bool) -> Vec<Inline> {
    let mut out = Vec::new();
    parse_inline(text, Style::default(), channels, &mut out);
    out
}

fn push_text(out: &mut Vec<Inline>, s: &str, st: Style) {
    if s.is_empty() {
        return;
    }
    if let Some(Inline::Text(t, prev)) = out.last_mut()
        && *prev == st
    {
        t.push_str(s);
        return;
    }
    out.push(Inline::Text(s.to_string(), st));
}

fn boundary_before(text: &str, i: usize) -> bool {
    text[..i].chars().next_back().is_none_or(|c| !c.is_alphanumeric())
}

fn name_len(s: &str, extra: &[char]) -> usize {
    s.char_indices()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || *c == '_' || extra.contains(c)))
        .map_or(s.len(), |(i, _)| i)
}

const EMOJI_SKIN: &str = "::skin-tone-";

/// `:code:` or `:code::skin-tone-N:` at the start of `s`: (emoji, consumed bytes).
fn emoji_at(s: &str) -> Option<(String, usize)> {
    let body = s.strip_prefix(':')?;
    let n = name_len(body, &['+', '-']);
    if n == 0 || body.as_bytes().get(n) != Some(&b':') {
        return None;
    }
    let e = emojis::get_by_shortcode(&body[..n])?;
    let mut used = n + 2;
    let mut e = e;
    if let Some(tone) = s[used - 1..].strip_prefix(EMOJI_SKIN)
        && let [d, b':', ..] = *tone.as_bytes()
    {
        let t = match d {
            b'2' => Some(emojis::SkinTone::Light),
            b'3' => Some(emojis::SkinTone::MediumLight),
            b'4' => Some(emojis::SkinTone::Medium),
            b'5' => Some(emojis::SkinTone::MediumDark),
            b'6' => Some(emojis::SkinTone::Dark),
            _ => None,
        };
        if let Some(toned) = t.and_then(|t| e.with_skin_tone(t)) {
            e = toned;
            used += EMOJI_SKIN.len() - 1 + 2;
        }
    }
    Some((e.as_str().to_string(), used))
}

/// The emoji for a shortcode such as `:+1:` (reactions), if known.
pub fn shortcode_glyph(code: &str) -> Option<String> {
    emoji_at(code).filter(|(_, n)| *n == code.len()).map(|(e, _)| e)
}

/// URL at `s` (http/https, or a `keybase://` link the app opens itself), trailing punctuation
/// excluded. Linear in the URL's length: the
/// parentheses are counted once, then trimming only updates the counts.
fn url_at(s: &str) -> Option<usize> {
    let scheme = ["https://", "http://", "keybase://"].into_iter().find(|p| s.starts_with(p))?.len();
    let mut end = s.find(|c: char| c.is_whitespace() || c == '<' || c == '>' || c == '`').unwrap_or(s.len());
    let (mut open, mut close) = s[..end].chars().fold((0usize, 0usize), |(o, c), ch| match ch {
        '(' => (o + 1, c),
        ')' => (o, c + 1),
        _ => (o, c),
    });
    while let Some(last) = s[..end].chars().next_back() {
        let unbalanced_paren = last == ')' && open < close;
        if matches!(last, '.' | ',' | ';' | ':' | '!' | '?' | '"' | '\'' | '*' | '_' | '~') || unbalanced_paren {
            end -= last.len_utf8();
            match last {
                '(' => open -= 1,
                ')' => close -= 1,
                _ => {}
            }
        } else {
            break;
        }
    }
    (end > scheme).then_some(end)
}

fn parse_inline(text: &str, st: Style, channels: bool, out: &mut Vec<Inline>) {
    let mut i = 0;
    let mut plain = 0; // start of pending plain text
    while i < text.len() {
        let rest = &text[i..];
        let c = rest.chars().next().unwrap();
        let emit = |out: &mut Vec<Inline>, item: Option<Inline>, plain: &mut usize, from: usize, to: usize| {
            push_text(out, &text[*plain..from], st);
            if let Some(it) = item {
                out.push(it);
            }
            *plain = to;
        };
        // Escaped marker: drop the backslash.
        if c == '\\'
            && let Some(n) = rest[1..].chars().next()
            && "*_~`>:@#\\".contains(n)
        {
            push_text(out, &text[plain..i], st);
            push_text(out, &n.to_string(), st);
            i += 1 + n.len_utf8();
            plain = i;
            continue;
        }
        if c == '\n' {
            emit(out, Some(Inline::LineBreak), &mut plain, i, i + 1);
            i += 1;
            continue;
        }
        if c == '`'
            && !rest.starts_with("``")
            && let Some(end) = rest[1..].find(['`', '\n'])
            && rest.as_bytes()[1 + end] == b'`'
            && !rest[1..1 + end].trim().is_empty()
        {
            let code = rest[1..1 + end].trim().to_string();
            emit(out, Some(Inline::Code(code)), &mut plain, i, i + end + 2);
            i += end + 2;
            continue;
        }
        if matches!(c, '*' | '_' | '~') && boundary_before(text, i) {
            let inner = &rest[1..];
            // Content up to the first same marker on this line, not starting with a space.
            if let Some(end) = inner.find([c, '\n'])
                && inner.as_bytes()[end] == c as u8
                && end > 0
                && !inner.starts_with(' ')
                && !inner[end + 1..].starts_with(c)
            {
                let mut s2 = st;
                match c {
                    '*' => s2.bold = true,
                    '_' => s2.italic = true,
                    _ => s2.strike = true,
                }
                push_text(out, &text[plain..i], st);
                parse_inline(&inner[..end], s2, channels, out);
                i += end + 2;
                plain = i;
                continue;
            }
        }
        if c == ':'
            && let Some((e, n)) = emoji_at(rest)
        {
            emit(out, Some(Inline::Emoji(e)), &mut plain, i, i + n);
            i += n;
            continue;
        }
        if c == '@' && boundary_before(text, i) {
            let n = name_len(&rest[1..], &['.']);
            let name = rest[1..1 + n].trim_end_matches('.');
            if name.len() >= 2 {
                emit(out, Some(Inline::Mention(name.to_string())), &mut plain, i, i + 1 + name.len());
                i += 1 + name.len();
                continue;
            }
        }
        if c == '#' && channels && boundary_before(text, i) {
            let n = name_len(&rest[1..], &['-']);
            if n > 0 {
                emit(out, Some(Inline::Channel(rest[1..1 + n].to_string())), &mut plain, i, i + 1 + n);
                i += 1 + n;
                continue;
            }
        }
        if matches!(c, 'h' | 'H' | 'k') && boundary_before(text, i)
            && let Some(n) = url_at(rest)
        {
            emit(out, Some(Inline::Link(rest[..n].to_string(), st)), &mut plain, i, i + n);
            i += n;
            continue;
        }
        i += c.len_utf8();
    }
    push_text(out, &text[plain..], st);
}

/// A message that is only a few emoji is shown large, as in the official client.
pub fn emoji_only(blocks: &[Block]) -> bool {
    let [Block::Para(inl)] = blocks else { return false };
    let mut n = 0;
    for i in inl {
        match i {
            Inline::Emoji(_) => n += 1,
            Inline::Text(t, _) if t.trim().is_empty() => {}
            Inline::Text(t, _) if t.chars().all(|c| !c.is_alphanumeric() && !c.is_ascii() || c == ' ') => {
                n += t.chars().filter(|c| !c.is_whitespace() && *c != '\u{fe0f}').count()
            }
            _ => return false,
        }
    }
    (1..=3).contains(&n)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Received text is arbitrary: parsing must never panic (e.g. slicing inside a character).
    #[test]
    fn never_panics() {
        for t in [":+1::skin-tone-é:", ":+1::skin-tone-", ":+1::skin-tone-2", "*é*", "`é", "```é", "> é\n>", "http://é.", "@é #é :é:"] {
            parse(t, true);
            shortcode_glyph(t);
        }
        let parts = ["*", "_", "~", "`", "```", ">", "\n", ":", "::skin-tone-", "2", "+1", "joy", "@", "#", "é", "👍", "\\", "(", ")", "http://", "a.b", " ", "."];
        let mut x: u64 = 0x9e3779b97f4a7c15;
        for _ in 0..20_000 {
            let mut t = String::new();
            for _ in 0..(x % 12) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                t.push_str(parts[(x % parts.len() as u64) as usize]);
            }
            emoji_only(&parse(&t, true));
            shortcode_glyph(&t);
            x = x.wrapping_add(1);
        }
    }

    /// Hostile input must not freeze the UI: parsing is linear, and rendering is bounded.
    #[test]
    fn hostile_input_is_fast_and_bounded() {
        let started = std::time::Instant::now();
        // Trailing unbalanced parentheses used to be recounted at each trimmed character.
        let parens = format!("http://a{}", ")".repeat(200_000));
        assert_eq!(url_at(&parens), Some("http://a".len()));
        for hostile in [
            parens,
            format!("http://a{}", ".)".repeat(100_000)),
            "(http://a ".repeat(30_000),
            "*a* _b_ ~c~ `d` :+1: @ab #cd ".repeat(10_000),
            ":aaaa".repeat(50_000),
            "*_~`".repeat(50_000),
            "> q\n```\n".repeat(30_000),
        ] {
            parse(&hostile, true);
            let (blocks, truncated) = parse_bounded(&hostile, true);
            assert!(truncated);
            let bytes: usize = blocks
                .iter()
                .map(|b| match b {
                    Block::Para(i) | Block::Quote(i) => i.len(),
                    Block::Code(c) => c.len(),
                })
                .sum();
            assert!(blocks.len() == 1 && bytes == 1, "plain fallback");
            let Block::Para(i) = &blocks[0] else { unreachable!() };
            let Inline::Text(t, _) = &i[0] else { unreachable!() };
            assert!(t.len() <= MAX_RENDER_BYTES);
        }
        // Many short items within the byte cap: plain text too.
        let (_, truncated) = parse_bounded(&":+1:".repeat(MAX_RENDER_ITEMS + 1), false);
        assert!(truncated);
        assert_eq!(parse_bounded("a *b*", false), (parse("a *b*", false), false));
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
    }

    fn t(s: &str, st: Style) -> Inline {
        Inline::Text(s.into(), st)
    }
    const N: Style = Style { bold: false, italic: false, strike: false };
    const B: Style = Style { bold: true, italic: false, strike: false };

    #[test]
    fn styles_and_boundaries() {
        assert_eq!(inlines("a *b* c", false), vec![t("a ", N), t("b", B), t(" c", N)]);
        // Not inside words, not with a leading space, not across lines.
        assert_eq!(inlines("2*3*4", false), vec![t("2*3*4", N)]);
        assert_eq!(inlines("* a*", false), vec![t("* a*", N)]);
        assert_eq!(inlines("*a\nb*", false), vec![t("*a", N), Inline::LineBreak, t("b*", N)]);
        assert_eq!(inlines("snake_case_name", false), vec![t("snake_case_name", N)]);
        let bi = Style { bold: true, italic: true, strike: false };
        assert_eq!(inlines("*_x_*", false), vec![t("x", bi)]);
        assert_eq!(inlines("\\*not\\*", false), vec![t("*not*", N)]);
        assert_eq!(inlines("~gone~", false), vec![t("gone", Style { strike: true, ..N })]);
    }

    #[test]
    fn code_links_mentions_emoji() {
        assert_eq!(inlines("run `ls -l` now", false), vec![t("run ", N), Inline::Code("ls -l".into()), t(" now", N)]);
        assert_eq!(inlines("`*x*`", false), vec![Inline::Code("*x*".into())]);
        assert_eq!(
            inlines("see https://keybase.io/docs.", false),
            vec![t("see ", N), Inline::Link("https://keybase.io/docs".into(), N), t(".", N)]
        );
        assert_eq!(
            inlines("at keybase://chat/team#general/12.", true),
            vec![t("at ", N), Inline::Link("keybase://chat/team#general/12".into(), N), t(".", N)]
        );
        assert_eq!(
            inlines("(https://en.wikipedia.org/wiki/Foo_(bar))", false),
            vec![t("(", N), Inline::Link("https://en.wikipedia.org/wiki/Foo_(bar)".into(), N), t(")", N)]
        );
        assert_eq!(inlines("hi @alice.", false), vec![t("hi ", N), Inline::Mention("alice".into()), t(".", N)]);
        assert_eq!(inlines("a@b.c", false), vec![t("a@b.c", N)]);
        assert_eq!(inlines("#general", true), vec![Inline::Channel("general".into())]);
        assert_eq!(inlines("#general", false), vec![t("#general", N)]);
        assert_eq!(inlines(":+1: :nope:", false), vec![Inline::Emoji("👍".into()), t(" :nope:", N)]);
        assert_eq!(inlines(":+1::skin-tone-3:", false), vec![Inline::Emoji("👍🏼".into())]);
        assert_eq!(shortcode_glyph(":tada:").as_deref(), Some("🎉"));
    }

    #[test]
    fn blocks() {
        let b = parse("intro\n> quoted *b*\n> more\nafter\n```\nfn x() {}\n```\ntail", false);
        assert_eq!(
            b,
            vec![
                Block::Para(vec![t("intro", N)]),
                Block::Quote(vec![t("quoted ", N), t("b", B), Inline::LineBreak, t("more", N)]),
                Block::Para(vec![t("after", N)]),
                Block::Code("fn x() {}".into()),
                Block::Para(vec![t("tail", N)]),
            ]
        );
        assert_eq!(parse("```one line```", false), vec![Block::Code("one line".into())]);
        assert_eq!(parse("unclosed ``` fence", false), vec![Block::Para(vec![t("unclosed ``` fence", N)])]);
        assert!(emoji_only(&parse(":tada: :+1:", false)));
        assert!(emoji_only(&parse("👍", false)));
        assert!(!emoji_only(&parse("ok :tada:", false)));
    }
}
