//! Chat markdown, after the official client (shared/common-adapters/markdown):
//! `*bold*`, `_italic_`, `~strike~`, `` `code` ``, fenced ```` ``` ```` blocks,
//! `> quotes`, links, @mentions, #channels, `:emoji:` shortcodes and typed emoji.
//!
//! Matching runs of `*`, `_` and `~` style text on one line. Underscores
//! inside ASCII words stay literal; code and escaped markers remain literal.
//! Inline nesting and rendered work are bounded even for untrusted messages.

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
    /// An emoji: typed, or a shortcode turned into its emoji.
    Emoji(String),
    LineBreak,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    Para(Vec<Inline>),
    Code(String),
    Quote(Vec<Inline>),
}

/// A parsed block with UTF-8 highlight ranges for each displayed inline (one entry for
/// a code block). Matching happens in the original message before markdown removes syntax.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighlightedBlock {
    pub block: Block,
    pub highlights: Vec<Vec<(usize, usize)>>,
}

/// The source of a parser slice. Prose may join quote lines after dropping their prefixes;
/// `positions` then maps each logical byte back to its original message byte.
#[derive(Clone, Copy)]
struct Input<'a> {
    text: &'a str,
    positions: Option<&'a [usize]>,
    base: usize,
    matches: &'a [(usize, usize)],
    mentions: &'a [std::ops::Range<usize>],
}

impl<'a> Input<'a> {
    fn slice(self, range: std::ops::Range<usize>) -> Self {
        Self { text: &self.text[range.clone()], positions: self.positions.map(|p| &p[range.clone()]),
            base: self.base + range.start, matches: self.matches, mentions: self.mentions }
    }

    fn trim(self) -> Self {
        let start = self.text.len() - self.text.trim_start().len();
        self.slice(start..start + self.text.trim().len())
    }

    fn position(self, i: usize) -> usize {
        self.positions.map_or(self.base + i, |p| p.get(i).copied().unwrap_or_else(|| p.last().map_or(self.base, |n| n + 1)))
    }

    fn intersects(self, start: usize, end: usize) -> bool {
        if start >= end { return false; }
        let (start, end) = (self.position(start), self.position(end - 1) + 1);
        let i = self.matches.partition_point(|(_, e)| *e <= start);
        self.matches.get(i).is_some_and(|(s, _)| *s < end)
    }

    fn highlights(self, display: &str, replacement: bool) -> Vec<(usize, usize)> {
        if self.matches.is_empty() || display.is_empty() { return Vec::new(); }
        if replacement {
            return if self.intersects(0, self.text.len()) { vec![(0, display.len())] } else { Vec::new() };
        }
        let mut out: Vec<(usize, usize)> = Vec::new();
        for (start, c) in display.char_indices() {
            let end = start + c.len_utf8();
            if self.intersects(start, end) {
                if let Some((_, e)) = out.last_mut().filter(|(_, e)| *e == start) { *e = end; }
                else { out.push((start, end)); }
            }
        }
        out
    }
}

impl Inline {
    pub fn display_text(&self) -> std::borrow::Cow<'_, str> {
        match self {
            Inline::Text(text, _) | Inline::Code(text) | Inline::Link(text, _) | Inline::Emoji(text) => text.as_str().into(),
            Inline::Mention(name) => format!("@{name}").into(),
            Inline::Channel(name) => format!("#{name}").into(),
            Inline::LineBreak => "\n".into(),
        }
    }
}

#[derive(Default)]
struct Inlines {
    values: Vec<Inline>,
    highlights: Vec<Vec<(usize, usize)>>,
}

impl Inlines {
    fn push(&mut self, value: Inline, input: Input<'_>, replacement: bool) {
        // A decorated token keeps one border/padding; a partial hit paints it atomically.
        let atomic = replacement || matches!(&value, Inline::Code(_) | Inline::Mention(_));
        self.highlights.push(input.highlights(&value.display_text(), atomic));
        self.values.push(value);
    }
}

/// Parse a message. `channels`: whether `#name` is a channel (team chats).
pub fn parse(text: &str, channels: bool) -> Vec<Block> {
    parse_highlighted(text, channels, &[]).into_iter().map(|b| b.block).collect()
}

fn parse_highlighted(text: &str, channels: bool, matches: &[(usize, usize)]) -> Vec<HighlightedBlock> {
    let mut out = Vec::new();
    let mentions = kbcore::chat::mention_ranges(text);
    let mut rest = Input { text, positions: None, base: 0, matches, mentions: &mentions };
    // Fenced code first: ``` … ``` anywhere (Go/JS: anyScopeRegex), the rest is prose.
    while let Some(start) = rest.text.find("```") {
        let after = rest.slice(start + 3..rest.text.len());
        let Some(end) = after.text.find("```") else { break };
        prose(rest.slice(0..start), channels, &mut out);
        let mut code = after.slice(0..end);
        if code.text.starts_with('\n') { code = code.slice(1..code.text.len()); }
        if code.text.ends_with('\n') { code = code.slice(0..code.text.len() - 1); }
        if !code.text.is_empty() {
            out.push(HighlightedBlock { block: Block::Code(code.text.to_string()), highlights: vec![code.highlights(code.text, false)] });
        }
        rest = after.slice(end + 3..after.text.len());
        if rest.text.starts_with('\n') { rest = rest.slice(1..rest.text.len()); }
    }
    prose(rest, channels, &mut out);
    out
}

/// At most this much of a message is rendered (bytes; the official client caps a message at
/// 10000 characters, but received text is arbitrary).
pub const MAX_RENDER_BYTES: usize = 16 * 1024;
/// At most this many rendered items (blocks and inline spans) per message.
pub const MAX_RENDER_ITEMS: usize = 2_000;

/// [`parse`] with rendering work bounded. Oversized or excessively fragmented input falls
/// back to bounded plain text. Search painting also counts its added span fragments.
pub fn parse_bounded(text: &str, channels: bool) -> (Vec<Block>, bool) {
    if text.len() <= MAX_RENDER_BYTES {
        let blocks = parse(text, channels);
        let items: usize = blocks.iter().map(|b| match b {
            Block::Para(i) | Block::Quote(i) => 1 + i.len(), Block::Code(_) => 1,
        }).sum();
        if items <= MAX_RENDER_ITEMS { return (blocks, false); }
    }
    let mut cut = text.len().min(MAX_RENDER_BYTES);
    while !text.is_char_boundary(cut) { cut -= 1; }
    (vec![Block::Para(vec![Inline::Text(text[..cut].to_string(), Style::default())])], true)
}

pub fn parse_bounded_highlighted(text: &str, channels: bool, matches: &[(usize, usize)]) -> (Vec<HighlightedBlock>, bool) {
    let mut matches: Vec<_> = matches.iter().copied().take(MAX_RENDER_ITEMS).filter(|&(s, e)| s < e && e <= text.len()
        && text.is_char_boundary(s) && text.is_char_boundary(e)).collect();
    matches.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, e) in matches {
        if let Some((_, end)) = merged.last_mut().filter(|(_, end)| s <= *end) { *end = (*end).max(e); }
        else { merged.push((s, e)); }
    }
    if text.len() <= MAX_RENDER_BYTES {
        let blocks = parse_highlighted(text, channels, &merged);
        let items: usize = blocks.iter().map(|b| match &b.block {
            Block::Para(i) | Block::Quote(i) => 1 + i.len(), Block::Code(_) => 1,
        } + b.highlights.iter().map(|h| 2 * h.len()).sum::<usize>()).sum();
        if items <= MAX_RENDER_ITEMS { return (blocks, false); }
    }
    let mut cut = text.len().min(MAX_RENDER_BYTES);
    while !text.is_char_boundary(cut) { cut -= 1; }
    let plain = &text[..cut];
    let input = Input { text: plain, positions: None, base: 0, matches: &merged, mentions: &[] };
    (vec![HighlightedBlock { block: Block::Para(vec![Inline::Text(plain.to_string(), Style::default())]),
        highlights: vec![input.highlights(plain, false)] }], true)
}

/// Lines: runs of `>` lines are quotes, other runs paragraphs.
fn prose(text: Input<'_>, channels: bool, out: &mut Vec<HighlightedBlock>) {
    let start = text.text.len() - text.text.trim_start_matches('\n').len();
    let text = text.slice(start..start + text.text.trim_matches('\n').len());
    if text.text.trim().is_empty() { return; }
    let mut para: Vec<Input<'_>> = Vec::new();
    let mut quote: Vec<Input<'_>> = Vec::new();
    let flush = |lines: &mut Vec<Input<'_>>, quote: bool, out: &mut Vec<HighlightedBlock>| {
        if lines.is_empty() { return; }
        let mut joined = String::new();
        let mut positions = Vec::new();
        let track = !text.matches.is_empty() || !text.mentions.is_empty();
        for (i, line) in lines.iter().enumerate() {
            if i > 0 {
                joined.push('\n');
                if track { let previous = lines[i - 1]; positions.push(previous.position(previous.text.len())); }
            }
            joined.push_str(line.text);
            if track { positions.extend((0..line.text.len()).map(|i| line.position(i))); }
        }
        let input = Input { text: &joined, positions: track.then_some(positions.as_slice()), base: 0, matches: text.matches, mentions: text.mentions };
        let mut inl = Inlines::default();
        parse_inline(input, Style::default(), channels, &mut inl);
        out.push(HighlightedBlock { block: if quote { Block::Quote(inl.values) } else { Block::Para(inl.values) }, highlights: inl.highlights });
        lines.clear();
    };
    let mut offset = 0;
    for line in text.text.split('\n') {
        let input = text.slice(offset..offset + line.len());
        offset += line.len() + 1;
        let trimmed = line.len() - line.trim_start_matches(' ').len();
        if line[trimmed..].starts_with('>') {
            flush(&mut para, false, out);
            let mut input = input.slice(trimmed + 1..input.text.len());
            if input.text.starts_with(' ') { input = input.slice(1..input.text.len()); }
            quote.push(input);
        } else {
            flush(&mut quote, true, out);
            para.push(input);
        }
    }
    flush(&mut para, false, out);
    flush(&mut quote, true, out);
}

#[cfg(test)]
pub fn inlines(text: &str, channels: bool) -> Vec<Inline> {
    let mut out = Inlines::default();
    let mentions = kbcore::chat::mention_ranges(text);
    parse_inline(Input { text, positions: None, base: 0, matches: &[], mentions: &mentions }, Style::default(), channels, &mut out);
    out.values
}

fn push_text(out: &mut Inlines, input: Input<'_>, st: Style) {
    let s = input.text;
    if s.is_empty() { return; }
    let ranges = input.highlights(s, false);
    if let Some(Inline::Text(t, prev)) = out.values.last_mut() && *prev == st {
        let offset = t.len();
        t.push_str(s);
        let painted = out.highlights.last_mut().unwrap();
        for (s, e) in ranges.into_iter().map(|(s, e)| (s + offset, e + offset)) {
            if let Some((_, end)) = painted.last_mut().filter(|(_, end)| *end == s) { *end = e; }
            else { painted.push((s, e)); }
        }
        return;
    }
    out.values.push(Inline::Text(s.to_string(), st));
    out.highlights.push(ranges);
}

fn boundary_before(text: &str, i: usize) -> bool {
    text[..i].chars().next_back().is_none_or(|c| !c.is_alphanumeric())
}

fn name_len(s: &str, extra: &[char]) -> usize {
    s.char_indices()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || *c == '_' || extra.contains(c)))
        .map_or(s.len(), |(i, _)| i)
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

/// A matched emphasis run. Offsets are UTF-8 bytes in the original input.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EmphasisPair {
    pub open: usize,
    pub close: usize,
    pub len: usize,
    pub marker: u8,
}

/// The official client pairs equal-length marker runs, with whitespace and underscore
/// word guards. A stack prevents crossing pairs; a closed outer pair retires unmatched
/// openers inside it. Each marker is pushed/popped once, without repeated suffix scans.
pub(crate) fn emphasis_pairs(text: &str) -> Vec<EmphasisPair> {
    use std::collections::BTreeMap;
    let mut pending: Vec<(usize, (u8, usize))> = Vec::new();
    let mut by_kind: BTreeMap<(u8, usize), Vec<usize>> = BTreeMap::new();
    let mut pairs = Vec::new();
    let mut i = 0;
    while i < text.len() {
        let c = text[i..].chars().next().unwrap();
        if matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}') {
            pending.clear(); by_kind.clear();
        }
        if c == '\\' && let Some(next) = text[i + 1..].chars().next()
            && !next.is_ascii_alphanumeric() && !next.is_whitespace() {
            i += 1 + next.len_utf8();
            continue;
        }
        if c == '`' && let Some(end) = inline_code_end(&text[i..]) {
            i += end;
            continue;
        }
        if !matches!(c, '*' | '_' | '~') { i += c.len_utf8(); continue; }
        let start = i;
        while text.as_bytes().get(i) == Some(&(c as u8)) { i += 1; }
        let key = (c as u8, i - start);
        let before = text[..start].chars().next_back();
        let after = text[i..].chars().next();
        let can_close = before.is_some_and(|c| !c.is_whitespace())
            && (c != '_' || after.is_none_or(|c| !c.is_ascii_alphanumeric()));
        if can_close && let Some(&index) = by_kind.get(&key).and_then(|v| v.last()) {
            let open = pending[index].0;
            while pending.len() > index {
                let (_, key) = pending.pop().unwrap();
                by_kind.get_mut(&key).unwrap().pop();
            }
            pairs.push(EmphasisPair { open, close: start, len: key.1, marker: key.0 });
        } else if after.is_some_and(|c| !c.is_whitespace())
            && (c != '_' || before.is_none_or(|c| !c.is_ascii_alphanumeric())) {
            by_kind.entry(key).or_default().push(pending.len());
            pending.push((start, key));
        }
    }
    pairs.sort_unstable_by_key(|pair| pair.open);
    pairs
}

/// Source length of the existing single-backtick code syntax, including its delimiters.
fn inline_code_end(text: &str) -> Option<usize> {
    if !text.starts_with('`') || text.starts_with("``") { return None; }
    let end = text[1..].find(['`', '\n'])?;
    (text.as_bytes()[1 + end] == b'`' && !text[1..1 + end].trim().is_empty()).then_some(end + 2)
}

fn parse_inline(input: Input<'_>, st: Style, channels: bool, out: &mut Inlines) {
    let pairs: Vec<_> = emphasis_pairs(input.text).into_iter().filter(|pair| {
        // An underscore can be part of a protocol username. Treating it as a
        // closing style marker would display and link a different account.
        let close = input.position(pair.close);
        let index = input.mentions.partition_point(|range| range.end <= close);
        !input.mentions.get(index).is_some_and(|range| range.start < close && close < range.end)
    }).collect();
    parse_inline_level(input, st, channels, out, &pairs, 0, 0);
}

fn parse_inline_level(input: Input<'_>, st: Style, channels: bool, out: &mut Inlines,
    pairs: &[EmphasisPair], offset: usize, depth: usize) {
    let text = input.text;
    let mut i = 0;
    let mut plain = 0; // start of pending plain text
    while i < text.len() {
        let rest = &text[i..];
        let c = rest.chars().next().unwrap();
        let emit = |out: &mut Inlines, item: Inline, plain: &mut usize, consumed: std::ops::Range<usize>, shown: Input<'_>, replacement: bool| {
            push_text(out, input.slice(*plain..consumed.start), st);
            out.push(item, shown, replacement);
            *plain = consumed.end;
        };
        // Escaped marker: drop the backslash.
        if c == '\\'
            && let Some(n) = rest[1..].chars().next()
            && !n.is_ascii_alphanumeric() && !n.is_whitespace()
        {
            push_text(out, input.slice(plain..i), st);
            push_text(out, input.slice(i + 1..i + 1 + n.len_utf8()), st);
            i += 1 + n.len_utf8();
            plain = i;
            continue;
        }
        if c == '\n' {
            emit(out, Inline::LineBreak, &mut plain, i..i + 1, input.slice(i..i + 1), false);
            i += 1;
            continue;
        }
        if c == '`' && let Some(consumed) = inline_code_end(rest) {
            let code = input.slice(i + 1..i + consumed - 1).trim();
            emit(out, Inline::Code(code.text.to_string()), &mut plain, i..i + consumed, code, false);
            i += consumed;
            continue;
        }
        if depth < 16 && matches!(c, '*' | '_' | '~')
            && let Ok(index) = pairs.binary_search_by_key(&(offset + i), |pair| pair.open) {
            let pair = pairs[index];
            let end = pair.close - offset;
            if end + pair.len <= text.len() {
                let mut nested = st;
                match c { '*' => nested.bold = true, '_' => nested.italic = true, _ => nested.strike = true }
                push_text(out, input.slice(plain..i), st);
                parse_inline_level(input.slice(i + pair.len..end), nested, channels, out,
                    pairs, offset + i + pair.len, depth + 1);
                i = end + pair.len;
                plain = i;
                continue;
            }
        }
        if c == ':'
            && let Some((e, n)) = crate::emoji::shortcode_at(rest)
        {
            emit(out, Inline::Emoji(e.to_string()), &mut plain, i..i + n, input.slice(i..i + n), true);
            i += n;
            continue;
        }
        // Typed emoji too: drawn with the emoji font, not as a text font's black-and-white symbol.
        if !c.is_ascii_alphabetic()
            && let Some(n) = crate::emoji::glyph_at(rest)
        {
            emit(out, Inline::Emoji(rest[..n].to_string()), &mut plain, i..i + n, input.slice(i..i + n), true);
            i += n;
            continue;
        }
        if c == '@' && let Ok(index) = input.mentions.binary_search_by_key(&input.position(i), |range| range.start) {
            let n = name_len(&rest[1..], &['.']);
            let name = rest[1..1 + n].trim_end_matches('.');
            if name.len() >= 2 && input.position(i + name.len()) + 1 == input.mentions[index].end {
                emit(out, Inline::Mention(name.to_string()), &mut plain, i..i + 1 + name.len(), input.slice(i..i + 1 + name.len()), false);
                i += 1 + name.len();
                continue;
            }
        }
        if c == '#' && channels && boundary_before(text, i) {
            let n = name_len(&rest[1..], &['-']);
            if n > 0 {
                emit(out, Inline::Channel(rest[1..1 + n].to_string()), &mut plain, i..i + 1 + n, input.slice(i..i + 1 + n), false);
                i += 1 + n;
                continue;
            }
        }
        if matches!(c, 'h' | 'H' | 'k') && boundary_before(text, i)
            && let Some(n) = url_at(rest)
        {
            emit(out, Inline::Link(rest[..n].to_string(), st), &mut plain, i..i + n, input.slice(i..i + n), false);
            i += n;
            continue;
        }
        i += c.len_utf8();
    }
    push_text(out, input.slice(plain..text.len()), st);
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

    fn painted(src: &str, pattern: &str) -> (Vec<HighlightedBlock>, Vec<String>) {
        let query = kbcore::search::Query::parse_with_options(pattern, "me", true, "").unwrap();
        let (blocks, truncated) = parse_bounded_highlighted(src, true, &query.ranges(src));
        assert!(!truncated);
        assert_eq!(blocks.iter().map(|b| b.block.clone()).collect::<Vec<_>>(), parse(src, true));
        let mut pieces = Vec::new();
        for b in &blocks {
            match &b.block {
                Block::Para(inl) | Block::Quote(inl) => {
                    assert_eq!(inl.len(), b.highlights.len());
                    for (inline, marks) in inl.iter().zip(&b.highlights) {
                        let text = inline.display_text();
                        pieces.extend(marks.iter().map(|&(s, e)| text[s..e].to_string()));
                    }
                }
                Block::Code(text) => pieces.extend(b.highlights[0].iter().map(|&(s, e)| text[s..e].to_string())),
            }
        }
        (blocks, pieces)
    }

    #[test]
    fn original_source_regex_anchors_and_cross_style_matches_keep_markdown() {
        let src = "*Alpha* _Beta_\n> quoted\n```\ncode\n```";
        let (blocks, pieces) = painted(src, r"\A\*Alpha\* _Beta_");
        assert_eq!(pieces, ["Alpha", " ", "Beta"]);
        let Block::Para(inl) = &blocks[0].block else { panic!("paragraph") };
        assert!(matches!(&inl[0], Inline::Text(_, style) if style.bold));
        assert!(matches!(&inl[2], Inline::Text(_, style) if style.italic));
        assert!(blocks[1..].iter().all(|b| b.highlights.iter().all(Vec::is_empty)));
        // A span starting with Alpha must not act like the start of the original message.
        let (_, pieces) = painted("prefix *Alpha*", r"\AAlpha");
        assert!(pieces.is_empty());
    }

    #[test]
    fn escapes_shortcodes_and_typed_emoji_project_to_visible_characters() {
        let (_, pieces) = painted(r"escaped \* and :+1: 👩🏽‍💻", r"\\\*|:\+1:|👩");
        assert_eq!(pieces, ["*", "👍", "👩🏽‍💻"]);
        let (blocks, _) = painted("go https://example.test/path @alice #general", "example|alice|general");
        let Block::Para(inl) = &blocks[0].block else { panic!("paragraph") };
        assert!(inl.iter().any(|i| matches!(i, Inline::Link(url, _) if url == "https://example.test/path")));
        assert!(inl.iter().any(|i| matches!(i, Inline::Mention(name) if name == "alice")));
        assert!(inl.iter().any(|i| matches!(i, Inline::Channel(name) if name == "general")));
    }

    #[test]
    fn quote_prefixes_newlines_and_trimmed_code_keep_original_utf8_locations() {
        let src = "`  café  `\n> élan\n> second\n```\nfinal\ncode\n```";
        let (blocks, pieces) = painted(src, "café|élan\\n> second|final\\ncode");
        assert_eq!(pieces, ["café", "élan", "\n", "second", "final\ncode"]);
        assert!(matches!(&blocks[0].block, Block::Para(inl) if matches!(&inl[0], Inline::Code(t) if t == "café")));
        assert!(matches!(&blocks[1].block, Block::Quote(_)));
        assert!(matches!(&blocks[2].block, Block::Code(code) if code == "final\ncode"));
    }

    #[test]
    fn decorated_inline_tokens_keep_single_padding_and_borders_for_partial_hits() {
        let (blocks, pieces) = painted("`  café au lait  ` @alice", "fé|lic");
        assert_eq!(pieces, ["café au lait", "@alice"]);
        assert_eq!(blocks[0].highlights, [vec![(0, "café au lait".len())], vec![], vec![(0, "@alice".len())]]);
        let (_, pieces) = painted("```\ncafé au lait\n```", "fé");
        assert_eq!(pieces, ["fé"], "code-block padding belongs to the outer container");
    }

    #[test]
    fn highlight_metadata_is_utf8_safe_and_hidden_markers_have_no_visible_match() {
        let src = "*é*";
        let (blocks, _) = parse_bounded_highlighted(src, false, &[(2, 3), (0, 100), (3, 1), (1, 3), (0, 4)]);
        assert_eq!(blocks[0].highlights, [vec![(0, 2)]]);
        let (blocks, _) = parse_bounded_highlighted(src, false, &[(0, 1), (3, 4)]);
        assert!(blocks[0].highlights.iter().all(Vec::is_empty));
    }

    #[test]
    fn active_search_keeps_the_existing_render_byte_and_fragment_limits() {
        let src = "é".repeat(MAX_RENDER_BYTES);
        let (blocks, truncated) = parse_bounded_highlighted(&src, false, &[(0, src.len())]);
        assert!(truncated);
        let Block::Para(inl) = &blocks[0].block else { panic!("bounded fallback") };
        let text = inl[0].display_text();
        assert!(text.len() <= MAX_RENDER_BYTES);
        assert_eq!(blocks[0].highlights, [vec![(0, text.len())]]);
        let src = "ab".repeat(6_000);
        let ranges: Vec<_> = (0..6_000).map(|i| (i * 2, i * 2 + 1)).collect();
        let (blocks, truncated) = parse_bounded_highlighted(&src, false, &ranges);
        assert!(truncated && blocks.len() == 1);
        assert!(matches!(&blocks[0].block, Block::Para(inl) if inl.len() == 1));
    }

    /// Received text is arbitrary: parsing must never panic (e.g. slicing inside a character).
    #[test]
    fn never_panics() {
        for t in [":+1::skin-tone-é:", ":+1::skin-tone-", ":+1::skin-tone-2", "*é*", "`é", "```é", "> é\n>", "http://é.", "@é #é :é:"] {
            parse(t, true);
            crate::emoji::shortcodes_glyph(t);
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
            parse_bounded_highlighted(&t, true, &[(0, t.len())]);
            crate::emoji::shortcodes_glyph(&t);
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
        // Stars may occur inside words; underscores preserve ASCII identifiers.
        assert_eq!(inlines("2*3*4", false), vec![t("2", N), t("3", B), t("4", N)]);
        assert_eq!(inlines("* a*", false), vec![t("* a*", N)]);
        assert_eq!(inlines("*a\nb*", false), vec![t("*a", N), Inline::LineBreak, t("b*", N)]);
        assert_eq!(inlines("snake_case_name", false), vec![t("snake_case_name", N)]);
        let bi = Style { bold: true, italic: true, strike: false };
        assert_eq!(inlines("*_x_*", false), vec![t("x", bi)]);
        assert_eq!(inlines("\\*not\\*", false), vec![t("*not*", N)]);
        assert_eq!(inlines("~gone~", false), vec![t("gone", Style { strike: true, ..N })]);
    }

    #[test]
    fn highlighted_mentions_match_protocol_semantics_inside_formatting_and_quotes() {
        for (text, expected) in [
            ("*@bob* please check", vec![]),
            ("_*@bob*_", vec![]),
            ("*hello @bob*", vec!["bob"]),
            ("_hello @bob_", vec!["bob_"]),
            ("> 猫 _hello @bob_", vec!["bob_"]),
            ("猫 *@bob* and *hello @carol*", vec!["carol"]),
            ("> *@bob*\n> hello @carol", vec!["carol"]),
            (">@bob\n> (@carol)", vec!["carol"]),
            ("`@bob` and ```@carol``` @alice", vec!["alice"]),
        ] {
            let rendered: Vec<_> = parse(text, false).iter().flat_map(|block| match block {
                Block::Para(inlines) | Block::Quote(inlines) => inlines.iter().filter_map(|inline| {
                    if let Inline::Mention(name) = inline { Some(name.clone()) } else { None }
                }).collect(),
                Block::Code(_) => vec![],
            }).collect();
            assert_eq!(rendered, expected, "{text}");
            assert_eq!(kbcore::chat::parse_mentions(text).0, expected, "{text}");
        }
        assert_eq!(inlines("*@bob*", false), vec![t("@bob", B)]);
        let source = "猫\n> *@bob* and *hello @carol*";
        let start = source.find("@carol").unwrap();
        let (blocks, truncated) = parse_bounded_highlighted(source, false, &[(start, start + 6)]);
        assert!(!truncated);
        assert!(blocks.iter().any(|block| matches!(&block.block, Block::Quote(inlines)
            if inlines.iter().zip(&block.highlights).any(|(inline, ranges)|
                matches!(inline, Inline::Mention(name) if name == "carol") && ranges == &[(0, 6)]))));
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
        // Names as the official clients send them (emoji-datasource), beyond any short list.
        assert_eq!(inlines(":eyes: :face_with_bags_under_eyes:", false), vec![Inline::Emoji("👀".into()), t(" ", N), Inline::Emoji("\u{1fae9}".into())]);
        // Typed emoji get the emoji font; text symbols such as © stay text.
        assert_eq!(inlines("hi 👀!", false), vec![t("hi ", N), Inline::Emoji("👀".into()), t("!", N)]);
        assert_eq!(inlines("© 2026 ❤️", false), vec![t("© 2026 ", N), Inline::Emoji("❤️".into())]);
        assert_eq!(inlines("*👍🏽*", false), vec![Inline::Emoji("👍🏽".into())]);
        assert_eq!(inlines("👩🏽‍💻🇺🇦x", false), vec![Inline::Emoji("👩🏽‍💻".into()), Inline::Emoji("🇺🇦".into()), t("x", N)]);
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

#[cfg(test)]
mod emphasis_tests {
    use super::*;

    fn plain(text: &str) -> String {
        inlines(text,false).iter().map(Inline::display_text).collect()
    }

    #[test]
    fn matching_runs_render_instead_of_showing_common_markdown_verbatim() {
        for (marker, attr) in [('*',0),('_',1),('~',2)] {
            for run in 1..=4 {
                let m = marker.to_string().repeat(run);
                let parts = inlines(&format!("{m}formatted{m}"),false);
                assert_eq!(parts.len(),1);
                let Inline::Text(text,style) = &parts[0] else { panic!("expected formatted prose"); };
                assert_eq!(text,"formatted");
                assert!([style.bold,style.italic,style.strike][attr]);
            }
        }
        assert_eq!(plain("test**bold** and~~gone~~"),"testbold andgone");
        assert_eq!(plain("snake_case_name and snake__case__name"),"snake_case_name and snake__case__name");
        assert_eq!(plain("猫_斜体_猫"),"猫斜体猫");
    }

    #[test]
    fn nested_runs_preserve_all_styles_and_do_not_pair_through_code_or_escapes() {
        let parts = inlines("**_~all three~_**",false);
        assert!(matches!(parts.as_slice(),[Inline::Text(text,Style {bold:true,italic:true,strike:true})] if text=="all three"));
        assert_eq!(plain("*a **b** c*"),"a b c");
        assert_eq!(plain(r"\*literal\* and `**code**`"),"*literal* and **code**");
        assert_eq!(plain("*before `*inside` after*"),"before *inside after");
        assert_eq!(plain("* a * and _ b _ and ~ c ~"),"* a * and _ b _ and ~ c ~");
        assert_eq!(plain("**one\ntwo**"),"**one\ntwo**");
        assert_eq!(plain("**x* and _y__"),"**x* and _y__");
    }

    #[test]
    fn highlighted_markup_tracks_original_utf8_after_run_delimiters_are_removed() {
        let source = "**café** _猫_ ~~gone~~";
        let ranges = [(4,7),(11,14),(18,22)];
        let (blocks,truncated) = parse_bounded_highlighted(source,false,&ranges);
        assert!(!truncated);
        let Block::Para(inlines) = &blocks[0].block else { panic!("expected prose"); };
        assert_eq!(inlines.iter().map(Inline::display_text).collect::<String>(),"café 猫 gone");
        assert!(blocks[0].highlights.iter().any(|ranges|!ranges.is_empty()));
        for (inline,ranges) in inlines.iter().zip(&blocks[0].highlights) {
            let text = inline.display_text();
            assert!(ranges.iter().all(|&(s,e)|s<e && e<=text.len() && text.is_char_boundary(s) && text.is_char_boundary(e)));
        }
    }

    #[test]
    fn unmatched_runs_and_deep_nesting_are_bounded() {
        let started = std::time::Instant::now();
        let text = "*_~".repeat(5000);
        let (_,cut) = parse_bounded(&text,false);
        assert!(cut || parse(&text,false).len() == 1);
        let nested = (1..=200).map(|n|format!("{}x","*".repeat(n))).collect::<String>();
        let _ = parse_bounded(&nested,false);
        assert!(started.elapsed()<std::time::Duration::from_secs(5));
    }
}
