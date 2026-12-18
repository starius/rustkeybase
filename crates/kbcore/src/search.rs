//! In-conversation search (F8). The official client searches a local index of every message it
//! has stored; we keep no messages on disk, so a search runs over the verified messages in
//! memory and pages back through the server's history (each page verified like any other) until
//! there are enough hits, the beginning is reached, or it is cancelled.
//!
//! Queries follow the official syntax (`chat/search/utils.go` `UpgradeSearchOptsFromQuery`):
//! `from:@user` (or `from:me`), `to:@user` (mentions), `before:` / `after:` a date
//! (`2026-12-31`, `2026/12/31` or `12/31/2026`, UTC); the rest is matched as text, ignoring case.
//! Regular-expression mode instead treats the entire input as a pattern; sender selection
//! is supplied separately so filter-like text and whitespace in a pattern stay literal.

pub mod all;

use crate::client::{ChatMessage, MsgBody};

const MAX_PATTERN_LEN: usize = 4096;
const REGEX_SIZE_LIMIT: usize = 1 << 20;

#[derive(Clone, Debug)]
struct Pattern(regex::Regex);

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

impl Eq for Pattern {}

/// A streaming lowercase view: no folded copy of the complete message is retained.
struct Folded<'a> {
    chars: std::str::CharIndices<'a>,
    current: Option<(std::char::ToLowercase, usize, usize)>,
}

impl Iterator for Folded<'_> {
    type Item = (char, usize, usize);
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some((lower, start, end)) = &mut self.current
                && let Some(c) = lower.next()
            {
                return Some((c, *start, *end));
            }
            let (i, c) = self.chars.next()?;
            self.current = Some((c.to_lowercase(), i, i + c.len_utf8()));
        }
    }
}

struct LiteralMatches<'a> {
    source: Folded<'a>,
    needle: Vec<char>,
    window: std::collections::VecDeque<(char, usize, usize)>,
    last_end: usize,
    before: Option<usize>,
}

impl<'a> LiteralMatches<'a> {
    fn new(text: &'a str, needle: &str, before: Option<usize>) -> Self {
        Self {
            source: Folded {
                chars: text.char_indices(),
                current: None,
            },
            needle: needle.chars().collect(),
            window: Default::default(),
            last_end: 0,
            before,
        }
    }
}

impl Iterator for LiteralMatches<'_> {
    type Item = (usize, usize);
    fn next(&mut self) -> Option<Self::Item> {
        if self.needle.is_empty() {
            return None;
        }
        loop {
            while self.window.len() < self.needle.len() {
                self.window.push_back(self.source.next()?);
            }
            let start = self.window.front()?.1;
            if self.before.is_some_and(|end| start >= end) {
                return None;
            }
            if self
                .window
                .iter()
                .zip(&self.needle)
                .all(|((c, _, _), n)| c == n)
            {
                let end = self.window.back()?.2;
                self.window.clear();
                if start >= self.last_end {
                    self.last_end = end;
                    return Some((start, end));
                }
            } else {
                self.window.pop_front();
            }
        }
    }
}

/// A parsed search query.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    /// Lowercased literal text or the unchanged regular expression. Private so it cannot
    /// diverge from its compiled matcher after construction.
    text: String,
    pattern: Option<Pattern>,
    /// The dedicated sender selection (OR), independent of an inline `from:` filter.
    senders: Vec<String>,
    /// Sender username (lowercase).
    pub from: Option<String>,
    /// Mentioned username (lowercase).
    pub to: Option<String>,
    /// Sent before / at or after these times (ms, midnight UTC of the given day, as Go).
    pub before: Option<i64>,
    pub after: Option<i64>,
}

/// A compact display excerpt and the visible parts of matches in its own UTF-8 byte
/// coordinates. Ranges come from the original message, not from matching the clipped text:
/// anchors, newlines and a match longer than the excerpt keep their original meaning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Excerpt {
    pub text: String,
    pub ranges: Vec<(usize, usize)>,
}

impl Query {
    /// Parse `q`; `me` is our username (for `from:me`).
    pub fn parse(q: &str, me: &str) -> Query {
        let mut out = Query::default();
        let mut words = Vec::new();
        for w in q.split_whitespace() {
            let lower = w.to_lowercase();
            let user = |v: &str| {
                let u = v.trim_start_matches('@');
                let ok = u.len() >= 2
                    && u.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && u.chars().next().is_some_and(|c| c.is_ascii_alphanumeric());
                ok.then(|| {
                    if u == "me" {
                        me.to_lowercase()
                    } else {
                        u.to_string()
                    }
                })
            };
            if let Some(u) = lower.strip_prefix("from:").and_then(user) {
                out.from = Some(u);
            } else if let Some(u) = lower.strip_prefix("to:").and_then(user) {
                out.to = Some(u);
            } else if let Some(d) = lower.strip_prefix("before:").and_then(parse_date) {
                out.before = Some(d);
            } else if let Some(d) = lower.strip_prefix("after:").and_then(parse_date) {
                out.after = Some(d);
            } else {
                words.push(w);
            }
        }
        out.text = words.join(" ").to_lowercase();
        out
    }

    /// Parse the search controls. Literal mode retains inline query filters. Regex mode
    /// preserves the entire pattern, including case, escapes and whitespace; it is
    /// case-insensitive by default (`(?-i:...)` can opt out). Selected senders are ORed,
    /// then combined with any inline literal-mode sender filter using AND.
    pub fn parse_with_options(
        q: &str,
        me: &str,
        use_regex: bool,
        from: &str,
    ) -> Result<Query, String> {
        let mut out = if use_regex {
            if q.len() > MAX_PATTERN_LEN {
                return Err(format!(
                    "Regular expression is too long (maximum {MAX_PATTERN_LEN} bytes)."
                ));
            }
            let re = regex::RegexBuilder::new(q)
                .case_insensitive(true)
                .size_limit(REGEX_SIZE_LIMIT)
                .dfa_size_limit(REGEX_SIZE_LIMIT)
                .nest_limit(64)
                .build()
                .map_err(|error| format!("Invalid regular expression: {error}"))?;
            Query {
                text: q.into(),
                pattern: Some(Pattern(re)),
                ..Default::default()
            }
        } else {
            Query::parse(q, me)
        };
        for name in from
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|s| !s.is_empty())
        {
            let name = name.strip_prefix('@').unwrap_or(name).to_ascii_lowercase();
            if name.len() < 2
                || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                || !name
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric())
            {
                return Err("From must contain usernames separated by commas or spaces (for example: alice, @bob).".into());
            }
            out.senders.push(if name == "me" {
                me.to_ascii_lowercase()
            } else {
                name
            });
        }
        out.senders.sort();
        out.senders.dedup();
        Ok(out)
    }

    /// The submitted literal text or unchanged regex pattern.
    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn is_regex(&self) -> bool {
        self.pattern.is_some()
    }

    fn range_iter<'a>(
        &'a self,
        text: &'a str,
        before: Option<usize>,
    ) -> Box<dyn Iterator<Item = (usize, usize)> + 'a> {
        match &self.pattern {
            Some(pattern) => Box::new(
                pattern
                    .0
                    .find_iter(text)
                    .take_while(move |m| before.is_none_or(|end| m.start() < end))
                    .map(|m| (m.start(), m.end())),
            ),
            None => Box::new(LiteralMatches::new(text, &self.text, before)),
        }
    }

    /// Original UTF-8 byte ranges to paint. Zero-width regex matches select messages but
    /// have no characters to highlight; the regex iterator advances past them safely.
    pub fn ranges(&self, text: &str) -> Vec<(usize, usize)> {
        self.range_iter(text, None).filter(|(s, e)| s < e).collect()
    }

    /// At most `limit` original matches intersecting a visible byte window. Regex still
    /// receives the complete original input, so anchors and context never see a clipped
    /// message. The result allocation is bounded even when the message has many matches.
    pub fn ranges_in(
        &self,
        text: &str,
        visible: std::ops::Range<usize>,
        limit: usize,
    ) -> Vec<(usize, usize)> {
        if visible.start >= visible.end || limit == 0 {
            return Vec::new();
        }
        self.range_iter(text, Some(visible.end))
            .filter(|(s, e)| s < e)
            .skip_while(|(_, e)| *e <= visible.start)
            .take_while(|(s, _)| *s < visible.end)
            .take(limit)
            .collect()
    }

    /// A compact excerpt starting near the first actual match, for either search mode.
    pub fn snippet(&self, text: &str, width: usize) -> String {
        self.excerpt(text, width).text
    }

    pub fn excerpt(&self, text: &str, width: usize) -> Excerpt {
        excerpt(
            text,
            self.range_iter(text, None).filter(|(s, e)| s < e),
            width,
        )
    }

    /// Nothing to search for.
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
            && self.from.is_none()
            && self.senders.is_empty()
            && self.to.is_none()
            && self.before.is_none()
            && self.after.is_none()
    }

    /// Whether a shown message matches (deleted, undecryptable and exploding ones never do:
    /// exploding plaintext must not outlive its message in a result list).
    pub fn matches(&self, m: &ChatMessage) -> bool {
        m.explode.is_none()
            && searchable_text(&m.body).is_some_and(|t| self.matches_text(&m.sender, m.ts, &t))
    }

    /// Whether a message from `sender` at `ts` (ms) with searchable text `text` matches.
    pub fn matches_text(&self, sender: &str, ts: i64, text: &str) -> bool {
        let sender = sender.to_lowercase();
        if self.from.as_ref().is_some_and(|f| *f != sender)
            || (!self.senders.is_empty() && self.senders.binary_search(&sender).is_err())
            || self.before.is_some_and(|b| ts >= b)
            || self.after.is_some_and(|a| ts < a)
        {
            return false;
        }
        if let Some(to) = &self.to
            && LiteralMatches::new(text, &format!("@{to}"), None)
                .next()
                .is_none()
        {
            return false;
        }
        self.text.is_empty()
            || match &self.pattern {
                Some(pattern) => pattern.0.is_match(text),
                None => LiteralMatches::new(text, &self.text, None).next().is_some(),
            }
    }

    /// Whether messages older than `ts` can still match (for stopping a history scan early).
    pub fn reaches(&self, ts: i64) -> bool {
        self.after.is_none_or(|a| ts >= a)
    }
}

const DAY_MS: i64 = 86_400_000;

/// What a search looks at (`SearchableText`): a text, or an attachment's caption or filename.
pub fn searchable_text(b: &MsgBody) -> Option<String> {
    match b {
        MsgBody::Text(t) => Some(t.clone()),
        MsgBody::Attachment(a) if !a.title.is_empty() => Some(a.title.clone()),
        MsgBody::Attachment(a) => Some(a.filename.clone()),
        MsgBody::Placeholder(_) | MsgBody::Deleted | MsgBody::Exploded { .. } => None,
    }
}

/// Byte ranges of `text` where (already lowercase) `needle` occurs, ignoring case; for
/// highlighting.
pub fn find_ranges(text: &str, needle: &str) -> Vec<(usize, usize)> {
    LiteralMatches::new(text, needle, None).collect()
}

fn excerpt(text: &str, mut matches: impl Iterator<Item = (usize, usize)>, width: usize) -> Excerpt {
    let first = matches.next();
    let at = first.map_or(0, |r| r.0);
    let lead = width / 4;
    let start = if lead == 0 {
        at
    } else {
        text[..at]
            .char_indices()
            .rev()
            .nth(lead - 1)
            .map_or(0, |(i, _)| i)
    };
    let end = text[start..]
        .char_indices()
        .nth(width)
        .map_or(text.len(), |(i, _)| start + i);
    // Only the visible window's matches are retained, not matches later in the message.
    let matches: Vec<_> = first
        .into_iter()
        .chain(matches)
        .take_while(|(s, _)| *s < end)
        .filter(|(s, e)| s < e)
        .take(width)
        .collect();
    let mut out = Excerpt {
        text: String::new(),
        ranges: Vec::new(),
    };
    if start > 0 {
        out.text.push('…');
    }
    let mut matched = 0;
    for (offset, c) in text[start..end].char_indices() {
        let source = start + offset;
        while matched < matches.len() && matches[matched].1 <= source {
            matched += 1;
        }
        let visible_start = out.text.len();
        out.text.push(if c.is_whitespace() { ' ' } else { c });
        if matches
            .get(matched)
            .is_some_and(|&(s, e)| s < source + c.len_utf8() && e > source)
        {
            let visible_end = out.text.len();
            if let Some((_, last_end)) = out.ranges.last_mut().filter(|(_, e)| *e == visible_start)
            {
                *last_end = visible_end;
            } else {
                out.ranges.push((visible_start, visible_end));
            }
        }
    }
    if end < text.len() {
        out.text.push('…');
    }
    out
}

/// `YYYY-MM-DD`, `YYYY/MM/DD`, `YYYY.MM.DD` or `MM/DD/YYYY` as midnight UTC (ms).
fn parse_date(s: &str) -> Option<i64> {
    let parts: Vec<i64> = s
        .split(['-', '/', '.'])
        .map(|p| p.parse().ok())
        .collect::<Option<_>>()?;
    let (y, m, d) = match parts[..] {
        [y, m, d] if y > 999 => (y, m, d),
        [m, d, y] if y > 999 => (y, m, d),
        _ => return None,
    };
    // Validate the calendar date and bound the year before doing epoch arithmetic.
    jiff::civil::Date::new(y.try_into().ok()?, m.try_into().ok()?, d.try_into().ok()?).ok()?;
    Some(days_from_civil(y, m, d) * DAY_MS)
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Progress of a history search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Progress {
    pub hits: usize,
    /// Messages looked at so far.
    pub scanned: usize,
    /// Time of the oldest message reached (ms).
    pub oldest: Option<i64>,
    /// The beginning of the conversation was reached.
    pub done: bool,
}

/// Search conversation `conv` from its newest message back: up to `max_hits` hits (newest
/// first), with progress after every page. Stops early when `cancel` is set (returning what was
/// found) or when older messages cannot match (`after:`). The pages scanned are not kept.
pub async fn search_history(
    c: &crate::client::Client,
    conv: &str,
    q: &Query,
    max_hits: usize,
    cancel: &std::sync::atomic::AtomicBool,
    progress: &(dyn Fn(&Progress) + Sync),
) -> crate::Result<(Vec<ChatMessage>, Progress)> {
    use std::sync::atomic::Ordering::Relaxed;
    let mut hits = std::collections::BTreeMap::new();
    let mut p = Progress {
        hits: 0,
        scanned: 0,
        oldest: None,
        done: false,
    };
    let mut scan = c.scan(conv, None)?;
    while let Some(page) = c.scan_page(&mut scan).await? {
        p.scanned += page.raw;
        if let Some(o) = page.oldest {
            p.oldest = Some(p.oldest.map_or(o, |x: i64| x.min(o)));
        }
        for m in page.messages.into_iter().filter(|m| q.matches(m)) {
            hits.insert(m.id, m);
        }
        p.hits = hits.len();
        let exhausted = page.next.is_none() || p.oldest.is_some_and(|o| !q.reaches(o));
        p.done = exhausted;
        progress(&p);
        if exhausted || hits.len() >= max_hits || cancel.load(Relaxed) {
            break;
        }
    }
    Ok((hits.into_values().rev().take(max_hits).collect(), p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Verification;

    fn msg(sender: &str, ts: i64, text: &str) -> ChatMessage {
        ChatMessage {
            id: 1,
            sender: sender.into(),
            sender_device: String::new(),
            outbox_id: Vec::new(),
            ts,
            body: MsgBody::Text(text.into()),
            edited: false,
            verification: Verification::Verified,
            reactions: vec![],
            reply_to: None,
            explode: None,
            sender_is_bot: false,
            bot: None,
        }
    }

    #[test]
    fn query_syntax_like_the_official_client() {
        let q = Query::parse(
            "  Hello  from:@Alice  World to:bob after:2026-01-02 before:01/05/2026",
            "me1",
        );
        assert_eq!(q.text, "hello world");
        assert_eq!(q.from.as_deref(), Some("alice"));
        assert_eq!(q.to.as_deref(), Some("bob"));
        assert_eq!(q.after, Some(days_from_civil(2026, 1, 2) * DAY_MS));
        assert_eq!(q.before, Some(days_from_civil(2026, 1, 5) * DAY_MS));
        assert_eq!(Query::parse("from:me", "Me1").from.as_deref(), Some("me1"));
        // Not a filter: kept as text.
        assert_eq!(
            Query::parse("from: x before:soon", "m").text,
            "from: x before:soon"
        );
        assert!(Query::parse("   ", "m").is_empty());
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    }

    #[test]
    fn date_filters_reject_impossible_and_out_of_range_dates() {
        for date in ["2026-02-30", "2025-02-29", "2026-04-31", "10000-01-01", "9223372036854775807-01-01"] {
            for filter in ["before", "after"] {
                let input = format!("{filter}:{date}");
                let query = Query::parse(&input, "me");
                assert_eq!(query.text(), input, "invalid date must remain literal text");
                assert_eq!((query.before, query.after), (None, None));
            }
        }
        for date in ["2024-02-29", "2024/02/29", "2024.02.29", "02/29/2024"] {
            assert_eq!(parse_date(date), Some(1_709_164_800_000));
        }
    }

    #[test]
    fn matching_and_highlights() {
        let day = days_from_civil(2026, 1, 3) * DAY_MS;
        let m = msg("Alice", day + 5, "Grüße an @Bob: STRASSE und Straße");
        assert!(Query::parse("straße", "me").matches(&m));
        assert!(Query::parse("from:alice to:@bob grüsse", "me").text == "grüsse");
        assert!(!Query::parse("from:alice to:@bob grüsse", "me").matches(&m));
        assert!(Query::parse("from:alice to:@bob grüße", "me").matches(&m));
        assert!(!Query::parse("to:carol", "me").matches(&m));
        assert!(Query::parse("after:2026-01-02 before:2026-01-04", "me").matches(&m));
        assert!(Query::parse("after:2026-01-03", "me").matches(&m));
        assert!(!Query::parse("after:2026-01-04", "me").matches(&m));
        assert!(!Query::parse("before:2026-01-03", "me").matches(&m));
        let mut d = m.clone();
        d.body = MsgBody::Deleted;
        assert!(!Query::parse("", "me").matches(&d));
        let mut e = m.clone();
        e.explode = Some(day + 60_000);
        assert!(!Query::parse("straße", "me").matches(&e));
        let t = "aXa xax İx";
        assert_eq!(find_ranges(t, "xa"), vec![(1, 3), (4, 6)]);
        assert_eq!(find_ranges(t, "aa"), vec![]);
        // 'İ' lowercases to two chars; the range covers the original char.
        let r = find_ranges(t, "i\u{307}x");
        assert_eq!(r.len(), 1);
        assert_eq!(&t[r[0].0..r[0].1], "İx");
    }

    #[test]
    fn literal_controls_preserve_legacy_search_and_query_identity() {
        let input = "  Hello from:@Alice to:bob  after:2026-01-02  World  ";
        assert_eq!(
            Query::parse_with_options(input, "me1", false, "").unwrap(),
            Query::parse(input, "me1")
        );
        let first = Query::parse_with_options("Hello", "me1", false, "@Bob ALICE, bob").unwrap();
        let second = Query::parse_with_options("hello", "me1", false, "alice, bob").unwrap();
        assert_eq!(
            first, second,
            "sender order, duplicates and case do not change the query"
        );
        assert!(!first.is_regex());
        assert_ne!(
            first,
            Query::parse_with_options("Hello", "me1", true, "alice bob").unwrap()
        );
        assert_eq!(first.ranges("HELLO hello"), [(0, 5), (6, 11)]);
    }

    #[test]
    fn regex_preserves_case_escapes_whitespace_and_filter_like_text() {
        let pattern = r" (?-i:[A-Z]{2})\s+item-\d+ from:alice  ";
        let q = Query::parse_with_options(pattern, "me1", true, "").unwrap();
        assert_eq!(q.text(), pattern);
        assert!(q.is_regex());
        assert!(
            q.from.is_none(),
            "regex filter-looking text remains part of its pattern"
        );
        let text = "prefix AA\titem-42 from:alice  suffix";
        assert!(q.matches_text("bob", 0, text));
        let ranges = q.ranges(text);
        assert_eq!(ranges.len(), 1);
        assert_eq!(&text[ranges[0].0..ranges[0].1], " AA\titem-42 from:alice  ");
        assert!(!q.matches_text("bob", 0, " AA item-42 from:alice "));
        assert!(!q.matches_text("bob", 0, " aa item-42 from:alice  "));
        let unicode = Query::parse_with_options("σ+", "me1", true, "").unwrap();
        assert!(
            unicode.matches_text("bob", 0, "Σσ"),
            "regex search ignores case by default"
        );
    }

    #[test]
    fn regex_multiline_and_utf8_ranges_use_the_original_text() {
        let q = Query::parse_with_options(r"(?m)^Next\tline$", "me1", true, "").unwrap();
        let text = "é first\nNext\tline\nlast";
        assert!(q.matches_text("alice", 0, text));
        let ranges = q.ranges(text);
        assert_eq!(ranges.len(), 1);
        assert_eq!(&text[ranges[0].0..ranges[0].1], "Next\tline");
        assert!(text.is_char_boundary(ranges[0].0) && text.is_char_boundary(ranges[0].1));
    }

    #[test]
    fn invalid_or_excessive_regex_patterns_are_rejected_before_searching() {
        for pattern in ["[", r"(a)\1", "a{1000000000}"] {
            assert!(
                Query::parse_with_options(pattern, "me1", true, "").is_err(),
                "{pattern}"
            );
        }
        assert!(
            Query::parse_with_options(&"a".repeat(MAX_PATTERN_LEN + 1), "me1", true, "")
                .unwrap_err()
                .contains("too long")
        );
        let nested = format!("{}a{}", "(".repeat(65), ")".repeat(65));
        assert!(Query::parse_with_options(&nested, "me1", true, "").is_err());
        // A disabled checkbox keeps regex punctuation literal.
        assert!(
            Query::parse_with_options("[", "me1", false, "")
                .unwrap()
                .matches_text("alice", 0, "[")
        );
    }

    #[test]
    fn sender_selection_is_or_and_composes_with_inline_filters() {
        let q = Query::parse_with_options("hello", "Me1", false, "@Alice, BOB @me alice").unwrap();
        for sender in ["alice", "BOB", "me1"] {
            assert!(q.matches_text(sender, 0, "Hello"));
        }
        assert!(!q.matches_text("carol", 0, "hello"));
        let narrowed =
            Query::parse_with_options("hello from:alice", "me1", false, "bob, alice").unwrap();
        assert!(narrowed.matches_text("alice", 0, "hello"));
        assert!(!narrowed.matches_text("bob", 0, "hello"));
        let disjoint = Query::parse_with_options("hello from:alice", "me1", false, "bob").unwrap();
        assert!(!disjoint.matches_text("alice", 0, "hello"));
        assert!(!disjoint.matches_text("bob", 0, "hello"));
        for use_regex in [false, true] {
            let only_senders =
                Query::parse_with_options("", "me1", use_regex, "alice bob").unwrap();
            assert!(!only_senders.is_empty());
            assert!(only_senders.matches_text("bob", 0, "any text"));
            assert!(!only_senders.matches_text("carol", 0, "any text"));
            assert!(only_senders.ranges("any text").is_empty());
            assert!(
                Query::parse_with_options("", "me1", use_regex, " , ")
                    .unwrap()
                    .is_empty()
            );
        }
        for from in ["@", "@@alice", "alice;bob", "a", "bad-name", "éclair"] {
            assert!(
                Query::parse_with_options("hello", "me1", false, from).is_err(),
                "{from}"
            );
        }
    }

    #[test]
    fn zero_width_regex_hits_never_create_empty_highlight_spans() {
        let q = Query::parse_with_options("^|$", "me1", true, "").unwrap();
        assert!(q.matches_text("alice", 0, "words"));
        assert!(q.ranges("words").is_empty());
        assert!(q.excerpt("words", 40).ranges.is_empty());
        let q = Query::parse_with_options("a*", "me1", true, "").unwrap();
        assert_eq!(q.ranges("aba"), [(0, 1), (2, 3)]);
        let mut m = msg("alice", 0, "aba");
        m.explode = Some(999_999);
        assert!(
            !q.matches(&m),
            "regex never admits exploding plaintext to search results"
        );
        m.explode = None;
        m.body = MsgBody::Deleted;
        assert!(!q.matches(&m));
    }

    #[test]
    fn bounded_windows_and_excerpts_keep_full_source_regex_context() {
        let text = format!("START{}END", " ab".repeat(1_000_000));
        let dense = Query::parse_with_options("(?-i:a)", "me1", true, "").unwrap();
        assert_eq!(
            dense.ranges_in(&text, 0..16_384, 3),
            [(6, 7), (9, 10), (12, 13)]
        );
        assert!(dense.ranges_in(&text, 0..16_384, 0).is_empty());
        let excerpt = dense.excerpt(&text, 64);
        assert!(excerpt.text.chars().count() <= 65);
        assert!(excerpt.ranges.len() <= 64);
        let entire = Query::parse_with_options(r"\ASTART(?s:.*)END\z", "me1", true, "").unwrap();
        assert_eq!(entire.ranges_in(&text, 0..16_384, 2), [(0, text.len())]);
        let false_edge = Query::parse_with_options(r"ab$", "me1", true, "").unwrap();
        assert!(
            false_edge.ranges_in(&text, 0..8, 2).is_empty(),
            "the clipped prefix ends with ab but the original does not"
        );
        let late = Query::parse_with_options(r"END\z", "me1", true, "").unwrap();
        let excerpt = late.excerpt(&text, 64);
        assert!(excerpt.text.starts_with('…') && excerpt.text.ends_with("END"));
        assert_eq!(excerpt.ranges.len(), 1);
        let (s, e) = excerpt.ranges[0];
        assert_eq!(&excerpt.text[s..e], "END");
    }

    #[test]
    fn literal_streaming_keeps_unicode_expansion_and_nonoverlapping_source_ranges() {
        for (text, needle, expected) in [
            ("İİi", "i", vec![(0, 2), (2, 4), (4, 5)]),
            ("İİi", "\u{307}i", vec![(0, 4)]),
            ("İi\u{307}", "i\u{307}", vec![(0, 2), (2, 5)]),
            ("aaaaa", "aa", vec![(0, 2), (2, 4)]),
            ("Éxéx", "éx", vec![(0, 3), (3, 6)]),
            ("Σσς", "σ", vec![(0, 2), (2, 4)]),
        ] {
            assert_eq!(find_ranges(text, needle), expected, "{text:?} / {needle:?}");
            let query = Query::parse(needle, "me1");
            assert_eq!(query.ranges_in(text, 0..text.len(), 1), expected[..1]);
            assert!(query.matches_text("alice", 0, text));
        }
        let query = Query::parse("aa", "me1");
        assert_eq!(query.ranges_in("aaaaa", 1..3, 20), [(0, 2), (2, 4)]);
    }

    #[test]
    fn zero_width_regex_alternatives_do_not_hide_late_visible_excerpt_matches() {
        let text = format!("{}needle tail", "x ".repeat(1_000_000));
        let query = Query::parse_with_options(r"^|needle", "me1", true, "").unwrap();
        let excerpt = query.excerpt(&text, 40);
        assert!(excerpt.text.starts_with('…') && excerpt.text.ends_with("needle tail"));
        let (s, e) = excerpt.ranges[0];
        assert_eq!(&excerpt.text[s..e], "needle");
        let empty = Query::parse_with_options(r"(?:)", "me1", true, "").unwrap();
        assert!(empty.ranges_in(&text, 0..16_384, 20).is_empty());
    }

    #[test]
    fn excerpts_preserve_original_regex_matches_after_clipping_and_whitespace_normalization() {
        let q = Query::parse_with_options(r"\ASTART(?s:.*)END\z", "me1", true, "").unwrap();
        let text = format!("START\n{} END", "é".repeat(100));
        let excerpt = q.excerpt(&text, 18);
        assert!(excerpt.text.ends_with('…'));
        assert_eq!(excerpt.ranges, [(0, excerpt.text.len() - '…'.len_utf8())]);
        assert!(
            q.ranges(&excerpt.text).is_empty(),
            "the excerpt must not be rematched as though it were the full message"
        );
        let q = Query::parse_with_options(r"\Aé\sX", "me1", true, "").unwrap();
        let excerpt = q.excerpt("é\u{2003}X trailing", 40);
        assert_eq!(excerpt.text, "é X trailing");
        assert_eq!(
            &excerpt.text[excerpt.ranges[0].0..excerpt.ranges[0].1],
            "é X"
        );
        let q = Query::parse_with_options("é+", "me1", true, "").unwrap();
        let text = format!("{}éé mid É rest", "x ".repeat(100));
        let excerpt = q.excerpt(&text, 20);
        assert!(excerpt.text.starts_with('…'));
        let shown: Vec<_> = excerpt
            .ranges
            .iter()
            .map(|&(s, e)| &excerpt.text[s..e])
            .collect();
        assert_eq!(shown, ["éé", "É"]);
        assert_eq!(q.snippet(&text, 20), excerpt.text);
    }
}
