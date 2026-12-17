//! In-conversation search (F8). The official client searches a local index of every message it
//! has stored; we keep no messages on disk, so a search runs over the verified messages in
//! memory and pages back through the server's history (each page verified like any other) until
//! there are enough hits, the beginning is reached, or it is cancelled.
//!
//! Queries follow the official syntax (`chat/search/utils.go` `UpgradeSearchOptsFromQuery`):
//! `from:@user` (or `from:me`), `to:@user` (mentions), `before:` / `after:` a date
//! (`2026-12-31`, `2026/12/31` or `12/31/2026`, UTC); the rest is matched as text, ignoring case.

pub mod all;

use crate::client::{ChatMessage, MsgBody};

/// A parsed search query.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    /// Lowercased text to find (may be empty if a filter is given).
    pub text: String,
    /// Sender username (lowercase).
    pub from: Option<String>,
    /// Mentioned username (lowercase).
    pub to: Option<String>,
    /// Sent before / at or after these times (ms, midnight UTC of the given day, as Go).
    pub before: Option<i64>,
    pub after: Option<i64>,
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

    /// Nothing to search for.
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
            && self.from.is_none()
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
        if self.from.as_ref().is_some_and(|f| *f != sender.to_lowercase())
            || self.before.is_some_and(|b| ts >= b)
            || self.after.is_some_and(|a| ts < a)
        {
            return false;
        }
        if let Some(to) = &self.to
            && find_ranges(text, &format!("@{to}")).is_empty()
        {
            return false;
        }
        self.text.is_empty() || !find_ranges(text, &self.text).is_empty()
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
    let needle: Vec<char> = needle.chars().collect();
    if needle.is_empty() {
        return vec![];
    }
    // Each lowercase char with the byte range of the original char it came from.
    let folded: Vec<(char, usize, usize)> = text
        .char_indices()
        .flat_map(|(i, c)| c.to_lowercase().map(move |l| (l, i, i + c.len_utf8())))
        .collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i + needle.len() <= folded.len() {
        if folded[i..i + needle.len()]
            .iter()
            .zip(&needle)
            .all(|((c, _, _), n)| c == n)
        {
            let (start, end) = (folded[i].1, folded[i + needle.len() - 1].2);
            if out.last().is_none_or(|&(_, e)| start >= e) {
                out.push((start, end));
            }
            i += needle.len();
        } else {
            i += 1;
        }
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
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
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
}
