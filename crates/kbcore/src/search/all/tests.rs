use super::*;
use crate::client::{ChatMessage, MsgBody, Verification};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

/// Ids read from the cache per page, as the client's cached pages.
const SPAN: u64 = 64;
/// Ids per server page.
const PAGE: u64 = 20;

fn msg(id: u64, text: &str) -> ChatMessage {
    ChatMessage {
        id,
        sender: "alice".into(),
        sender_device: String::new(),
        outbox_id: Vec::new(),
        ts: id as i64 * 1000,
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

struct Conv {
    /// Ids 1..=n, as rendered (edits applied, deletes shown as deleted).
    msgs: Vec<ChatMessage>,
    /// The cached range (lo, hi).
    cache: Option<(u64, u64)>,
    fail: bool,
    priority: f64,
    /// Deletes: delete id -> its target (the delete itself is no hit).
    deletes: BTreeMap<u64, u64>,
}

/// A fake client: each conversation's cached range served as the client serves it (pages of
/// `SPAN` ids from the top of the range down to its bottom), the server below.
#[derive(Default)]
struct Fake {
    convs: BTreeMap<String, Conv>,
    /// What was read, in order: (conv, id, from the cache).
    seen: Mutex<Vec<(String, u64, bool)>>,
}

struct FScan {
    conv: String,
    started: bool,
    cursor: Option<u64>,
    /// The deletes seen whose targets are below the pages read (as the client's scan carries
    /// superseders), or fetched again when reopened with a carry.
    carry: BTreeSet<u64>,
}

impl Fake {
    fn add(&mut self, name: &str, n: u64, cache: Option<(u64, u64)>, priority: f64, text: impl Fn(u64) -> String) {
        let msgs = (1..=n).map(|id| msg(id, &text(id))).collect();
        self.convs.insert(name.into(), Conv { msgs, cache, fail: false, priority, deletes: BTreeMap::new() });
    }

    fn page(&self, c: &Conv, s: &mut FScan, ids: std::ops::Range<u64>, cached: bool, q: &Query) -> Page<ChatMessage> {
        let conv = &s.conv;
        let msgs: Vec<&ChatMessage> = c.msgs.iter().filter(|m| ids.contains(&m.id)).collect();
        self.seen.lock().unwrap().extend(msgs.iter().map(|m| (conv.to_string(), m.id, cached)));
        s.carry.extend(c.deletes.keys().filter(|d| ids.contains(d)));
        let deleted: BTreeSet<u64> = s.carry.iter().map(|d| c.deletes[d]).collect();
        s.carry.retain(|d| c.deletes[d] < ids.start);
        Page {
            hits: msgs
                .iter()
                .filter(|m| q.matches(m) && !deleted.contains(&m.id) && !c.deletes.contains_key(&m.id))
                .map(|m| (*m).clone())
                .collect(),
            scanned: msgs.len(),
            oldest: msgs.first().map(|m| m.ts),
            next: None,
        }
    }

    /// A cached page below `c`, if the range holds it.
    fn cached_page(&self, s: &mut FScan, q: &Query) -> Option<Page<ChatMessage>> {
        let conv = &self.convs[&s.conv];
        let (lo, hi) = conv.cache?;
        let c = s.cursor?;
        if c <= lo || c > hi + 1 {
            return None;
        }
        let from = c.saturating_sub(SPAN).max(lo);
        let mut p = self.page(conv, s, from..c, true, q);
        p.next = if from > lo { Some(from) } else if lo == 1 { None } else { Some(lo) };
        s.cursor = p.next;
        Some(p)
    }
}

impl Source for Fake {
    type Msg = ChatMessage;
    type Scan = FScan;

    async fn targets(&self) -> crate::Result<Vec<Target>> {
        Ok(self.convs.iter().map(|(k, c)| Target { conv: k.clone(), priority: c.priority }).collect())
    }

    fn open(&self, conv: &str, cursor: Cursor, carry: &[Carried]) -> crate::Result<FScan> {
        let (started, cursor) = match cursor {
            Cursor::Start => (false, None),
            Cursor::Below(c) => (true, Some(c)),
            Cursor::Done => (true, None),
        };
        Ok(FScan { conv: conv.into(), started, cursor, carry: carry.iter().map(|c| c.id).collect() })
    }

    fn carry(&self, s: &FScan) -> Vec<Carried> {
        let c = &self.convs[&s.conv];
        s.carry.iter().map(|d| Carried { id: *d, targets: vec![c.deletes[d]], upto: 0, hash: [0; 32] }).collect()
    }

    async fn cached(&self, s: &mut FScan, q: &Query) -> crate::Result<Step<ChatMessage>> {
        let conv = &self.convs[&s.conv];
        if !s.started {
            // Only a cache that reaches the newest message is read without the server.
            match conv.cache {
                Some((_, hi)) if hi == conv.msgs.len() as u64 => {
                    s.started = true;
                    s.cursor = Some(hi + 1);
                }
                _ => return Ok(Step::Server),
            }
        }
        Ok(match self.cached_page(s, q) {
            Some(p) => Step::Page(p),
            None => Step::Server,
        })
    }

    async fn online(&self, s: &mut FScan, q: &Query) -> crate::Result<Option<Page<ChatMessage>>> {
        tokio::task::yield_now().await;
        let conv = &self.convs[&s.conv];
        if conv.fail {
            return Err(crate::Error::Decode("unreachable".into()));
        }
        let n = conv.msgs.len() as u64;
        if !s.started {
            // Synced first: the cache reaches the top, its pages come next.
            s.started = true;
            s.cursor = Some(n + 1);
        }
        if let Some(p) = self.cached_page(s, q) {
            return Ok(Some(p));
        }
        let Some(c) = s.cursor.filter(|c| *c > 1) else { return Ok(None) };
        let from = c.saturating_sub(PAGE).max(1);
        let mut p = self.page(conv, s, from..c, false, q);
        p.next = (from > 1).then_some(from);
        s.cursor = p.next;
        Ok(Some(p))
    }
}

/// Run a search to its end; the events.
async fn search(f: &Fake, q: &Query, plan: Option<Plan>, limit: usize) -> Vec<Event<ChatMessage>> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    run(f, q, plan, limit, &tx).await;
    drop(tx);
    let mut out = Vec::new();
    while let Some(e) = rx.recv().await {
        out.push(e);
    }
    out
}

/// The plan as the events left it (as the GUI keeps it).
fn plan_of(evs: &[Event<ChatMessage>], mut plan: Plan) -> Plan {
    for e in evs {
        match e {
            Event::Plan(p) => plan = p.clone(),
            Event::Conv { state, .. } | Event::Failed { state, .. } => plan.update(state),
            _ => {}
        }
    }
    plan
}

/// Hit ids per conversation, in the order reported.
fn hits(evs: &[Event<ChatMessage>]) -> BTreeMap<String, Vec<u64>> {
    let mut out: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for e in evs {
        if let Event::Conv { state, hits, .. } = e {
            out.entry(state.conv.clone()).or_default().extend(hits.iter().map(|m| m.id));
        }
    }
    out
}

fn q(s: &str) -> Query {
    Query::parse(s, "me")
}

fn every(k: u64) -> impl Fn(u64) -> String {
    move |id| if id % k == 0 { format!("needle {id}") } else { format!("hay {id}") }
}

#[test]
fn priority_is_the_official_score() {
    let now = 10 * 3_600_000;
    // An hour old and read; five hours old; an hour old with 3 unread.
    assert_eq!(priority(now, now - 3_600_000, 5, 5), 100.0);
    assert!(priority(now, now - 5 * 3_600_000, 5, 5) < priority(now, now - 3_600_000, 5, 5));
    assert_eq!(priority(now, now - 3_600_000, 8, 5), 50.0);
    let t = |c: &str, p: f64| Target { conv: c.into(), priority: p };
    assert_eq!(order(vec![t("a", 1.0), t("b", 3.0), t("c", 2.0), t("d", f64::INFINITY)]), ["d", "b", "c", "a"]);
}

#[test]
fn snippets_center_on_the_match() {
    assert_eq!(snippet("short text", "text", 40), "short text");
    let long = format!("{} needle {}", "a".repeat(100), "b".repeat(100));
    let s = snippet(&long, "needle", 40);
    assert!(s.starts_with('…') && s.ends_with('…') && s.contains("needle"), "{s}");
    assert_eq!(s.chars().count(), 42);
    // Lines are joined; a filter-only query shows the start.
    assert_eq!(snippet("one\ntwo", "", 40), "one two");
    assert_eq!(snippet("ünïcödé ünïcödé x", "x", 6), "… x");
}

#[tokio::test]
async fn regex_and_sender_selection_apply_in_both_cached_and_online_phases() {
    let mut f = Fake::default();
    for (name, cache, chosen) in [("cached", Some((1, 80)), "bob"), ("online", None, "carol")] {
        f.add(name, 80, cache, 1.0, |id| if id % 2 == 0 { format!("ITEM-{id:02}") } else { "no match".into() });
        for m in &mut f.convs.get_mut(name).unwrap().msgs {
            if m.id % 4 == 0 { m.sender = chosen.into(); }
        }
    }
    let q = Query::parse_with_options(r"\Aitem-\d{2}\z", "me", true, "@bob, carol").unwrap();
    let evs = search(&f, &q, None, TOTAL).await;
    let hits = hits(&evs);
    let expected: Vec<u64> = (1..=20).rev().map(|id| id * 4).collect();
    assert_eq!(hits["cached"], expected);
    assert_eq!(hits["online"], expected);
    assert!(matches!(evs.last(), Some(Event::End { paused: false })));
    assert!(plan_of(&evs, Plan::default()).complete());
}

/// The cached phase reads each cached range from its top to its bottom, then the server goes
/// on below it: every message once, none skipped, cached ones never fetched.
#[tokio::test]
async fn cache_then_server_without_duplicates_or_gaps() {
    let mut f = Fake::default();
    f.add("cached-all", 300, Some((1, 300)), 1.0, every(1000));
    f.add("cached-top", 500, Some((171, 500)), 2.0, every(1000));
    f.add("behind", 200, Some((50, 150)), 3.0, every(1000));
    f.add("uncached", 130, None, 4.0, every(1000));
    let evs = search(&f, &q("needle"), None, TOTAL).await;
    let seen = f.seen.lock().unwrap().clone();
    for (name, c) in &f.convs {
        let ids: Vec<u64> = seen.iter().filter(|s| &s.0 == name).map(|s| s.1).collect();
        let set: BTreeSet<u64> = ids.iter().copied().collect();
        assert_eq!(ids.len(), set.len(), "{name}: read twice");
        assert_eq!(set, (1..=c.msgs.len() as u64).collect(), "{name}: gaps");
    }
    let from_cache = |name: &str| seen.iter().filter(|s| s.0 == name && s.2).count();
    assert_eq!(from_cache("cached-all"), 300);
    assert_eq!(from_cache("cached-top"), 330);
    // A cache behind the newest message is not read in the cached phase: online, the newer
    // messages come from the server, then its range (here not extended by the fake).
    assert_eq!(from_cache("behind"), 91);
    let online_at = evs.iter().position(|e| matches!(e, Event::Phase(Phase::Online))).unwrap();
    assert!(evs[..online_at].iter().all(|e| !matches!(e, Event::Conv { state, scanned, .. } if state.conv == "behind" && *scanned > 0)));
    // The phases come in order; everything is cached-phase before the first online page.
    let phases: Vec<Phase> = evs.iter().filter_map(|e| if let Event::Phase(p) = e { Some(*p) } else { None }).collect();
    assert_eq!(phases, [Phase::Cached, Phase::Online]);
    let plan = plan_of(&evs, Plan::default());
    assert!(plan.complete() && plan.convs.iter().all(|c| c.cached && c.cursor == Cursor::Done));
    assert!(matches!(evs.last(), Some(Event::End { paused: false })));
    // Priority order: highest first.
    assert_eq!(plan.convs.iter().map(|c| c.conv.as_str()).collect::<Vec<_>>(), ["uncached", "behind", "cached-top", "cached-all"]);
}

#[tokio::test]
async fn hits_newest_first_capped_per_conversation() {
    let mut f = Fake::default();
    f.add("busy", 400, Some((1, 400)), 1.0, every(2));
    f.add("quiet", 400, None, 2.0, every(100));
    let evs = search(&f, &q("needle"), None, TOTAL).await;
    let h = hits(&evs);
    assert_eq!(h["busy"], (0..PER_CONV as u64).map(|i| 400 - 2 * i).collect::<Vec<_>>());
    assert_eq!(h["quiet"], [400, 300, 200, 100]);
    let plan = plan_of(&evs, Plan::default());
    let busy = plan.convs.iter().find(|c| c.conv == "busy").unwrap();
    assert!(busy.capped && busy.hits == PER_CONV && busy.cursor != Cursor::Done);
    // `after:` stops each conversation at its date.
    let evs = search(&f, &q("needle after:1970-01-01"), None, TOTAL).await;
    assert_eq!(hits(&evs)["quiet"].len(), 4);
}

/// Pausing at the hit limit, and stopping (the search dropped mid-page), both go on from the
/// plan: each hit reported once, none missed.
#[tokio::test]
async fn pause_stop_and_continue() {
    let mut f = Fake::default();
    for (i, cache) in [Some((1, 340)), Some((200, 340)), None, None].into_iter().enumerate() {
        f.add(&format!("c{i}"), 340, cache, i as f64, every(10));
    }
    let want: Vec<u64> = (1..=34).rev().map(|i| i * 10).collect();
    // A limit of 40 hits pauses after the cached phase's first pages.
    let evs = search(&f, &q("needle"), None, 40).await;
    assert!(matches!(evs.last(), Some(Event::End { paused: true })));
    let mut plan = plan_of(&evs, Plan::default());
    let mut all = hits(&evs);
    assert!(plan.hits() >= 40 && !plan.complete());
    // Stop: the next run is dropped after a few events.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut evs = Vec::new();
    let needle = q("needle");
    {
        let run = run(&f, &needle, Some(plan.clone()), 10_000, &tx);
        tokio::pin!(run);
        loop {
            tokio::select! {
                _ = &mut run => break,
                Some(e) = rx.recv() => {
                    evs.push(e);
                    if evs.iter().filter(|e| matches!(e, Event::Conv { .. })).count() >= 5 {
                        break;
                    }
                }
            }
        }
    }
    while let Ok(e) = rx.try_recv() {
        evs.push(e);
    }
    plan = plan_of(&evs, plan);
    for (k, v) in hits(&evs) {
        all.entry(k).or_default().extend(v);
    }
    // Continue to the end.
    let evs = search(&f, &q("needle"), Some(plan.clone()), 10_000).await;
    assert!(matches!(evs.last(), Some(Event::End { paused: false })));
    assert!(plan_of(&evs, plan).complete());
    for (k, v) in hits(&evs) {
        all.entry(k).or_default().extend(v);
    }
    for i in 0..4 {
        assert_eq!(all[&format!("c{i}")], want, "c{i}");
    }
}

#[tokio::test]
async fn a_failing_conversation_does_not_stop_the_others() {
    let mut f = Fake::default();
    f.add("ok", 100, None, 1.0, every(10));
    f.add("bad", 100, Some((1, 100)), 2.0, every(10));
    f.add("down", 100, None, 3.0, every(10));
    f.convs.get_mut("down").unwrap().fail = true;
    let evs = search(&f, &q("needle"), None, TOTAL).await;
    let failed: Vec<&str> = evs.iter().filter_map(|e| if let Event::Failed { state, .. } = e { Some(state.conv.as_str()) } else { None }).collect();
    assert_eq!(failed, ["down"]);
    let h = hits(&evs);
    assert_eq!((h["ok"].len(), h["bad"].len()), (10, 10), "a cached conversation is searched without the server");
    let plan = plan_of(&evs, Plan::default());
    assert!(plan.convs.iter().find(|c| c.conv == "down").unwrap().failed);
    assert!(matches!(evs.last(), Some(Event::End { paused: false })));
    // Continuing tries it again.
    f.convs.get_mut("down").unwrap().fail = false;
    let evs = search(&f, &q("needle"), Some(plan.clone()), TOTAL).await;
    assert_eq!(hits(&evs)["down"].len(), 10);
    assert!(plan_of(&evs, plan).complete());
}

/// Exploding, deleted and placeholder messages are never hits, whichever phase reads them.
#[tokio::test]
async fn exploding_and_deleted_messages_are_no_hits() {
    let mut f = Fake::default();
    f.add("c", 60, Some((30, 60)), 1.0, |_| "needle".into());
    let c = f.convs.get_mut("c").unwrap();
    for m in c.msgs.iter_mut() {
        match m.id % 4 {
            0 => m.explode = Some(i64::MAX),
            1 => m.body = MsgBody::Deleted,
            2 => m.body = MsgBody::Exploded { by: None },
            _ => {}
        }
    }
    let evs = search(&f, &q("needle"), None, TOTAL).await;
    assert_eq!(hits(&evs)["c"], (1..=15).rev().map(|i| i * 4 - 1).collect::<Vec<_>>());
}

/// A delete seen near the top still hides its (old) target when the search goes on: from the
/// cached phase to the online one, and after a pause, from the carried ids alone.
#[tokio::test]
async fn deletes_seen_earlier_still_apply_after_a_phase_or_a_pause() {
    let mut f = Fake::default();
    let text = |id: u64| if id == 5 || id == 99 { "needle".to_string() } else { format!("hay {id}") };
    f.add("server", 100, None, 2.0, text);
    f.add("cached", 100, Some((50, 100)), 1.0, text);
    for c in f.convs.values_mut() {
        c.deletes.insert(95, 5);
    }
    // Paused after the first hit (the newest), then continued.
    let evs = search(&f, &q("needle"), None, 1).await;
    let mut all = hits(&evs);
    let plan = plan_of(&evs, Plan::default());
    assert!(plan.convs.iter().any(|c| c.carry == [Carried { id: 95, targets: vec![5], upto: 0, hash: [0; 32] }]), "{plan:?}");
    let evs = search(&f, &q("needle"), Some(plan.clone()), TOTAL).await;
    for (k, v) in hits(&evs) {
        all.entry(k).or_default().extend(v);
    }
    assert_eq!(all["server"], [99]);
    assert_eq!(all["cached"], [99]);
    let plan = plan_of(&evs, plan);
    assert!(plan.complete() && plan.convs.iter().all(|c| c.carry.is_empty()));
}
