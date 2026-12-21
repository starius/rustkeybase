//! Scanning a conversation's history for search: each page is fetched (the next one ahead),
//! verified like any page and rendered with the superseders seen so far (or named by the server),
//! but kept apart from the loaded thread, so a search over a long history holds only a page and
//! the edits and reactions still to apply.

use super::*;

/// A scan back through one conversation's history (see [`Client::scan`]). Dropping it cancels
/// the page being fetched ahead and wipes what it holds.
pub struct Scan {
    conv: Vec<u8>,
    /// Where the next page starts: `None` before the first (newest) page.
    cursor: Option<u64>,
    done: bool,
    /// Superseders seen (edits, reactions, deletes, ...) that target messages older than the
    /// pages scanned so far.
    supers: BTreeMap<u64, Item>,
    /// The next page, fetched ahead: its cursor and the fetch.
    ahead: Option<(u64, AbortOnDrop)>,
    /// A scan of the search across all conversations: it does not count as a use of the
    /// conversation for the cache's eviction, and stores what it fetches only into free space
    /// (`docs/protocol/cache.md` §5).
    quiet: bool,
    /// Superseders to fetch again (by id, verified) before any page: those a previous scan
    /// of this conversation carried (see `search::all::ConvState::carry`).
    restore: Vec<Carried>,
    /// Messages not shown: a carried superseder of theirs could not be verified again, so
    /// their original text may be edited away or deleted (and below `hidden_below`: a history
    /// delete's).
    hidden: BTreeSet<u64>,
    hidden_below: u64,
}

use crate::search::all::Carried;

/// What a carried superseder is, as carried (no text).
fn carried_of(it: &Item) -> Option<Carried> {
    let m = it.msg.as_ref().ok()?;
    match &m.body {
        chat::Body::DeleteHistory { upto } => Some(Carried {
            id: it.id,
            targets: Vec::new(),
            upto: *upto,
            hash: m.header_hash,
        }),
        // Reactions change no text.
        chat::Body::Reaction { .. } => None,
        _ => {
            let targets = chat::targets(m);
            (!targets.is_empty()).then_some(Carried {
                id: it.id,
                targets,
                upto: 0,
                hash: m.header_hash,
            })
        }
    }
}

/// Check superseders fetched again against what was carried: those that are what was carried
/// (verified, with a body, the same targets and header hash: not another message of the same
/// id) apply again; for any other (missing, failed,
/// bodiless or different) their targets are hidden, never shown with their original text.
/// Returns the superseders to apply, the hidden messages and the history-delete bound.
pub(super) fn restored(carried: &[Carried], fetched: Vec<Item>) -> (Vec<Item>, BTreeSet<u64>, u64) {
    let mut fetched: BTreeMap<u64, Item> = fetched.into_iter().map(|it| (it.id, it)).collect();
    let (mut ok, mut hidden, mut below) = (Vec::new(), BTreeSet::new(), 0);
    for c in carried {
        let it = (c.id > 0).then(|| fetched.remove(&c.id)).flatten();
        let good = it.as_ref().is_some_and(|it| {
            let same = carried_of(it).is_some_and(|x| {
                let (mut a, mut b) = (x.targets.clone(), c.targets.clone());
                a.sort_unstable();
                b.sort_unstable();
                a == b && x.upto == c.upto && x.hash == c.hash
            });
            let delete = it.msg.as_ref().is_ok_and(|m| matches!(m.body, chat::Body::Delete { .. }));
            same && (it.explode.is_none() || delete)
        });
        match it {
            Some(it) if good => ok.push(it),
            other => {
                if let Some(mut it) = other {
                    it.wipe();
                }
                hidden.extend(c.targets.iter().copied());
                below = below.max(c.upto);
            }
        }
    }
    for it in fetched.values_mut() {
        it.wipe();
    }
    (ok, hidden, below)
}

/// Add a scan's superseders to the items of a cached page (those it holds itself stay).
pub(super) fn add_supers(items: &mut Vec<Item>, supers: &BTreeMap<u64, Item>) {
    let held: BTreeSet<u64> = items.iter().map(|it| it.id).collect();
    items.extend(supers.iter().filter(|(id, _)| !held.contains(id)).map(|(_, it)| it.clone()));
}

impl Drop for Scan {
    fn drop(&mut self) {
        for it in self.supers.values_mut() {
            it.wipe();
        }
    }
}

/// One page of a scan.
#[derive(Clone, Debug)]
pub struct ScanPage {
    /// Its messages, oldest first, as a thread shows them (without reply quotes).
    pub messages: Vec<ChatMessage>,
    /// Raw messages in the page (edits and reactions included).
    pub raw: usize,
    /// Time of its oldest message (ms).
    pub oldest: Option<i64>,
    /// Where the next page starts (`None`: the beginning was reached).
    pub next: Option<u64>,
}

type RawPage = (Vec<Value>, bool);

/// Whether a superseder seen by a scan can still change messages below `floor` (the oldest id
/// scanned so far), and may be kept: a history delete, or anything targeting an older message
/// — but no exploding plaintext (only the deletes of exploding messages, which hold none).
pub(super) fn applies_below(it: &Item, floor: u64) -> bool {
    it.msg.as_ref().is_ok_and(|m| {
        let delete = matches!(m.body, chat::Body::Delete { .. } | chat::Body::DeleteHistory { .. });
        let applies = matches!(m.body, chat::Body::DeleteHistory { .. })
            || chat::targets(m).iter().any(|t| *t < floor);
        applies && (it.explode.is_none() || delete)
    })
}

/// Drop (and wipe) the superseders that can no longer change messages below `floor`.
fn prune(supers: &mut BTreeMap<u64, Item>, floor: u64) {
    let gone: Vec<u64> = supers.iter().filter(|(_, it)| !applies_below(it, floor)).map(|(id, _)| *id).collect();
    for id in gone {
        if let Some(mut it) = supers.remove(&id) {
            it.wipe();
        }
    }
}

/// A background fetch, aborted when dropped.
struct AbortOnDrop(tokio::task::JoinHandle<Result<RawPage>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Client {
    /// Start scanning conversation `conv` back from `before` (`None`: from the newest message).
    pub fn scan(&self, conv: &str, before: Option<u64>) -> Result<Scan> {
        Ok(Scan {
            conv: hex::decode(conv).map_err(client_err)?,
            cursor: before,
            done: false,
            supers: BTreeMap::new(),
            ahead: None,
            quiet: false,
            restore: Vec::new(),
            hidden: BTreeSet::new(),
            hidden_below: 0,
        })
    }

    /// [`Self::scan`] for the search across all conversations (see [`Scan::quiet`]); `Done`
    /// gives a scan that is over. `carry`: the superseders an earlier scan carried to here.
    pub fn scan_quiet(&self, conv: &str, from: crate::search::all::Cursor, carry: &[Carried]) -> Result<Scan> {
        use crate::search::all::Cursor;
        let before = match from {
            Cursor::Below(c) => Some(c),
            _ => None,
        };
        let mut s = self.scan(conv, before)?;
        s.quiet = true;
        s.done = from == Cursor::Done;
        s.restore = carry.to_vec();
        Ok(s)
    }

    /// The next page of a scan from the message cache only, without the network for the
    /// messages: `None` once the rest needs the server (the cache does not hold it, is off, or
    /// does not reach the conversation's newest message yet).
    pub async fn scan_cached_page(&self, scan: &mut Scan) -> Result<Option<ScanPage>> {
        let o = self.online().await?;
        o.guard(timed("search page", o.scan_cached_page(scan))).await
    }

    /// The conversations for the search across all of them, with the official priority
    /// (inbox conversations we are a member of; not KBFS-only or finalized ones, as Go's
    /// indexer). Their metadata is fetched again (one inbox request), so the cache is known to
    /// be current where it reaches each one's newest message; offline, the last known is used.
    pub async fn search_targets(&self) -> Result<Vec<crate::search::all::Target>> {
        let o = self.online().await?;
        o.guard(async {
            let fresh = timed("inbox", async { chat::get_inbox(&o.rpc().await?, &[]).await }).await;
            let convs: Vec<Conversation> = match fresh {
                Ok(convs) => {
                    let mut known = o.convs.lock().unwrap();
                    for c in &convs {
                        o.recovery_retention_policy(c);
                        known.insert(c.id.clone(), c.clone());
                    }
                    convs
                }
                Err(e) => {
                    crate::log::failed(module_path!(), "refreshing the inbox for a search", &e);
                    let known: Vec<Conversation> = o.convs.lock().unwrap().values().cloned().collect();
                    if known.is_empty() {
                        return Err(e);
                    }
                    known
                }
            };
            // Metadata refresh can tighten retention without adding a message id.
            // Purge eligible cache contents even when its high-water mark is current.
            for conv in &convs { o.cache_conv_changed(conv).await; }
            let now = chat::now_ms();
            Ok(convs
                .iter()
                .filter(|c| matches!(c.member_status, 0 | 3 | 4) && c.finalized_by.is_none() && c.members_type != chat::MEMBERS_KBFS)
                .map(|c| crate::search::all::Target {
                    conv: c.id_hex(),
                    priority: crate::search::all::priority(now, c.mtime, c.max_msgid, c.read_msgid),
                })
                .collect())
        })
        .await
    }

    /// The next page of a scan, or `None` once the beginning was reached.
    pub async fn scan_page(&self, scan: &mut Scan) -> Result<Option<ScanPage>> {
        let o = self.online().await?;
        o.guard(timed("search page", o.scan_page(scan))).await
    }
}

impl Scan {
    /// What it carries for older pages (no text): the superseders it holds or has yet to
    /// fetch again, and what it hides.
    pub fn carried(&self) -> Vec<Carried> {
        let mut out: Vec<Carried> = self.supers.values().filter_map(carried_of).collect();
        let held: BTreeSet<u64> = out.iter().map(|c| c.id).collect();
        out.extend(self.restore.iter().filter(|c| c.id == 0 || !held.contains(&c.id)).cloned());
        let floor = self.cursor.unwrap_or(u64::MAX);
        let hidden: Vec<u64> = self.hidden.iter().copied().filter(|id| *id < floor).collect();
        if !hidden.is_empty() || self.hidden_below > 0 {
            out.push(Carried {
                id: 0,
                targets: hidden,
                upto: self.hidden_below,
                hash: [0; 32],
            });
        }
        out
    }

    /// A page without the messages it hides.
    fn shown(&self, mut page: ScanPage) -> ScanPage {
        page.messages.retain(|m| !self.hidden.contains(&m.id) && m.id >= self.hidden_below);
        page
    }

    /// A page read from the cache: its deletes and edits of older messages apply to the pages
    /// below it, as a server page's do; what was carried here and has passed its targets goes.
    fn take_cached(&mut self, (page, carry, floor): (ScanPage, Vec<Item>, u64)) -> ScanPage {
        for it in carry {
            if let Some(mut old) = self.supers.insert(it.id, it) {
                old.wipe();
            }
        }
        prune(&mut self.supers, floor);
        self.cursor = page.next;
        self.done = page.next.is_none();
        page
    }
}

/// Whether a conversation's cached range (its top `hi`) can be searched without the server:
/// it reaches the conversation's newest message (`max_msgid`, as the inbox last said). Every
/// change to a cached message (edit, delete, reaction, history delete) is a newer message, so
/// such a range has them all.
pub(super) fn cache_current(hi: u64, max_msgid: u64) -> bool {
    hi >= max_msgid
}

impl Online {
    async fn scan_cached_page(&self, scan: &mut Scan) -> Result<Option<ScanPage>> {
        if scan.done {
            return Ok(None);
        }
        let conv = self.conversation(&scan.conv).await?;
        let Some(cache) = self.cache_for(&conv).await else { return Ok(None) };
        if scan.cursor.is_none() {
            match cache.with(|e| Ok(e.range(&conv.id))).ok().flatten() {
                Some((_, hi, _)) if cache_current(hi, conv.max_msgid) => scan.cursor = Some(hi + 1),
                _ => return Ok(None),
            }
        }
        let Some(c) = scan.cursor else { return Ok(None) };
        self.restore(&conv, scan).await?;
        Ok(self.cached_scan_page(&conv, &cache, c, !scan.quiet, &scan.supers).await?.map(|p| scan.take_cached(p)).map(|p| scan.shown(p)))
    }

    /// Fetch again what an earlier scan carried here (verified like any message) before any
    /// page: its deletes and edits still apply below. What cannot be verified hides its
    /// targets. A failed fetch fails the page (tried again later): never shown without it.
    async fn restore(&self, conv: &Conversation, scan: &mut Scan) -> Result<()> {
        if scan.restore.is_empty() {
            return Ok(());
        }
        let ids: Vec<u64> = scan.restore.iter().map(|c| c.id).filter(|id| *id > 0 && !scan.supers.contains_key(id)).collect();
        let mut fetched = Vec::new();
        if !ids.is_empty() {
            let rpc = self.rpc().await?;
            for chunk in ids.chunks(PAGE as usize) {
                let boxed = chat::get_messages(&rpc, &scan.conv, chunk).await?;
                fetched.extend(self.unbox(conv, &boxed).await?.items);
            }
        }
        let wanted: Vec<Carried> = scan.restore.iter().filter(|c| c.id == 0 || !scan.supers.contains_key(&c.id)).cloned().collect();
        let (ok, hidden, below) = restored(&wanted, fetched);
        for it in ok {
            if let Some(mut old) = scan.supers.insert(it.id, it) {
                old.wipe();
            }
        }
        scan.hidden.extend(hidden);
        scan.hidden_below = scan.hidden_below.max(below);
        scan.restore.clear();
        if let Some(c) = scan.cursor {
            prune(&mut scan.supers, c);
        }
        Ok(())
    }

    async fn scan_page(&self, scan: &mut Scan) -> Result<Option<ScanPage>> {
        if scan.done {
            return Ok(None);
        }
        let conv = self.conversation(&scan.conv).await?;
        self.restore(&conv, scan).await?;
        // The cached range first (synced with the newest messages when the scan starts there),
        // then the server below it; what the server sends is stored.
        if let Some(cache) = self.cache_for(&conv).await {
            if scan.cursor.is_none() {
                if !scan.quiet {
                    let _ = cache.with(|e| {
                        e.touch(&conv.id, chat::now_ms());
                        Ok(())
                    });
                }
                if self.sync_tail_with(&conv, &cache, !scan.quiet).await?
                    && let Some((_, hi, _)) = cache.with(|e| Ok(e.range(&conv.id))).ok().flatten()
                {
                    scan.cursor = Some(hi + 1);
                }
            }
            if let Some(c) = scan.cursor
                && let Some(page) = self.cached_scan_page(&conv, &cache, c, !scan.quiet, &scan.supers).await?
            {
                let page = scan.take_cached(page);
                return Ok(Some(scan.shown(page)));
            }
        }
        let rpc = self.rpc().await?;
        let ahead = scan.ahead.take();
        let (boxed, more) = match (scan.cursor, ahead) {
            (Some(c), Some((b, mut t))) if b == c => match (&mut t.0).await {
                Ok(Ok(page)) => page,
                _ => chat::get_thread_before(&rpc, &scan.conv, PAGE, c).await?,
            },
            (Some(c), _) => chat::get_thread_before(&rpc, &scan.conv, PAGE, c).await?,
            (None, _) => {
                let (b, n) = chat::get_thread(&rpc, &scan.conv, PAGE, None).await?;
                (b, n.is_some())
            }
        };
        let next = boxed.iter().filter_map(msg_id).min().filter(|_| more);
        if let Some(n) = next {
            let (rpc, c) = (rpc.clone(), scan.conv.clone());
            let task =
                tokio::spawn(async move { chat::get_thread_before(&rpc, &c, PAGE, n).await });
            scan.ahead = Some((n, AbortOnDrop(task)));
        }
        let mut page = self.unbox(&conv, &boxed).await?;
        // What the cache knows (history deletes, retention, changes of messages below its
        // range) applies to what the server sent, before it is stored or rendered.
        let known = self.cache_known(&conv, &mut page.items).await;
        for it in known {
            if let Some(mut old) = scan.supers.insert(it.id, it) {
                old.wipe();
            }
        }
        let covered = match scan.cursor {
            Some(c) => cached::covered_below(&boxed, c, more),
            None => {
                let ids = boxed.iter().filter_map(msg_id);
                match (ids.clone().min(), ids.max()) {
                    (Some(lo), Some(hi)) if more => Some((lo, hi, false)),
                    (Some(_), Some(hi)) => Some((1, hi, true)),
                    _ => None,
                }
            }
        };
        self.cache_items_with(&conv, &page.team, &page.items, &boxed, covered, !scan.quiet).await;
        let ids: BTreeSet<u64> = page.items.iter().map(|i| i.id).collect();
        let oldest = page.items.iter().map(|i| i.ctime).filter(|&t| t > 0).min();
        let (team, mut users) = (page.team, page.users);
        let missing: Vec<u64> = chat::superseder_ids(&boxed)
            .into_iter()
            .filter(|id| !ids.contains(id) && !scan.supers.contains_key(id))
            .collect();
        let mut extra = Vec::new();
        for chunk in missing.chunks(PAGE as usize) {
            let fetched = chat::get_messages(&rpc, &scan.conv, chunk).await?;
            let u = self.unbox(&conv, &fetched).await?;
            users.extend(u.users);
            extra.extend(u.items);
        }
        for it in extra.into_iter().chain(page.items) {
            scan.supers.insert(it.id, it);
        }
        let items = chat::related(&scan.supers, &ids);
        let messages: Vec<ChatMessage> = chat::render(&items, Some(&team), &users)
            .into_iter()
            .filter(|m| ids.contains(&m.id))
            .map(to_chat_message)
            .collect();
        // Keep only what can still apply to older pages, and no exploding plaintext (search
        // skips exploding messages, and kept here it would outlive its explosion): only the
        // deletes of exploding messages, which hold none.
        prune(&mut scan.supers, ids.first().copied().unwrap_or(0));
        scan.cursor = next;
        scan.done = next.is_none();
        Ok(Some(scan.shown(ScanPage {
            messages,
            raw: boxed.len(),
            oldest,
            next,
        })))
    }
}

/// The client as the source of the search across all conversations: its cache first, then
/// the server, each page verified and rendered as the search in one conversation does.
impl crate::search::all::Source for Client {
    type Msg = ChatMessage;
    type Scan = Scan;

    async fn targets(&self) -> Result<Vec<crate::search::all::Target>> {
        self.search_targets().await
    }

    fn open(&self, conv: &str, cursor: crate::search::all::Cursor, carry: &[Carried]) -> Result<Scan> {
        self.scan_quiet(conv, cursor, carry)
    }

    fn carry(&self, scan: &Scan) -> Vec<Carried> {
        scan.carried()
    }

    async fn cached(&self, scan: &mut Scan, q: &crate::search::Query) -> Result<crate::search::all::Step<ChatMessage>> {
        Ok(match self.scan_cached_page(scan).await? {
            Some(p) => crate::search::all::Step::Page(hits_of(p, q)),
            None => crate::search::all::Step::Server,
        })
    }

    async fn online(&self, scan: &mut Scan, q: &crate::search::Query) -> Result<Option<crate::search::all::Page<ChatMessage>>> {
        Ok(self.scan_page(scan).await?.map(|p| hits_of(p, q)))
    }
}

/// A scanned page's hits (exploding, deleted and unavailable messages never are).
fn hits_of(p: ScanPage, q: &crate::search::Query) -> crate::search::all::Page<ChatMessage> {
    crate::search::all::Page {
        hits: p.messages.into_iter().filter(|m| q.matches(m)).collect(),
        scanned: p.raw,
        oldest: p.oldest,
        next: p.next,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_cache_reaching_the_newest_message_is_read_offline() {
        assert!(cache_current(120, 120));
        assert!(cache_current(121, 120), "pushed messages the inbox has not counted yet");
        assert!(!cache_current(119, 120), "an edit or delete may be newer than the range");
    }

    fn item(id: u64, body: chat::Body, exploding: bool) -> Item {
        Item {
            id,
            ctime: 1,
            msg: Ok(chat::Message {
                id,
                ctime: 1,
                typ: 0,
                sender_uid: "aa".into(),
                sender_device: String::new(),
                sender_name: "alice".into(),
                device_name: String::new(),
                revoked_later: false,
                past_incarnation: false,
                sender_eldest_seqno: 1,
                body,
                header_hash: [id as u8; 32],
                body_hash: None,
                prev: vec![],
                outbox_id: vec![],
                bot_uid: None,
            }),
            explode: exploding.then_some(chat::Explode { lifetime: 60, generation: 1, etime: i64::MAX }),
            sender: None,
            cached_edit: None,
        }
    }

    /// A carried superseder that comes back as it was applies again; one that is missing,
    /// failed, bodiless or different hides its targets (a history delete: everything below).
    #[test]
    fn carried_superseders_are_verified_again_or_hide_their_targets() {
        use chat::Body;
        let edit = |id, target| item(id, Body::Edit { target, body: "new".into() }, false);
        let carried = [
            Carried { id: 90, targets: vec![5], upto: 0, hash: [90; 32] },
            Carried { id: 91, targets: vec![6], upto: 0, hash: [91; 32] },
            Carried { id: 92, targets: vec![7, 8], upto: 0, hash: [92; 32] },
            Carried { id: 93, targets: vec![9], upto: 0, hash: [93; 32] },
            Carried { id: 94, targets: vec![10], upto: 0, hash: [94; 32] },
            Carried { id: 95, targets: vec![], upto: 3, hash: [95; 32] },
            Carried { id: 0, targets: vec![11], upto: 0, hash: [0; 32] },
            // Another message under the same id and targets (an older edit of 12, say).
            Carried { id: 96, targets: vec![12], upto: 0, hash: [1; 32] },
        ];
        let mut failed = edit(93, 9);
        failed.msg = Err("bad signature".into());
        let fetched = vec![
            edit(90, 5),
            // 91 is missing.
            item(92, Body::Delete { targets: vec![8, 7] }, false),
            failed,
            // Bodiless: the edit was deleted.
            item(94, Body::Deleted, false),
            item(95, Body::DeleteHistory { upto: 2 }, false),
            edit(96, 12),
        ];
        let (ok, hidden, below) = restored(&carried, fetched);
        assert_eq!(ok.iter().map(|i| i.id).collect::<Vec<_>>(), [90, 92]);
        assert_eq!(hidden.into_iter().collect::<Vec<_>>(), [6, 9, 10, 11, 12]);
        assert_eq!(below, 3, "a history delete that differs hides what it covered");
        // What a scan carries: its superseders (not reactions) and what it hides.
        let mut s = Scan {
            conv: vec![],
            cursor: Some(50),
            done: false,
            supers: [(60, item(60, Body::Edit { target: 4, body: "x".into() }, false)), (61, item(61, Body::Reaction { target: 4, emoji: ":+1:".into() }, false))].into(),
            ahead: None,
            quiet: true,
            restore: vec![],
            hidden: [6, 70].into(),
            hidden_below: 0,
        };
        assert_eq!(
            s.carried(),
            [Carried { id: 60, targets: vec![4], upto: 0, hash: [60; 32] }, Carried { id: 0, targets: vec![6], upto: 0, hash: [0; 32] }]
        );
        let page = ScanPage { messages: vec![], raw: 0, oldest: None, next: None };
        s.hidden_below = 2;
        assert!(s.shown(page).messages.is_empty());
    }

    /// A cached page renders with what the scan holds (superseders fetched again for it may
    /// not be in the cache); the cache's own copy of one stays.
    #[test]
    fn cached_pages_apply_the_scans_superseders() {
        use chat::Body;
        let text = |id, t: &str| item(id, Body::Text { body: t.into(), reply_to: None }, false);
        let mut items = vec![text(5, "original"), text(6, "kept"), text(7, "gone"), item(80, Body::Edit { target: 6, body: "cached".into() }, false)];
        let supers: BTreeMap<u64, Item> = [
            (90, item(90, Body::Edit { target: 5, body: "edited".into() }, false)),
            (91, item(91, Body::Delete { targets: vec![7] }, false)),
            (80, item(80, Body::Edit { target: 6, body: "held".into() }, false)),
        ]
        .into();
        add_supers(&mut items, &supers);
        let shown: BTreeMap<u64, Option<String>> = chat::render(&items, None, &Default::default())
            .into_iter()
            .filter(|m| m.id < 10)
            .map(|m| (m.id, m.text.ok()))
            .collect();
        assert_eq!(shown.get(&5), Some(&Some("edited".to_string())));
        assert_eq!(shown.get(&6), Some(&Some("cached".to_string())));
        assert!(shown.get(&7).is_none_or(|t| t.as_deref() != Some("gone")), "{shown:?}");
    }

    /// Cached pages and server pages keep the same superseders for the pages below them.
    #[test]
    fn what_carries_to_older_pages() {
        use chat::Body;
        let floor = 100;
        let keep = |it: &Item| applies_below(it, floor);
        assert!(keep(&item(150, Body::Delete { targets: vec![5] }, false)));
        assert!(keep(&item(151, Body::Edit { target: 7, body: "x".into() }, false)));
        assert!(keep(&item(152, Body::DeleteHistory { upto: 3 }, false)));
        assert!(keep(&item(153, Body::Delete { targets: vec![8] }, true)), "deletes hold no text");
        assert!(!keep(&item(154, Body::Edit { target: 7, body: "x".into() }, true)), "no exploding text");
        assert!(!keep(&item(155, Body::Delete { targets: vec![120] }, false)), "applied already");
        assert!(!keep(&item(156, Body::Text { body: "hi".into(), reply_to: None }, false)));
    }

    /// Page after page (cached or from the server), what has passed its targets is dropped.
    #[test]
    fn carried_changes_go_once_applied() {
        use chat::Body;
        let mut supers: BTreeMap<u64, Item> = [
            item(300, Body::Edit { target: 150, body: "x".into() }, false),
            item(301, Body::Edit { target: 50, body: "y".into() }, false),
            item(302, Body::DeleteHistory { upto: 10 }, false),
        ]
        .into_iter()
        .map(|it| (it.id, it))
        .collect();
        prune(&mut supers, 200);
        assert_eq!(supers.keys().copied().collect::<Vec<_>>(), [300, 301, 302]);
        prune(&mut supers, 100);
        assert_eq!(supers.keys().copied().collect::<Vec<_>>(), [301, 302], "the edit of 150 was applied");
        prune(&mut supers, 1);
        assert_eq!(supers.keys().copied().collect::<Vec<_>>(), [302]);
    }
}
