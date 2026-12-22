//! The encrypted message cache on the client (`docs/protocol/cache.md` §3-4): syncing a
//! conversation's cached range with the server, serving thread and search pages from it, and
//! storing what is fetched, pushed or changed.

use super::*;
use crate::msgcache::{BLOCK, Change, Engine, Ingest, Kind, Record};
use crate::team::Role;

/// More pages than this since the cached top: the old range is dropped instead (its changes
/// in the gap would have to be fetched anyway).
const SYNC_PAGES: usize = 50;
/// Ids per search page read from the cache.
pub(super) const SCAN_SPAN: u64 = 1024;

/// Which records a page holds.
#[derive(Clone, Copy, Debug)]
pub(super) enum Want {
    /// The newest cached ones.
    Newest,
    /// The newest below this id (which must be at most one above the cached top).
    Below(u64),
    /// The oldest above this id (which must be at least one below the cached bottom).
    Above(u64),
}

/// A page read from the cache.
pub(super) struct CachedPage {
    /// Its message ids (stubs included).
    pub ids: BTreeSet<u64>,
    /// Its messages and what renders them: superseders, their deletes, reply parents.
    pub items: Vec<Item>,
    /// Stubs to fetch from the server (exploding messages, failures).
    pub fetch: Refetch,
    /// The cursor for the next older page (`None`: this is the beginning).
    pub older: Option<u64>,
    /// The newest id in the page, and the cached top.
    pub top: u64,
    pub hi: u64,
}

impl Drop for CachedPage {
    fn drop(&mut self) {
        self.items.iter_mut().for_each(Item::wipe);
    }
}

/// Up to `n` records of `conv` as `want` says, with what renders them (blocking).
pub(super) fn read_page(e: &mut Engine, conv: &[u8], want: Want, n: usize, now: i64) -> Option<CachedPage> {
    let (lo, hi, _) = e.range(conv)?;
    let mut recs: Vec<Record> = Vec::new();
    // Only the chunks that exist are visited (a sparse range costs nothing).
    match want {
        Want::Newest | Want::Below(_) => {
            let top = match want {
                Want::Below(b) if b > hi.saturating_add(1) => return None,
                Want::Below(b) => b.checked_sub(1)?,
                _ => hi,
            };
            if top < lo {
                return None;
            }
            for b in e.blocks(conv, lo, top).into_iter().rev() {
                let mut got = e.read(conv, (b * BLOCK).max(lo), top.min(b * BLOCK + BLOCK - 1));
                got.append(&mut recs);
                recs = got;
                if recs.len() >= n {
                    break;
                }
            }
            let extra = recs.len().saturating_sub(n);
            recs.drain(..extra);
        }
        Want::Above(after) => {
            if after.saturating_add(1) < lo || after >= hi {
                return None;
            }
            let start = after + 1;
            for b in e.blocks(conv, start, hi) {
                recs.extend(e.read(conv, start.max(b * BLOCK), (b * BLOCK + BLOCK - 1).min(hi)));
                if recs.len() >= n {
                    break;
                }
            }
            recs.truncate(n);
        }
    }
    // A chunk that failed shrank the range: what was read must still be in it.
    let (lo, hi, start) = e.range(conv)?;
    let first = recs.first()?.id;
    if first < lo {
        return None;
    }
    let top = recs.last()?.id;
    let ids: BTreeSet<u64> = recs.iter().map(|r| r.id).collect();
    let older = if first > lo {
        Some(first)
    } else if start {
        None
    } else {
        Some(lo)
    };
    // Reply parents and superseders, then the superseders' own superseders (deletes of
    // reactions, edits of parents).
    let mut have = ids.clone();
    let mut extra: Vec<Record> = Vec::new();
    let mut next = related_ids(&recs, &have);
    for _ in 0..2 {
        if next.is_empty() {
            break;
        }
        have.extend(next.iter().copied());
        let got = e.read_ids(conv, &next);
        next = related_ids(&got, &have);
        extra.extend(got);
    }
    let fetch = refetch_ids(recs.iter().chain(&extra), |r| r.needs_fetch(now));
    let items = msgcache::into_items(recs.into_iter().chain(extra));
    Some(CachedPage {
        ids,
        items,
        fetch,
        older,
        top,
        hi,
    })
}

/// What has to be fetched from the server again to show `recs` (a page with its superseders
/// and reply parents): the stubs `stub` selects, and the stripped edits of those stubs (without
/// their text, a copy of the stub from the server would show what they edited away). The one
/// rule for thread pages, quoted parents and search.
pub(super) fn refetch_ids<'a>(recs: impl Iterator<Item = &'a Record> + Clone, stub: impl Fn(&Record) -> bool) -> Refetch {
    let records: BTreeMap<_, _> = recs.clone().map(|r| (r.id, r)).collect();
    let mut stubs: BTreeMap<u64, i64> = recs.clone().filter(|r| stub(r)).map(|r| (r.id, r.ctime)).collect();
    // A cached derived body cannot vouch for itself if its applied edit is absent or
    // no longer an edit. Fetch it as a stub too; missing identity stays fail-closed.
    for r in recs.clone().filter(|r| r.edited_by > 0 && !matches!(&r.kind, Kind::Msg(m) if matches!(m.body, Body::Deleted))) {
        if !records.get(&r.edited_by).is_some_and(|e| {
            matches!(&e.kind, Kind::Msg(m) if matches!(&m.body, Body::Edit { target, .. } if *target == r.id))
        }) {
            stubs.insert(r.id, r.ctime);
        }
    }
    let mut ids: BTreeSet<u64> = stubs.keys().copied().collect();
    let mut needs: BTreeMap<u64, Need> = BTreeMap::new();
    for r in recs {
        if let Some((t, sender, header)) = r.stripped_edit()
            && let Some(&ctime) = stubs.get(&t)
        {
            ids.insert(r.id);
            let n = needs.entry(t).or_insert_with(|| Need { ctime, edits: Vec::new(), applied: None });
            n.edits.push(Expected { id: r.id, sender, header });
        }
    }
    for (&id, &ctime) in &stubs {
        let Some(r) = records.get(&id).filter(|r| r.edited_by > 0) else { continue };
        let n = needs.entry(id).or_insert_with(|| Need { ctime, edits: Vec::new(), applied: None });
        n.applied = Some(r.edited_by);
        ids.insert(r.edited_by);
        if !n.edits.iter().any(|e| e.id == r.edited_by)
            && let Some(e) = records.get(&r.edited_by)
            && let Kind::Msg(m) = &e.kind
            && (matches!(&m.body, Body::Edit { target, .. } if *target == id) || matches!(m.body, Body::Deleted))
        {
            n.edits.push(Expected { id: e.id, sender: m.sender_uid.clone(), header: m.header_hash });
        }
    }
    Refetch {
        ids: ids.into_iter().collect(),
        needs,
        required: stubs.into_iter().map(|(id, ctime)| (id, Some(ctime))).collect(),
    }
}

/// What to fetch again of the failed messages `ids` (blocking): the cache's failure stubs
/// among them with the stripped edits they need ([`refetch_ids`]), and the ids the cache does
/// not hold (no stripped edits of them are known). Verified copies it holds are left alone.
pub(super) fn failed_refetch(e: &mut Engine, conv: &[u8], ids: &BTreeSet<u64>) -> Refetch {
    let recs = e.read_ids(conv, ids);
    let mut have: BTreeSet<u64> = recs.iter().map(|r| r.id).collect();
    let held = have.clone();
    let mut next = related_ids(&recs, &have);
    let mut extra = Vec::new();
    for _ in 0..2 {
        if next.is_empty() {
            break;
        }
        have.extend(next.iter().copied());
        let got = e.read_ids(conv, &next);
        next = related_ids(&got, &have);
        extra.extend(got);
    }
    // The records (and their plaintext) are wiped when dropped.
    let mut fetch = refetch_ids(recs.iter().chain(&extra), |r| matches!(r.kind, Kind::Failed));
    fetch.ids.extend(ids.iter().copied().filter(|i| !held.contains(i)));
    fetch.required.extend(ids.iter().copied().filter(|id| !held.contains(id)).map(|id| (id, None)));
    fetch.ids.sort_unstable();
    fetch.ids.dedup();
    fetch
}

/// What to fetch again (see [`refetch_ids`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Refetch {
    pub ids: Vec<u64>,
    /// Root stubs whose omission would leave a hole; None means no cached timestamp.
    /// Superseder dependencies are guarded separately by `needs`.
    pub required: BTreeMap<u64, Option<i64>>,
    /// Stub -> its stripped edits: it is shown only if every one of them comes back verified
    /// and is the edit the cache knew (else what they edited away would show).
    pub needs: BTreeMap<u64, Need>,
}

impl Refetch {
    fn apply_retention(&mut self, conv: &Conversation, now: i64) {
        self.required.retain(|id, ctime| retention_allows(conv, *id, ctime.unwrap_or(i64::MAX), now));
        self.needs.retain(|id, _| self.required.contains_key(id));
        // Rebuild from surviving roots. Removing only a root ID would leave
        // its edits behind and require the network for an entirely purged page.
        // A dependency shared with a surviving root must still be fetched.
        self.ids = self.required.keys().copied()
            .chain(self.needs.values().flat_map(|need| {
                need.edits.iter().map(|edit| edit.id).chain(need.applied)
            }))
            .collect::<BTreeSet<_>>().into_iter().collect();
    }
}

/// A stub's stripped edits (see [`Refetch::needs`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Need {
    /// The stub's time (for its placeholder).
    pub ctime: i64,
    pub edits: Vec<Expected>,
    /// The exact edit applied to the cached body. Its identity must be available among
    /// `edits`; retaining the id also prevents a later cache load forgetting an absence.
    pub applied: Option<u64>,
}

/// A stripped edit as the cache knew it: a copy fetched again must have its sender and header
/// hash (message ids are not signed: the server could put another message under its id).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Expected {
    pub id: u64,
    pub sender: String,
    pub header: [u8; 32],
}

const NOT_AVAILABLE: &str = "message not available: an edit of it could not be fetched and verified";

/// Refetched items that claim the id of a stripped edit but are not that edit (another
/// sender, header, target or kind) are turned into failures: neither stored nor applied. A copy
/// without its body counts as that edit deleted only with proof: a delete of it by its sender
/// among the verified items, or one the cache remembers (`deleted`: tombstones that remove it
/// for its sender). The server also leaves bodies out without any delete.
fn check_edits(items: &mut [Item], needs: &BTreeMap<u64, Need>, deleted: &BTreeSet<u64>) {
    let mut proven = deleted.clone();
    for n in needs.values() {
        for x in &n.edits {
            let by_sender = items.iter().filter_map(|i| i.msg.as_ref().ok()).any(|m| {
                m.sender_uid == x.sender && matches!(&m.body, Body::Delete { targets } if targets.contains(&x.id))
            });
            if by_sender {
                proven.insert(x.id);
            }
        }
    }
    for (t, n) in needs {
        for x in &n.edits {
            for it in items.iter_mut().filter(|i| i.id == x.id) {
                let same = it.msg.as_ref().is_ok_and(|m| {
                    m.header_hash == x.header
                        && m.sender_uid == x.sender
                        && match &m.body {
                            Body::Edit { target, .. } => target == t,
                            // Deleted since (its header is the same): it no longer applies.
                            Body::Deleted => proven.contains(&x.id),
                            _ => false,
                        }
                });
                if !same && it.msg.is_ok() {
                    it.wipe();
                    it.msg = Err("not the message the cache knew under this id".into());
                }
            }
        }
    }
}

/// After a refetch: a stub whose stripped edits did not all come back verified (and checked
/// by [`check_edits`]), or that did not come back itself, is "not available" (search does
/// not match it, a quote shows it as unavailable instead of fetching the original).
fn require_edits(items: &mut Vec<Item>, needs: &BTreeMap<u64, Need>) {
    let ok: BTreeSet<u64> = items.iter().filter(|i| i.msg.is_ok()).map(|i| i.id).collect();
    let deleted: BTreeSet<u64> = items.iter()
        .filter(|i| matches!(&i.msg, Ok(m) if matches!(m.body, Body::Deleted)))
        .map(|i| i.id)
        .collect();
    let mut latest: BTreeMap<(u64, String), u64> = BTreeMap::new();
    for it in items.iter() {
        if let Ok(m) = &it.msg && let Body::Edit { target, .. } = m.body {
            let id = latest.entry((target, m.sender_uid.clone())).or_default();
            *id = (*id).max(it.id);
        }
    }
    for it in items.iter_mut() {
        let Some(n) = needs.get(&it.id) else { continue };
        let Ok(m) = &it.msg else {
            it.cached_edit = n.applied.or(it.cached_edit);
            continue;
        };
        if matches!(m.body, Body::Deleted) {
            continue;
        }
        let replacement = n.applied.and_then(|applied| {
            latest.get(&(it.id, m.sender_uid.clone())).copied().filter(|id| *id > applied)
        });
        let applied_known = replacement.is_some() || n.applied.is_none_or(|id| {
            n.edits.iter().any(|e| e.id == id && e.sender == m.sender_uid)
        });
        // A newer verified author edit can supply the current text itself. If instead the
        // applied edit was legitimately deleted, older edits define the fallback and must
        // verify too before the fetched original can be shown.
        let cutoff = replacement.or(n.applied.filter(|id| !deleted.contains(id)));
        let edits_present = n.edits.iter()
            .filter(|e| cutoff.is_none_or(|id| e.id >= id))
            .filter(|e| e.sender == m.sender_uid)
            .all(|e| ok.contains(&e.id));
        if !applied_known || !edits_present {
            it.wipe();
            it.msg = Err(NOT_AVAILABLE.into());
            it.cached_edit = n.applied.or(it.cached_edit);
        }
    }
    let present: BTreeSet<u64> = items.iter().map(|i| i.id).collect();
    for (t, n) in needs {
        if !present.contains(t) {
            items.push(Item {
                id: *t,
                ctime: n.ctime,
                msg: Err(NOT_AVAILABLE.into()),
                explode: None,
                sender: None,
                cached_edit: n.applied,
            });
        }
    }
}

/// Ids the records refer to that are not in `have`: superseders and reply parents.
fn related_ids(recs: &[Record], have: &BTreeSet<u64>) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for r in recs {
        out.extend(r.supers.iter().copied());
        if r.edited_by > 0 {
            out.insert(r.edited_by);
        }
        if let Kind::Msg(m) = &r.kind
            && let Body::Text { reply_to: Some(p), .. } = m.body
        {
            out.insert(p);
        }
    }
    out.retain(|id| !have.contains(id));
    out
}

const CHANGE_REJECTED: &str = "message not available: a change applied to it no longer verifies";

/// Verified items checked again against their senders' snapshots in `users`
/// ([`chat::recheck_sender`]: what a key revoked at or before a message's time turns into a
/// failure, as unboxing would; a later revocation or reset adds the warning flags). A cached
/// body's actual applied edit must remain verified and present. Raw changes that merely
/// name another message do not invalidate it. Returns failures and derived bodies that
/// need to become stubs in the cache ([`Online::recheck_cached`]).
pub(super) fn refresh_flags(items: &mut [Item], users: &HashMap<String, User>) -> BTreeSet<u64> {
    let mut rejected: BTreeSet<_> = items.iter()
        .filter(|it| it.msg.is_err() && it.cached_edit.is_some())
        .map(|it| it.id)
        .collect();
    for it in items.iter_mut() {
        if it.msg.is_ok() {
            chat::recheck_sender(it, users);
            if it.msg.is_err() {
                rejected.insert(it.id);
            }
        }
    }
    // Only the edit actually applied to a cached body can vouch for that derived body.
    // Raw edits/uploads/deletes are reapplied by render, which already ignores failures.
    let derived = invalid_derived(items.iter());
    for it in items.iter_mut().filter(|it| derived.contains(&it.id)) {
        reject_change_target(it);
    }
    rejected.extend(derived);
    rejected
}

/// A derived cache body needs the actual verified edit by its author, not any change
/// that merely names it. A missing dependency is equally unable to vouch for the body.
pub(super) fn invalid_derived<'a>(items: impl Iterator<Item = &'a Item> + Clone) -> BTreeSet<u64> {
    let edits: HashMap<_, _> = items.clone().filter_map(|it| {
        let m = it.msg.as_ref().ok()?;
        let Body::Edit { target, .. } = &m.body else { return None };
        Some((it.id, (*target, m.sender_uid.as_str())))
    }).collect();
    items.filter_map(|it| {
        let by = it.cached_edit?;
        let m = it.msg.as_ref().ok()?;
        if !matches!(m.body, Body::Text { .. } | Body::Attachment(_)) {
            return None;
        }
        (!edits.get(&by).is_some_and(|(target, sender)| *target == it.id && *sender == m.sender_uid))
            .then_some(it.id)
    }).collect()
}

/// A message something rejected was applied to: not shown (it is fetched again).
pub(super) fn reject_change_target(it: &mut Item) {
    if it.msg.is_ok() {
        it.wipe();
        it.msg = Err(CHANGE_REJECTED.into());
    }
}

/// Deletes and history deletes among `items` by senders with the admin rights `render`
/// requires to remove others' messages.
fn admin_ids(items: &[Item], team: &Team) -> BTreeSet<u64> {
    items
        .iter()
        .filter_map(|it| {
            let m = it.msg.as_ref().ok()?;
            let allowed = match m.body {
                Body::Delete { .. } => !team.implicit,
                Body::DeleteHistory { .. } => true,
                _ => false,
            };
            (allowed && team.role(&format!("{}%{}", m.sender_uid, m.sender_eldest_seqno)) >= Role::Admin)
                .then_some(it.id)
        })
        .collect()
}

/// Only a verified history delete with the same authority as a cache
/// purge can invalidate the whole conversation in an open client.
pub(super) fn history_cutoff(items: &[Item], team: &Team) -> Option<u64> {
    let admins = admin_ids(items, team);
    items.iter().filter(|i| admins.contains(&i.id)).filter_map(|i| {
        match i.msg.as_ref().ok()?.body {
            Body::DeleteHistory { upto } if upto > 0 => Some(upto),
            _ => None,
        }
    }).max()
}

/// The superseders the server names for each boxed message.
fn server_supers(boxed: &[Value]) -> BTreeMap<u64, Vec<u64>> {
    boxed
        .iter()
        .filter_map(|b| {
            let id = msg_id(b)?;
            let s: Vec<u64> = chat::superseder_ids(std::slice::from_ref(b)).into_iter().collect();
            (!s.is_empty()).then_some((id, s))
        })
        .collect()
}

/// The retention purge of a conversation: below its expunge mark, and (an expire-after
/// policy) what is older than the policy allows.
fn retention_before(conv: &Conversation, now: i64) -> Option<i64> {
    match conv.retention.effective() {
        Some(chat::retention::Policy::Expire(age)) => {
            Some(now.saturating_sub(i64::try_from(age).unwrap_or(i64::MAX).saturating_mul(1000)))
        }
        _ => None,
    }
}

pub(super) fn retention_allows(conv: &Conversation, id: u64, ctime: i64, now: i64) -> bool {
    id >= conv.expunge_upto && retention_before(conv, now).is_none_or(|before| ctime >= before)
}

/// Whether `item` is the conversation's newest METADATA or HEADLINE message, which carries
/// its channel name or headline. Go never expunges those two (`applyExpunge`,
/// go/chat/storage/storage.go): no history delete, retention mark or age purges them.
pub(super) fn purge_exempt(conv: &Conversation, item: &Item) -> bool {
    item.msg.as_ref().is_ok_and(|m| {
        matches!(m.typ, chat::MT_METADATA | chat::MT_HEADLINE)
            && conv.summaries.iter().filter(|s| s.typ == m.typ).map(|s| s.msg_id).max() == Some(item.id)
    })
}

/// A durable purge is best effort, but rendering its old plaintext is never a fallback.
fn apply_retention(conv: &Conversation, items: &mut [Item], now: i64) {
    for item in items.iter_mut()
        .filter(|item| !retention_allows(conv, item.id, item.ctime, now) && !purge_exempt(conv, item))
    {
        msgcache::purge_item(item);
        if let Err(error) = &mut item.msg {
            use zeroize::Zeroize;
            error.zeroize();
            *error = "message expired by retention".into();
        }
    }
}

pub(super) fn retention_change(conv: &Conversation) -> Option<Change> {
    let before_ms = retention_before(conv, chat::now_ms());
    (conv.expunge_upto > 0 || before_ms.is_some()).then(|| Change::Purge {
        conv: conv.id.clone(),
        upto: conv.expunge_upto,
        before_ms,
    })
}

/// Purge `items` below the known purge mark, and those a known delete removes.
fn apply_known_deletes(conv: &Conversation, known: &msgcache::Known, items: &mut [Item]) {
    for it in items.iter_mut() {
        let deleted = known
            .deleted
            .get(&it.id)
            .is_some_and(|t| it.msg.as_ref().is_ok_and(|m| t.removes(&m.sender_uid)));
        if (it.id < known.purge_below && !purge_exempt(conv, it)) || deleted {
            msgcache::purge_item(it);
        }
    }
}

/// Tail sync verifies only IDs above the old high-water mark. Claim only
/// that suffix, even if the old range is evicted before the commit.
fn tail_coverage(lo: u64, top: u64, start: bool, hi: Option<u64>) -> Option<(u64, u64, bool)> {
    match hi {
        Some(h) if top <= h => None,
        Some(h) => Some((lo.max(h + 1), top, false)),
        None => Some((if start { 1 } else { lo }, top, start)),
    }
}

/// The range a page fetched below `before` covers (`more`: there is older history).
pub(super) fn covered_below(boxed: &[Value], before: u64, more: bool) -> Option<(u64, u64, bool)> {
    let top = before.checked_sub(1)?;
    if !more {
        return (top >= 1).then_some((1, top, true));
    }
    let min = boxed.iter().filter_map(msg_id).min()?;
    (min <= top).then_some((min, top, false))
}

impl Online {
    pub(super) fn apply_cached_retention(&self, conv: &Conversation, items: &mut [Item]) {
        let current = self.convs.lock().unwrap().get(&conv.id).cloned().unwrap_or_else(|| conv.clone());
        apply_retention(&current, items, chat::now_ms());
    }

    /// Whether a conversation may be cached: an active (or previewed) membership, and no
    /// retention policy that makes its messages explode.
    pub(super) fn cacheable(conv: &Conversation) -> bool {
        conv.forced_lifetime().is_none() && matches!(conv.member_status, 0 | 3 | 4)
    }

    /// The cache, if `conv` may be cached; a conversation that may not is deleted from it.
    pub(super) async fn cache_for(&self, conv: &Conversation) -> Option<Arc<msgcache::Cache>> {
        let c = self.store.cache().await?;
        if Self::cacheable(conv) {
            if let Some(change) = retention_change(conv) {
                self.cache_commit_with(vec![change], false).await;
            }
            return Some(c);
        }
        if c.with(|e| Ok(e.range(&conv.id).is_some())).unwrap_or(false) {
            self.cache_commit(vec![Change::Drop(conv.id.clone())]).await;
        }
        None
    }

    /// Commit cache changes (a failure is logged and deletes the cache: it is only an
    /// optimization).
    pub(super) async fn cache_commit(&self, changes: Vec<Change>) {
        let _ = self.store.cache_commit(changes).await;
    }

    /// [`Self::cache_commit`]; without `evict` only into free space under the cap (the
    /// search across all conversations: it never evicts history, see `cache.md` §5).
    pub(super) async fn cache_commit_with(&self, changes: Vec<Change>, evict: bool) {
        let _ = self.store.cache_commit_with(changes, evict).await;
    }

    fn ingest(conv: &Conversation, team: &Team, items: &[Item], boxed: &[Value], covered: Option<(u64, u64, bool)>) -> Ingest {
        Ingest {
            conv: conv.id.clone(),
            items: items.to_vec(),
            covered,
            server_supers: server_supers(boxed),
            admin: admin_ids(items, team),
            sanitize_only: false,
        }
    }

    /// Store verified items of `conv` (a page covering `covered`, or pushes).
    pub(super) async fn cache_items(
        &self,
        conv: &Conversation,
        team: &Team,
        items: &[Item],
        boxed: &[Value],
        covered: Option<(u64, u64, bool)>,
    ) {
        self.cache_items_with(conv, team, items, boxed, covered, true).await
    }

    /// [`Self::cache_items`]; without `evict` only into free space (see
    /// [`Self::cache_commit_with`]).
    pub(super) async fn cache_items_with(
        &self,
        conv: &Conversation,
        team: &Team,
        items: &[Item],
        boxed: &[Value],
        covered: Option<(u64, u64, bool)>,
        evict: bool,
    ) {
        if self.cache_for(conv).await.is_none() {
            return;
        }
        let mut changes = vec![Change::Ingest(Self::ingest(conv, team, items, boxed, covered))];
        changes.extend(retention_change(conv));
        self.cache_commit_with(changes, evict).await;
    }

    /// Purge what the cache knows was deleted (below its history-delete or retention mark,
    /// or deleted by a delete it saw) from messages just unboxed: every page from the server
    /// goes through this before it is stored or rendered.
    pub(super) async fn cache_purge_known(&self, conv: &Conversation, items: &mut [Item]) {
        self.apply_cached_retention(conv, items);
        if items.is_empty() {
            return;
        }
        let Some(cache) = self.store.cache().await else { return };
        let ids: BTreeSet<u64> = items.iter().map(|i| i.id).collect();
        let (c, id) = (cache.clone(), conv.id.clone());
        let Ok(known) = self.store.fenced(move || c.with(|e| Ok(e.known_deletes(&id, &ids)))).await else {
            return;
        };
        apply_known_deletes(conv, &known, items);
    }

    /// Messages fetched from the server get what the cache knows about them: those below its
    /// history-delete or retention mark, and those it saw deleted, are purged, and the cached
    /// superseders of the others
    /// (deletes, edits of messages older than the cached range) are returned to render them
    /// with, so a server that sends an old copy again cannot undo a change seen before.
    pub(super) async fn cache_known(&self, conv: &Conversation, items: &mut [Item]) -> Vec<Item> {
        let Some(cache) = self.store.cache().await else { return Vec::new() };
        let ids: BTreeSet<u64> = items.iter().map(|i| i.id).collect();
        let (c, id, want) = (cache.clone(), conv.id.clone(), ids.clone());
        let Ok(known) = self.store.fenced(move || c.with(|e| Ok(e.known_below(&id, &want)))).await else {
            return Vec::new();
        };
        apply_known_deletes(conv, &known, items);
        let mut known = known;
        let supers = std::mem::take(&mut known.supers).into_iter().filter(|r| !ids.contains(&r.id));
        let mut supers = msgcache::into_items(supers);
        // A change rejected now is not applied (the server's copies of its targets are
        // shown as they are), and the cache's copies of them become stubs.
        self.recheck_cached(conv, &mut supers).await;
        supers.retain(|i| i.msg.is_ok());
        supers
    }

    /// Cached items (or ones shown with cached changes) checked again against what is known
    /// of their senders now ([`refresh_flags`]); what it rejects, and what the cache applied
    /// of it to other messages, becomes stubs in the cache, fetched again when shown. Returns
    /// the senders and the rejected ids with their targets.
    pub(super) async fn recheck_cached(
        &self,
        conv: &Conversation,
        items: &mut [Item],
    ) -> (HashMap<String, User>, BTreeSet<u64>) {
        let users = self.senders(items).await;
        let ids = refresh_flags(items, &users);
        if !ids.is_empty() && self.cache_for(conv).await.is_some() {
            self.cache_commit(vec![Change::Unstore { conv: conv.id.clone(), ids: ids.clone() }]).await;
        }
        (users, ids)
    }

    /// A conversation changed (pushed): apply its retention, or forget it if it may no longer
    /// be cached (left, removed, exploding by policy).
    pub(super) async fn cache_conv_changed(&self, conv: &Conversation) {
        let Some(c) = self.store.cache().await else { return };
        if !c.with(|e| Ok(e.range(&conv.id).is_some())).unwrap_or(false) {
            return;
        }
        if !Self::cacheable(conv) {
            self.cache_commit(vec![Change::Drop(conv.id.clone())]).await;
        } else if let Some(ch) = retention_change(conv) {
            self.cache_commit(vec![ch]).await;
        }
    }

    /// Bring the cached range up to the newest message: fetch pages from the newest back to the
    /// cached top and verify only what is new. Returns whether the cache now reaches the newest
    /// message (the page can be read from it).
    pub(super) async fn sync_tail(&self, conv: &Conversation, cache: &Arc<msgcache::Cache>) -> Result<bool> {
        self.sync_tail_with(conv, cache, true).await
    }

    /// [`Self::sync_tail`]; without `evict` the new messages are stored only into free space.
    pub(super) async fn sync_tail_with(&self, conv: &Conversation, cache: &Arc<msgcache::Cache>, evict: bool) -> Result<bool> {
        let range = cache.with(|e| Ok(e.range(&conv.id))).ok().flatten();
        let hi = range.map(|r| r.1);
        let rpc = self.rpc().await?;
        let (mut boxed, mut next, mut start) = (Vec::new(), None, false);
        for pages in 1.. {
            let (page, n) = chat::get_thread(&rpc, &conv.id, PAGE, next.as_deref()).await?;
            let min = page.iter().filter_map(msg_id).min();
            boxed.extend(page);
            start = n.is_none();
            let reached = match hi {
                None => true,
                Some(h) => min.is_none_or(|m| m <= h.saturating_add(1)),
            };
            if reached || start || pages >= SYNC_PAGES {
                break;
            }
            next = n;
        }
        let ids: Vec<u64> = boxed.iter().filter_map(msg_id).collect();
        let (Some(&lo), Some(&top)) = (ids.iter().min(), ids.iter().max()) else {
            return Ok(false);
        };
        let covered = tail_coverage(lo, top, start, hi);
        let fresh: Vec<Value> = boxed
            .into_iter()
            .filter(|b| hi.is_none_or(|h| msg_id(b).is_some_and(|id| id > h)))
            .collect();
        let mut changes = Vec::new();
        if !fresh.is_empty() {
            let u = self.unbox(conv, &fresh).await?;
            changes.push(Change::Ingest(Self::ingest(conv, &u.team, &u.items, &fresh, covered)));
        }
        changes.extend(retention_change(conv));
        if !changes.is_empty() {
            self.cache_commit_with(changes, evict).await;
        }
        let now = cache.with(|e| Ok(e.range(&conv.id))).ok().flatten();
        Ok(now.is_some_and(|(_, h, _)| h >= top))
    }

    /// [`Self::cached_page`] for showing history: a cached page that cannot be completed (a
    /// refetch failed, or the server no longer returns a message it needs) is `None`, so the
    /// caller loads the page from the server instead. It is never shown with a gap, and a
    /// chat whose cache needs a message the server omits stays readable.
    pub(super) async fn cached_page_or_server(
        &self,
        conv: &Conversation,
        cache: &Arc<msgcache::Cache>,
        want: Want,
        n: usize,
    ) -> Result<Option<(Unboxed, CachedPage)>> {
        match self.cached_page(conv, cache, want, n).await {
            Err(e) if !self.store.closed() => {
                crate::log::failed(module_path!(), "completing a cached page (loading it from the server)", &e);
                Ok(None)
            }
            r => r,
        }
    }

    /// A page from the cache, ready to render: its stubs fetched and unboxed again, the
    /// senders' current state applied, checked against the thread index. `None` if the cache
    /// does not hold it.
    pub(super) async fn cached_page(
        &self,
        conv: &Conversation,
        cache: &Arc<msgcache::Cache>,
        want: Want,
        n: usize,
    ) -> Result<Option<(Unboxed, CachedPage)>> {
        let (c, id) = (cache.clone(), conv.id.clone());
        let page = self
            .store
            .fenced(move || c.with(|e| Ok(read_page(e, &id, want, n, chat::now_ms()))))
            .await;
        let Ok(Some(mut page)) = page else {
            return Ok(None);
        };
        let team = self.conv_team(conv, 0).await?;
        let fetch = std::mem::take(&mut page.fetch);
        self.refetch(conv, &mut page.items, &fetch, true).await?;
        page.fetch = fetch;
        let (users, _) = self.recheck_cached(conv, &mut page.items).await;
        self.check_history(conv, &team, &mut page.items).await;
        self.apply_cached_retention(conv, &mut page.items);
        let items = std::mem::take(&mut page.items);
        Ok(Some((Unboxed { items, team, users }, page)))
    }

    /// Fetch `ids` (with the superseders the server names) to replace what `items` holds of
    /// them, and store them (a failure that verifies now replaces its stub; a stripped edit's
    /// server copy is applied and stripped again). Failure or omission of a live root
    /// fails the page, so the GUI cannot acknowledge a tail with an unseen gap.
    async fn refetch(&self, conv: &Conversation, items: &mut Vec<Item>, fetch: &Refetch, evict: bool) -> Result<()> {
        let current = self.convs.lock().unwrap().get(&conv.id).cloned().unwrap_or_else(|| conv.clone());
        let mut fetch = fetch.clone();
        fetch.apply_retention(&current, chat::now_ms());
        if fetch.ids.is_empty() {
            return Ok(());
        }
        let fetched = match self.with_superseders(conv, &fetch.ids).await {
            Ok(boxed) => self.unbox(conv, &boxed).await.map(|u| (u, boxed)),
            Err(e) => Err(e),
        };
        let mut got = match fetched {
            Ok((mut u, boxed)) => {
                let present: BTreeSet<_> = u.items.iter().map(|item| item.id).collect();
                let current = self.convs.lock().unwrap().get(&conv.id).cloned().unwrap_or_else(|| conv.clone());
                let now = chat::now_ms();
                if fetch.required.iter().any(|(id, ctime)| !present.contains(id)
                    && retention_allows(&current, *id, ctime.unwrap_or(i64::MAX), now)) {
                    u.items.iter_mut().for_each(Item::wipe);
                    return Err(client_err("the server omitted a message needed for this cached page; retry the thread"));
                }
                let deleted = self.known_deleted_edits(conv, &fetch.needs).await;
                check_edits(&mut u.items, &fetch.needs, &deleted);
                // Apply the guard before caching, so an unavailable dependency cannot
                // make a fetched original the cache's new apparent current plaintext.
                require_edits(&mut u.items, &fetch.needs);
                self.cache_items_with(conv, &u.team, &u.items, &boxed, None, evict).await;
                std::mem::take(&mut u.items)
            }
            Err(e) => {
                crate::log::failed(module_path!(), "fetching messages the cache does not hold", &e);
                return Err(e);
            }
        };
        // Every stub with stripped edits ends up shown with them or as not available.
        require_edits(&mut got, &fetch.needs);
        let ids: BTreeSet<u64> = got.iter().map(|i| i.id).collect();
        items.retain_mut(|i| {
            let keep = !ids.contains(&i.id);
            if !keep {
                i.wipe();
            }
            keep
        });
        items.extend(got);
        Ok(())
    }

    /// The stripped edits in `needs` that a delete the cache remembers removes (by their
    /// sender, or an admin).
    async fn known_deleted_edits(&self, conv: &Conversation, needs: &BTreeMap<u64, Need>) -> BTreeSet<u64> {
        let Some(cache) = self.store.cache().await else { return BTreeSet::new() };
        let ids: BTreeSet<u64> = needs.values().flat_map(|n| n.edits.iter().map(|x| x.id)).collect();
        let (c, id) = (cache.clone(), conv.id.clone());
        let Ok(known) = self.store.fenced(move || c.with(|e| Ok(e.known_deletes(&id, &ids)))).await else {
            return BTreeSet::new();
        };
        needs
            .values()
            .flat_map(|n| &n.edits)
            .filter(|x| known.deleted.get(&x.id).is_some_and(|t| t.removes(&x.sender)))
            .map(|x| x.id)
            .collect()
    }

    /// The verified users who sent (or were the restricted bots of) `items`, as far as they
    /// load.
    async fn senders(&self, items: &[Item]) -> HashMap<String, User> {
        let me = self.me();
        let mut users = HashMap::from([(me.user.uid.clone(), me.user.clone())]);
        let uids: BTreeSet<String> = items
            .iter()
            .filter_map(|i| i.msg.as_ref().ok())
            .flat_map(|m| std::iter::once(m.sender_uid.clone()).chain(m.bot_uid.clone()))
            .filter(|u| !users.contains_key(u))
            .collect();
        let found = futures_util::future::join_all(uids.iter().map(|u| self.user(u))).await;
        for (uid, u) in uids.into_iter().zip(found) {
            if let Ok(u) = u {
                users.insert(uid, u);
            }
        }
        users
    }

    /// Failed messages `ids` of `conv` tried again through the path thread pages take: the
    /// cache's stubs with the stripped edits they need ([`refetch_ids`]; ids the cache does not
    /// hold are fetched as they are), fetched with the superseders the server names, unboxed,
    /// checked against the edits the cache knew ([`check_edits`], [`require_edits`]) and
    /// stored as a page is. Returns the items and their senders (with their current flags).
    pub(super) async fn refetch_failed(
        &self,
        conv: &Conversation,
        ids: &BTreeSet<u64>,
    ) -> Result<(Vec<Item>, HashMap<String, User>)> {
        let mut fetch = Refetch {
            ids: ids.iter().copied().collect(),
            needs: BTreeMap::new(),
            required: ids.iter().map(|&id| (id, None)).collect(),
        };
        if let Some(cache) = self.cache_for(conv).await {
            let (c, id, want) = (cache.clone(), conv.id.clone(), ids.clone());
            let r = self
                .store
                .fenced(move || {
                    c.with(|e| Ok(failed_refetch(e, &id, &want)))
                })
                .await;
            // Without what the cache knows of their edits, nothing is tried again.
            let Ok(f) = r else { return Ok((Vec::new(), HashMap::new())) };
            fetch = f;
        }
        let mut items = Vec::new();
        self.refetch(conv, &mut items, &fetch, true).await?;
        let (users, _) = self.recheck_cached(conv, &mut items).await;
        Ok((items, users))
    }

    /// The cursor after a cached page that ends at `top` (`hi`: the cached top): the next
    /// cached message, else whether the server has newer ones.
    pub(super) async fn cached_newer(&self, conv: &Conversation, top: u64, hi: u64) -> Result<Option<u64>> {
        if top < hi {
            return Ok(Some(top));
        }
        let fresh = self.refresh_conversation(&conv.id).await?;
        Ok((fresh.max_msgid > hi).then_some(hi))
    }

    /// A search page from the cache: up to [`SCAN_SPAN`] ids below `before`, the chunks opened
    /// on the process's blocking pool (each worker keeps its slot until it returns, and stops
    /// between chunks once the search is dropped), rendered as thread pages are. `None` if the
    /// cache does not hold them.
    pub(super) async fn cached_scan_page(
        &self,
        conv: &Conversation,
        cache: &Arc<msgcache::Cache>,
        before: u64,
        evict: bool,
        supers: &BTreeMap<u64, Item>,
    ) -> Result<Option<(ScanPage, Vec<Item>, u64)>> {
        let Some((lo, hi, start)) = cache.with(|e| Ok(e.range(&conv.id))).ok().flatten() else {
            return Ok(None);
        };
        if before <= lo || before > hi.saturating_add(1) {
            return Ok(None);
        }
        let from = before.saturating_sub(SCAN_SPAN).max(lo);
        let jobs = cache.with(|e| Ok(e.jobs(&conv.id, from, before - 1))).unwrap_or_default();
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let _cancel = chat::CancelOnDrop(cancelled.clone());
        let pool = chat::unbox_pool();
        let runs = jobs.into_iter().map(|job| {
            let (pool, cancelled, store) = (pool.clone(), cancelled.clone(), self.store.clone());
            async move {
                // The slot and the fence go with the worker: held until it returns, even if
                // this future is dropped first.
                let permit = pool.acquire_owned().await.map_err(client_err)?;
                let fence = store.fence().await?;
                let (block, version) = (job.block, job.version);
                let r = tokio::task::spawn_blocking(move || {
                    let (_permit, _fence) = (permit, fence);
                    if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
                        return Ok(Vec::new());
                    }
                    job.run()
                })
                .await
                .map_err(client_err)?;
                Ok::<_, Error>((block, version, r))
            }
        });
        let mut recs: Vec<Record> = Vec::new();
        for r in futures_util::future::join_all(runs).await {
            let (block, version, r) = r?;
            match r {
                Ok(v) => recs.extend(v.into_iter().filter(|r| (from..before).contains(&r.id))),
                Err(e) => {
                    if cache.with(|eng| Ok(eng.bad_block(&conv.id, block, version))).unwrap_or(false) {
                        crate::log::failed(module_path!(), "reading a message cache chunk", &e);
                    }
                    return Ok(None);
                }
            }
        }
        recs.sort_by_key(|r| r.id);
        let ids: BTreeSet<u64> = recs.iter().map(|r| r.id).collect();
        // What renders them: superseders (and theirs) from the cache.
        let mut have = ids.clone();
        let mut next = related_ids(&recs, &have);
        let c = cache.clone();
        let id = conv.id.clone();
        let extra = self
            .store
            .fenced(move || {
            c.with(|e| {
                let mut extra = Vec::new();
                for _ in 0..2 {
                    if next.is_empty() {
                        break;
                    }
                    have.extend(next.iter().copied());
                    let got = e.read_ids(&id, &next);
                    next = related_ids(&got, &have);
                    extra.extend(got);
                }
                Ok(extra)
            })
        })
        .await
        .unwrap_or_default();
        let raw = recs.len();
        let oldest = recs.iter().map(|r| r.ctime).filter(|&t| t > 0).min();
        // Exploding messages never match a search: they are left out. Messages the cache holds
        // no content of (failures, and messages whose newest edit it holds no text of) are
        // fetched again, as for thread pages.
        let fetch = refetch_ids(recs.iter().chain(&extra), |r| matches!(r.kind, Kind::Failed));
        let mut items: Vec<Item> = msgcache::into_items(recs.into_iter().chain(extra));
        self.refetch(conv, &mut items, &fetch, evict).await?;
        // The scan's own superseders apply too (those fetched again for it may not be cached).
        scan::add_supers(&mut items, supers);
        let team = self.conv_team(conv, 0).await?;
        let (users, _) = self.recheck_cached(conv, &mut items).await;
        self.apply_cached_retention(conv, &mut items);
        let messages: Vec<ChatMessage> = chat::render(&items, Some(&team), &users)
            .into_iter()
            .filter(|m| ids.contains(&m.id))
            .map(to_chat_message)
            .collect();
        // What can still change older messages goes on with the scan (as from server pages);
        // the scan's own superseders are pruned to the same floor.
        let floor = ids.first().copied().unwrap_or(from);
        let (carry, mut rest): (Vec<Item>, Vec<Item>) =
            items.into_iter().partition(|it| scan::applies_below(it, floor));
        rest.iter_mut().for_each(Item::wipe);
        let next = if from > lo {
            Some(from)
        } else if start {
            None
        } else {
            Some(lo)
        };
        Ok(Some((
            ScanPage {
                messages,
                raw,
                oldest,
                next,
            },
            carry,
            floor,
        )))
    }
}

/// What the cache holds (Settings, `kbcli cache-status`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CacheStatus {
    pub enabled: bool,
    pub bytes: u64,
    pub conversations: usize,
    pub messages: u64,
    /// The size cap (bytes): the user's setting, or the default.
    pub cap: u64,
    /// The cache is full: it had to evict history it would otherwise keep to stay under the
    /// cap, and is still near it (`docs/protocol/cache.md` §5)...
    pub full: bool,
    /// ... since this time (ms).
    pub full_since: Option<i64>,
    /// The vault file and the cache's directory (shown in Settings; never logged).
    pub vault: std::path::PathBuf,
    pub dir: std::path::PathBuf,
}

impl Client {
    /// The newest cached messages of `conv`, without the network (shown while [`Self::thread`]
    /// syncs): `None` if nothing is cached or this session has no conversation metadata
    /// yet. Rendered without the team (no bot labels yet), after enforcing retention.
    pub async fn thread_cached(&self, conv: &str) -> Result<Option<(Vec<ChatMessage>, Option<u64>)>> {
        let id = hex::decode(conv).map_err(client_err)?;
        let (store, cell, _) = self.current().await?;
        // A restart has no authoritative retention policy until its inbox metadata
        // arrives. Skip the optional fast preview rather than expose unknown-age text.
        let Some(online) = cell.get() else { return Ok(None) };
        let Some(conv) = online.convs.lock().unwrap().get(&id).cloned() else { return Ok(None) };
        let Some(cache) = online.cache_for(&conv).await else { return Ok(None) };
        // The rest runs inside the fence (taken after opening, which `close` may be waiting
        // to finish): a lock waits for it, and what it decrypted is not returned once the lock
        // has started.
        let _fence = store.fence().await?;
        let page = tokio::task::spawn_blocking(move || {
            cache.with(|e| Ok(read_page(e, &id, Want::Newest, THREAD_PAGE as usize, chat::now_ms())))
        })
        .await
        .map_err(client_err)?
        .unwrap_or(None);
        let Some(mut page) = page else { return Ok(None) };
        online.apply_cached_retention(&conv, &mut page.items);
        let shown = chat::render(&page.items, None, &HashMap::new());
        let parents: HashMap<u64, Option<Parent>> = shown.iter().map(|m| (m.id, quote(m))).collect();
        let msgs = shown
            .into_iter()
            .filter(|m| page.ids.contains(&m.id))
            .map(|s| {
                let reply = s.reply_to.map(|id| {
                    let p = parents.get(&id).cloned().flatten();
                    ReplyRef {
                        id,
                        warnings: p.as_ref().map(|p| p.2.clone()).unwrap_or_default(),
                        parent: p.map(|(who, text, _)| (who, text)),
                    }
                });
                let mut m = to_chat_message(s);
                m.reply_to = reply;
                m
            })
            .collect();
        if store.closed() {
            return Err(locked());
        }
        Ok(Some((msgs, page.older)))
    }

    /// Whether the cache is on and what it holds.
    pub async fn cache_status(&self) -> Result<CacheStatus> {
        let (store, _, _) = self.current().await?;
        let enabled = !store.read(|d| d.cache.off);
        let s = match store.cache().await {
            Some(c) => c.with(|e| Ok(e.status())).unwrap_or_default(),
            None => Default::default(),
        };
        // One statement each: a guard of the vault mutex lives to the end of its statement,
        // and `cache_dir` takes that mutex again (in one expression this deadlocked, and with it
        // every later vault write).
        let vault = store.vault.lock().unwrap().path().to_path_buf();
        let dir = store.cache_dir();
        Ok(CacheStatus {
            enabled,
            bytes: s.bytes,
            conversations: s.conversations,
            messages: s.messages,
            cap: store.read(|d| d.cache.cap()),
            full: s.full_since.is_some(),
            full_since: s.full_since,
            vault,
            dir,
        })
    }

    /// Set the message cache's size cap (bytes, [`msgcache::MIN_CAP`] to
    /// [`msgcache::MAX_CAP`]); in force at once (a lower cap evicts down to it now).
    pub async fn set_cache_cap(&self, cap: u64) -> Result<()> {
        let (store, _, _) = self.current().await?;
        store.set_cache_cap(cap).await
    }

    /// Turn the cache on or off. Off deletes its files and key at once.
    pub async fn set_cache_enabled(&self, on: bool) -> Result<()> {
        let (store, _, _) = self.current().await?;
        store.set_cache(on).await
    }

    /// Delete everything cached (and the key: a new one is made).
    pub async fn clear_cache(&self) -> Result<()> {
        let (store, _, _) = self.current().await?;
        store.remove_cache().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msgcache::Ingest;

    const ALICE: &str = "aa000000000000000000000000000019";
    const DEV: &str = "dd000000000000000000000000000018";

    fn item(id: u64, body: Body) -> Item {
        let typ = match body {
            Body::Text { .. } => chat::MT_TEXT,
            Body::Edit { .. } => chat::MT_EDIT,
            Body::Reaction { .. } => chat::MT_REACTION,
            Body::Delete { .. } => chat::MT_DELETE,
            _ => chat::MT_SYSTEM,
        };
        Item {
            id,
            ctime: 1_700_000_000_000 + id as i64,
            msg: Ok(chat::Message {
                id,
                ctime: 1_700_000_000_000 + id as i64,
                typ,
                sender_uid: ALICE.into(),
                sender_device: DEV.into(),
                sender_name: "alice".into(),
                device_name: "laptop".into(),
                revoked_later: false,
                past_incarnation: false,
                sender_eldest_seqno: 1,
                body,
                header_hash: [id as u8; 32],
                body_hash: Some([(id >> 8) as u8 ^ 0x55; 32]),
                prev: vec![],
                outbox_id: vec![],
                bot_uid: None,
            }),
            explode: None,
            sender: None,
            cached_edit: None,
        }
    }

    fn text(id: u64, s: &str) -> Item {
        item(id, Body::Text { body: s.into(), reply_to: None })
    }

    fn engine() -> (Engine, std::path::PathBuf) {
        let dir = std::env::temp_dir()
            .join(format!("kbcore-cached-{}", hex::encode(crate::crypto::random_bytes::<8>())))
            .join("v.cache");
        (Engine::open(&dir, &[3; 32], ALICE, 0).unwrap(), dir)
    }

    fn store(e: &mut Engine, items: Vec<Item>, covered: Option<(u64, u64, bool)>) {
        let ing = Ingest {
            conv: vec![1; 32],
            items,
            covered,
            ..Default::default()
        };
        let p = e.prepare(vec![Change::Ingest(ing)]).unwrap().unwrap();
        e.finish(p).unwrap();
    }

    #[test]
    fn history_cutoffs_require_a_verified_administrator_of_the_signing_incarnation() {
        let mut team = Team::default();
        let mut rows = vec![item(81, Body::DeleteHistory { upto: 80 })];
        team.members.insert(format!("{ALICE}%2"), Role::Admin);
        team.members.insert(format!("{ALICE}%1"), Role::Writer);
        assert_eq!(history_cutoff(&rows, &team), None);
        team.members.insert(format!("{ALICE}%1"), Role::Admin);
        assert_eq!(history_cutoff(&rows, &team), Some(80));
        rows[0].msg = Err("not verified".into());
        assert_eq!(history_cutoff(&rows, &team), None);
    }

    #[test]
    fn retention_drops_orphan_refetch_dependencies_but_keeps_shared_ones() {
        let mut conv = chat::tests::fixture().conv;
        let need = || Need {
            ctime: 1,
            applied: Some(30),
            edits: vec![Expected { id: 31, sender: ALICE.into(), header: [0; 32] }],
        };
        let mut fetch = Refetch {
            ids: vec![2, 3, 30, 31],
            required: BTreeMap::from([(2, Some(1)), (3, Some(1))]),
            needs: BTreeMap::from([(2, need()), (3, need())]),
        };
        conv.expunge_upto = 3;
        fetch.apply_retention(&conv, 10);
        assert_eq!(fetch.ids, [3, 30, 31]);
        assert_eq!(fetch.required.keys().copied().collect::<Vec<_>>(), [3]);
        assert_eq!(fetch.needs.keys().copied().collect::<Vec<_>>(), [3]);
        conv.expunge_upto = 4;
        fetch.apply_retention(&conv, 10);
        assert!(fetch.ids.is_empty());
        assert!(fetch.needs.is_empty());
    }

    #[test]
    fn retention_filters_cache_hits_and_reply_dependencies_without_a_successful_purge() {
        let (mut e, dir) = engine();
        let mut conv = chat::tests::fixture().conv;
        conv.id = vec![1; 32];
        conv.retention.conv = Some(chat::retention::Policy::Expire(10));
        conv.expunge_upto = 2;
        let mut rows = vec![text(1, "fresh but expunged"), text(2, "expired original"),
            item(3, Body::Text { body: "visible reply".into(), reply_to: Some(2) }),
            item(4, Body::Edit { target: 2, body: "must not resurrect expired text".into() })];
        for row in &mut rows {
            row.ctime = if row.id == 2 { 80_000 } else { 95_000 };
            row.msg.as_mut().unwrap().ctime = row.ctime;
        }
        store(&mut e, rows, Some((1, 4, true)));
        // Deliberately do not commit a purge: the render guard must independently
        // prevent a failed disk write from showing cached or derived plaintext.
        let mut page = read_page(&mut e, &conv.id, Want::Newest, 100, 100_000).unwrap();
        apply_retention(&conv, &mut page.items, 100_000);
        let shown = chat::render(&page.items, None, &HashMap::new());
        assert_eq!(shown.iter().map(|m| m.id).collect::<Vec<_>>(), [3]);
        assert_eq!(shown[0].text.as_deref(), Ok("visible reply"));
        assert!(!page.items.iter().any(|i| i.id == 2 && i.msg.as_ref().is_ok_and(|m| matches!(m.body, Body::Text { .. }))));
        assert_eq!(e.range(&conv.id), Some((1, 4, true)), "retention does not invent a history gap");
        assert!(e.read_ids(&conv.id, &BTreeSet::from([2])).iter().any(|r|
            matches!(&r.kind, Kind::Msg(m) if matches!(m.body, Body::Text { .. }))), "the backing cache was intentionally unpurged");
        msgcache::remove_dir(&dir).unwrap();
    }

    #[test]
    fn purges_keep_the_newest_channel_name_and_headline() {
        // As Go's applyExpunge: channels keep their names and headlines in teams whose
        // retention or history deletes have passed the messages that set them.
        let mut conv = chat::tests::fixture().conv;
        conv.retention.conv = Some(chat::retention::Policy::Expire(10));
        conv.expunge_upto = 50;
        let summary = |msg_id, typ| chat::Summary { msg_id, typ, tlf_name: String::new(), ctime: 0 };
        conv.summaries = vec![summary(7, chat::MT_METADATA), summary(9, chat::MT_HEADLINE)];
        let typed = |id, typ, body| {
            let mut it = item(id, body);
            it.msg.as_mut().unwrap().typ = typ;
            it
        };
        let mut items = vec![
            typed(3, chat::MT_METADATA, Body::Metadata { title: "old-name".into() }),
            typed(7, chat::MT_METADATA, Body::Metadata { title: "general".into() }),
            text(8, "expired text"),
            typed(9, chat::MT_HEADLINE, Body::Headline { headline: "team headline".into() }),
        ];
        apply_retention(&conv, &mut items, 1_800_000_000_000);
        let body = |id| items.iter().find(|i| i.id == id).unwrap().msg.as_ref().unwrap().body.clone();
        assert_eq!(body(7), Body::Metadata { title: "general".into() });
        assert_eq!(body(9), Body::Headline { headline: "team headline".into() });
        assert_eq!(body(3), Body::Deleted, "an older channel name is purged");
        assert_eq!(body(8), Body::Deleted);
    }

    #[test]
    fn pages_come_with_what_renders_them() {
        let (mut e, dir) = engine();
        let conv = [1u8; 32];
        // 1000 messages; 10 is quoted by 990; 20 was edited by 995, reacted to by 996, and the
        // reaction deleted by 997. 30 is exploding, 31 failed.
        let mut items: Vec<Item> = (1..=1000).map(|i| text(i, &format!("text {i}"))).collect();
        items[989] = item(990, Body::Text { body: "a reply".into(), reply_to: Some(10) });
        items[994] = item(995, Body::Edit { target: 20, body: "edited 20".into() });
        items[995] = item(996, Body::Reaction { target: 20, emoji: ":+1:".into() });
        items[996] = item(997, Body::Delete { targets: vec![996] });
        items[29].explode = Some(chat::Explode { lifetime: 60, generation: 1, etime: i64::MAX });
        items[30].msg = Err("bad".into());
        store(&mut e, items, Some((1, 1000, true)));

        let p = read_page(&mut e, &conv, Want::Newest, 50, 0).unwrap();
        assert_eq!(p.ids.len(), 50);
        assert_eq!((*p.ids.first().unwrap(), p.top, p.hi), (951, 1000, 1000));
        assert_eq!(p.older, Some(951));
        // The reply's parent is there to quote.
        assert!(p.items.iter().any(|i| i.id == 10));

        let p = read_page(&mut e, &conv, Want::Below(41), 50, 0).unwrap();
        assert_eq!(p.ids.iter().copied().collect::<Vec<_>>(), (1..=40).collect::<Vec<_>>());
        assert_eq!(p.older, None, "the beginning");
        assert_eq!(p.fetch.ids, vec![30, 31]);
        // Rendered as the whole thread renders them: edited, reaction removed.
        let shown = chat::render(&p.items, None, &HashMap::new());
        let m20 = shown.iter().find(|m| m.id == 20).unwrap();
        assert_eq!(m20.text.as_deref(), Ok("edited 20"));
        assert!(m20.reactions.is_empty());
        let all: Vec<Item> = {
            let (lo, hi, _) = e.range(&conv).unwrap();
            msgcache::into_items(e.read(&conv, lo, hi))
        };
        let whole = chat::render(&all, None, &HashMap::new());
        let w20 = whole.iter().find(|m| m.id == 20).unwrap();
        assert_eq!((&w20.text, &w20.reactions), (&m20.text, &m20.reactions));

        let p = read_page(&mut e, &conv, Want::Above(990), 50, 0).unwrap();
        assert_eq!((*p.ids.first().unwrap(), p.top), (991, 1000));
        // Pages outside the range are not served.
        assert!(read_page(&mut e, &conv, Want::Below(1002), 50, 0).is_none());
        assert!(read_page(&mut e, &conv, Want::Above(1000), 50, 0).is_none());
        msgcache::remove_dir(&dir).unwrap();
    }

    #[test]
    fn stubs_are_fetched_with_their_stripped_edits() {
        let (mut e, dir) = engine();
        let conv = [1u8; 32];
        store(&mut e, (1..=20).map(|i| text(i, &format!("text {i}"))).collect(), Some((1, 20, true)));
        // 5 is edited twice, then only the second edit is deleted: 5 is fetched again, with the
        // first edit (stripped, so the server's copy is needed to show it).
        store(&mut e, vec![item(21, Body::Edit { target: 5, body: "first".into() })], None);
        store(&mut e, vec![item(22, Body::Edit { target: 5, body: "second".into() })], None);
        store(&mut e, vec![item(23, Body::Delete { targets: vec![22] })], None);
        let p = read_page(&mut e, &conv, Want::Newest, 50, 0).unwrap();
        assert_eq!(p.fetch.ids, vec![5, 21]);
        assert!(!p.items.iter().any(|i| i.id == 5 || i.id == 21));
        msgcache::remove_dir(&dir).unwrap();
    }

    #[test]
    fn quoted_parents_and_search_fetch_what_the_cache_cannot_show() {
        let (mut e, dir) = engine();
        let conv = [1u8; 32];
        let mut items: Vec<Item> = (1..=200).map(|i| text(i, &format!("text {i}"))).collect();
        items[199] = item(200, Body::Text { body: "a reply".into(), reply_to: Some(5) });
        store(&mut e, items, Some((1, 200, true)));
        // 5's applied edit is deleted on its own: 5 is a stub, its first edit stripped.
        store(&mut e, vec![item(201, Body::Edit { target: 5, body: "first".into() })], None);
        store(&mut e, vec![item(202, Body::Edit { target: 5, body: "second".into() })], None);
        store(&mut e, vec![item(203, Body::Delete { targets: vec![202] })], None);
        // The newest page quotes 5: the parent is fetched again, with its stripped edit.
        let p = read_page(&mut e, &conv, Want::Newest, 50, 0).unwrap();
        assert!(!p.ids.contains(&5));
        assert_eq!(p.fetch.ids, vec![5, 201]);
        // Search uses the same rule (failures only: exploding messages never match).
        let (lo, hi, _) = e.range(&conv).unwrap();
        let recs = e.read(&conv, lo, hi);
        let r = refetch_ids(recs.iter(), |r| matches!(r.kind, Kind::Failed));
        assert_eq!(r.ids, vec![5, 201]);
        let n = &r.needs[&5];
        assert_eq!(n.edits, vec![Expected { id: 201, sender: ALICE.into(), header: [201; 32] }]);
        // Retrying failures when a sender's chain moved takes the same rule: the stub comes
        // with the edit it needs (so its original text is never shown alone); an id the cache
        // does not hold is fetched as it is; verified copies are left alone.
        let f = failed_refetch(&mut e, &conv, &BTreeSet::from([5, 7, 999]));
        assert_eq!(f.ids, vec![5, 201, 999]);
        assert_eq!(f.needs[&5].edits, n.edits);
        msgcache::remove_dir(&dir).unwrap();
    }

    #[test]
    fn a_target_without_its_edits_is_not_shown() {
        let expect = |id: u64| Expected { id, sender: ALICE.into(), header: [id as u8; 32] };
        let needs = BTreeMap::from([(5, Need { ctime: 7, edits: vec![expect(21), expect(22)], applied: None })]);
        let edit = |id: u64| item(id, Body::Edit { target: 5, body: format!("edit {id}") });
        let check = |items: &mut Vec<Item>| {
            check_edits(items, &needs, &BTreeSet::new());
            require_edits(items, &needs);
            items.iter().find(|i| i.id == 5).map(|i| i.msg.is_ok())
        };
        assert_eq!(check(&mut vec![text(5, "original"), edit(21), edit(22)]), Some(true));
        assert_eq!(check(&mut vec![text(5, "original"), edit(21)]), Some(false), "an edit missing");
        let mut bad = edit(22);
        bad.msg = Err("bad signature".into());
        let mut items = vec![text(5, "original"), edit(21), bad];
        assert_eq!(check(&mut items), Some(false), "an edit that does not verify");
        assert!(items.iter().find(|i| i.id == 5).unwrap().msg.as_ref().unwrap_err().contains("not available"));
        // Another verified message under the edit's id (ids are not signed): refused, and not
        // stored as the edit.
        let mut other_header = edit(22);
        if let Ok(m) = &mut other_header.msg {
            m.header_hash = [99; 32];
        }
        let mut items = vec![text(5, "original"), edit(21), other_header];
        assert_eq!(check(&mut items), Some(false), "another header");
        assert!(items.iter().find(|i| i.id == 22).unwrap().msg.is_err());
        let mut other_target = vec![text(5, "original"), edit(21), item(22, Body::Edit { target: 6, body: "x".into() })];
        assert_eq!(check(&mut other_target), Some(false), "an edit of another message");
        let mut other_kind = vec![text(5, "original"), edit(21), item(22, Body::Text { body: "x".into(), reply_to: None })];
        assert_eq!(check(&mut other_kind), Some(false), "not an edit");
        let mut by_bob = edit(22);
        if let Ok(m) = &mut by_bob.msg {
            m.sender_uid = "bb".repeat(16);
        }
        assert_eq!(check(&mut vec![text(5, "original"), edit(21), by_bob]), Some(false), "another sender");
        // Without its body: deleted since only with proof (the server also leaves bodies out).
        let bodiless = || {
            let mut d = edit(22);
            if let Ok(m) = &mut d.msg {
                m.body = Body::Deleted;
            }
            d
        };
        assert_eq!(check(&mut vec![text(5, "original"), edit(21), bodiless()]), Some(false), "no proof");
        let mut bob_delete = item(30, Body::Delete { targets: vec![22] });
        if let Ok(m) = &mut bob_delete.msg {
            m.sender_uid = "bb".repeat(16);
        }
        assert_eq!(
            check(&mut vec![text(5, "original"), edit(21), bodiless(), bob_delete]),
            Some(false),
            "a delete by someone else"
        );
        let delete = item(30, Body::Delete { targets: vec![22] });
        assert_eq!(check(&mut vec![text(5, "original"), edit(21), bodiless(), delete]), Some(true), "its sender's delete");
        let mut items = vec![text(5, "original"), edit(21), bodiless()];
        check_edits(&mut items, &needs, &BTreeSet::from([22]));
        require_edits(&mut items, &needs);
        assert!(items.iter().find(|i| i.id == 5).unwrap().msg.is_ok(), "a delete the cache remembers");
        // The target itself left out by the server, or the fetch failed: a placeholder, so a
        // quote never fetches the original.
        let mut items = vec![edit(21), edit(22)];
        assert_eq!(check(&mut items), Some(false));
        let mut none = Vec::new();
        assert_eq!(check(&mut none), Some(false));
        assert_eq!((none[0].id, none[0].ctime), (5, 7));
    }

    #[test]
    fn cached_derived_bodies_need_the_actual_authorized_edit() {
        let mut applied = text(5, "derived from rejected edit");
        applied.cached_edit = Some(21);
        let mut rejected = item(21, Body::Edit { target: 5, body: "bad".into() });
        rejected.msg = Err("revoked sender".into());
        let raw = text(6, "unrelated original");
        let mut forged = item(22, Body::Edit { target: 6, body: "forgery".into() });
        forged.msg = Err("revoked sender".into());
        let mut newer = text(7, "newer valid edit");
        newer.cached_edit = Some(25);
        let valid = item(25, Body::Edit { target: 7, body: "newer valid edit".into() });
        let mut older_bad = item(24, Body::Edit { target: 7, body: "older".into() });
        older_bad.msg = Err("revoked sender".into());
        let mut missing = text(8, "unverified dependency");
        missing.cached_edit = Some(99);
        let mut wrong_author = text(9, "unverified author");
        wrong_author.cached_edit = Some(26);
        let mut other = item(26, Body::Edit { target: 9, body: "wrong author".into() });
        other.msg.as_mut().unwrap().sender_uid = "bob".into();
        let mut gone = item(10, Body::Deleted);
        gone.cached_edit = Some(21);
        let mut items = vec![applied, rejected, raw, forged, newer, valid, older_bad, missing, wrong_author, other, gone];
        let ids = refresh_flags(&mut items, &HashMap::new());
        assert_eq!(ids, BTreeSet::from([5, 8, 9]));
        let get = |id| items.iter().find(|it| it.id == id).unwrap();
        assert_eq!(get(5).cached_edit, Some(21));
        assert!(get(6).msg.is_ok(), "a forged claim never invalidates a raw target");
        assert!(get(7).msg.is_ok(), "an older rejected edit cannot invalidate a newer valid edit");
        assert!(matches!(&get(10).msg, Ok(m) if matches!(m.body, Body::Deleted)));
    }

    #[test]
    fn an_applied_edit_refetch_requires_the_targets_author_and_cached_identity() {
        let mut other = item(21, Body::Edit { target: 5, body: "not the author's edit".into() });
        other.msg.as_mut().unwrap().sender_uid = "bob".into();
        let needs = BTreeMap::from([(5, Need {
            ctime: 7, applied: Some(21),
            edits: vec![Expected { id: 21, sender: "bob".into(), header: [21; 32] }],
        })]);
        let mut items = vec![text(5, "original"), other];
        check_edits(&mut items, &needs, &BTreeSet::new());
        require_edits(&mut items, &needs);
        assert!(items[0].msg.is_err(), "an applied dependency must be the target author's edit");
        assert_eq!(items[0].cached_edit, Some(21));
        // Missing cached header identity cannot be replaced by any signed message the
        // server happens to put under the remembered id.
        let missing = BTreeMap::from([(5, Need { ctime: 7, applied: Some(21), edits: vec![] })]);
        let mut items = vec![text(5, "original"), item(21, Body::Edit { target: 5, body: "unbound edit".into() })];
        require_edits(&mut items, &missing);
        assert!(items[0].msg.is_err());
        assert_eq!(items[0].cached_edit, Some(21));
    }

    #[test]
    fn a_newer_verified_author_edit_can_replace_a_rejected_applied_edit() {
        let expected = |id| Expected { id, sender: ALICE.into(), header: [id as u8; 32] };
        let needs = BTreeMap::from([(5, Need { ctime: 7, applied: Some(21), edits: vec![expected(21)] })]);
        let newer = item(22, Body::Edit { target: 5, body: "new valid text".into() });
        let mut items = vec![text(5, "original"), newer.clone()];
        check_edits(&mut items, &needs, &BTreeSet::new());
        require_edits(&mut items, &needs);
        assert!(items[0].msg.is_ok(), "a newer authorized edit supplies the current text");
        // A known still-newer edit cannot be skipped, nor can another author's edit recover
        // a rejected prerequisite merely by claiming the target.
        let needs = BTreeMap::from([(5, Need { ctime: 7, applied: Some(21), edits: vec![expected(21), expected(23)] })]);
        let mut items = vec![text(5, "original"), newer.clone()];
        require_edits(&mut items, &needs);
        assert!(items[0].msg.is_err(), "the known latest edit still has to verify");
        let mut other = newer;
        other.msg.as_mut().unwrap().sender_uid = "bob".into();
        let mut items = vec![text(5, "original"), other];
        require_edits(&mut items, &needs);
        assert!(items[0].msg.is_err(), "another author cannot replace the applied prerequisite");
    }

    #[test]
    fn deleting_an_invalidated_applied_edit_still_requires_the_older_fallback() {
        let (mut e, dir) = engine();
        let conv = vec![1; 32];
        store(&mut e, vec![
            text(5, "original"),
            item(21, Body::Edit { target: 5, body: "older".into() }),
            item(22, Body::Edit { target: 5, body: "newest".into() }),
        ], Some((1, 22, true)));
        let p = e.prepare(vec![Change::Unstore { conv: conv.clone(), ids: BTreeSet::from([5, 22]) }]).unwrap().unwrap();
        e.finish(p).unwrap();
        // Deleting an edit while its derived target is already a failure stub must not
        // hide the older stripped edits required to recover that target.
        store(&mut e, vec![item(23, Body::Delete { targets: vec![22] })], None);
        let page = read_page(&mut e, &conv, Want::Below(6), 1, 0).unwrap();
        let needs = &page.fetch.needs;
        assert_eq!(needs[&5].applied, Some(22));
        assert!(needs[&5].edits.iter().any(|e| e.id == 21));
        let gone = item(22, Body::Deleted);
        let mut items = vec![text(5, "original must not return"), gone.clone()];
        check_edits(&mut items, needs, &BTreeSet::from([22]));
        require_edits(&mut items, needs);
        assert!(items[0].msg.is_err(), "deleting the newest edit cannot skip an older author edit");
        assert_eq!(items[0].cached_edit, Some(22));
        let mut items = vec![
            text(5, "original"), gone,
            item(21, Body::Edit { target: 5, body: "verified older fallback".into() }),
        ];
        check_edits(&mut items, needs, &BTreeSet::from([22]));
        require_edits(&mut items, needs);
        assert!(items[0].msg.is_ok(), "a verified older fallback permits the normal render path");
        drop(page);
        drop(e);
        msgcache::remove_dir(&dir).unwrap();
    }

    #[test]
    fn an_out_of_page_edit_is_loaded_and_a_missing_identity_stays_required() {
        let (mut e, dir) = engine();
        let conv = vec![1; 32];
        let mut edited = text(5, "current text");
        edited.cached_edit = Some(1001);
        // Even if supers is missing the link, the applied provenance names the dependency.
        assert_eq!(related_ids(&[Record::from_item(&edited)], &BTreeSet::from([5])), BTreeSet::from([1001]));
        store(&mut e, vec![edited], Some((1, 1002, true)));
        let page = read_page(&mut e, &conv, Want::Below(6), 1, 0).unwrap();
        assert!(page.fetch.ids.contains(&1001));
        assert_eq!(page.fetch.needs[&5].applied, Some(1001));
        let mut original = vec![text(5, "original must not return")];
        require_edits(&mut original, &page.fetch.needs);
        assert!(original[0].msg.is_err());
        assert_eq!(original[0].cached_edit, Some(1001));
        let rec = Record::from_item(&original[0]);
        assert_eq!(rec.edited_by, 1001, "a subsequent cache load still knows the missing dependency");
        let next = refetch_ids(std::iter::once(&rec), |_| true);
        assert_eq!(next.needs[&5].applied, Some(1001));
        msgcache::remove_dir(&dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_saved_cap_is_enforced_when_the_cache_opens() {
        use crate::vault::{CacheState, KdfParams, Vault, VaultState};
        let base = std::env::temp_dir().join(format!("kbcore-capopen-{}", hex::encode(crate::crypto::random_bytes::<8>())));
        let path = base.join("v.bin");
        std::fs::create_dir_all(&base).unwrap();
        // A cache filled under a large cap (as if a lower cap was saved, then the process
        // stopped before evicting).
        let key = [3u8; 32];
        let mut e = Engine::open(&msgcache::dir_for(&path), &key, ALICE, 0).unwrap();
        let items: Vec<Item> = (1..=3000).map(|i| text(i, &format!("text number {i}"))).collect();
        let ing = Ingest { conv: vec![1; 32], items, covered: Some((1, 3000, true)), ..Default::default() };
        let p = e.prepare(vec![Change::Ingest(ing)]).unwrap().unwrap();
        let generation = p.generation();
        e.finish(p).unwrap();
        let used = e.status().bytes;
        drop(e);
        let st = VaultState {
            uid: ALICE.into(),
            cache: CacheState {
                key: crate::vault::SecretString::new(hex::encode(key)),
                generation,
                ..Default::default()
            },
            ..Default::default()
        };
        let fast = KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
        drop(Vault::create_with(&path, "password1", &st, fast).unwrap());
        let c = Client::new(path.clone());
        c.unlock("password1").await.unwrap();
        let store = match &*c.shared.state.lock().await {
            Lock::Unlocked { store, .. } => store.clone(),
            Lock::Locked => panic!("locked"),
        };
        let cap = used / 2;
        *store.test_cap.lock().unwrap() = Some(cap);
        let cache = store.cache().await.expect("opens");
        let s = cache.with(|e| Ok(e.status())).unwrap();
        assert!(s.bytes <= cap, "{} > {cap}", s.bytes);
        assert!(s.full_since.is_some());
        assert!(store.read(|d| d.cache.generation) > generation, "committed");
        c.lock().await;
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn overlapping_tail_sync_leaves_uncached_history_for_the_next_server_page() {
        let (mut e, dir) = engine();
        let conv = [1u8; 32];
        store(&mut e, (251..=260).map(|id| text(id, "suffix")).collect(), Some((251, 260, false)));
        // A tail refresh fetches the last hundred, then another overlaps and adds ten.
        for top in [260, 270] {
            let hi = e.range(&conv).unwrap().1;
            let fresh = (hi + 1..=top).map(|id| text(id, "new")).collect();
            if let Some(covered) = tail_coverage(top - 99, top, false, Some(hi)) {
                store(&mut e, fresh, Some(covered));
            }
            assert_eq!(e.range(&conv), Some((251, top, false)));
            let page = read_page(&mut e, &conv, Want::Newest, 100, 0).unwrap();
            assert_eq!(page.older, Some(251));
            assert!(read_page(&mut e, &conv, Want::Below(251), 100, 0).is_none());
        }
        // Losing the previous range before commit cannot create earlier coverage either.
        assert_eq!(tail_coverage(1, 80, true, Some(70)), Some((71, 80, false)));
        assert_eq!(tail_coverage(10, 80, true, None), Some((1, 80, true)));
        msgcache::remove_dir(&dir).unwrap();
    }

    #[test]
    fn cursor_below_the_range_goes_to_the_server() {
        let (mut e, dir) = engine();
        let conv = [1u8; 32];
        store(&mut e, (500..=600).map(|i| text(i, "x")).collect(), Some((500, 600, false)));
        let p = read_page(&mut e, &conv, Want::Below(520), 100, 0).unwrap();
        assert_eq!(p.older, Some(500));
        assert!(read_page(&mut e, &conv, Want::Below(500), 100, 0).is_none());
        assert_eq!(covered_below(&[], 500, false), Some((1, 499, true)));
        assert_eq!(covered_below(&[], 1, false), None);
        msgcache::remove_dir(&dir).unwrap();
    }

    #[test]
    fn warnings_follow_what_is_known_now() {
        use crate::user::{Device, KeyInfo, KeyStatus};
        let mut items = vec![text(1, "hi"), text(2, "hi")];
        if let Ok(m) = &mut items[1].msg {
            m.sender_eldest_seqno = 5;
        }
        let kid = crate::crypto::SigningKey::from_seed(&[1; 32]).kid();
        let mut u = User {
            uid: ALICE.into(),
            username: "alice".into(),
            subchain_start: 1,
            ..Default::default()
        };
        u.keys.insert(
            kid.clone(),
            KeyInfo {
                kid: kid.clone(),
                sibkey: true,
                status: KeyStatus::Active,
                parent: None,
                delegated_ctime: 0,
                revoked_at: None,
            },
        );
        u.devices.insert(DEV.into(), Device { id: DEV.into(), ..Default::default() });
        u.kid_to_device.insert(kid.clone(), DEV.into());
        let mut users = HashMap::from([(ALICE.to_string(), u.clone())]);
        refresh_flags(&mut items, &users);
        let flags = |items: &[Item]| {
            items
                .iter()
                .map(|i| {
                    let m = i.msg.as_ref().unwrap();
                    (m.revoked_later, m.past_incarnation)
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(flags(&items), vec![(false, false), (false, false)]);
        // The device was revoked since, and the account reset after an incarnation at seqno 5.
        let k = users.get_mut(ALICE).unwrap().keys.get_mut(&kid).unwrap();
        k.status = KeyStatus::Revoked;
        k.revoked_at = Some((9, 1_800_000_000));
        users.get_mut(ALICE).unwrap().past.push(User {
            subchain_start: 5,
            ..Default::default()
        });
        refresh_flags(&mut items, &users);
        assert_eq!(flags(&items), vec![(true, false), (false, true)]);
    }
}
