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
        })
    }

    /// The next page of a scan, or `None` once the beginning was reached.
    pub async fn scan_page(&self, scan: &mut Scan) -> Result<Option<ScanPage>> {
        let o = self.online().await?;
        o.guard(timed("search page", o.scan_page(scan))).await
    }
}

impl Online {
    async fn scan_page(&self, scan: &mut Scan) -> Result<Option<ScanPage>> {
        if scan.done {
            return Ok(None);
        }
        let conv = self.conversation(&scan.conv).await?;
        // The cached range first (synced with the newest messages when the scan starts there),
        // then the server below it; what the server sends is stored.
        if let Some(cache) = self.cache_for(&conv).await {
            if scan.cursor.is_none() {
                let _ = cache.with(|e| {
                    e.touch(&conv.id, chat::now_ms());
                    Ok(())
                });
                if self.sync_tail(&conv, &cache).await?
                    && let Some((_, hi, _)) = cache.with(|e| Ok(e.range(&conv.id))).ok().flatten()
                {
                    scan.cursor = Some(hi + 1);
                }
            }
            if let Some(c) = scan.cursor
                && let Some((page, carry, floor)) = self.cached_scan_page(&conv, &cache, c).await?
            {
                // Its deletes and edits of older messages apply to the pages below it, as a
                // server page's do; what was carried here and has passed its targets goes.
                for it in carry {
                    if let Some(mut old) = scan.supers.insert(it.id, it) {
                        old.wipe();
                    }
                }
                prune(&mut scan.supers, floor);
                scan.cursor = page.next;
                scan.done = page.next.is_none();
                return Ok(Some(page));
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
        self.cache_items(&conv, &page.team, &page.items, &boxed, covered).await;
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
        Ok(Some(ScanPage {
            messages,
            raw: boxed.len(),
            oldest,
            next,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
                header_hash: [0; 32],
                body_hash: None,
                prev: vec![],
                outbox_id: vec![],
                bot_uid: None,
            }),
            explode: exploding.then_some(chat::Explode { lifetime: 60, generation: 1, etime: i64::MAX }),
            sender: None,
        }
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
