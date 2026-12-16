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
                && let Some(page) = self.cached_scan_page(&conv, &cache, c).await?
            {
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
        let floor = ids.first().copied().unwrap_or(0);
        let gone: Vec<u64> = scan
            .supers
            .iter()
            .filter(|(_, it)| {
                !it.msg.as_ref().is_ok_and(|m| {
                    let delete = matches!(m.body, chat::Body::Delete { .. } | chat::Body::DeleteHistory { .. });
                    let applies = matches!(m.body, chat::Body::DeleteHistory { .. })
                        || chat::targets(m).iter().any(|t| *t < floor);
                    applies && (it.explode.is_none() || delete)
                })
            })
            .map(|(id, _)| *id)
            .collect();
        for id in gone {
            if let Some(mut it) = scan.supers.remove(&id) {
                it.wipe();
            }
        }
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
