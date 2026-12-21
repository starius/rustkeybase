//! Pending work for one conversation. When pushes outrun the worker keep
//! only the ID bounds and fetch the actual records a page at a time.
use super::*;
use std::borrow::Cow;

const MAX_BOXED: usize = 32;
const MAX_REPLAY: u64 = 10 * PAGE as u64;

enum Messages {
    Live(Vec<Value>),
    Fetch { first: u64, last: u64 },
    Reload,
}

impl Default for Messages {
    fn default() -> Self {
        Self::Live(Vec::new())
    }
}

#[derive(Default)]
pub(super) struct Batch {
    metadata: bool,
    messages: Messages,
    /// Absolute local deadlines captured before any queue or retry wait.
    expiries: Mutex<BTreeMap<u64, i64>>,
}

impl Batch {
    pub(super) fn has_messages(&self) -> bool {
        !matches!(&self.messages, Messages::Live(v) if v.is_empty())
    }

    pub(super) fn pending(&self) -> bool {
        self.metadata || self.has_messages()
    }

    pub(super) fn push(&mut self, boxed: Option<Value>) {
        let Some(boxed) = boxed else {
            self.metadata = true;
            return;
        };
        let Some(id) = msg_id(&boxed).filter(|id| *id != 0) else {
            self.messages = Messages::Reload;
            return;
        };
        if matches!(self.messages, Messages::Reload) { return; }
        self.record_expiries(std::slice::from_ref(&boxed), chat::now_ms());
        let (first, last) = match &mut self.messages {
            Messages::Reload => return,
            Messages::Live(v) if v.len() < MAX_BOXED => {
                v.push(boxed);
                return;
            }
            Messages::Live(v) => v.iter().filter_map(msg_id)
                .fold((id, id), |(lo, hi), i| (lo.min(i), hi.max(i))),
            Messages::Fetch { first, last } => (id.min(*first), id.max(*last)),
        };
        self.messages = if last - first < MAX_REPLAY {
            Messages::Fetch { first, last }
        } else {
            // Do not turn a sparse jump or long outage into an unbounded history scan.
            Messages::Reload
        };
    }

    /// Take one bounded turn, leaving any remainder queued behind other busy chats.
    pub(super) fn take_page(&mut self) -> Self {
        let mut batch = std::mem::take(self);
        match &mut batch.messages {
            Messages::Live(v) => {
                v.sort_by_key(msg_id);
                v.dedup_by_key(|b| msg_id(b));
            }
            Messages::Fetch { first, last } if *last - *first >= u64::from(PAGE) => {
                let next = *first + u64::from(PAGE);
                self.messages = Messages::Fetch { first: next, last: *last };
                *self.expiries.get_mut().unwrap() = batch.expiries.get_mut().unwrap().split_off(&next);
                *last = next - 1;
            }
            _ => {}
        }
        batch
    }

    pub(super) fn refresh_cache(&self) -> bool {
        self.metadata || self.reload()
    }

    pub(super) fn reload(&self) -> bool {
        matches!(self.messages, Messages::Reload)
    }

    fn record_expiries(&self, boxed: &[Value], received: i64) {
        let mut expiries = self.expiries.lock().unwrap();
        for boxed in boxed {
            if let (Some(id), Some(explode)) = (msg_id(boxed), chat::explode_of(boxed, received)) {
                expiries.entry(id).and_modify(|at| *at = (*at).min(explode.etime)).or_insert(explode.etime);
            }
        }
    }

    pub(super) fn expiries(&self) -> BTreeMap<u64, i64> {
        self.expiries.lock().unwrap().clone()
    }

    pub(super) async fn records(&self, online: &Online, conv: &[u8]) -> Result<Cow<'_, [Value]>> {
        match &self.messages {
            Messages::Live(v) => Ok(Cow::Borrowed(v)),
            Messages::Reload => Ok(Cow::Borrowed(&[])),
            Messages::Fetch { first, last } => {
                let ids: Vec<_> = (*first..=*last).collect();
                let mut boxed = chat::get_messages(&online.rpc().await?, conv, &ids).await?;
                self.record_expiries(&boxed, chat::now_ms());
                boxed.sort_by_key(msg_id);
                if !boxed.iter().map(msg_id).eq(ids.into_iter().map(Some)) {
                    return Err(client_err("incomplete live message range"));
                }
                Ok(Cow::Owned(boxed))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msgpack::map;

    #[test]
    fn overload_retains_only_bounds_and_never_scans_an_arbitrary_id_span() {
        let push = |id: u64| Some(map([("serverHeader", map([("messageID", id.into())]))]));
        let mut batch = Batch::default();
        for id in (1..=MAX_REPLAY).rev() { batch.push(push(id)); }
        batch.push(None);
        assert!(matches!(batch.messages, Messages::Fetch { first: 1, last: MAX_REPLAY }));
        let page = batch.take_page();
        assert!(page.refresh_cache());
        assert!(batch.pending() && !batch.refresh_cache());
        batch.push(push(u64::MAX));
        assert!(batch.take_page().reload());
        assert!(!batch.pending());
    }

    #[test]
    fn queued_replay_pages_and_repeated_receipts_keep_the_first_absolute_expiry() {
        let exploding = |id: u64| map([
            ("clientHeader", map([("em", map([("l", 30.into()), ("g", 1.into())]))])),
            ("serverHeader", map([("messageID", id.into()), ("ctime", 1_000.into()), ("n", 1_000.into())])),
        ]);
        let mut live = Batch::default();
        let before = chat::now_ms();
        live.push(Some(exploding(1)));
        let after = chat::now_ms();
        let captured = live.expiries()[&1];
        assert!(captured >= before + 30_000 && captured <= after + 30_000);
        live.record_expiries(&[exploding(1)], after + 90_000);
        assert_eq!(live.expiries()[&1], captured, "production push capture survives a later receipt");
        let mut batch = Batch::default();
        for id in 1..=150 {
            let boxed = exploding(id);
            batch.record_expiries(std::slice::from_ref(&boxed), 10_000);
            batch.push(Some(boxed));
        }
        let page = batch.take_page();
        assert_eq!(page.expiries().len(), PAGE as usize);
        assert_eq!(batch.expiries().len(), 50);
        page.record_expiries(&[exploding(1)], 45_000);
        assert_eq!(page.expiries()[&1], 40_000, "retrying after expiry cannot restart the lifetime");
        assert_eq!(batch.expiries()[&150], 40_000, "queue waits retain receipt-time deadlines");
    }
}
