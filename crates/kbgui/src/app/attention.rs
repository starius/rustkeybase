//! Orange attention is separate from total unread messages. Server desktop badges cover
//! unloaded history; authenticated live evidence covers the interval before a badge push.
use super::*;
use std::collections::{BTreeMap, HashSet};

const MAX_LIVE_MENTIONS: usize = 128;
const REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct State {
    live: HashMap<ConvId, Live>,
    invalid_badges: HashMap<ConvId, u64>,
    refresh: bool,
    request: Option<u64>,
    badge_at: HashMap<ConvId, u64>,
    failures: u8,
    cooldown: Option<Instant>,
}

#[derive(Default)]
struct Live {
    last: MsgId,
    at: u64,
    mentions: BTreeMap<MsgId, (bool, bool, Option<i64>)>,
}

impl App {
    pub fn chat_has_attention(&self, chat: &ConvSummary) -> bool {
        // Badge totals may settle attention before a newer read-marker summary.
        // Unlike the title's bold state, a zero must still retire stale dots.
        let unread = chat.unread_total.map_or(chat.unread || chat.unread_count > 0, |total| total > 0)
            || self.live_unread(chat) || self.scheduled_unread(&chat.id) > 0;
        if chat.muted || chat.left || chat.error.is_some() || !unread {
            return false;
        }
        match chat.notifications.desktop {
            NotificationMode::Never => false,
            NotificationMode::AnyActivity => true,
            NotificationMode::Mentions => {
                if self.scheduled_unread(&chat.id) > 0 {
                    return true;
                }
                // An optimistic marker's count is an estimate of all loaded messages,
                // not a desktop-notifying count. Never treat it as mention evidence.
                let authoritative = !self.attention.invalid_badges.contains_key(&chat.id)
                    && self
                        .reads
                        .get(&chat.id)
                        .is_none_or(|read| read.intent.is_none())
                    && chat.unread_count > 0;
                authoritative
                    || self.attention.live.get(&chat.id).is_some_and(|live| {
                        live.mentions
                            .range((
                                std::ops::Bound::Excluded(chat.read_upto),
                                std::ops::Bound::Unbounded,
                            ))
                            .any(|(_, (direct, channel, expires))| {
                                expires.is_none_or(|at| at > crate::view::now_ms())
                                    && (*direct || (*channel && chat.notifications.channel_wide))
                            })
                    })
                    || self.threads.get(&chat.id).is_some_and(|thread| {
                        thread
                            .msgs
                            .data
                            .iter()
                            .flatten()
                            .chain(&thread.msgs.pending)
                            .chain(thread.below.values())
                            .chain(thread.during.values())
                            .any(|message| {
                                message.id > chat.read_upto
                                    && !message.sender.eq_ignore_ascii_case(&self.me)
                                    && super::notify::desktop_allowed(chat, message, &self.me)
                            })
                    })
            }
        }
    }

    pub fn account_has_attention(&self) -> bool {
        self.inbox
            .data
            .iter()
            .flatten()
            .any(|chat| self.chat_has_attention(chat))
    }

    pub(super) fn live_unread(&self, chat: &ConvSummary) -> bool {
        self.attention
            .live
            .get(&chat.id)
            .is_some_and(|live| live.last > chat.read_upto)
    }

    pub(super) fn note_attention(&mut self, id: &ConvId, message: &ChatMessage) {
        let old_read = self.conv(id).map_or(0, |chat| chat.read_upto);
        let at = self.req();
        let live = self.attention.live.entry(id.clone()).or_default();
        live.at = at;
        live.mentions.remove(&message.id);
        if message.id <= old_read
            || message.sender.eq_ignore_ascii_case(&self.me)
            || matches!(message.body, Body::Deleted | Body::Exploded { .. })
            || message.explode.is_some_and(|at| at <= crate::view::now_ms())
        {
            if live.last == message.id {
                live.last = 0;
            }
            return;
        }
        live.last = live.last.max(message.id);
        let Some(flags) = super::notify::mention_flags(message, &self.me) else {
            return;
        };
        if flags.0 || flags.1 {
            live.mentions.insert(message.id, (flags.0, flags.1, message.explode));
        }
        while live.mentions.len() > MAX_LIVE_MENTIONS {
            live.mentions.pop_first();
        }
    }

    pub(super) fn has_expiring_attention(&self) -> bool {
        self.attention.live.values().any(|live| live.mentions.values().any(|(_, _, expires)| expires.is_some()))
    }

    pub(super) fn expired_attention(&self, now: i64) -> Vec<(ConvId, MsgId)> {
        self.attention.live.iter().flat_map(|(conv, live)| live.mentions.iter()
            .filter(move |(_, (_, _, expires))| expires.is_some_and(|at| at <= now))
            .map(move |(&id, _)| (conv.clone(), id))).collect()
    }

    /// Expiry or a page tombstone can retire a mention without a Changed push. Keep the
    /// unread high-water mark: an earlier ordinary message may still be awaiting a badge.
    pub(super) fn attention_gone(&mut self, conv: &ConvId, id: MsgId) {
        // Expiry only changes the orange indicator when a mentions-policy chat
        // still has a nonzero server desktop count. Muted/Never chats and a
        // settled zero badge can retire their local evidence without syncAll.
        let refresh = self.conversation_summary(conv).is_some_and(|chat| {
            !chat.muted && !chat.left && chat.error.is_none()
                && chat.notifications.desktop == NotificationMode::Mentions
                && self.inbox_badges.desktop_count(conv).unwrap_or(chat.unread_count) > 0
        });
        if let Some(live) = self.attention.live.get_mut(conv)
            && live.mentions.remove(&id).is_some()
        {
            // A badge request already in flight can still include the retired mention.
            live.at = self.next_req;
            if !refresh { return; }
            self.attention.invalid_badges.insert(conv.clone(), self.next_req);
            // An outstanding request owns its retry/cooldown. Its stale result
            // will schedule reconciliation without the update tail bypassing it.
            if self.attention.request.is_none() { self.attention.refresh = true; }
        }
    }

    pub(super) fn purge_history_attention(&mut self, conv: &ConvId, upto: MsgId) {
        if let Some(live) = self.attention.live.get_mut(conv) {
            live.mentions.retain(|id, _| *id >= upto);
            if live.last < upto { live.last = 0; }
        }
    }

    pub(super) fn attention_total(&mut self, id: &ConvId, total: Option<u32>) {
        if total == Some(0) && self.reads.get(id).is_none_or(|read| read.intent.is_none()) {
            self.attention.live.remove(id);
        }
    }

    pub(super) fn attention_badge(&mut self, id: &ConvId) {
        let at = self.req();
        self.attention.badge_at.insert(id.clone(), at);
        if self.attention.invalid_badges.remove(id).is_some() && self.attention.invalid_badges.is_empty() {
            self.clear_attention_refresh();
        }
    }

    pub(crate) fn attention_policy_changed(&mut self, summary: &ConvSummary) {
        let changed = self.conv(&summary.id).is_some_and(|old| {
            old.notifications.desktop != summary.notifications.desktop
                || old.muted != summary.muted
                || old.notifications.channel_wide != summary.notifications.channel_wide
                    && (old.notifications.desktop == NotificationMode::Mentions
                        || summary.notifications.desktop == NotificationMode::Mentions)
        });
        if changed {
            let at = self.req();
            self.attention.invalid_badges.insert(summary.id.clone(), at);
            self.attention.refresh = true;
            self.attention.failures = 0;
        }
    }

    pub(super) fn attention_snapshot(&mut self, request: u64, summaries: &[ConvSummary]) {
        // A newer accepted summary can outlive an omission in this older snapshot;
        // Loadable merges these pending rows after attention_snapshot returns.
        let ids: HashSet<_> = summaries.iter().chain(&self.inbox.pending)
            .map(|summary| summary.id.clone()).collect();
        self.attention
            .live
            .retain(|id, live| ids.contains(id) || live.at >= request);
        self.attention
            .invalid_badges
            .retain(|id, at| ids.contains(id) && *at >= request);
        for summary in summaries {
            if self
                .attention
                .live
                .get(&summary.id)
                .is_none_or(|live| live.at < request)
            {
                self.attention_total(&summary.id, summary.unread_total);
            }
        }
        self.finish_attention_refresh();
    }

    fn attention_needs_refresh(&self) -> bool {
        self.inbox.data.iter().flatten().chain(&self.inbox.pending)
            .any(|chat| self.attention.invalid_badges.contains_key(&chat.id))
    }

    /// Authoritative pushes/snapshots also retire a delayed retry. Removed chats do not
    /// keep background requests alive, and the request token fences a late timer.
    fn finish_attention_refresh(&mut self) {
        if !self.attention.invalid_badges.is_empty() {
            let known: HashSet<_> = self.inbox.data.iter().flatten().chain(&self.inbox.pending)
                .map(|chat| &chat.id).collect();
            self.attention.invalid_badges.retain(|id, _| known.contains(id));
        }
        if self.attention.invalid_badges.is_empty() {
            self.clear_attention_refresh();
        }
    }

    fn clear_attention_refresh(&mut self) {
        self.attention.refresh = false;
        self.attention.request = None;
        self.attention.failures = 0;
    }

    fn defer_attention_refresh(&mut self, request: u64) -> Task<Msg> {
        if !self.attention_needs_refresh() {
            self.finish_attention_refresh();
            return Task::none();
        }
        // Keep the request occupied until the timer fires: the update tail must not
        // turn a persistent network error into an immediate retry loop.
        self.attention.request = Some(request);
        self.attention.refresh = true;
        let delay = Duration::from_secs((5_u64 << self.attention.failures.min(4)).min(60));
        self.attention.failures = self.attention.failures.saturating_add(1).min(5);
        self.spawn(async move { tokio::time::sleep(delay).await }, move |_| Data::AttentionRetry(request))
    }

    pub(super) fn attention_retry(&mut self, request: u64) -> Task<Msg> {
        if self.attention.request != Some(request) || !self.attention.refresh {
            return Task::none();
        }
        self.attention.request = None;
        if !self.attention_needs_refresh() {
            self.finish_attention_refresh();
            return Task::none();
        }
        self.refresh_attention()
    }

    pub(super) fn refresh_attention(&mut self) -> Task<Msg> {
        if self.attention.refresh && self.attention.request.is_none() {
            let request = self.req();
            self.attention.request = Some(request);
            if let Some(delay) = self.attention.cooldown.and_then(|until| until.checked_duration_since(Instant::now())) {
                // One timer owns this interval, coalescing staggered expiries
                // even when each preceding account-wide request succeeded.
                return self.spawn(async move { tokio::time::sleep(delay).await }, move |_| Data::AttentionRetry(request));
            }
            self.attention.refresh = false;
            return self.spawn(self.backend.unread_badges(), move |result| {
                Data::Attention(request, result)
            });
        }
        Task::none()
    }

    pub(super) fn attention_done(
        &mut self,
        request: u64,
        result: Res<Vec<kbcore::client::UnreadBadge>>,
    ) -> Task<Msg> {
        if self.attention.request != Some(request) {
            return Task::none();
        }
        self.attention.request = None;
        let Ok(counts) = result else {
            kbcore::log_warn!("refreshing unread attention counts failed");
            return self.defer_attention_refresh(request);
        };
        self.attention.cooldown = Some(Instant::now() + REFRESH_COOLDOWN);
        let counts: HashMap<_, _> = counts
            .into_iter()
            .map(|count| (ConvId(count.conv.clone()), count))
            .collect();
        let ids: Vec<_> = self
            .inbox
            .data
            .iter()
            .flatten()
            .map(|chat| chat.id.clone())
            .collect();
        for id in ids {
            if self
                .attention
                .invalid_badges
                .get(&id)
                .is_some_and(|at| *at >= request)
                || self
                    .attention
                    .badge_at
                    .get(&id)
                    .is_some_and(|at| *at >= request)
                || self
                    .attention
                    .live
                    .get(&id)
                    .is_some_and(|live| live.at >= request)
            {
                continue;
            }
            let (desktop, total) = counts
                .get(&id)
                .map_or((0, Some(0)), |count| (count.desktop, count.total));
            self.record_inbox_count(&id, desktop);
            self.record_inbox_total(&id, total);
            self.attention_badge(&id);
            if let Some(chat) = self.conv_mut(&id) {
                chat.unread_count = desktop;
            }
            self.read_server_update(&id, None);
            self.attention_total(&id, total);
            self.unread_total_update(&id, total);
        }
        let retry = if self.attention_needs_refresh() && !self.attention.refresh {
            // A newer live event can fence this snapshot without supplying its own
            // authoritative badge. Retry later to settle the remaining invalidation.
            self.defer_attention_refresh(request)
        } else {
            self.finish_attention_refresh();
            Task::none()
        };
        Task::batch([self.mark_read(), retry])
    }
}

#[cfg(test)]
mod tests;
