//! Orange attention is separate from total unread messages. Server desktop badges cover
//! unloaded history; authenticated live evidence covers the interval before a badge push.
use super::*;
use std::collections::{BTreeMap, HashSet};

const MAX_LIVE_MENTIONS: usize = 128;

#[derive(Default)]
pub(super) struct State {
    live: HashMap<ConvId, Live>,
    invalid_badges: HashMap<ConvId, u64>,
    refresh: bool,
    request: Option<u64>,
    badge_at: HashMap<ConvId, u64>,
}

#[derive(Default)]
struct Live {
    last: MsgId,
    at: u64,
    mentions: BTreeMap<MsgId, (bool, bool)>,
}

impl App {
    pub fn chat_has_attention(&self, chat: &ConvSummary) -> bool {
        if chat.muted || chat.left || chat.error.is_some() || !self.chat_has_unread(chat) {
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
                            .any(|(_, (direct, channel))| {
                                *direct || (*channel && chat.notifications.channel_wide)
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
            live.mentions.insert(message.id, flags);
        }
        while live.mentions.len() > MAX_LIVE_MENTIONS {
            live.mentions.pop_first();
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
        self.attention.invalid_badges.remove(id);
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
        }
    }

    pub(super) fn attention_snapshot(&mut self, request: u64, summaries: &[ConvSummary]) {
        let ids: HashSet<_> = summaries.iter().map(|summary| summary.id.clone()).collect();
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
    }

    pub(super) fn refresh_attention(&mut self) -> Task<Msg> {
        if self.attention.refresh && self.attention.request.is_none() {
            self.attention.refresh = false;
            let request = self.req();
            self.attention.request = Some(request);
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
            return Task::none();
        };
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
        self.mark_read()
    }
}

#[cfg(test)]
mod tests;
