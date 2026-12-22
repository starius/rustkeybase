//! Desktop notifications (org.freedesktop.Notifications over the session bus), delivered by a
//! worker thread, whether the desktop has a notification service, and why they fail: by fixed kinds only, never the error's text (D-Bus errors
//! can echo what was sent).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

use iced::futures::Future;
use iced::futures::channel::oneshot;
use iced::Task;
use zeroize::Zeroizing;

use super::{App, Data, Msg};
use crate::backend::{Body, ChatMessage, ChatNotifications, ConvId, ConvSummary, MsgId, NotificationMode, NotifyLevel, Verification};

/// Authenticated eligibility metadata, without retaining another message body while
/// the desktop worker attempts delivery.
#[derive(Debug, Clone)]
pub enum NotificationOrigin {
    Message { conv: ConvId, id: MsgId, mentions: (bool, bool), expires: Option<i64> },
    Scheduled { conv: ConvId, id: crate::scheduled::ScheduledId },
}

impl NotificationOrigin {
    fn conv(&self) -> &ConvId {
        match self { Self::Message { conv, .. } | Self::Scheduled { conv, .. } => conv }
    }
}

#[derive(Debug, Clone)]
pub struct NativeFallback {
    generation: u64,
    summary: Zeroizing<String>,
    body: Zeroizing<String>,
}

/// The per-chat part of desktop notification policy. The message and quoted parent must
/// have passed the ordinary message authentication path; push mention hints are unused.
/// Account privacy, session, focus, unread and self-sender checks belong to the caller.
pub(crate) fn desktop_allowed(c: &ConvSummary, m: &ChatMessage, me: &str) -> bool {
    if c.muted || c.left || c.error.is_some() || !matches!(m.verification, Verification::Verified) {
        return false;
    }
    let text = match &m.body {
        Body::Text(text) => text.as_str(),
        Body::Attachment(a) if !a.title.is_empty() => a.title.as_str(),
        // Go's attachment mention parser uses the Unix basename when there is no title.
        Body::Attachment(a) => a.filename.trim_end_matches('/').rsplit('/').next().unwrap_or(""),
        _ => return false,
    };
    let reply_to_me = !me.is_empty() && m.reply_to.as_ref().is_some_and(|r| {
        r.warnings.is_empty() && r.parent.as_ref().is_some_and(|(sender, _)| sender.eq_ignore_ascii_case(me))
    });
    c.notifications.allows_desktop(text, me, reply_to_me)
}

/// Only authenticated text/quoted parents supply local mention evidence. Keep no body
/// text in the attention tracker, and keep channel-wide mentions separate for policy edits.
pub(super) fn mention_flags(message: &ChatMessage, me: &str) -> Option<(bool, bool)> {
    if !matches!(message.verification, Verification::Verified) { return None; }
    let text = match &message.body {
        Body::Text(text) => text.as_str(),
        Body::Attachment(attachment) if !attachment.title.is_empty() => attachment.title.as_str(),
        Body::Attachment(attachment) => attachment.filename.trim_end_matches('/').rsplit('/').next().unwrap_or(""),
        _ => return None,
    };
    let (users, channel) = kbcore::chat::parse_mentions(text);
    let reply = !me.is_empty() && message.reply_to.as_ref().is_some_and(|reply| reply.warnings.is_empty()
        && reply.parent.as_ref().is_some_and(|(sender, _)| sender.eq_ignore_ascii_case(me)));
    Some((reply || !me.is_empty() && users.iter().any(|user| user.eq_ignore_ascii_case(me)),
        channel != kbcore::chat::CHANNEL_MENTION_NONE))
}

const MAX_DEFERRED: usize = 128;
const DEFERRED_TTL: std::time::Duration = std::time::Duration::from_secs(90);
const MAX_NOTIFIED: usize = 4096;

/// Successful eligibility checks claim an ID before asynchronous delivery. Keep this
/// session history separate from pending bodies, which policy changes may discard.
#[derive(Default)]
pub(super) struct Delivered {
    order: std::collections::VecDeque<(ConvId, MsgId)>,
    ids: std::collections::HashSet<(ConvId, MsgId)>,
}

impl Delivered {
    pub(super) fn claim(&mut self, conv: &ConvId, id: MsgId) -> bool {
        let key = (conv.clone(), id);
        if !self.ids.insert(key.clone()) { return false; }
        self.order.push_back(key);
        if self.order.len() > MAX_NOTIFIED {
            self.ids.remove(&self.order.pop_front().expect("full notification history"));
        }
        true
    }
}

#[derive(Default)]
pub(super) struct Deferred {
    messages: std::collections::VecDeque<DeferredMessage>,
}

struct DeferredMessage {
    conv: ConvId,
    message: ChatMessage,
    session: u64,
    preferences: u64,
    queued: std::time::Instant,
}

impl Drop for DeferredMessage {
    fn drop(&mut self) { super::window::wipe(&mut self.message); }
}

impl App {
    /// The chat's summary when it may decide an alert: its policy is known to be current
    /// (see `policies_stale`) and it was loaded without error. Otherwise alerts wait.
    pub(super) fn alert_policy(&self, conv: &ConvId) -> Option<&ConvSummary> {
        if self.policies_stale.as_ref().is_some_and(|fresh| !fresh.contains(conv)) { return None; }
        self.conversation_summary(conv).filter(|c| c.error.is_none())
    }

    /// A policy fetched with pushed activity, before its messages. A chat not shown yet
    /// gets the same policy with the summary that follows those messages.
    pub(super) fn apply_chat_policy(&mut self, conv: &ConvId, muted: bool, notifications: ChatNotifications) {
        if let Some(fresh) = &mut self.policies_stale { fresh.insert(conv.clone()); }
        let Some(current) = self.conversation_summary(conv) else { return };
        if current.muted != muted || current.notifications != notifications {
            let mut updated = current.clone();
            updated.muted = muted;
            updated.notifications = notifications;
            self.chat_notification_policy_changed(&updated);
            let shown = self.inbox.data.iter_mut().flatten();
            for c in shown.chain(self.inbox.pending.iter_mut()).filter(|c| c.id == *conv) {
                c.muted = muted;
                c.notifications = notifications;
            }
            self.inbox.touch();
        }
    }

    pub(super) fn has_deferred_notifications(&self) -> bool {
        !self.deferred_notifications.messages.is_empty()
    }

    pub(super) fn defer_notification(&mut self, conv: &ConvId, message: &ChatMessage) {
        let Some(session) = self.session.as_ref() else { return; };
        if let Some(existing) = self.deferred_notifications.messages.iter_mut()
            .find(|pending| pending.conv == *conv && pending.message.id == message.id) {
            let deadline = match (existing.message.explode, message.explode) {
                (Some(a), Some(b)) => Some(a.min(b)), (a, b) => a.or(b),
            };
            super::window::wipe(&mut existing.message);
            existing.message = message.clone();
            existing.message.explode = deadline;
            return;
        }
        if self.deferred_notifications.messages.len() == MAX_DEFERRED {
            self.deferred_notifications.messages.pop_front();
        }
        self.deferred_notifications.messages.push_back(DeferredMessage {
            conv: conv.clone(), message: message.clone(), session: session.generation,
            preferences: self.notify_gen, queued: std::time::Instant::now(),
        });
    }

    pub(super) fn update_deferred_notification(&mut self, conv: &ConvId, message: &ChatMessage) {
        self.deferred_notifications.messages.retain_mut(|pending| {
            if pending.conv != *conv || pending.message.id != message.id { return true; }
            if matches!(message.body, Body::Deleted | Body::Exploded { .. }) { return false; }
            let deadline = match (pending.message.explode, message.explode) {
                (Some(a), Some(b)) => Some(a.min(b)), (a, b) => a.or(b),
            };
            super::window::wipe(&mut pending.message);
            pending.message = message.clone();
            pending.message.explode = deadline;
            true
        });
    }

    pub(super) fn purge_deferred_quoted_parent(&mut self, conv: &ConvId, id: MsgId) {
        for pending in self.deferred_notifications.messages.iter_mut().filter(|pending| pending.conv == *conv) {
            super::forget_quoted_parent(&mut pending.message, id);
        }
    }

    pub(super) fn flush_deferred_notifications(&mut self) -> Task<Msg> {
        let messages = std::mem::take(&mut self.deferred_notifications.messages);
        let mut tasks = Vec::new();
        for pending in messages {
            let message = &pending.message;
            if self.session.as_ref().is_none_or(|session| session.generation != pending.session)
                || self.notify_gen != pending.preferences || matches!(self.notify, None | Some(NotifyLevel::Off))
                || self.suspended || self.logout_busy || self.secret_clip.closing || !self.is_signed_in()
                || pending.queued.elapsed() >= DEFERRED_TTL
                || message.explode.is_some_and(|at| at <= crate::view::now_ms())
                || self.target_gone(&pending.conv, message.id)
                || message.sender.eq_ignore_ascii_case(&self.me) || self.viewing_chat(&pending.conv) {
                continue;
            }
            // Kept with its first enqueue time, so the TTL still ends a long wait.
            if self.alert_policy(&pending.conv).is_some() {
                // notify rechecks the current privacy, read marker and chat policy.
                tasks.push(self.notify(&pending.conv, message));
            } else {
                self.deferred_notifications.messages.push_back(pending);
            }
        }
        Task::batch(tasks)
    }

    fn notification_popup(&mut self, origin: NotificationOrigin, summary: String, body: String) -> Task<Msg> {
        match origin {
            NotificationOrigin::Message { conv, id, .. } => self.popup_for(conv, Some(id), summary, body),
            NotificationOrigin::Scheduled { conv, .. } => self.popup(conv, summary, body),
        }
    }

    /// Auto delivery falls back for this same notification when the desktop has no
    /// service/bus, rather than losing it and using popups only for later messages.
    pub(super) fn show_notification(&mut self, origin: NotificationOrigin, summary: String, body: String) -> Task<Msg> {
        if self.notifier.unavailable() {
            return self.notification_popup(origin, summary, body);
        }
        self.spawn(self.notifier.show(summary, body), move |fallback| Data::NativeFallback(origin, fallback))
    }

    pub(super) fn native_fallback(&mut self, origin: NotificationOrigin, fallback: Option<NativeFallback>) -> Task<Msg> {
        let Some(mut fallback) = fallback else { return Task::none(); };
        if fallback.generation != self.notifier.generation()
            || !self.is_signed_in() || self.suspended || self.logout_busy || self.secret_clip.closing
            || matches!(self.notify, None | Some(NotifyLevel::Off)) || self.viewing_chat(origin.conv()) {
            return Task::none();
        }
        let Some(chat) = self.conversation_summary(origin.conv()) else { return Task::none(); };
        if chat.muted || chat.left || chat.error.is_some() { return Task::none(); }
        match &origin {
            NotificationOrigin::Message { conv, id, mentions, expires } => {
                if chat.read_upto >= *id || expires.is_some_and(|at| at <= crate::view::now_ms())
                    || self.deleted.contains(&(conv.clone(), *id)) || self.exploded.contains(&(conv.clone(), *id)) {
                    return Task::none();
                }
                let allowed = match chat.notifications.desktop {
                    NotificationMode::Never => false,
                    NotificationMode::AnyActivity => true,
                    NotificationMode::Mentions => mentions.0 || mentions.1 && chat.notifications.channel_wide,
                };
                if !allowed { return Task::none(); }
                if let Some(message) = self.msg(conv, *id) {
                    if message.sender.eq_ignore_ascii_case(&self.me) || !desktop_allowed(chat, message, &self.me)
                        || message.explode.is_some_and(|at| at <= crate::view::now_ms()) {
                        return Task::none();
                    }
                    let Some(body) = super::notification_text(message) else { return Task::none(); };
                    if self.notify == Some(NotifyLevel::Full) { fallback.body = Zeroizing::new(body); }
                }
            }
            NotificationOrigin::Scheduled { conv, id } => {
                if !chat.notifications.allows_desktop("", &self.me, true)
                    || !self.scheduled_notification_current(conv, id) { return Task::none(); }
            }
        }
        self.notification_popup(origin, std::mem::take(&mut *fallback.summary), std::mem::take(&mut *fallback.body))
    }

    /// Another-device updates and our readback both invalidate jobs queued under the old
    /// policy. Popups of this conversation are wiped and closed by the normal update tail.
    pub(crate) fn chat_notification_policy_changed(&mut self, summary: &ConvSummary) {
        let changed = self.conversation_summary(&summary.id).is_some_and(|old| {
            old.notifications != summary.notifications || old.muted != summary.muted || old.left != summary.left
        });
        if !changed { return; }
        self.attention_policy_changed(summary);
        if summary.left {
            self.dismiss_chat_notifications(|id| id == &summary.id);
            return;
        }
        // Queued alerts are rechecked against the new policy when flushed: an unmute must
        // not lose the first alert it allows. Shown and in-flight ones end.
        drop(self.notifier.fence());
        self.dismiss_popups(|chat, _| chat == &summary.id);
    }

    pub(super) fn retire_deferred_notifications(&mut self, gone: impl Fn(&ConvId) -> bool) {
        self.deferred_notifications.messages.retain(|pending| !gone(&pending.conv));
    }

    pub(super) fn dismiss_chat_notifications(&mut self, gone: impl Fn(&ConvId) -> bool) {
        self.retire_deferred_notifications(&gone);
        drop(self.notifier.fence());
        self.dismiss_popups(|chat, _| gone(chat));
    }

    pub(super) fn dismiss_message_popups(&mut self, conv: &ConvId, id: MsgId) {
        self.dismiss_popups(|chat, message| chat == conv && message == Some(id));
    }

    pub(super) fn dismiss_popups(&mut self, gone: impl Fn(&ConvId, Option<MsgId>) -> bool) {
        self.popups.retain(|popup| {
            if gone(&popup.conv, popup.message) {
                self.popups_closing.push(popup.window);
                return false;
            }
            true
        });
    }
}

/// Why a notification could not be shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// Nothing owns `org.freedesktop.Notifications` and none can be started: no notification
    /// daemon is installed (or running) for this session.
    NoService,
    /// No session bus to talk to (no address, or it refuses connections).
    NoBus,
    /// The notification service did not answer in time.
    Timeout,
    Other,
}

impl Failure {
    /// The fixed text logged for it.
    pub fn kind(self) -> &'static str {
        match self {
            Failure::NoService => "no notification service on the session bus",
            Failure::NoBus => "no session bus",
            Failure::Timeout => "timeout",
            Failure::Other => "other",
        }
    }

    /// Classify a notify-rust error. Its kind is private, so this reads the error's debug
    /// form for the D-Bus error names and zbus variants only; the text is never logged.
    pub fn of(e: &notify_rust::error::Error) -> Failure {
        Self::of_debug(&format!("{e:?}"))
    }

    fn of_debug(d: &str) -> Failure {
        let has = |names: &[&str]| names.iter().any(|n| d.contains(n));
        if has(&["ServiceUnknown", "NameHasNoOwner"]) {
            Failure::NoService
        } else if has(&["NoReply", "TimedOut", "Timeout"]) {
            Failure::Timeout
        } else if has(&["Address(", "Connection(", "Handshake(", "InputOutput(", "FileNotFound", "Disconnected"]) {
            Failure::NoBus
        } else {
            Failure::Other
        }
    }
}

/// What to log for a failure, if anything: "no service" and "no bus" only the first time (they
/// stay that way for the session), the others every time.
fn log_line(f: Failure, said: &mut Vec<Failure>) -> Option<String> {
    let lasting = matches!(f, Failure::NoService | Failure::NoBus);
    if lasting && said.contains(&f) {
        return None;
    }
    if lasting {
        said.push(f);
    }
    match f {
        Failure::NoService => Some(format!(
            "desktop notification failed: {}; install a notification daemon (e.g. one from your desktop environment)",
            f.kind()
        )),
        _ => Some(format!("desktop notification failed: {}", f.kind())),
    }
}

/// Native bodies use XML markup only when the notification service advertises it.
/// Keep message text literal there; services without markup need the original text.
fn notification_body<'a>(body: &'a str, capabilities: Option<&[String]>) -> std::borrow::Cow<'a, str> {
    if capabilities.is_none_or(|caps| !caps.iter().any(|cap| cap == "body-markup"))
        || !body.contains(['&', '<', '>']) {
        return body.into();
    }
    let mut escaped = String::with_capacity(body.len());
    for character in body.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            _ => escaped.push(character),
        }
    }
    escaped.into()
}

/// Desktop notifications, delivered one at a time by a worker thread: the D-Bus call may block
/// (e.g. a slow notification proxy), so the UI never waits on it. Each notification carries the
/// policy generation it was queued under; the worker drops it unless that is still current.
pub(super) struct Notifier {
    tx: std::sync::mpsc::Sender<NotifyJob>,
    generation: Arc<AtomicU64>,
    /// The desktop has no notification service (seen at the start or at a failed notification;
    /// cleared by one that works).
    no_service: Arc<AtomicBool>,
    /// Notifications can't reach the desktop at all: no service or no session bus. In Auto mode
    /// the app shows its own popups instead.
    unavailable: Arc<AtomicBool>,
}

enum NotifyJob {
    Show { generation: u64, summary: Zeroizing<String>, body: Zeroizing<String>, done: oneshot::Sender<Option<NativeFallback>> },
    /// Acknowledged once every job queued before it is done.
    Fence(oneshot::Sender<()>),
}

fn record_delivery(result: Result<(), Failure>, missing: &AtomicBool, absent: &AtomicBool, said: &mut Vec<Failure>) {
    match result {
        Ok(()) => {
            missing.store(false, SeqCst);
            absent.store(false, SeqCst);
        }
        Err(failure) => {
            missing.store(failure == Failure::NoService, SeqCst);
            absent.store(matches!(failure, Failure::NoService | Failure::NoBus), SeqCst);
            if let Some(line) = log_line(failure, said) { kbcore::log_warn!("{line}"); }
        }
    }
}

fn notification_worker(
    rx: std::sync::mpsc::Receiver<NotifyJob>, current: &AtomicU64, missing: &AtomicBool, absent: &AtomicBool,
    said: &mut Vec<Failure>, mut deliver: impl FnMut(&str, &str) -> Result<(), Failure>,
) {
    for job in rx {
        match job {
            NotifyJob::Show { generation, summary, body, done } => {
                if generation != current.load(SeqCst) { continue; }
                let result = deliver(&summary, &body);
                let fallback = matches!(result, Err(Failure::NoService | Failure::NoBus));
                record_delivery(result, missing, absent, said);
                let fallback = (fallback && generation == current.load(SeqCst))
                    .then_some(NativeFallback { generation, summary, body });
                let _ = done.send(fallback);
            }
            NotifyJob::Fence(ack) => { let _ = ack.send(()); }
        }
    }
}

impl Notifier {
    pub(super) fn new() -> Notifier {
        let (tx, rx) = std::sync::mpsc::channel::<NotifyJob>();
        let generation = Arc::new(AtomicU64::new(0));
        let no_service = Arc::new(AtomicBool::new(false));
        let unavailable = Arc::new(AtomicBool::new(cfg!(test)));
        let (current, missing, absent) = (generation.clone(), no_service.clone(), unavailable.clone());
        std::thread::Builder::new()
            .name("notifications".into())
            .spawn(move || {
                let mut said = Vec::new();
                // Probe availability and how bodies are rendered once, without showing
                // anything. A failed capability probe falls back to plain text.
                let capabilities = if cfg!(test) { None } else {
                    match notify_rust::get_capabilities() {
                        Ok(capabilities) => { record_delivery(Ok(()), &missing, &absent, &mut said); Some(capabilities) }
                        Err(error) => { record_delivery(Err(Failure::of(&error)), &missing, &absent, &mut said); None }
                    }
                };
                notification_worker(rx, &current, &missing, &absent, &mut said, |summary, body| {
                    let body = notification_body(body, capabilities.as_deref());
                    notify_rust::Notification::new().appname(crate::APP_NAME).summary(summary).body(&body).show()
                        .map(drop).map_err(|error| Failure::of(&error))
                });
            })
            .expect("spawn the notification thread");
        Notifier { tx, generation, no_service, unavailable }
    }

    pub(super) fn show(&self, summary: String, body: String) -> impl Future<Output = Option<NativeFallback>> + Send + 'static {
        let generation = self.generation.load(SeqCst);
        let (done, fallback) = oneshot::channel();
        let _ = self.tx.send(NotifyJob::Show { generation, summary: Zeroizing::new(summary), body: Zeroizing::new(body), done });
        async move { fallback.await.ok().flatten() }
    }

    /// The last notification failed because the desktop has no notification service.
    pub(super) fn no_service(&self) -> bool {
        self.no_service.load(SeqCst)
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation.load(SeqCst)
    }

    /// The desktop can't show notifications (no service or no session bus).
    pub(super) fn unavailable(&self) -> bool {
        self.unavailable.load(SeqCst)
    }

    /// Invalidate everything queued so far (now, not when awaited); the future completes once
    /// a delivery in progress, if any, has finished.
    pub(super) fn fence(&self) -> impl Future<Output = ()> + Send + 'static {
        self.generation.fetch_add(1, SeqCst);
        let (ack, done) = oneshot::channel();
        let _ = self.tx.send(NotifyJob::Fence(ack));
        async move {
            let _ = done.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{Account, Attachment, Connection, ConvId, Event, NotificationMode, ReplyRef};
    use iced::futures::StreamExt;
    use zbus::fdo;

    /// Exercise the production worker with inert delivery, never the desktop bus.
    fn test_notifier(deliver: impl FnMut(&str, &str) -> Result<(), Failure> + Send + 'static) -> Notifier {
        let (tx, rx) = std::sync::mpsc::channel();
        let generation = Arc::new(AtomicU64::new(0));
        let no_service = Arc::new(AtomicBool::new(false));
        let unavailable = Arc::new(AtomicBool::new(false));
        let (current, missing, absent) = (generation.clone(), no_service.clone(), unavailable.clone());
        std::thread::spawn(move || notification_worker(rx, &current, &missing, &absent, &mut Vec::new(), deliver));
        Notifier { tx, generation, no_service, unavailable }
    }

    async fn outputs(task: Task<Msg>) -> Vec<Msg> {
        let Some(stream) = iced_runtime::task::into_stream(task) else { return Vec::new(); };
        tokio::time::timeout(std::time::Duration::from_secs(5), stream.filter_map(|action| async move {
            match action { iced_runtime::Action::Output(message) => Some(message), _ => None }
        }).collect()).await.unwrap()
    }

    fn native_app() -> (App, ConvId) {
        let mut app = crate::app::tests::app();
        drop(app.enter_main(Account { username: "me".into() }));
        app.new_chat = None;
        app.foreground = false;
        app.notify = Some(NotifyLevel::Full);
        let conv = ConvId("native-fallback".into());
        let mut chat = crate::app::tests::summary(&conv);
        chat.notifications.desktop = NotificationMode::AnyActivity;
        chat.read_upto = 0;
        app.inbox.data = Some(vec![chat]);
        app.notifier = test_notifier(|_, _| Err(Failure::NoBus));
        (app, conv)
    }

    #[test]
    fn replay_after_a_deferred_alert_or_policy_change_does_not_notify_twice() {
        let (mut app, conv) = native_app();
        app.notifier.unavailable.store(true, SeqCst);
        let summary = app.inbox.data.as_mut().unwrap().pop().unwrap();
        let message = message(Body::Text("first message".into()));
        drop(app.notify(&conv, &message));
        assert!(app.has_deferred_notifications());
        app.inbox.data.as_mut().unwrap().push(summary.clone());
        drop(app.flush_deferred_notifications());
        assert_eq!(app.popups.len(), 1);
        drop(app.notify(&conv, &message));
        assert_eq!(app.popups.len(), 1, "a delayed push repeats the delivered ID");
        drop(app.notify_policy_changed());
        drop(app.notify(&conv, &message));
        assert!(app.popups.is_empty(), "policy fences do not reset delivered IDs");
        app.end_session();
        drop(app.enter_main(Account { username: "me".into() }));
        app.inbox.data = Some(vec![summary]);
        app.notify = Some(NotifyLevel::Full);
        drop(app.notify(&conv, &message));
        assert_eq!(app.popups.len(), 1, "a new session has its own notification history");
    }

    #[test]
    fn delivered_notification_history_is_bounded_and_distinguishes_conversations() {
        let mut delivered = Delivered::default();
        let conv = ConvId("one".into());
        for id in 1..=MAX_NOTIFIED as u64 { assert!(delivered.claim(&conv, id)); }
        assert!(!delivered.claim(&conv, MAX_NOTIFIED as u64));
        assert!(delivered.claim(&ConvId("another".into()), MAX_NOTIFIED as u64));
        assert_eq!(delivered.ids.len(), MAX_NOTIFIED);
        assert_eq!(delivered.order.len(), MAX_NOTIFIED);
        assert!(delivered.claim(&conv, 1), "only the oldest remembered ID is evicted");
    }

    #[test]
    fn deleting_a_parent_wipes_its_deferred_reply_quote_under_both_privacy_levels() {
        for level in [NotifyLevel::Full, NotifyLevel::SenderOnly] {
            let (mut app, conv) = native_app();
            app.notify = Some(level);
            let mut reply = message(Body::Text("surviving reply".into()));
            reply.reply_to = Some(ReplyRef { id: 3, parent: Some(("bob".into(), "deleted plaintext".into())), warnings: vec![] });
            app.defer_notification(&conv, &reply);
            app.purge_deleted(&conv, 3);
            let pending = &app.deferred_notifications.messages[0].message;
            assert!(pending.reply_to.as_ref().unwrap().parent.is_none());
            assert_eq!(pending.body, Body::Text("surviving reply".into()));
        }
    }

    #[test]
    fn a_verified_pending_summary_releases_alerts_before_the_initial_inbox_finishes() {
        for muted in [false, true] {
            let (mut app, conv) = native_app();
            app.notifier.unavailable.store(true, SeqCst);
            let mut summary = app.inbox.data.take().unwrap().pop().unwrap();
            summary.muted = muted;
            let message = message(Body::Text("first message while inbox loads".into()));
            drop(app.notify(&conv, &message));
            assert!(app.has_deferred_notifications());
            app.apply_summary(summary);
            assert!(app.inbox.loading() && app.inbox.data.is_none());
            drop(app.flush_deferred_notifications());
            assert!(!app.has_deferred_notifications());
            assert_eq!(app.popups.len(), usize::from(!muted), "the pending policy is authoritative");
        }
    }

    #[test]
    fn after_an_outage_alerts_wait_for_a_policy_pushed_after_the_reconnect() {
        // Muted on another device while offline, or unmuted: the message is delivered at
        // once, but only a policy known to be current may decide its alert.
        for (was_muted, muted) in [(false, false), (false, true), (true, false)] {
            let (mut app, conv) = native_app();
            app.notifier.unavailable.store(true, SeqCst);
            app.conv_mut(&conv).unwrap().muted = was_muted;
            let summary = app.inbox.data.as_ref().unwrap()[0].clone();
            drop(app.on_event(Event::Connection(Connection::Offline)));
            drop(app.notify(&conv, &message(Body::Text("arrived while reconnecting".into()))));
            // A summary fetched before the reconnect does not count.
            app.apply_summary(summary);
            for _ in 0..2 { drop(app.flush_deferred_notifications()); }
            assert!(app.popups.is_empty(), "the pre-reconnect policy must not decide");
            assert!(app.has_deferred_notifications());
            let notifications = app.conv(&conv).unwrap().notifications;
            drop(app.on_event(Event::Policy { conv: conv.clone(), muted, notifications }));
            assert_eq!(app.conv(&conv).unwrap().muted, muted);
            drop(app.flush_deferred_notifications());
            assert!(!app.has_deferred_notifications());
            assert_eq!(app.popups.len(), usize::from(!muted), "muted {was_muted} -> {muted}");
        }
        // A new chat after an outage: its policy precedes its first message and summary.
        let (mut app, _) = native_app();
        app.notifier.unavailable.store(true, SeqCst);
        let mut chat = app.inbox.data.as_ref().unwrap()[0].clone();
        chat.id = ConvId("new-chat".into());
        drop(app.on_event(Event::Connection(Connection::Offline)));
        drop(app.on_event(Event::Policy { conv: chat.id.clone(), muted: false, notifications: chat.notifications }));
        drop(app.notify(&chat.id, &message(Body::Text("first message".into()))));
        app.apply_summary(chat);
        drop(app.flush_deferred_notifications());
        assert_eq!(app.popups.len(), 1);
        // A completed post-reconnect inbox refreshes every chat's policy at once.
        let (mut app, conv) = native_app();
        app.notifier.unavailable.store(true, SeqCst);
        let summaries = app.inbox.data.clone().unwrap();
        // Startup finished: the reconnect starts its own refresh (a reused startup
        // request predates the reconnect and keeps the policies stale).
        app.startup_retry.initialized = true;
        drop(app.resync());
        drop(app.notify(&conv, &message(Body::Text("arrived while reconnecting".into()))));
        let req = app.inbox.in_flight.expect("the reconnect refreshes the inbox");
        drop(app.on_data(Data::Inbox(req, Ok(summaries))));
        assert!(app.policies_stale.is_none());
        drop(app.flush_deferred_notifications());
        assert_eq!(app.popups.len(), 1);
    }

    #[test]
    fn waiting_alerts_keep_their_deadline_and_outlast_a_failed_summary() {
        let (mut app, conv) = native_app();
        app.notifier.unavailable.store(true, SeqCst);
        // The previous message's snippet failed; this verified message still alerts once
        // a summary loads without error.
        app.conv_mut(&conv).unwrap().error = Some("timed out".into());
        drop(app.notify(&conv, &message(Body::Text("after a failed snippet".into()))));
        drop(app.flush_deferred_notifications());
        assert!(app.popups.is_empty() && app.has_deferred_notifications());
        let queued = app.deferred_notifications.messages[0].queued;
        app.conv_mut(&conv).unwrap().error = None;
        drop(app.flush_deferred_notifications());
        assert_eq!(app.popups.len(), 1);
        // While waiting, a flush must not restart the TTL.
        drop(app.on_event(Event::Connection(Connection::Offline)));
        let mut later = message(Body::Text("still waiting".into()));
        later.id = 6;
        drop(app.notify(&conv, &later));
        let first = app.deferred_notifications.messages[0].queued;
        assert!(first >= queued);
        drop(app.flush_deferred_notifications());
        assert_eq!(app.deferred_notifications.messages[0].queued, first);
    }

    #[test]
    fn a_pending_only_policy_update_closes_alerts_before_initial_inbox_completion() {
        let (mut app, conv) = native_app();
        app.notifier.unavailable.store(true, SeqCst);
        let mut summary = app.inbox.data.take().unwrap().pop().unwrap();
        app.apply_summary(summary.clone());
        drop(app.notify(&conv, &message(Body::Text("first message".into()))));
        assert_eq!(app.popups.len(), 1);
        summary.muted = true;
        let generation = app.notifier.generation();
        app.apply_summary(summary);
        assert!(app.popups.is_empty());
        assert_ne!(app.notifier.generation(), generation, "queued native work sees the same policy fence");
    }

    #[test]
    fn displayed_local_read_intent_wins_over_pending_summary_read_metadata() {
        let (mut app, conv) = native_app();
        app.notifier.unavailable.store(true, SeqCst);
        let summary = app.inbox.data.as_ref().unwrap()[0].clone();
        app.apply_summary(summary);
        app.conv_mut(&conv).unwrap().read_upto = 5;
        drop(app.notify(&conv, &message(Body::Text("already read".into()))));
        assert!(app.popups.is_empty());
    }

    #[tokio::test]
    async fn only_definite_native_unavailability_returns_the_same_unescaped_payload() {
        for result in [Ok(()), Err(Failure::NoBus), Err(Failure::NoService), Err(Failure::Timeout), Err(Failure::Other)] {
            let notifier = test_notifier(move |_, _| result);
            let fallback = notifier.show("original sender".into(), "<b>literal</b> & text".into()).await;
            let unavailable = matches!(result, Err(Failure::NoBus | Failure::NoService));
            assert_eq!(fallback.is_some(), unavailable);
            assert_eq!(notifier.unavailable(), unavailable);
            if let Some(fallback) = fallback {
                assert_eq!(&*fallback.summary, "original sender");
                assert_eq!(&*fallback.body, "<b>literal</b> & text");
            }
        }
    }

    #[tokio::test]
    async fn history_deletion_cancels_queued_native_plaintext_and_pending_metadata_alerts() {
        let (mut app, conv) = native_app();
        let (entered, waiting) = std::sync::mpsc::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let deliveries = Arc::new(AtomicU64::new(0));
        let count = deliveries.clone();
        app.notifier = test_notifier(move |_, _| {
            if count.fetch_add(1, SeqCst) == 0 {
                entered.send(()).unwrap();
                blocked.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
            }
            Ok(())
        });
        let first = app.notifier.show("earlier notice".into(), "blocks delivery".into());
        waiting.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        let queued = app.notifier.show("sender".into(), "deleted private message".into());
        let mut pending = message(Body::Text("awaiting metadata".into()));
        pending.id = 10;
        app.defer_notification(&conv, &pending);
        assert!(app.has_deferred_notifications());
        drop(app.on_event(crate::backend::Event::HistoryDeleted(conv, 20)));
        release.send(()).unwrap();
        assert!(first.await.is_none());
        assert!(queued.await.is_none());
        assert_eq!(deliveries.load(SeqCst), 1, "deleted text never reaches the native service");
        assert!(!app.has_deferred_notifications());
    }

    #[tokio::test]
    async fn a_policy_fence_discards_failed_and_queued_native_payloads() {
        let (entered, waiting) = std::sync::mpsc::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let deliveries = Arc::new(AtomicU64::new(0));
        let count = deliveries.clone();
        let notifier = test_notifier(move |_, _| {
            count.fetch_add(1, SeqCst);
            entered.send(()).unwrap();
            blocked.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
            Err(Failure::NoService)
        });
        let first = notifier.show("sender".into(), "first private message".into());
        waiting.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        let second = notifier.show("sender".into(), "second queued message".into());
        let fence = notifier.fence();
        release.send(()).unwrap();
        assert!(first.await.is_none(), "a completed old delivery cannot return a popup payload");
        assert!(second.await.is_none(), "the queued old delivery is discarded before attempting it");
        fence.await;
        assert_eq!(deliveries.load(SeqCst), 1);
    }

    #[tokio::test]
    async fn the_first_failed_native_message_falls_back_once_under_its_privacy_setting() {
        for level in [NotifyLevel::Full, NotifyLevel::SenderOnly] {
            let (mut app, conv) = native_app();
            app.notify = Some(level);
            let message = message(Body::Text("<b>literal</b> & private text".into()));
            let messages = outputs(app.notify(&conv, &message)).await;
            assert!(app.popups.is_empty(), "the initial attempt went through the native worker");
            assert_eq!(messages.len(), 1);
            for message in messages { drop(app.update(message)); }
            assert_eq!(app.popups.len(), 1);
            assert_eq!(&*app.popups[0].body, if level == NotifyLevel::Full {
                "<b>literal</b> & private text"
            } else { "New message from alice" });
            assert!(app.notifier.unavailable());
        }
    }

    #[tokio::test]
    async fn delayed_native_failure_cannot_restore_stale_or_ineligible_message_content() {
        for change in ["privacy", "muted", "left", "read", "viewed", "deleted", "exploded", "expired", "warning", "suspended", "logout", "closing", "session"] {
            let (mut app, conv) = native_app();
            let mut original = message(Body::Text("original private body".into()));
            if change == "expired" {
                original.explode = Some(crate::view::now_ms() - 1);
                assert!(outputs(app.notify(&conv, &original)).await.is_empty(), "expired messages never reach the worker");
                assert!(app.popups.is_empty());
                original.explode = Some(crate::view::now_ms() + 60_000);
            }
            let mut messages = outputs(app.notify(&conv, &original)).await;
            assert_eq!(messages.len(), 1, "{change}");
            match change {
                "privacy" => { drop(app.update(Msg::SetNotify(NotifyLevel::SenderOnly))); }
                "muted" => app.conv_mut(&conv).unwrap().muted = true,
                "left" => app.remove_inbox_chat(&conv),
                "read" => app.conv_mut(&conv).unwrap().read_upto = original.id,
                "viewed" => {
                    app.foreground = true;
                    app.focused = true;
                    app.selected = Some(conv.clone());
                    assert!(app.viewing_chat(&conv));
                }
                "deleted" => app.purge_deleted(&conv, original.id),
                "exploded" => app.purge_exploded(&conv, original.id),
                "expired" => {
                    // Advance the captured origin's deadline deterministically:
                    // the valid enqueue may expire before its fallback arrives.
                    let Msg::Data(_, data) = &mut messages[0] else { panic!("expected a scoped fallback"); };
                    let Data::NativeFallback(NotificationOrigin::Message { expires, .. }, _) = data.as_mut()
                        else { panic!("expected the message's authenticated origin"); };
                    *expires = Some(crate::view::now_ms() - 1);
                }
                "warning" => {
                    let mut current = original.clone();
                    current.verification = Verification::Warning("device state changed".into());
                    let mut thread = super::super::Thread::default();
                    thread.msgs.data = Some(vec![current]);
                    app.threads.insert(conv.clone(), thread);
                }
                "suspended" => app.suspended = true,
                "logout" => app.logout_busy = true,
                "closing" => app.secret_clip.closing = true,
                "session" => {
                    app.end_session();
                    drop(app.enter_main(Account { username: "me".into() }));
                    let mut chat = crate::app::tests::summary(&conv);
                    chat.notifications.desktop = NotificationMode::AnyActivity;
                    app.inbox.data = Some(vec![chat]);
                    app.notify = Some(NotifyLevel::Full);
                }
                _ => unreachable!(),
            }
            for message in messages { drop(app.update(message)); }
            assert!(app.popups.is_empty(), "{change} must retire the failed delivery's body");
        }
    }

    #[tokio::test]
    async fn delayed_fallback_uses_the_latest_loaded_verified_body() {
        for level in [NotifyLevel::Full, NotifyLevel::SenderOnly] {
            let (mut app, conv) = native_app();
            app.notify = Some(level);
            let mut current = message(Body::Text("previous wording".into()));
            let messages = outputs(app.notify(&conv, &current)).await;
            current.body = Body::Text("edited wording".into());
            current.edited = true;
            let mut thread = super::super::Thread::default();
            thread.msgs.data = Some(vec![current]);
            app.threads.insert(conv, thread);
            for message in messages { drop(app.update(message)); }
            assert_eq!(app.popups.len(), 1);
            assert_eq!(&*app.popups[0].body, if level == NotifyLevel::Full {
                "edited wording"
            } else { "New message from alice" });
        }
    }

    #[tokio::test]
    async fn a_page_tombstone_retires_a_native_fallback_preview_but_not_a_delivery_notice() {
        let (mut app, conv) = native_app();
        let original = message(Body::Text("private preview".into()));
        for event in outputs(app.notify(&conv, &original)).await { drop(app.update(event)); }
        assert_eq!(&*app.popups[0].body, "private preview");
        let receipt = NotificationOrigin::Scheduled { conv: conv.clone(), id: [4; 16] };
        drop(app.show_notification(receipt, "Delivery".into(), "Scheduled message sent".into()));
        let delivery = app.popups[1].window;
        // Even a superseded page carrying a tombstone must retire the matching preview.
        let page = Data::Older(conv, 99, Ok((vec![message(Body::Deleted)], None)));
        drop(app.update(Msg::Data(app.generation, Box::new(page))));
        assert_eq!(app.popup_windows(), [delivery]);
        assert_eq!(&*app.popups[0].body, "Scheduled message sent");
    }

    #[tokio::test]
    async fn scheduled_native_failure_falls_back_unless_its_receipt_is_being_read() {
        for state in ["unread", "reading", "acknowledged"] {
            let (mut app, conv) = native_app();
            app.schedules.receipts = vec![crate::scheduled::ScheduledReceipt {
                id: [4; 16], conv: conv.0.clone(), message_id: 5, sent_at_ms: 10, scheduled_at_ms: 5, notified: false,
            }];
            let messages = outputs(app.scheduled_attention()).await;
            assert!(app.popups.is_empty(), "the initial scheduled notice used the native worker");
            if state != "unread" { drop(app.read_scheduled(&conv)); }
            if state == "acknowledged" {
                drop(app.scheduled_data(super::super::scheduled::ScheduledData::Acknowledged([4; 16], Ok(()))));
            }
            for message in messages { drop(app.update(message)); }
            assert_eq!(app.popups.len(), usize::from(state == "unread"), "{state}");
            if state == "unread" { assert_eq!(&*app.popups[0].body, "Scheduled message sent"); }
        }
    }

    #[test]
    fn native_message_bodies_are_literal_for_the_advertised_rendering_mode() {
        let body = "<b>literal</b> &amp; a < b > c; \"quotes\" 'é🦀'";
        let markup = vec!["body".into(), "body-markup".into(), "actions".into()];
        assert_eq!(notification_body(body, Some(&markup)),
            "&lt;b&gt;literal&lt;/b&gt; &amp;amp; a &lt; b &gt; c; \"quotes\" 'é🦀'");
        assert_eq!(notification_body("plain é🦀", Some(&markup)), "plain é🦀");
        let plain = vec!["body".into(), "actions".into()];
        assert_eq!(notification_body(body, Some(&plain)), body);
        assert_eq!(notification_body(body, Some(&[])), body);
        assert_eq!(notification_body(body, None), body, "failed capability probes preserve plain text");
    }

    fn message(body: Body) -> ChatMessage {
        ChatMessage {
            id: 5, outbox_id: None, sender: "alice".into(), sender_device: "phone".into(),
            ts: 0, body, edited: false, verification: Verification::Verified,
            reactions: vec![], reply_to: None, explode: None, sender_is_bot: false, bot: None,
        }
    }

    #[test]
    fn per_chat_desktop_policy_requires_verified_mentions_and_parent() {
        let mut c = crate::app::tests::summary(&ConvId("c".into()));
        c.notifications.desktop = NotificationMode::Mentions;
        let mut m = message(Body::Text("Hi @ME".into()));
        assert!(desktop_allowed(&c, &m, "me"));
        m.verification = Verification::Warning("old device".into());
        assert!(!desktop_allowed(&c, &m, "me"));
        c.notifications.desktop = NotificationMode::AnyActivity;
        assert!(!desktop_allowed(&c, &m, "me"));
        c.notifications.desktop = NotificationMode::Mentions;
        m.verification = Verification::Verified;
        m.body = Body::Text("ordinary reply".into());
        m.reply_to = Some(ReplyRef { id: 3, parent: Some(("ME".into(), "parent".into())), warnings: vec![] });
        assert!(desktop_allowed(&c, &m, "me"));
        m.reply_to.as_mut().unwrap().warnings.push("unverified parent".into());
        assert!(!desktop_allowed(&c, &m, "me"));
        m.reply_to.as_mut().unwrap().warnings.clear();
        m.reply_to.as_mut().unwrap().parent = None;
        assert!(!desktop_allowed(&c, &m, "me"));
        m.body = Body::Text("@here".into());
        c.notifications.channel_wide = false;
        assert!(!desktop_allowed(&c, &m, "me"));
        c.notifications.channel_wide = true;
        assert!(desktop_allowed(&c, &m, "me"));
        c.muted = true;
        assert!(!desktop_allowed(&c, &m, "me"));
        c.muted = false;
        c.notifications.desktop = NotificationMode::Never;
        assert!(!desktop_allowed(&c, &m, "me"));
    }

    #[test]
    fn attachment_mentions_use_caption_or_basename() {
        let mut c = crate::app::tests::summary(&ConvId("c".into()));
        c.notifications.desktop = NotificationMode::Mentions;
        let a = Attachment { filename: "folder/@me.png".into(), title: String::new(), size: 3, mime_type: "image/png".into(), dims: None, preview: None, ready: true };
        let mut m = message(Body::Attachment(a.clone()));
        // The whole token is @me.png, which is not the username me.
        assert!(!desktop_allowed(&c, &m, "me"));
        m.body = Body::Attachment(Attachment { title: "For @me".into(), ..a.clone() });
        assert!(desktop_allowed(&c, &m, "me"));
        m.body = Body::Attachment(Attachment { filename: "@me/private.txt".into(), ..a.clone() });
        assert!(!desktop_allowed(&c, &m, "me"));
        m.body = Body::Attachment(Attachment { filename: "nested/@me".into(), ..a });
        assert!(desktop_allowed(&c, &m, "me"));
    }

    #[test]
    fn server_preference_changes_fence_queued_jobs_and_remove_only_that_chats_popups() {
        let mut a = crate::app::tests::app();
        let (id, other) = (ConvId("c".into()), ConvId("d".into()));
        let original = crate::app::tests::summary(&id);
        a.inbox.data = Some(vec![original.clone(), crate::app::tests::summary(&other)]);
        drop(a.popup(id.clone(), "one".into(), "private".into()));
        drop(a.popup(other.clone(), "two".into(), "other".into()));
        let generation = a.notifier.generation();
        a.chat_notification_policy_changed(&original);
        assert_eq!(a.notifier.generation(), generation, "unchanged snapshots do not invalidate jobs");
        let mut changed = original;
        changed.notifications.desktop = NotificationMode::Never;
        a.apply_summary(changed);
        assert_eq!(a.notifier.generation(), generation + 1);
        assert_eq!(a.popups.len(), 1);
        assert_eq!(a.popups[0].conv, other);
        assert_eq!(a.popups_closing.len(), 1);
    }

    fn of(e: zbus::Error) -> Failure {
        Failure::of(&notify_rust::error::Error::from(e))
    }

    #[test]
    fn errors_map_to_fixed_kinds() {
        // No daemon: the bus cannot start one, or nothing owns the name.
        assert_eq!(of(zbus::Error::FDO(Box::new(fdo::Error::ServiceUnknown("x".into())))), Failure::NoService);
        assert_eq!(of(zbus::Error::FDO(Box::new(fdo::Error::NameHasNoOwner("x".into())))), Failure::NoService);
        // The bus's error reply as zbus returns it.
        let reply = zbus::message::Message::method_call("/", "Notify").unwrap().build(&()).unwrap();
        let name = zbus::names::OwnedErrorName::try_from("org.freedesktop.DBus.Error.ServiceUnknown").unwrap();
        assert_eq!(of(zbus::Error::MethodError(name, Some("text".into()), reply.clone())), Failure::NoService);
        // No session bus.
        assert_eq!(of(zbus::Error::Address("unset".into())), Failure::NoBus);
        let io = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert_eq!(of(zbus::Error::InputOutput(Arc::new(io))), Failure::NoBus);
        // Timeouts.
        assert_eq!(of(zbus::Error::FDO(Box::new(fdo::Error::NoReply("x".into())))), Failure::Timeout);
        assert_eq!(of(zbus::Error::FDO(Box::new(fdo::Error::TimedOut("x".into())))), Failure::Timeout);
        // Anything else.
        let name = zbus::names::OwnedErrorName::try_from("org.example.Error.Odd").unwrap();
        assert_eq!(of(zbus::Error::MethodError(name, None, reply)), Failure::Other);
        assert_eq!(of(zbus::Error::InvalidReply), Failure::Other);
        assert_eq!(Failure::NoService.kind(), "no notification service on the session bus");
    }

    #[test]
    fn a_missing_service_is_logged_once() {
        let mut said = Vec::new();
        let first = log_line(Failure::NoService, &mut said).unwrap();
        assert!(first.contains("no notification service") && first.contains("install a notification daemon"));
        assert_eq!(log_line(Failure::NoService, &mut said), None);
        assert_eq!(log_line(Failure::NoBus, &mut said).as_deref(), Some("desktop notification failed: no session bus"));
        assert_eq!(log_line(Failure::NoBus, &mut said), None);
        for _ in 0..2 {
            assert_eq!(log_line(Failure::Timeout, &mut said).as_deref(), Some("desktop notification failed: timeout"));
        }
        assert_eq!(log_line(Failure::Other, &mut said).as_deref(), Some("desktop notification failed: other"));
    }
}
