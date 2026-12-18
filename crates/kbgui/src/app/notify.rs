//! Desktop notifications (org.freedesktop.Notifications over the session bus), delivered by a
//! worker thread, whether the desktop has a notification service, and why they fail: by fixed kinds only, never the error's text (D-Bus errors
//! can echo what was sent).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

use iced::futures::Future;
use iced::futures::channel::oneshot;

use super::App;
use crate::backend::{Body, ChatMessage, ConvId, ConvSummary, Verification};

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

impl App {
    /// Another-device updates and our readback both invalidate jobs queued under the old
    /// policy. Popups of this conversation are wiped and closed by the normal update tail.
    pub(crate) fn chat_notification_policy_changed(&mut self, summary: &ConvSummary) {
        let changed = self.conv(&summary.id).is_some_and(|old| {
            old.notifications != summary.notifications || old.muted != summary.muted || old.left != summary.left
        });
        if !changed { return; }
        self.attention_policy_changed(summary);
        self.dismiss_chat_notifications(|id| id == &summary.id);
    }

    pub(super) fn dismiss_chat_notifications(&mut self, gone: impl Fn(&ConvId) -> bool) {
        drop(self.notifier.fence());
        let popups = std::mem::take(&mut self.popups);
        for popup in popups {
            if gone(&popup.conv) {
                self.popups_closing.push(popup.window);
            } else {
                self.popups.push(popup);
            }
        }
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
    Show { generation: u64, summary: String, body: String },
    /// Acknowledged once every job queued before it is done.
    Fence(oneshot::Sender<()>),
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
                let note = |r: Result<(), notify_rust::error::Error>, said: &mut Vec<Failure>| match r {
                    Ok(()) => {
                        missing.store(false, SeqCst);
                        absent.store(false, SeqCst);
                    }
                    Err(e) => {
                        let f = Failure::of(&e);
                        missing.store(f == Failure::NoService, SeqCst);
                        absent.store(matches!(f, Failure::NoService | Failure::NoBus), SeqCst);
                        if let Some(line) = log_line(f, said) {
                            kbcore::log_warn!("{line}");
                        }
                    }
                };
                // Probe availability and how bodies are rendered once, without showing
                // anything. A failed capability probe falls back to plain text.
                let capabilities = if cfg!(test) { None } else {
                    match notify_rust::get_capabilities() {
                        Ok(capabilities) => { note(Ok(()), &mut said); Some(capabilities) }
                        Err(error) => { note(Err(error), &mut said); None }
                    }
                };
                for job in rx {
                    match job {
                        NotifyJob::Show { generation, summary, body } => {
                            if generation != current.load(SeqCst) {
                                continue;
                            }
                            let body = notification_body(&body, capabilities.as_deref());
                            let shown = notify_rust::Notification::new().appname(crate::APP_NAME).summary(&summary).body(&body).show();
                            note(shown.map(drop), &mut said);
                        }
                        NotifyJob::Fence(ack) => {
                            let _ = ack.send(());
                        }
                    }
                }
            })
            .expect("spawn the notification thread");
        Notifier { tx, generation, no_service, unavailable }
    }

    pub(super) fn show(&self, summary: String, body: String) {
        let generation = self.generation.load(SeqCst);
        let _ = self.tx.send(NotifyJob::Show { generation, summary, body });
    }

    /// The last notification failed because the desktop has no notification service.
    pub(super) fn no_service(&self) -> bool {
        self.no_service.load(SeqCst)
    }

    #[cfg(test)]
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
    use crate::backend::{Attachment, ConvId, NotificationMode, ReplyRef};
    use zbus::fdo;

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
