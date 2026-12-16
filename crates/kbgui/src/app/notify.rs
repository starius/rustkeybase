//! Desktop notifications (org.freedesktop.Notifications over the session bus), delivered by a
//! worker thread, whether the desktop has a notification service, and why they fail: by fixed kinds only, never the error's text (D-Bus errors
//! can echo what was sent).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

use iced::futures::Future;
use iced::futures::channel::oneshot;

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
        let unavailable = Arc::new(AtomicBool::new(false));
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
                // Whether there is a notification service at all (for Auto: else the popups).
                // Only the service's name and version are asked; nothing is shown.
                if !cfg!(test) {
                    note(notify_rust::get_server_information().map(drop), &mut said);
                }
                for job in rx {
                    match job {
                        NotifyJob::Show { generation, summary, body } => {
                            if generation != current.load(SeqCst) {
                                continue;
                            }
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
    use zbus::fdo;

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
