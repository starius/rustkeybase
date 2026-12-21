//! Retry initialization of an unlocked account whose first online session failed.
use super::*;

#[derive(Default)]
pub(super) struct StartupRetry {
    pub request: Option<u64>,
    failures: u8,
}

impl StartupRetry {
    fn delay(&mut self) -> Duration {
        let seconds = (5u64 << self.failures.min(4)).min(60);
        self.failures = self.failures.saturating_add(1);
        Duration::from_secs(seconds)
    }
}

impl App {
    pub(super) fn schedule_startup_retry(&mut self) -> Task<Msg> {
        if self.was_connected || self.session.is_none() || !matches!(self.screen, Screen::Main)
            || self.suspended || self.logout_busy || self.secret_clip.closing {
            return Task::none();
        }
        let request = self.req();
        let delay = self.startup_retry.delay();
        self.startup_retry.request = Some(request);
        // spawn binds this sleep and the subsequent completion to this session.
        // Background account Apps receive their tasks even while another account is selected.
        self.spawn(async move { tokio::time::sleep(delay).await; }, move |()| Data::StartupRetry(request))
    }

    pub(super) fn startup_retry_ready(&mut self, request: u64) -> Task<Msg> {
        if self.startup_retry.request != Some(request) { return Task::none(); }
        self.startup_retry.request = None;
        if self.was_connected || self.inbox.loading() || self.session.is_none()
            || !matches!(self.screen, Screen::Main) || self.suspended
            || self.logout_busy || self.secret_clip.closing {
            return Task::none();
        }
        // Use the ordinary inbox request: core session initialization, the shared API
        // gate and server cooldowns all remain authoritative.
        self.load_inbox()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_backoff_is_bounded_and_background_accounts_retry_independently() {
        let mut retry = StartupRetry::default();
        let delays: Vec<_> = (0..10).map(|_| retry.delay().as_secs()).collect();
        assert_eq!(delays, [5, 10, 20, 40, 60, 60, 60, 60, 60, 60]);
        let mut apps: Vec<_> = (0..2).map(|_| {
            let mut app = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new()))).0;
            drop(app.enter_main(Account { username: "synthetic".into() }));
            app.foreground = false;
            let request = app.inbox.in_flight.unwrap();
            let task = app.on_data(Data::Inbox(request, Err(BackendError("offline".into()))));
            assert!(task.units() > 0);
            assert!(app.startup_retry.request.is_some());
            app
        }).collect();
        for app in &mut apps {
            let retry = app.startup_retry.request.unwrap();
            let before = app.inbox.in_flight;
            drop(app.on_data(Data::StartupRetry(retry)));
            assert!(app.inbox.loading());
            assert_ne!(app.inbox.in_flight, before);
            assert_eq!(app.startup_retry.request, None);
        }
    }

    #[test]
    fn stale_startup_retries_cannot_restart_a_locked_replaced_or_connected_session() {
        for change in 0..4 {
            let mut app = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new()))).0;
            drop(app.enter_main(Account { username: "synthetic".into() }));
            let request = app.inbox.in_flight.unwrap();
            drop(app.on_data(Data::Inbox(request, Err(BackendError("offline".into())))));
            let retry = app.startup_retry.request.unwrap();
            match change {
                0 => app.end_session(),
                1 => { drop(app.enter_main(Account { username: "replacement".into() })); },
                2 => { drop(app.set_connection(Connection::Connected)); },
                _ => app.suspended = true,
            }
            let before = app.inbox.in_flight;
            drop(app.on_data(Data::StartupRetry(retry)));
            assert_eq!(app.inbox.in_flight, before);
        }
    }
}
