//! Retry initialization of an unlocked account whose first online session failed.
use super::*;

#[derive(Default)]
pub(super) struct StartupRetry {
    pub request: Option<u64>,
    pub initialized: bool,
    pub stopped: bool,
    pub refresh_after_inbox: bool,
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
        if self.startup_retry.initialized || self.startup_retry.stopped || self.session.is_none() || !matches!(self.screen, Screen::Main)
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
        if self.startup_retry.initialized || self.startup_retry.stopped || self.inbox.loading() || self.session.is_none()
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

    #[test]
    fn the_first_connection_reloads_an_inbox_that_failed_before_connecting() {
        let mut app = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new()))).0;
        drop(app.enter_main(Account { username: "synthetic".into() }));
        let failed = app.inbox.in_flight.unwrap();
        drop(app.on_data(Data::Inbox(failed, Err(BackendError("offline".into())))));
        let retry = app.startup_retry.request.unwrap();
        let connected = app.set_connection(Connection::Connected);
        assert!(connected.units() > 0);
        let resumed = app.inbox.in_flight.expect("connection must resume the initial inbox");
        assert_ne!(resumed, failed);
        drop(app.on_data(Data::StartupRetry(retry)));
        assert_eq!(app.inbox.in_flight, Some(resumed));
    }

    #[test]
    fn a_connected_first_inbox_failure_retries_until_an_inbox_succeeds() {
        let mut app = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new()))).0;
        drop(app.enter_main(Account { username: "synthetic".into() }));
        let first = app.inbox.in_flight.unwrap();
        drop(app.set_connection(Connection::Connected));
        assert_eq!(app.inbox.in_flight, Some(first), "do not duplicate an in-flight inbox");
        drop(app.on_data(Data::Inbox(first, Err(BackendError("RPC failed".into())))));
        let retry = app.startup_retry.request.expect("transport connectivity is not inbox success");
        drop(app.on_data(Data::StartupRetry(retry)));
        let second = app.inbox.in_flight.unwrap();
        drop(app.on_data(Data::Inbox(second, Ok(vec![]))));
        assert!(app.startup_retry.initialized);
        assert!(app.startup_retry.request.is_none());
        drop(app.load_inbox());
        let refresh = app.inbox.in_flight.unwrap();
        drop(app.on_data(Data::Inbox(refresh, Err(BackendError("refresh failed".into())))));
        assert!(app.startup_retry.request.is_none(), "startup retries end after initial success");
    }

    #[test]
    fn reconnect_reuses_the_pending_startup_retry_and_refreshes_the_selected_thread() {
        for succeeds in [false, true] {
            let mut app = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new()))).0;
            drop(app.enter_main(Account { username: "synthetic".into() }));
            let initial = app.inbox.in_flight.unwrap();
            drop(app.set_connection(Connection::Connected));
            let conversation = ConvId("selected".into());
            app.selected = Some(conversation.clone());
            drop(app.load_thread(conversation.clone()));
            let old_thread = app.threads[&conversation].msgs.in_flight;
            drop(app.set_connection(Connection::Offline));
            drop(app.on_data(Data::Inbox(initial, Err(BackendError("offline".into())))));
            let timer = app.startup_retry.request.unwrap();
            drop(app.on_data(Data::StartupRetry(timer)));
            let retry = app.inbox.in_flight.unwrap();

            drop(app.on_event(Event::Connection(Connection::Connected)));

            assert_eq!(app.inbox.in_flight, Some(retry), "reuse the full inbox request waiting for connectivity");
            assert_ne!(app.threads[&conversation].msgs.in_flight, old_thread, "reconnect still refreshes the selected thread");
            assert!(app.threads[&conversation].previewed);
            if succeeds {
                drop(app.on_data(Data::Inbox(retry, Ok(vec![]))));
                assert!(!app.startup_retry.initialized, "the reused snapshot still needs a serial refresh");
                let fresh = app.inbox.in_flight.expect("refresh after the retained snapshot finishes");
                assert_ne!(fresh, retry);
                assert!(app.startup_retry.request.is_none());
                drop(app.on_data(Data::Inbox(fresh, Ok(vec![]))));
                assert!(app.startup_retry.initialized);
                assert!(!app.inbox.loading());
            } else {
                drop(app.on_data(Data::Inbox(retry, Err(BackendError("still offline".into())))));
                let timer = app.startup_retry.request.expect("accept failure and continue startup recovery");
                drop(app.on_data(Data::StartupRetry(timer)));
                assert!(app.inbox.loading());
                assert_ne!(app.inbox.in_flight, Some(retry));
            }
        }
    }

    #[test]
    fn reconnect_coalesces_one_fresh_startup_inbox_after_an_older_snapshot() {
        for (first_connected, foreground) in [(true, true), (true, false), (false, true)] {
            let mut app = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new()))).0;
            drop(app.enter_main(Account { username: "synthetic".into() }));
            app.foreground = foreground;
            let initial = app.inbox.in_flight.unwrap();
            if first_connected { drop(app.set_connection(Connection::Connected)); }
            // Its remote list is already captured. Reconnects must neither duplicate
            // that expensive in-flight verification nor trust its old omissions.
            let reconnects = if first_connected { 3 } else { 1 };
            for _ in 0..reconnects {
                drop(app.set_connection(Connection::Offline));
                drop(app.set_connection(Connection::Connecting));
                drop(app.set_connection(Connection::Connected));
                assert_eq!(app.inbox.in_flight, Some(initial));
                assert!(app.startup_retry.refresh_after_inbox);
            }
            if first_connected {
                drop(app.on_event(Event::Resync));
                assert_eq!(app.inbox.in_flight, Some(initial), "a lagged event coalesces too");
            }
            let pending = ConvId("pending-summary".into());
            let known = super::super::tests::summary(&pending);
            app.apply_summary(known.clone());
            app.set_draft(&pending, "keep this pending conversation draft");
            drop(app.on_event(Event::Unread(pending.clone(), 2)));
            drop(app.on_data(Data::Inbox(initial, Ok(vec![]))));
            let fresh = app.inbox.in_flight.expect("one serial inbox follows the stale success");
            assert_ne!(fresh, initial);
            assert!(!app.startup_retry.initialized);
            assert!(!app.startup_retry.refresh_after_inbox);
            assert_eq!(app.conv(&pending).unwrap().unread_count, 2);
            assert_eq!(app.drafts[&pending].text(), "keep this pending conversation draft");
            // Even a duplicate completion of the retained request cannot create a third.
            drop(app.on_data(Data::Inbox(initial, Ok(vec![]))));
            assert_eq!(app.inbox.in_flight, Some(fresh));
            let missed = ConvId("new-dm-while-offline".into());
            assert!(app.conv(&missed).is_none());
            let new_dm = super::super::tests::summary(&missed);
            drop(app.on_data(Data::Inbox(fresh, Ok(vec![known, new_dm]))));
            assert!(app.conv(&missed).is_some(), "discover the new DM without a later push");
            assert!(app.startup_retry.initialized);
            assert!(!app.inbox.loading());
            assert!(!app.startup_retry.refresh_after_inbox);
            assert_eq!(app.drafts[&pending].text(), "keep this pending conversation draft");
            drop(app.set_connection(Connection::Connected));
            assert!(!app.inbox.loading(), "one fresh completion settles the reconnect burst");
        }
    }

    #[test]
    fn an_inbox_snapshot_finishing_offline_waits_for_one_fresh_reconnect_request() {
        for first_connected in [false, true] {
            let mut app = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new()))).0;
            drop(app.enter_main(Account { username: "synthetic".into() }));
            if first_connected { drop(app.set_connection(Connection::Connected)); }
            let initial = app.inbox.in_flight.unwrap();
            drop(app.set_connection(Connection::Offline));
            drop(app.on_data(Data::Inbox(initial, Ok(vec![]))));
            assert_eq!(app.connection, Connection::Offline, "old verification cannot prove connectivity");
            assert!(!app.startup_retry.initialized);
            assert!(!app.inbox.loading(), "do not start a premature full sync during the outage");
            let timer = app.startup_retry.request.expect("keep the existing bounded startup recovery");
            drop(app.set_connection(Connection::Connecting));
            assert!(!app.inbox.loading());
            drop(app.set_connection(Connection::Connected));
            let fresh = app.inbox.in_flight.expect("the real reconnect starts the serial replacement");
            assert_ne!(fresh, initial);
            assert!(app.startup_retry.request.is_none());
            assert!(!app.startup_retry.refresh_after_inbox);
            drop(app.on_data(Data::StartupRetry(timer)));
            assert_eq!(app.inbox.in_flight, Some(fresh));
            let missed = ConvId("offline-dm".into());
            drop(app.on_data(Data::Inbox(fresh, Ok(vec![super::super::tests::summary(&missed)]))));
            assert!(app.conv(&missed).is_some());
            assert!(app.startup_retry.initialized);
            assert!(!app.inbox.loading(), "one fresh success finishes this outage");
        }
    }

    #[test]
    fn stale_startup_refreshes_keep_retry_and_account_failure_fences() {
        for definitive in [false, true] {
            let mut app = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new()))).0;
            drop(app.enter_main(Account { username: "synthetic".into() }));
            drop(app.set_connection(Connection::Connected));
            let initial = app.inbox.in_flight.unwrap();
            drop(app.set_connection(Connection::Offline));
            drop(app.set_connection(Connection::Connected));
            drop(app.on_data(Data::Inbox(initial, Ok(vec![]))));
            let fresh = app.inbox.in_flight.unwrap();
            let error = BackendError("synthetic account unavailable".into());
            drop(app.on_data(if definitive { Data::InboxStopped(fresh, error) } else { Data::Inbox(fresh, Err(error)) }));
            assert!(!app.inbox.loading());
            assert!(!app.startup_retry.initialized);
            assert_eq!(app.startup_retry.stopped, definitive);
            if definitive {
                assert!(app.startup_retry.request.is_none());
                drop(app.set_connection(Connection::Offline));
                drop(app.set_connection(Connection::Connected));
                assert!(!app.inbox.loading());
            } else {
                let timer = app.startup_retry.request.expect("a fresh transient failure still retries startup");
                drop(app.on_data(Data::StartupRetry(timer)));
                assert!(app.inbox.loading());
                assert_ne!(app.inbox.in_flight, Some(fresh));
            }
        }
        for replacement in [false, true] {
            let mut app = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new()))).0;
            drop(app.enter_main(Account { username: "synthetic".into() }));
            let generation = app.generation;
            let initial = app.inbox.in_flight.unwrap();
            drop(app.set_connection(Connection::Connected));
            drop(app.set_connection(Connection::Offline));
            drop(app.set_connection(Connection::Connected));
            assert!(app.startup_retry.refresh_after_inbox);
            app.end_session();
            if replacement { drop(app.enter_main(Account { username: "replacement".into() })); }
            let next = app.inbox.in_flight;
            drop(app.update(Msg::Data(generation, Box::new(Data::Inbox(initial, Ok(vec![]))))));
            assert_eq!(app.inbox.in_flight, next);
            assert!(!app.startup_retry.refresh_after_inbox);
        }
    }

    #[test]
    fn reconnect_starts_the_startup_retry_when_it_is_only_scheduled() {
        let mut app = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new()))).0;
        drop(app.enter_main(Account { username: "synthetic".into() }));
        let initial = app.inbox.in_flight.unwrap();
        drop(app.set_connection(Connection::Connected));
        drop(app.set_connection(Connection::Offline));
        drop(app.on_data(Data::Inbox(initial, Err(BackendError("offline".into())))));
        let timer = app.startup_retry.request.unwrap();

        drop(app.on_event(Event::Connection(Connection::Connected)));

        let resumed = app.inbox.in_flight.expect("reconnect starts the scheduled inbox retry immediately");
        assert_ne!(resumed, initial);
        assert!(app.startup_retry.request.is_none());
        drop(app.on_data(Data::StartupRetry(timer)));
        assert_eq!(app.inbox.in_flight, Some(resumed), "the superseded timer cannot duplicate the inbox request");
    }

    #[test]
    fn definitive_account_failures_stop_automatic_startup_requests() {
        let mut app = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new()))).0;
        drop(app.enter_main(Account { username: "synthetic".into() }));
        let stale = app.inbox.in_flight.unwrap();
        drop(app.load_inbox());
        let current = app.inbox.in_flight.unwrap();
        drop(app.on_data(Data::InboxStopped(stale, BackendError("deleted".into()))));
        assert!(!app.startup_retry.stopped, "an obsolete account failure cannot stop a newer request");
        drop(app.on_data(Data::InboxStopped(current, BackendError("deleted".into()))));
        assert!(app.startup_retry.stopped);
        assert!(app.startup_retry.request.is_none());
        assert!(app.inbox.error.is_some());
        drop(app.set_connection(Connection::Connected));
        assert!(!app.inbox.loading());
        drop(app.set_connection(Connection::Offline));
        drop(app.set_connection(Connection::Connected));
        assert!(!app.inbox.loading());
        drop(app.enter_main(Account { username: "replacement".into() }));
        assert!(!app.startup_retry.stopped);
        assert!(app.inbox.loading());
    }
}
