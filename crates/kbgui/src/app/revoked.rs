//! Terminal own-device revocation, with an explicit identity-bound local recovery action.

use super::*;

#[derive(Debug)]
pub struct RevokedPage {
    pub token: u64,
    pub nonce: u64,
    pub confirm: bool,
    pub busy: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub enum RevokedMsg {
    Detected(u64),
    Locked(u64, Res<()>),
    AskForget(u64, u64, bool),
    Forget(u64, u64),
    Forgotten(u64, u64, Res<()>),
}

impl App {
    pub(super) fn on_revoked(&mut self, msg: RevokedMsg) -> Task<Msg> {
        match msg {
            RevokedMsg::Detected(token) => {
                if self.backend.device_revocation() != Some(token)
                    || matches!(&self.screen, Screen::Revoked(p) if p.token == token)
                {
                    return Task::none();
                }
                self.end_session();
                self.filter.zeroize();
                self.banner = None;
                self.toast = None;
                let nonce = self.req();
                self.screen = Screen::Revoked(RevokedPage { token, nonce, confirm: false, busy: false, error: None });
                let fenced = self.notifier.fence();
                let lock = self.backend.wait_revoked_device(token);
                Task::perform(async move {
                    let (_, result) = tokio::join!(fenced, lock);
                    result
                }, move |r| Msg::Revoked(RevokedMsg::Locked(token, r)))
            }
            RevokedMsg::Locked(token, result) => {
                if let Screen::Revoked(p) = &mut self.screen && p.token == token && let Err(e) = result {
                    p.error = Some(format!("Finishing the local lock failed: {e}"));
                }
                Task::none()
            }
            RevokedMsg::AskForget(token, nonce, ask) => {
                let Screen::Revoked(p) = &mut self.screen else { return Task::none() };
                if p.token != token || p.nonce != nonce || p.busy { return Task::none() }
                p.confirm = ask;
                p.nonce += 1;
                Task::none()
            }
            RevokedMsg::Forget(token, nonce) => {
                let Screen::Revoked(p) = &mut self.screen else { return Task::none() };
                if p.token != token || p.nonce != nonce || !p.confirm || p.busy
                    || self.backend.device_revocation() != Some(token) { return Task::none() }
                p.busy = true;
                p.error = None;
                p.nonce += 1;
                let request = p.nonce;
                Task::perform(self.backend.forget_revoked_device(token), move |r| Msg::Revoked(RevokedMsg::Forgotten(token, request, r)))
            }
            RevokedMsg::Forgotten(token, nonce, result) => {
                let Screen::Revoked(p) = &mut self.screen else { return Task::none() };
                if p.token != token || p.nonce != nonce || !p.busy { return Task::none() }
                p.busy = false;
                match result {
                    Ok(()) => {
                        self.retire_auth();
                        self.screen = Screen::Setup(Form::default());
                    }
                    Err(e) => p.error = Some(e.0),
                }
                Task::none()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockBackend;
    use std::sync::Arc;

    fn context(a: &App) -> (u64, u64) {
        let Screen::Revoked(p) = &a.screen else { panic!("not revoked") };
        (p.token, p.nonce)
    }

    fn ask(a: &mut App, yes: bool) {
        let (token, nonce) = context(a);
        let _ = a.on_revoked(RevokedMsg::AskForget(token, nonce, yes));
    }

    fn forget(a: &mut App) -> Task<Msg> {
        let (token, nonce) = context(a);
        a.on_revoked(RevokedMsg::Forget(token, nonce))
    }

    #[test]
    fn terminal_revocation_clears_session_and_rejects_late_credentials_and_events() {
        let backend = Arc::new(MockBackend::new());
        let (mut a, _) = App::new(Handle(backend.clone()));
        let _ = a.enter_main(Account { username: "review".into() });
        a.filter = "private search".into();
        a.banner = Some("old session banner".into());
        a.notify = Some(NotifyLevel::Full);
        a.notify_via = Some(NotifyVia::Popups);
        let _ = a.popup(ConvId("old".into()), "private title".into(), "private body".into());
        backend.revoke_for_test(7);
        // Even a queued non-terminal update observes the core's terminal marker first.
        let _ = a.update(Msg::LoggedIn(Ok(Account { username: "late".into() })));
        assert!(matches!(&a.screen, Screen::Revoked(p) if p.token == 7));
        assert!(a.session.is_none());
        assert!(a.popups.is_empty());
        assert!(a.filter.is_empty() && a.banner.is_none());
        assert!(a.notify.is_none() && a.notify_via.is_none());
        assert_eq!(a.update(Msg::Submit).units(), 0);
        let _ = a.update(Msg::Vault(Ok(VaultState::Missing)));
        let _ = a.update(Msg::Unlocked(Ok(None)));
        assert!(matches!(a.screen, Screen::Revoked(_)));
    }

    #[test]
    fn revocation_recovery_requires_confirmation_and_old_tokens_do_not_replace_new_state() {
        let backend = Arc::new(MockBackend::new());
        let (mut a, _) = App::new(Handle(backend.clone()));
        backend.revoke_for_test(7);
        let _ = a.update(Msg::Revoked(RevokedMsg::Detected(7)));
        assert_eq!(forget(&mut a).units(), 0);
        ask(&mut a, true);
        assert!(forget(&mut a).units() > 0);
        // A terminal message for an old vault must not clear a successor's state.
        backend.revoke_for_test(8);
        let _ = a.on_revoked(RevokedMsg::Detected(8));
        let _ = a.on_revoked(RevokedMsg::Forgotten(7, 0, Ok(())));
        assert!(matches!(&a.screen, Screen::Revoked(p) if p.token == 8 && !p.busy));
        assert_eq!(a.on_revoked(RevokedMsg::Detected(7)).units(), 0);
    }

    #[test]
    fn terminal_state_is_observed_during_login_before_an_account_subscription_exists() {
        let backend = Arc::new(MockBackend::new());
        let (mut a, _) = App::new(Handle(backend.clone()));
        a.screen = Screen::Finishing { busy: true, error: None };
        assert!(a.session.is_none());
        backend.revoke_for_test(9);
        // The global stream replays the marker; even an ordinary finishing error observes it.
        assert_eq!(backend.revocations().next().now_or_never(), Some(Some(9)));
        let _ = a.update(Msg::Failed("late login failure".into()));
        assert!(matches!(&a.screen, Screen::Revoked(p) if p.token == 9));
        let _ = a.update(Msg::LoggedIn(Ok(Account { username: "stale success".into() })));
        assert!(matches!(a.screen, Screen::Revoked(_)));
        assert!(a.session.is_none());
    }

    #[tokio::test]
    async fn confirmed_local_recovery_returns_to_setup_only_after_success() {
        let backend = Arc::new(MockBackend::new());
        let (mut a, _) = App::new(Handle(backend.clone()));
        backend.revoke_for_test(7);
        let _ = a.update(Msg::Revoked(RevokedMsg::Detected(7)));
        ask(&mut a, true);
        let _ = forget(&mut a);
        let (token, nonce) = context(&a);
        let result = backend.forget_revoked_device(7).await;
        let _ = a.on_revoked(RevokedMsg::Forgotten(token, nonce, result));
        assert!(matches!(a.screen, Screen::Setup(_)));
        assert!(backend.device_revocation().is_none());
    }

    #[test]
    fn recovery_buttons_are_bound_to_the_vault_and_the_exact_confirmation_opening() {
        let backend = Arc::new(MockBackend::new());
        let (mut a, _) = App::new(Handle(backend.clone()));
        backend.revoke_for_test(7);
        let _ = a.update(Msg::Revoked(RevokedMsg::Detected(7)));
        let old_page = context(&a);
        ask(&mut a, true);
        let old_modal = context(&a);
        ask(&mut a, false);
        ask(&mut a, true);
        let current_modal = context(&a);
        assert_ne!(old_modal, current_modal);
        for stale in [
            RevokedMsg::AskForget(old_page.0, old_page.1, true),
            RevokedMsg::AskForget(old_modal.0, old_modal.1, false),
            RevokedMsg::Forget(old_modal.0, old_modal.1),
        ] {
            assert_eq!(a.on_revoked(stale).units(), 0);
        }
        assert_eq!(context(&a), current_modal);
        backend.revoke_for_test(8);
        let _ = a.update(Msg::Revoked(RevokedMsg::Detected(8)));
        let fresh = context(&a);
        for stale in [
            RevokedMsg::AskForget(current_modal.0, current_modal.1, true),
            RevokedMsg::AskForget(current_modal.0, current_modal.1, false),
            RevokedMsg::Forget(current_modal.0, current_modal.1),
        ] {
            assert_eq!(a.on_revoked(stale).units(), 0);
        }
        assert_eq!(context(&a), fresh);
        assert!(matches!(&a.screen, Screen::Revoked(p) if !p.confirm && !p.busy));
    }

    #[tokio::test]
    async fn forgotten_vault_does_not_make_old_credential_completions_current_again() {
        let backend = Arc::new(MockBackend::new());
        let (mut a, _) = App::new(Handle(backend.clone()));
        let old = Account { username: "retired".into() };
        let stale: Vec<Msg> = vec![
            Msg::SetupDone(Ok(())),
            Msg::Unlocked(Ok(Some(old.clone()))),
            Msg::LoggedIn(Ok(old.clone())),
            Msg::Link(LinkMsg::Finished(Ok(Some(old.clone())))),
            Msg::Signup(SignupMsg::Prompt(old.clone(), Ok(false))),
            Msg::Signup(SignupMsg::Created(Ok(old))),
            Msg::Signup(SignupMsg::PromptDone(Ok(()))),
        ].into_iter().map(|m| m.auth_scoped(a.auth_epoch)).collect();
        backend.revoke_for_test(7);
        let _ = a.update(Msg::Revoked(RevokedMsg::Detected(7)));
        ask(&mut a, true);
        let _ = forget(&mut a);
        let (token, nonce) = context(&a);
        let result = backend.forget_revoked_device(token).await;
        let _ = a.update(Msg::Revoked(RevokedMsg::Forgotten(token, nonce, result)));
        for message in stale.iter().cloned() { let _ = a.update(message); }
        assert!(matches!(a.screen, Screen::Setup(_)));
        assert!(a.session.is_none());
        a.screen = Screen::Signup(Box::default());
        for message in stale.iter().cloned() { let _ = a.update(message); }
        assert!(matches!(&a.screen, Screen::Signup(p) if p.account.is_none()));
        let epoch = a.auth_epoch;
        let _ = a.update(Msg::LoggedIn(Ok(Account { username: "successor".into() })).auth_scoped(epoch));
        assert_eq!(a.me, "successor");
        for message in stale { let _ = a.update(message); }
        assert!(matches!(a.screen, Screen::Main));
        assert_eq!(a.me, "successor");
    }

    #[tokio::test]
    async fn a_deferred_credential_request_is_not_polled_after_its_vault_was_forgotten() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let backend = Arc::new(MockBackend::new());
        let (mut a, _) = App::new(Handle(backend.clone()));
        let calls = Arc::new(AtomicUsize::new(0));
        let invoked = calls.clone();
        // The same admission helper used by Setup/Unlock and every nested signup/link
        // request, intentionally not polled until after explicit recovery.
        let deferred = a.credential_future(async move {
            invoked.fetch_add(1, SeqCst);
            Ok(Account { username: "retired".into() })
        }, Msg::LoggedIn);
        backend.revoke_for_test(7);
        let _ = a.update(Msg::Revoked(RevokedMsg::Detected(7)));
        ask(&mut a, true);
        let _ = forget(&mut a);
        let (token, nonce) = context(&a);
        let result = backend.forget_revoked_device(token).await;
        let _ = a.update(Msg::Revoked(RevokedMsg::Forgotten(token, nonce, result)));
        assert!(matches!(a.screen, Screen::Setup(_)));
        assert!(matches!(deferred.await, Msg::Ignore));
        assert_eq!(calls.load(SeqCst), 0);
    }

    #[tokio::test]
    async fn a_deferred_normal_lock_cannot_reach_a_replacement_account() {
        let backend = Arc::new(MockBackend::new());
        let (mut a, _) = App::new(Handle(backend.clone()));
        let _ = a.enter_main(Account { username: "retired".into() });
        // This is the same transition and exact future returned by Msg::Lock.
        a.end_session();
        a.screen = Screen::Unlock(Form::default());
        let deferred = a.lock_future();
        backend.revoke_for_test(7);
        let _ = a.update(Msg::Revoked(RevokedMsg::Detected(7)));
        ask(&mut a, true);
        let _ = forget(&mut a);
        let (token, nonce) = context(&a);
        let result = backend.forget_revoked_device(token).await;
        let _ = a.update(Msg::Revoked(RevokedMsg::Forgotten(token, nonce, result)));
        let _ = a.enter_main(Account { username: "successor".into() });
        assert!(matches!(deferred.await, Msg::Ignore));
        assert_eq!(backend.lock_polls(), 0, "an obsolete request must never poll the shared client's lock");
        assert_eq!(a.me, "successor");
        assert!(matches!(a.screen, Screen::Main));
        // A fresh user lock still runs, and its completion unlocks the form.
        a.end_session();
        let mut form = Form::default();
        form.busy = true;
        a.screen = Screen::Unlock(form);
        let completed = a.lock_future().await;
        assert_eq!(backend.lock_polls(), 1);
        let _ = a.update(completed);
        assert!(matches!(&a.screen, Screen::Unlock(f) if !f.busy && !f.lock_failed));
    }

    #[tokio::test]
    async fn retiring_credentials_drops_an_inflight_request_without_aborting_cleanup() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        struct Request(Arc<AtomicBool>);
        impl Drop for Request {
            fn drop(&mut self) { self.0.store(true, SeqCst); }
        }
        let backend = Arc::new(MockBackend::new());
        let (mut a, _) = App::new(Handle(backend.clone()));
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = Request(dropped.clone());
        let mut pending = a.credential_future(async move {
            let _guard = guard;
            future::pending::<()>().await;
        }, |_| Msg::Ignore);
        assert!(pending.as_mut().now_or_never().is_none());
        assert!(!dropped.load(SeqCst));
        backend.revoke_for_test(7);
        let cleanup = a.update(Msg::Revoked(RevokedMsg::Detected(7)));
        assert!(cleanup.units() > 0, "the independent terminal lock/clipboard/window cleanup survives");
        assert!(matches!(pending.await, Msg::Ignore));
        assert!(dropped.load(SeqCst));
    }
}
