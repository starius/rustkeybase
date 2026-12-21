//! Escape uses each visible page's existing Cancel action, without authorizing work or
//! skipping the mandatory paper-key acknowledgement screens.

use super::*;
use crate::mock::MockBackend;
use crate::teams::{Confirm, InfoTab, TeamMsg};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

fn blank() -> (App, Arc<MockBackend>) {
    let backend = Arc::new(MockBackend::new_account());
    let (app, initial) = App::new(Handle(backend.clone()));
    drop(initial);
    (app, backend)
}

fn main_app() -> App {
    let (mut app, _) = blank();
    drop(app.enter_main(Account {
        username: "escape_tester".into(),
    }));
    app
}

fn escape(app: &mut App) {
    drop(app.update(Msg::CancelCompose));
}

struct Exchange {
    cancelled: AtomicBool,
}
impl DeviceLoginOps for Exchange {
    fn phrase(&self) -> &str {
        "one two three four five six seven eight"
    }
    fn enter_phrase(&self, _: Secret) -> BoxFuture<()> {
        Box::pin(async { Ok(()) })
    }
    fn finish(&self) -> BoxFuture<Account> {
        Box::pin(std::future::pending())
    }
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }
}

#[test]
fn device_login_escape_cancels_the_exchange_and_restores_its_login_form() {
    for (busy, entered) in [(false, false), (true, false), (false, true)] {
        let (mut app, _) = blank();
        let exchange = Arc::new(Exchange {
            cancelled: AtomicBool::new(false),
        });
        let mut form = Form::login();
        form.a = "escape_tester".into();
        form.device = true;
        app.screen = Screen::DeviceLink(LinkPage {
            attempt: 9,
            login: DeviceLogin(exchange.clone()),
            form,
            qr: None,
            input: "another device's phrase".into(),
            error: None,
            busy,
            entered,
        });
        escape(&mut app);
        assert!(exchange.cancelled.load(Ordering::SeqCst));
        assert!(
            matches!(&app.screen, Screen::Login(form) if form.a == "escape_tester" && form.device && !form.busy)
        );
    }
}

#[test]
fn signup_escape_only_goes_back_where_the_back_button_exists_and_is_enabled() {
    for step in [
        SignupStep::Username,
        SignupStep::Device,
        SignupStep::PaperIntro,
        SignupStep::PaperSkip,
        SignupStep::PaperShown,
    ] {
        for busy in [false, true] {
            let (mut app, _) = blank();
            app.screen = Screen::Signup(Box::new(SignupPage {
                step,
                busy,
                username: "escape_tester".into(),
                ..Default::default()
            }));
            escape(&mut app);
            match (step, busy) {
                (SignupStep::Username, false) => assert!(matches!(app.screen, Screen::Login(_))),
                (SignupStep::Device, false) => assert!(
                    matches!(&app.screen, Screen::Signup(page) if page.step == SignupStep::Username && page.username == "escape_tester")
                ),
                _ => assert!(
                    matches!(&app.screen, Screen::Signup(page) if page.step == step && page.busy == busy),
                    "Escape cannot skip an account-creation or paper-key stage"
                ),
            }
        }
    }
}

#[test]
fn revoked_account_escape_only_cancels_an_idle_removal_confirmation() {
    for busy in [false, true] {
        let (mut app, backend) = blank();
        backend.revoke_for_test(71);
        drop(app.update(Msg::Ignore));
        let Screen::Revoked(page) = &mut app.screen else {
            panic!("expected revocation page")
        };
        page.confirm = true;
        page.busy = busy;
        let nonce = page.nonce;
        escape(&mut app);
        let Screen::Revoked(page) = &app.screen else {
            panic!("Escape must keep the terminal page")
        };
        assert_eq!(page.confirm, busy);
        assert_eq!(page.busy, busy);
        assert_eq!(page.nonce, nonce + u64::from(!busy));
        assert_eq!(backend.device_revocation(), Some(71));
    }
}

#[test]
fn visible_settings_confirmations_cancel_without_starting_their_mutations() {
    for busy in [false, true] {
        let mut app = main_app();
        app.people.tab = Tab::Settings;
        app.people.section = Section::SignOut;
        app.confirm_logout = true;
        app.logout_busy = busy;
        app.logout_recovery = Some("paper".into());
        escape(&mut app);
        assert_eq!(app.confirm_logout, busy);
        assert_eq!(app.logout_busy, busy);
        if !busy {
            assert!(app.logout_recovery.is_none());
        }
    }
    let mut app = main_app();
    app.people.tab = Tab::Settings;
    app.people.section = Section::Storage;
    app.cache = Some(CacheStatus {
        enabled: true,
        cap: 2 << 30,
        ..Default::default()
    });
    app.cache_cap_confirm = Some(256 << 20);
    let generation = app.cache_gen;
    escape(&mut app);
    assert!(app.cache_cap_confirm.is_none());
    assert!(!app.cache_busy);
    assert_eq!(app.cache.as_ref().unwrap().cap, 2 << 30);
    assert_eq!(
        app.cache_gen, generation,
        "Cancel must not begin a cache mutation"
    );
}

#[test]
fn hidden_settings_confirmations_do_not_intercept_escape() {
    let mut app = main_app();
    app.people.tab = Tab::Chat;
    app.people.section = Section::SignOut;
    app.confirm_logout = true;
    app.cache = Some(CacheStatus {
        enabled: true,
        cap: 2 << 30,
        ..Default::default()
    });
    app.cache_cap_confirm = Some(256 << 20);
    escape(&mut app);
    assert!(app.confirm_logout);
    assert_eq!(app.cache_cap_confirm, Some(256 << 20));

    app.people.tab = Tab::Settings;
    app.people.section = Section::Display;
    escape(&mut app);
    assert!(app.confirm_logout);
    assert!(app.cache_cap_confirm.is_some());
}

fn panel(tab: InfoTab) -> App {
    let mut app = main_app();
    let id = ConvId("escape-team-conversation".into());
    let mut conversation = super::tests::summary(&id);
    conversation.name = "escape_team".into();
    conversation.is_team = true;
    conversation.channel = Some("general".into());
    app.inbox.data = Some(vec![conversation]);
    app.selected = Some(id.clone());
    drop(app.open_info(id, tab));
    app.info.as_mut().unwrap().team_info = Some(Ok(TeamInfo {
        name: "escape_team".into(),
        my_role: "owner".into(),
        ..Default::default()
    }));
    app
}

#[test]
fn info_panel_escape_cancels_visible_edits_and_confirmations_before_closing_the_panel() {
    let mut app = panel(InfoTab::Team);
    drop(app.team_update(TeamMsg::EditDesc(Some("an unsaved description".into()))));
    escape(&mut app);
    assert!(app.info.as_ref().unwrap().desc_edit.is_none());
    assert!(!app.info.as_ref().unwrap().busy);
    escape(&mut app);
    assert!(app.info.is_none());

    let mut app = panel(InfoTab::Settings);
    drop(app.team_update(TeamMsg::EditHeadline(Some(
        "an unsaved channel description".into(),
    ))));
    escape(&mut app);
    assert!(app.info.as_ref().unwrap().headline_edit.is_none());
    drop(app.team_update(TeamMsg::Ask(Some(Confirm::LeaveTeam))));
    let previous_context = app.panel_context(app.info.as_ref().unwrap());
    escape(&mut app);
    assert!(app.info.as_ref().unwrap().confirm.is_none());
    assert!(
        !previous_context.matches(app.info.as_ref().unwrap()),
        "Cancel retires old panel confirmation callbacks"
    );
    assert!(!app.info.as_ref().unwrap().busy);
    escape(&mut app);
    assert!(app.info.is_none());
}

#[test]
fn hidden_panel_state_does_not_intercept_escape_on_another_tab() {
    let mut app = panel(InfoTab::Members);
    app.info.as_mut().unwrap().desc_edit = Some("draft in the hidden chat panel".into());
    app.people.tab = Tab::Devices;
    escape(&mut app);
    assert!(app.info.as_ref().unwrap().desc_edit.is_some());
    assert_eq!(app.people.tab, Tab::Devices);
}
