//! Roster changes never delete an unfinished login or an acknowledged revoked vault.
use super::auth_tests::{drive, open_profiles, profiles};
use super::*;
use crate::backend::Backend;

fn visible(host: &Host) -> Vec<AccountId> {
    host.entries
        .iter()
        .filter(|entry| host.selector_entry(entry))
        .map(|entry| entry.id)
        .collect()
}

/// Click a visible label in the actual account selector, including its enabled state.
pub(super) fn menu_click(host: &Host, label: &str) -> Vec<Msg> {
    use iced::advanced::widget::{Id, Operation};
    use iced::{Rectangle, Size, mouse};
    use iced_runtime::user_interface::{Cache, UserInterface};
    struct Label<'a>(&'a str, Option<Rectangle>);
    impl Operation for Label<'_> {
        fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) { visit(self); }
        fn text(&mut self, _: Option<&Id>, bounds: Rectangle, value: &str) {
            if value == self.0 { self.1 = Some(bounds); }
        }
    }
    let mut renderer = iced::Renderer::new(style::REGULAR, 14.0.into());
    let mut ui = UserInterface::build(host.account_menu(), Size::new(500.0, 480.0), Cache::new(), &mut renderer);
    let mut found = Label(label, None);
    ui.operate(&renderer, &mut found);
    let cursor = mouse::Cursor::Available(found.1.expect("menu item is rendered").center());
    let events = [iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
        iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))];
    let mut messages = Vec::new();
    let _ = ui.update(&events, cursor, &mut renderer, &mut iced::advanced::clipboard::Null, &mut messages);
    messages
}

#[tokio::test]
async fn add_account_can_resume_the_last_slot_while_the_registry_is_full() {
    let mut host = super::tests::host();
    let original = host.active.unwrap();
    // Other named accounts are still preparing in the background.
    while host.entries.len() < MAX_ACCOUNTS - 1 {
        let name = format!("loading{}", host.entries.len());
        let store = host.store.as_mut().unwrap();
        let id = store.create_account().unwrap().id;
        store.set_username(id, &name).unwrap();
        let record = store.entries().iter().find(|r| r.id == id).unwrap().clone();
        let (entry, _) = host.make_entry(&record, false).unwrap();
        host.entries.push(entry);
    }
    drop(host.add_account());
    let pending = host.active.unwrap();
    assert_ne!(pending, original);
    let index = host.index(pending).unwrap();
    host.entries[index].app.screen = Screen::Signup(Box::default());
    drop(host.switch(original));
    host.menu = true;
    assert_eq!(host.live_count(), MAX_ACCOUNTS);
    assert!(!visible(&host).contains(&pending));
    let resume = menu_click(&host, "+ Add account").pop().unwrap();
    assert!(matches!(resume, Msg::AddAccount(_)));
    drop(host.update(resume));
    assert_eq!(host.active, Some(pending));
    assert!(matches!(host.entries[index].app.screen, Screen::Signup(_)));
    assert_eq!(host.store.as_ref().unwrap().entries().len(), MAX_ACCOUNTS);

    // With no unfinished flow, the capacity limit still disables the button.
    drop(host.update(Msg::Background(pending, AppMsg::LoggedIn(Ok(crate::backend::Account { username: "lastuser".into() })))));
    host.menu = true;
    assert!(menu_click(&host, "+ Add account").is_empty());
}

#[tokio::test]
async fn a_background_vault_failure_keeps_the_named_accounts_retry_page_reachable() {
    let (mut host, _) = profiles(&["rosteralice", "rosterbob"]).await;
    let first = host.entries[0].id;
    let failed = host.entries[1].id;
    host.auth.session.as_ref().unwrap().remove_account(failed).unwrap();
    open_profiles(&mut host).await;
    assert_eq!(host.active, Some(first));
    assert!(host.entries[0].app.is_signed_in());
    assert!(matches!(host.entries[1].app.screen, Screen::VaultError(_)));
    assert_eq!(visible(&host), [first, failed]);
    assert!(!host.unfinished(&host.entries[1]));

    host.menu = true;
    let select = menu_click(&host, "Unlock failed").pop().unwrap();
    assert!(matches!(select, Msg::Switch(_, id) if id == failed));
    drop(host.update(select));
    assert_eq!(host.active, Some(failed));
    let retry = host.update(Msg::Ui(failed, host.epoch, AppMsg::RetryVault));
    assert!(host.auth.preparing.is_some_and(|(id, _)| id == failed));
    drive(&mut host, retry).await;
    assert!(matches!(host.entries[1].app.screen, Screen::VaultError(_)));
    assert!(host.auth.session.as_ref().unwrap().get_account_key(failed).unwrap().is_none());
    assert!(host.entries[0].app.is_signed_in());

    // An anonymous interrupted setup still resumes via Add account, with no phantom row.
    drop(host.add_account());
    let pending = host.active.unwrap();
    let index = host.index(pending).unwrap();
    host.entries[index].app.screen = Screen::VaultError("setup failed".into());
    assert!(host.unfinished(&host.entries[index]));
    assert_eq!(visible(&host), [first, failed]);
}

#[tokio::test]
async fn only_completed_accounts_appear_and_add_account_resumes_an_unfinished_flow() {
    let (mut host, _) = profiles(&["rosteralice", "rosterbob"]).await;
    open_profiles(&mut host).await;
    let original = host.active.unwrap();
    assert_eq!(visible(&host).len(), 2);
    let add = host.add_account();
    drive(&mut host, add).await;
    let pending = host.active.unwrap();
    assert_ne!(pending, original);
    assert_eq!(visible(&host).len(), 2);
    let key = host
        .auth
        .session
        .as_ref()
        .unwrap()
        .get_account_key(pending)
        .unwrap()
        .unwrap();
    let index = host.index(pending).unwrap();
    host.entries[index].app.screen = Screen::Signup(Box::default());
    let switch = host.switch(original);
    drive(&mut host, switch).await;
    let add = host.add_account();
    drive(&mut host, add).await;
    assert_eq!(host.active, Some(pending));
    assert_eq!(host.entries.len(), 3);
    assert!(matches!(
        host.entries[host.index(pending).unwrap()].app.screen,
        Screen::Signup(_)
    ));
    assert_eq!(visible(&host).len(), 2);
    assert!(
        host.auth
            .session
            .as_ref()
            .unwrap()
            .get_account_key(pending)
            .unwrap()
            .unwrap()
            == key
    );
}

#[tokio::test]
async fn unseen_revocation_stays_visible_until_a_focused_frame_and_leaving_then_preserves_its_key()
{
    let (mut host, backends) = profiles(&["rosteralice", "rosterbob"]).await;
    open_profiles(&mut host).await;
    let first = host.entries[0].id;
    let revoked = host.entries[1].id;
    let key = host
        .auth
        .session
        .as_ref()
        .unwrap()
        .get_account_key(revoked)
        .unwrap()
        .unwrap();
    backends[1].revoke_for_test(88);
    drop(host.update(Msg::Background(revoked, AppMsg::Ignore)));
    assert!(visible(&host).contains(&revoked));
    assert!(host.entries[host.index(revoked).unwrap()].activity);
    assert!(host.entries[host.index(first).unwrap()].app.other_activity);
    drop(host.switch(revoked));
    let epoch = host.epoch;
    drop(host.update(Msg::RevocationShown(revoked, epoch, 88, host.main_window)));
    assert!(
        !host.entries[host.index(revoked).unwrap()].revocation_seen,
        "unfocused is not seen"
    );
    host.focused = true;
    drop(host.update(Msg::RevocationShown(
        revoked,
        epoch.wrapping_sub(1),
        88,
        host.main_window,
    )));
    drop(host.update(Msg::RevocationShown(revoked, epoch, 99, host.main_window)));
    drop(host.update(Msg::RevocationShown(
        revoked,
        epoch,
        88,
        window::Id::unique(),
    )));
    assert!(!host.entries[host.index(revoked).unwrap()].revocation_seen);
    drop(host.update(Msg::RevocationShown(revoked, epoch, 88, host.main_window)));
    assert!(host.entries[host.index(revoked).unwrap()].revocation_seen);
    assert!(!host.entries[host.index(revoked).unwrap()].activity);
    assert!(
        visible(&host).contains(&revoked),
        "keep the current explanation until leaving it"
    );
    let switch = host.switch(first);
    drive(&mut host, switch).await;
    assert!(!visible(&host).contains(&revoked));
    assert!(
        host.store
            .as_ref()
            .unwrap()
            .entries()
            .iter()
            .find(|entry| entry.id == revoked)
            .unwrap()
            .dismissed
    );
    assert!(
        host.auth
            .session
            .as_ref()
            .unwrap()
            .get_account_key(revoked)
            .unwrap()
            .unwrap()
            == key
    );
    assert_eq!(
        backends[1].device_revocation(),
        Some(88),
        "this is not Forget or sign out"
    );
    assert!(host.entries[host.index(first).unwrap()].app.is_signed_in());
    let store = host.store.take().unwrap();
    let mut restarted = Host::empty(window::Id::unique(), true);
    drop(restarted.load_store(store));
    assert!(restarted.entries.iter().all(|entry| entry.id != revoked));
}

#[tokio::test]
async fn leaving_before_the_revocation_is_rendered_does_not_remove_its_notice() {
    let (mut host, backends) = profiles(&["rosteralice", "rosterbob"]).await;
    open_profiles(&mut host).await;
    let first = host.entries[0].id;
    let revoked = host.entries[1].id;
    backends[1].revoke_for_test(91);
    drop(host.update(Msg::Background(revoked, AppMsg::Ignore)));
    host.focused = true;
    drop(host.switch(revoked));
    let old_epoch = host.epoch;
    drop(host.switch(first));
    drop(host.update(Msg::RevocationShown(
        revoked,
        old_epoch,
        91,
        host.main_window,
    )));
    assert!(visible(&host).contains(&revoked));
    assert!(
        !host
            .store
            .as_ref()
            .unwrap()
            .entries()
            .iter()
            .find(|entry| entry.id == revoked)
            .unwrap()
            .dismissed
    );
    assert!(host.entries[host.index(first).unwrap()].app.other_activity);
}

#[tokio::test]
async fn an_unresolved_registration_keeps_its_recovery_route_without_blocking_another_account() {
    let (mut host, _) = profiles(&["rosteralice"]).await;
    open_profiles(&mut host).await;
    let add = host.add_account();
    drive(&mut host, add).await;
    let pending = host.active.unwrap();
    let key = host.auth.session.as_ref().unwrap().get_account_key(pending).unwrap().unwrap();
    let index = host.index(pending).unwrap();
    host.entries[index].app.screen = Screen::Finishing { busy: false, error: Some("registration remains unresolved".into()) };
    host.entries[index].app.account_label = None;
    host.entries[index].pending_username = Some("pendingbob".into());
    assert!(!host.unfinished(&host.entries[index]));
    host.menu = true;
    let add = menu_click(&host, "+ Add account").pop().unwrap();
    let task = host.update(add);
    drive(&mut host, task).await;
    let new_account = host.active.unwrap();
    assert_ne!(new_account, pending);
    assert!(matches!(host.entries[host.index(pending).unwrap()].app.screen, Screen::Finishing { .. }));
    assert!(host.auth.session.as_ref().unwrap().get_account_key(pending).unwrap().unwrap() == key);
    assert!(!host.store.as_ref().unwrap().is_retiring(pending).unwrap());
    host.menu = true;
    let recover = menu_click(&host, "Finish login: pendingbob").pop().unwrap();
    let task = host.update(recover);
    drive(&mut host, task).await;
    assert_eq!(host.active, Some(pending));
    assert!(matches!(host.entries[host.index(pending).unwrap()].app.screen, Screen::Finishing { .. }));
    assert!(host.entries.iter().any(|entry| entry.id == new_account));
}

#[test]
fn signup_recovery_replaces_the_name_from_an_earlier_failed_login() {
    use crate::backend::{Account, BackendError};
    let mut host = super::tests::host();
    let index = 0;
    let id = host.entries[index].id;
    let mut form = app::Form::login();
    form.a = "alice".into();
    form.busy = true;
    host.entries[index].app.screen = Screen::Login(form);
    host.entries[index].pending_username = Some("alice".into());
    drop(host.update(Msg::Background(id, AppMsg::LoginFailed(BackendError("wrong paper key".into()), Ok(None)))));
    assert!(host.entries[index].pending_username.is_none());
    let signup = app::SignupPage { username: "bob".into(), busy: true, ..Default::default() };
    host.entries[index].app.screen = Screen::Signup(Box::new(signup));
    // Neither an old callback nor a form-derived label identifies the retained vault.
    let stale = AppMsg::Signup(app::SignupMsg::AfterFailure(
        "offline".into(), Ok(Some(Account { username: "stale".into() }))));
    drop(host.update(Msg::Background(id, AppMsg::Auth(u64::MAX, Box::new(stale)))));
    assert!(host.entries[index].pending_username.is_none());
    let recovered = AppMsg::Signup(app::SignupMsg::AfterFailure(
        "offline".into(), Ok(Some(Account { username: "bob".into() }))));
    drop(host.update(Msg::Background(id, recovered)));
    assert!(matches!(host.entries[index].app.screen, Screen::Finishing { busy: false, .. }));
    assert_eq!(host.entries[index].pending_username.as_deref(), Some("bob"));
    assert_eq!(host.entries[index].app.account_label.as_deref(), Some("bob"));
    assert_eq!(host.entry_username(&host.entries[index]), Some("bob"));
}

#[tokio::test]
async fn resumed_signup_paper_key_step_keeps_its_named_recovery_and_duplicate_identity() {
    let (mut host, _) = profiles(&["rosteralice"]).await;
    open_profiles(&mut host).await;
    let original = host.active.unwrap();
    let add = host.add_account();
    drive(&mut host, add).await;
    let pending = host.active.unwrap();
    let index = host.index(pending).unwrap();
    let account = host.entries[index].app.backend.signup("pendingbob".into(), "Test computer".into()).await.unwrap();
    host.entries[index].app.screen = Screen::Signup(Box::new(app::SignupPage {
        username: "pendingbob".into(), busy: true, ..Default::default()
    }));
    // Registration reached the vault, but its original completion was interrupted.
    drop(host.update(Msg::Background(pending, AppMsg::Signup(app::SignupMsg::AfterFailure(
        "offline".into(), Ok(Some(account)))))));
    assert_eq!(host.entries[index].app.account_label.as_deref(), Some("pendingbob"));
    let retry = host.update(Msg::Ui(pending, host.epoch, AppMsg::Link(app::LinkMsg::Finish)));
    drive(&mut host, retry).await;
    let Screen::Signup(page) = &host.entries[index].app.screen else { panic!("paper-key step was not resumed") };
    assert!(page.username.is_empty(), "recovery has no editable username form");
    assert_eq!(page.account.as_ref().unwrap().username, "pendingbob");
    let key = host.auth.session.as_ref().unwrap().get_account_key(pending).unwrap().unwrap();
    let switch = host.switch(original);
    drive(&mut host, switch).await;
    assert!(!host.unfinished(&host.entries[index]));
    host.menu = true;
    let recover = menu_click(&host, "Finish signup: pendingbob").pop().unwrap();
    let task = host.update(recover);
    drive(&mut host, task).await;
    assert_eq!(host.active, Some(pending));
    assert!(matches!(&host.entries[index].app.screen, Screen::Signup(page)
        if page.step == app::SignupStep::PaperIntro && page.account.is_some()));

    // Adding an unrelated account preserves the retained signup and its vault key.
    let switch = host.switch(original);
    drive(&mut host, switch).await;
    let add = host.add_account();
    drive(&mut host, add).await;
    let new_account = host.active.unwrap();
    assert_ne!(new_account, pending);
    assert_eq!(host.entries.len(), 3);
    assert!(*host.auth.session.as_ref().unwrap().get_account_key(pending).unwrap().unwrap() == *key);
    let mut form = app::Form::login();
    form.a = "  PENDINGBOB  ".into();
    let new_index = host.index(new_account).unwrap();
    host.entries[new_index].app.screen = Screen::Login(form);
    let submit = host.update(Msg::Ui(new_account, host.epoch, AppMsg::Submit));
    drive(&mut host, submit).await;
    assert_eq!(host.active, Some(pending), "use the retained account before submitting another login");
    assert!(matches!(host.entries[index].app.screen, Screen::Signup(_)));
    assert_eq!(host.entry_username(&host.entries[index]), Some("pendingbob"));
}

#[test]
fn a_new_signup_with_a_retained_account_has_its_own_named_recovery() {
    use crate::backend::Account;
    let mut host = super::tests::host();
    let id = host.entries[0].id;
    host.entries[0].app.account_label = None;
    host.entries[0].app.screen = Screen::Signup(Box::new(app::SignupPage {
        username: "edited_form".into(),
        account: Some(Account { username: "retainedbob".into() }),
        step: app::SignupStep::PaperShown,
        ..Default::default()
    }));
    assert!(!host.unfinished(&host.entries[0]));
    assert_eq!(host.entry_username(&host.entries[0]), Some("retainedbob"));
    drop(host.switch(host.entries[1].id));
    host.menu = true;
    let recover = menu_click(&host, "Finish signup: retainedbob").pop().unwrap();
    assert!(matches!(recover, Msg::Switch(_, selected) if selected == id));
    drop(host.update(recover));
    assert_eq!(host.active, Some(id));
}
