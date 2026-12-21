//! Synthetic integration checks for the host's shared-password lifecycle.
//! Runtime window/clipboard effects are deliberately left unexecuted.

use super::*;
use crate::backend::{Backend, Secret};
use crate::global_vault::GlobalVault;
use std::sync::atomic::{AtomicUsize, Ordering};

const PASSWORD: &str = "password123";
const NEW_PASSWORD: &str = "a new shared app password";
const PAPER: &str = "one two three four five six seven eight nine ten eleven twelve";

fn secret(value: &str) -> Secret {
    Secret::new(value.to_owned())
}

/// Mock accounts have real independent vault credentials and backend state, but no
/// service is contacted. Constructing their App does not bypass the managed unlock path.
pub(super) async fn profiles(names: &[&str]) -> (Host, Vec<Arc<crate::mock::MockBackend>>) {
    let mut host = Host::empty(window::Id::unique(), true);
    let mut store = AccountStore::in_memory();
    let mut records = Vec::new();
    for name in names {
        let record = store.create_account().unwrap();
        if !store
            .entries()
            .iter()
            .any(|entry| entry.username.as_deref() == Some(*name))
        {
            store.set_username(record.id, name).unwrap();
        }
        records.push(record);
    }
    store.set_active(records[0].id).unwrap();
    host.active = store.active();
    host.store = Some(store);
    host.auth = auth::State::testing_ready();
    let mut backends = Vec::new();
    for (record, name) in records.into_iter().zip(names) {
        let backend = Arc::new(crate::mock::MockBackend::new_account());
        let key = host
            .auth
            .session
            .as_ref()
            .unwrap()
            .account_key(record.id)
            .unwrap();
        backend.create_vault(key).await.unwrap();
        backend
            .login((*name).into(), secret(PAPER), Some("Test computer".into()))
            .await
            .unwrap();
        backend.lock().await.unwrap();
        let (mut app, initial) = App::new_embedded(Handle(backend.clone()), host.main_window, None);
        drop(initial);
        app.foreground = host.active == Some(record.id);
        app.account_label = host
            .store
            .as_ref()
            .unwrap()
            .entries()
            .iter()
            .find(|entry| entry.id == record.id)
            .unwrap()
            .username
            .clone();
        host.entries.push(Entry {
            id: record.id,
            app,
            activity: false,
            revocation_seen: false,
            retired: false,
            pending_username: None,
            collision: None,
        });
        backends.push(backend);
    }
    (host, backends)
}

/// Run backend completions and the resulting host state transitions. Desktop actions
/// stay inert: tests cannot open windows, write the clipboard, or notify the desktop.
pub(super) async fn drive(host: &mut Host, task: Task<Msg>) {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut pending = VecDeque::from([task]);
        let mut turns = 0;
        while let Some(task) = pending.pop_front() {
            turns += 1;
            assert!(turns < 400, "authentication tasks did not settle");
            let Some(stream) = iced_runtime::task::into_stream(task) else {
                continue;
            };
            let actions: Vec<_> = stream.collect().await;
            for action in actions {
                if let Action::Output(message @ (Msg::Global(_) | Msg::Background(..) | Msg::ClipboardDone)) = action {
                    pending.push_back(host.update(message));
                }
            }
        }
    })
    .await
    .expect("synthetic authentication timed out");
}

fn submit_password(host: &mut Host, password: &str) -> Task<Msg> {
    let nonce = host.auth.modal_nonce;
    drop(host.update(Msg::Global(AuthMsg::Current(nonce, password.to_owned()))));
    host.update(Msg::Global(AuthMsg::Submit(nonce)))
}

pub(super) async fn open_profiles(host: &mut Host) {
    let task = host.lock_every_account();
    drive(host, task).await;
    assert!(matches!(host.auth.phase, auth::Phase::Locked));
    let task = submit_password(host, PASSWORD);
    drive(host, task).await;
}

#[tokio::test]
async fn missing_named_vault_never_replaces_its_key_or_creates_blank_credentials() {
    let (mut host, backends) = profiles(&["recoveralice"]).await;
    let id = host.entries[0].id;
    let original = host.auth.session.as_ref().unwrap().get_account_key(id).unwrap().unwrap();
    // Simulate an absent vault while the registered account and wrapped key survive.
    backends[0].unlock(secret(&original)).await.unwrap();
    backends[0].logout_checked(Some("phone".into())).await.unwrap();
    let prepare = host.enqueue_account(id);
    drive(&mut host, prepare).await;
    assert!(matches!(host.entries[0].app.screen, Screen::VaultError(_)));
    assert!(matches!(backends[0].vault_state().await.unwrap(), crate::backend::VaultState::Missing));
    assert!(*host.auth.session.as_ref().unwrap().get_account_key(id).unwrap().unwrap() == *original);
}

#[tokio::test]
async fn an_unnamed_interrupted_slot_reuses_its_already_persisted_key() {
    let (mut host, _) = profiles(&["recoveralice"]).await;
    let prepare = host.add_account();
    let id = host.entries.last().unwrap().id;
    let backend = host.entries.last().unwrap().app.backend.clone();
    let original = host.auth.session.as_ref().unwrap().account_key(id).unwrap();
    drive(&mut host, prepare).await;
    assert!(matches!(host.entries.last().unwrap().app.screen, Screen::Login(_)));
    assert!(*host.auth.session.as_ref().unwrap().get_account_key(id).unwrap().unwrap() == *original);
    assert!(backend.unlock(secret(&original)).await.unwrap().is_none());
}

#[tokio::test]
async fn one_unlock_opens_all_accounts_and_add_account_never_needs_another_password() {
    let (mut host, _) = profiles(&["authalice", "authbob"]).await;
    let ids: Vec<_> = host.entries.iter().map(|entry| entry.id).collect();
    let original_keys: Vec<_> = ids
        .iter()
        .map(|id| {
            host.auth
                .session
                .as_ref()
                .unwrap()
                .get_account_key(*id)
                .unwrap()
                .unwrap()
        })
        .collect();
    assert!(original_keys[0] != original_keys[1]);
    let lock = host.lock_every_account();
    drive(&mut host, lock).await;
    let wrong = submit_password(&mut host, "the wrong password");
    drive(&mut host, wrong).await;
    assert!(matches!(host.auth.phase, auth::Phase::Locked));
    assert!(host.auth.session.is_none());
    assert!(host.entries.iter().all(|entry| !entry.app.is_signed_in()));
    assert!(host.auth.form.error.is_some());

    let unlock = submit_password(&mut host, PASSWORD);
    drive(&mut host, unlock).await;
    assert!(host.auth.ready());
    assert!(host.entries.iter().all(|entry| entry.app.is_signed_in()));
    assert_eq!(host.entries[0].app.me, "authalice");
    assert_eq!(host.entries[1].app.me, "authbob");
    for (id, original) in ids.into_iter().zip(original_keys) {
        assert!(
            host.auth
                .session
                .as_ref()
                .unwrap()
                .get_account_key(id)
                .unwrap()
                .unwrap()
                == original
        );
    }

    let add = host.add_account();
    drive(&mut host, add).await;
    assert_eq!(host.entries.len(), 3);
    let added = host.entries.last().unwrap();
    assert!(matches!(added.app.screen, Screen::Login(_)));
    assert!(
        host.auth
            .session
            .as_ref()
            .unwrap()
            .get_account_key(added.id)
            .unwrap()
            .is_some()
    );
    assert!(
        host.entries[..2]
            .iter()
            .all(|entry| entry.app.is_signed_in())
    );
}

#[tokio::test]
async fn a_background_storage_failure_locks_all_accounts_and_keeps_their_keys_for_review() {
    let (mut host, backends) = profiles(&["authalice", "authbob"]).await;
    open_profiles(&mut host).await;
    let id = host.entries[1].id;
    assert_ne!(host.active, Some(id));
    let original = host.auth.session.as_ref().unwrap().get_account_key(id).unwrap().unwrap();
    backends[1].fail_vault_write_for_test();
    host.clipboard_writes = 1;
    let lock = host.update(Msg::ClipboardDone);
    assert!(matches!(host.auth.phase, auth::Phase::Locking));
    assert!(host.entries.iter().all(|entry| !entry.app.is_signed_in()));
    drive(&mut host, lock).await;
    assert!(matches!(host.auth.phase, auth::Phase::Locked));
    assert_eq!(host.clipboard_writes, 0, "the completion triggering the lock still runs");
    assert!(host.auth.form.error.as_deref().is_some_and(|error| error.contains("review scheduled messages")));
    assert!(!host.vault_write_failed());
    let unlock = submit_password(&mut host, PASSWORD);
    drive(&mut host, unlock).await;
    assert!(host.entries.iter().all(|entry| entry.app.is_signed_in()));
    assert!(*host.auth.session.as_ref().unwrap().get_account_key(id).unwrap().unwrap() == *original);
}

#[tokio::test]
async fn a_storage_failure_allows_the_password_rewrite_to_finish_before_locking() {
    let (mut host, backends) = profiles(&["authalice"]).await;
    open_profiles(&mut host).await;
    drop(host.open_global_password());
    let nonce = host.auth.modal_nonce;
    drop(host.update(Msg::Global(AuthMsg::Current(nonce, PASSWORD.into()))));
    drop(host.update(Msg::Global(AuthMsg::New(nonce, NEW_PASSWORD.into()))));
    drop(host.update(Msg::Global(AuthMsg::Confirm(nonce, NEW_PASSWORD.into()))));
    let change = host.update(Msg::Global(AuthMsg::Change(nonce)));
    assert!(host.auth.changing_password());
    backends[0].fail_vault_write_for_test();
    drive(&mut host, change).await;
    assert!(matches!(host.auth.phase, auth::Phase::Locked));
    assert!(host.auth.form.error.as_deref().is_some_and(|error| error.contains("new app password")));
    let unlock = submit_password(&mut host, NEW_PASSWORD);
    drive(&mut host, unlock).await;
    assert!(host.entries[0].app.is_signed_in());
}

#[tokio::test]
async fn global_lock_cancels_every_session_and_fences_old_credentials_and_master_results() {
    let (mut host, backends) = profiles(&["authalice", "authbob"]).await;
    open_profiles(&mut host).await;
    let previous_epoch = host.epoch;
    let active = host.active.unwrap();
    let original_master = host.auth.session.as_ref().unwrap().clone();
    let polled = Arc::new(AtomicUsize::new(0));
    let mut deferred = Vec::new();
    for entry in &host.entries {
        let polled = polled.clone();
        deferred.push(scoped(
            entry.id,
            previous_epoch,
            entry.app.spawn(
                async move {
                    polled.fetch_add(1, Ordering::SeqCst);
                },
                |_| app::Data::Done,
            ),
        ));
    }
    let before: Vec<_> = backends
        .iter()
        .map(|backend| backend.lock_polls())
        .collect();
    let lock = host.lock_every_account();
    assert!(matches!(host.auth.phase, auth::Phase::Locking));
    assert!(host.auth.has_pending_work());
    assert!(!original_master.is_open());
    assert!(host.entries.iter().all(|entry| !entry.app.is_signed_in()));
    drop(host.update(Msg::Ui(
        active,
        previous_epoch,
        AppMsg::Filter("stale search".into()),
    )));
    assert!(host.entries.iter().all(|entry| entry.app.filter.is_empty()));
    let premature = submit_password(&mut host, PASSWORD);
    drive(&mut host, premature).await;
    assert!(matches!(host.auth.phase, auth::Phase::Locking));
    for task in deferred {
        drive(&mut host, task).await;
    }
    assert_eq!(
        polled.load(Ordering::SeqCst),
        0,
        "a queued send must not start after app lock"
    );
    drive(&mut host, lock).await;
    assert!(matches!(host.auth.phase, auth::Phase::Locked));
    assert!(!host.auth.has_pending_work());
    for (backend, count) in backends.iter().zip(before) {
        assert_eq!(backend.lock_polls(), count + 1);
    }

    let stale = GlobalVault::in_memory(secret("stale result password")).unwrap();
    let observed = stale.clone();
    let cleanup = host.update(Msg::Global(AuthMsg::Opened(u64::MAX, Ok(stale))));
    assert!(!observed.is_open());
    drive(&mut host, cleanup).await;
    assert!(host.auth.session.is_none());
    assert!(matches!(host.auth.phase, auth::Phase::Locked));
}

#[tokio::test]
async fn lock_waits_for_shared_password_rotation_and_new_password_reopens_unchanged_account_keys() {
    let (mut host, _) = profiles(&["authalice", "authbob"]).await;
    open_profiles(&mut host).await;
    let keys: Vec<_> = host
        .entries
        .iter()
        .map(|entry| {
            (
                entry.id,
                host.auth
                    .session
                    .as_ref()
                    .unwrap()
                    .get_account_key(entry.id)
                    .unwrap()
                    .unwrap(),
            )
        })
        .collect();
    drop(host.open_global_password());
    let nonce = host.auth.modal_nonce;
    drop(host.update(Msg::Global(AuthMsg::Current(nonce, PASSWORD.into()))));
    drop(host.update(Msg::Global(AuthMsg::New(nonce, NEW_PASSWORD.into()))));
    drop(host.update(Msg::Global(AuthMsg::Confirm(nonce, NEW_PASSWORD.into()))));
    let change = host.update(Msg::Global(AuthMsg::Change(nonce)));
    assert!(host.auth.changing_password());
    let lock = host.lock_every_account();
    assert_eq!(lock.units(), 0);
    assert!(host.auth.deferred_lock);
    assert!(
        host.auth.ready(),
        "the rekey must keep its admitted master alive until completion"
    );
    drive(&mut host, change).await;
    assert!(matches!(host.auth.phase, auth::Phase::Locked));
    assert!(host.auth.password.is_none());
    let old = submit_password(&mut host, PASSWORD);
    drive(&mut host, old).await;
    assert!(matches!(host.auth.phase, auth::Phase::Locked));
    let new = submit_password(&mut host, NEW_PASSWORD);
    drive(&mut host, new).await;
    assert!(host.auth.ready());
    assert!(host.entries.iter().all(|entry| entry.app.is_signed_in()));
    for (id, key) in keys {
        assert!(
            host.auth
                .session
                .as_ref()
                .unwrap()
                .get_account_key(id)
                .unwrap()
                .unwrap()
                == key
        );
    }
}

#[tokio::test]
async fn managed_unlock_preserves_pending_signup_paper_key_prompt() {
    let (mut host, backends) = profiles(&["authalice", "authbob"]).await;
    backends[0]
        .signup("authalice".into(), "Test computer".into())
        .await
        .unwrap();
    open_profiles(&mut host).await;
    assert!(matches!(host.entries[0].app.screen, Screen::Signup(_)));
    assert!(!host.entries[0].app.is_signed_in());
    assert!(host.entries[1].app.is_signed_in());
    assert!(host.auth.ready());
}

#[tokio::test]
async fn duplicate_cleanup_reopens_only_the_duplicate_and_retires_its_key_after_checked_signout() {
    let (mut host, _) = profiles(&["authalice", "authalice"]).await;
    open_profiles(&mut host).await;
    let original = host.entries[0].id;
    let duplicate = host.entries[1].id;
    let original_key = host
        .auth
        .session
        .as_ref()
        .unwrap()
        .get_account_key(original)
        .unwrap()
        .unwrap();
    assert!(host.entries[0].app.is_signed_in());
    assert!(host.entries[1].collision.is_some());
    assert!(!host.entries[1].app.is_signed_in());
    assert!(
        host.auth.ready(),
        "locking a duplicate must not lock the entire app"
    );
    // The duplicate has no ordinary account row. It needs a recovery route even if
    // another account was active at unlock or we previously chose "Use existing account".
    for leave in [true, false] {
        assert_eq!(host.active, Some(original));
        assert!(!host.selector_entry(&host.entries[1]));
        host.menu = true;
        let select = super::roster_tests::menu_click(&host, "Duplicate · Sign out").pop().unwrap();
        assert!(matches!(select, Msg::Switch(_, id) if id == duplicate));
        drop(host.update(select));
        assert_eq!(host.active, Some(duplicate));
        assert!(!host.entries[1].app.is_signed_in());
        assert!(host.entries[1].app.suspended);
        assert!(!host.entries[1].collision.as_ref().unwrap().cleanup);
        if leave { drop(host.update(Msg::ResolveExisting(host.epoch, original))); }
    }
    let reopen = host.update(Msg::ResolveDuplicate(host.epoch, duplicate));
    drive(&mut host, reopen).await;
    let index = host.index(duplicate).unwrap();
    assert!(host.entries[index].app.is_signed_in());
    assert!(host.entries[index].app.suspended);
    assert!(host.entries[index].app.people.section == app::Section::SignOut);
    assert!(!app::logout_allowed(host.entries[index].app.logout_check.as_ref(), None));
    let selected = host.update(Msg::Ui(duplicate, host.epoch, AppMsg::LogoutRecovery("phone".into())));
    drive(&mut host, selected).await;
    assert!(app::logout_allowed(host.entries[index].app.logout_check.as_ref(), Some("phone")));
    let logout = host.update(Msg::Ui(duplicate, host.epoch, AppMsg::Logout));
    drive(&mut host, logout).await;
    assert!(
        host.store
            .as_ref()
            .unwrap()
            .entries()
            .iter()
            .all(|entry| entry.id != duplicate)
    );
    assert!(
        host.auth
            .session
            .as_ref()
            .unwrap()
            .get_account_key(duplicate)
            .unwrap()
            .is_none()
    );
    assert!(
        host.auth
            .session
            .as_ref()
            .unwrap()
            .get_account_key(original)
            .unwrap()
            .unwrap()
            == original_key
    );
    assert!(
        host.entries[host.index(original).unwrap()]
            .app
            .is_signed_in()
    );
    assert!(host.auth.ready());
}

#[tokio::test]
async fn normal_signout_removes_its_slot_and_key_without_disturbing_other_accounts() {
    let (mut host, _) = profiles(&["authalice", "authbob"]).await;
    open_profiles(&mut host).await;
    let id = host.entries[0].id;
    let other = host.entries[1].id;
    let check = host.update(Msg::Ui(id, host.epoch, AppMsg::AskLogout(true)));
    drive(&mut host, check).await;
    assert!(!app::logout_allowed(host.entries[host.index(id).unwrap()].app.logout_check.as_ref(), None));
    let selected = host.update(Msg::Ui(id, host.epoch, AppMsg::LogoutRecovery("phone".into())));
    drive(&mut host, selected).await;
    assert!(app::logout_allowed(host.entries[host.index(id).unwrap()].app.logout_check.as_ref(), Some("phone")));
    let logout = host.update(Msg::Ui(id, host.epoch, AppMsg::Logout));
    drive(&mut host, logout).await;
    assert!(
        host.store
            .as_ref()
            .unwrap()
            .entries()
            .iter()
            .all(|entry| entry.id != id)
    );
    assert!(
        host.auth
            .session
            .as_ref()
            .unwrap()
            .get_account_key(id)
            .unwrap()
            .is_none()
    );
    assert_eq!(host.active, Some(other));
    assert!(host.entries[host.index(other).unwrap()].app.is_signed_in());
    assert!(host.auth.ready());
}

#[tokio::test]
async fn missing_retiring_vault_is_never_recreated_and_accepted_retirement_continues_the_queue() {
    let (mut host, backends) = profiles(&["authalice", "authbob"]).await;
    open_profiles(&mut host).await;
    let removed = host.entries[0].id;
    let other = host.entries[1].id;
    let original_key = host
        .auth
        .session
        .as_ref()
        .unwrap()
        .get_account_key(removed)
        .unwrap()
        .unwrap();
    host.store
        .as_mut()
        .unwrap()
        .begin_retirement(removed)
        .unwrap();
    // The core completed an admitted sign-out, but its GUI completion was interrupted.
    backends[0].logout_checked(Some("phone".into())).await.unwrap();
    for entry in &mut host.entries {
        drop(entry.app.begin_global_lock());
    }
    let prepare = host.enqueue_account(removed);
    let (_, request) = host.auth.preparing.unwrap();
    drop(host.enqueue_account(other));

    // A forged old auth completion cannot turn the durable marker into a retirement.
    drop(host.update(Msg::Background(
        removed,
        AppMsg::Auth(
            u64::MAX,
            Box::new(AppMsg::ManagedVault(
                request,
                Ok(app::ManagedVaultResult::MissingRetiring),
            )),
        ),
    )));
    assert!(
        host.store
            .as_ref()
            .unwrap()
            .entries()
            .iter()
            .any(|entry| entry.id == removed)
    );
    let actions: Vec<_> = iced_runtime::task::into_stream(prepare)
        .unwrap()
        .collect()
        .await;
    let completion = actions
        .into_iter()
        .find_map(|action| match action {
            Action::Output(message @ Msg::Background(..)) => Some(message),
            _ => None,
        })
        .expect("managed open did not finish");
    assert!(matches!(
        backends[0].vault_state().await.unwrap(),
        crate::backend::VaultState::Missing
    ));
    assert!(
        host.auth
            .session
            .as_ref()
            .unwrap()
            .get_account_key(removed)
            .unwrap()
            .unwrap()
            == original_key,
        "detecting a missing retiring vault must not rotate or publish another credential"
    );
    assert!(
        host.store
            .as_ref()
            .unwrap()
            .entries()
            .iter()
            .any(|entry| entry.id == removed),
        "only the accepted auth completion may retire the account"
    );
    let retire = host.update(completion);
    drive(&mut host, retire).await;
    assert!(
        host.store
            .as_ref()
            .unwrap()
            .entries()
            .iter()
            .all(|entry| entry.id != removed)
    );
    assert!(matches!(
        backends[0].vault_state().await.unwrap(),
        crate::backend::VaultState::Missing
    ));
    assert!(
        host.auth
            .session
            .as_ref()
            .unwrap()
            .get_account_key(removed)
            .unwrap()
            .is_none()
    );
    assert!(
        host.entries[host.index(other).unwrap()].app.is_signed_in(),
        "retiring the current managed slot must advance the remaining unlock queue"
    );
    assert!(host.auth.preparing.is_none());
    assert!(host.auth.queue.is_empty());
}

#[tokio::test]
async fn existing_account_without_a_wrapped_key_fails_closed_while_other_accounts_open() {
    let (mut host, backends) = profiles(&["authalice", "authbob"]).await;
    let missing = host.entries[0].id;
    host.auth
        .session
        .as_ref()
        .unwrap()
        .remove_account(missing)
        .unwrap();
    open_profiles(&mut host).await;
    assert!(
        matches!(&host.entries[0].app.screen, Screen::VaultError(error) if error.contains("encryption key is missing"))
    );
    assert!(!host.entries[0].app.is_signed_in());
    assert!(matches!(
        backends[0].vault_state().await.unwrap(),
        crate::backend::VaultState::Locked
    ));
    assert!(
        host.auth
            .session
            .as_ref()
            .unwrap()
            .get_account_key(missing)
            .unwrap()
            .is_none(),
        "an existing encrypted account must never receive a silently generated replacement key"
    );
    assert!(host.entries[1].app.is_signed_in());
    assert!(host.auth.ready());
    assert!(host.auth.preparing.is_none());
}

#[test]
fn global_password_keyboard_actions_require_the_current_form_and_main_window() {
    let mut host = Host::empty(window::Id::unique(), true);
    host.auth = auth::State::testing_ready();
    drop(host.open_global_password());
    let nonce = host.auth.modal_nonce;
    let popup = window::Id::unique();
    assert_eq!(
        host.update(Msg::Global(AuthMsg::Tab(nonce, popup, false)))
            .units(),
        0
    );
    assert_eq!(
        host.update(Msg::Global(AuthMsg::Tab(
            nonce.wrapping_add(1),
            host.main_window,
            false
        )))
        .units(),
        0
    );
    assert!(
        host.update(Msg::Global(AuthMsg::Tab(nonce, host.main_window, true)))
            .units()
            > 0
    );
    drop(host.update(Msg::Global(AuthMsg::Escape(nonce, popup))));
    assert!(host.auth.password.is_some());
    drop(host.update(Msg::Global(AuthMsg::Escape(
        nonce.wrapping_add(1),
        host.main_window,
    ))));
    assert!(host.auth.password.is_some());
    drop(host.update(Msg::Global(AuthMsg::Escape(nonce, host.main_window))));
    assert!(host.auth.password.is_none());
}

#[tokio::test]
async fn notification_navigation_cannot_reactivate_an_account_beneath_the_password_dialog() {
    let (mut host, _) = profiles(&["authalice", "authbob"]).await;
    open_profiles(&mut host).await;
    let active = host.active;
    let owner = host.entries[1].id;
    drop(host.entries[1].app.popup(
        crate::backend::ConvId("group".into()),
        "Synthetic title".into(),
        "Synthetic body".into(),
    ));
    let popup = host.entries[1].app.popup_windows()[0];
    drop(host.sync_popups());
    drop(host.open_global_password());
    assert!(host.entries.iter().all(|entry| !entry.app.foreground));
    let selected = host.entries[1].app.selected.clone();
    let navigate = host.update(Msg::Popup(
        owner,
        popup,
        AppMsg::Popup(PopupMsg::Open(popup)),
    ));
    assert_eq!(navigate.units(), 0);
    assert!(host.active == active);
    assert!(host.entries.iter().all(|entry| !entry.app.foreground));
    assert!(host.entries[1].app.selected == selected);
    assert!(host.auth.password.is_some());
    // Dismissal is still available while the main window's password dialog is open.
    drop(host.update(Msg::Window(popup, window::Event::CloseRequested)));
    assert!(host.entries[1].app.popup_of(popup).is_none());
    assert!(host.auth.password.is_some());
}

#[tokio::test]
async fn an_unpolled_logout_cannot_delete_a_reopened_account() {
    let (mut host, backends) = profiles(&["authalice"]).await;
    open_profiles(&mut host).await;
    let id = host.entries[0].id;
    let key = host.auth.session.as_ref().unwrap().get_account_key(id).unwrap().unwrap();
    host.entries[0].app.logout_check = Some(Ok(crate::backend::LogoutSafety::Confirm { methods: vec![crate::backend::LogoutRecovery { id: "phone".into(), name: "Phone".into(), paper_key: false }] }));
    host.entries[0].app.logout_recovery = Some("phone".into());
    let old_logout = host.update(Msg::Ui(id, host.epoch, AppMsg::Logout));
    assert!(old_logout.units() > 0);
    open_profiles(&mut host).await;
    assert!(host.entries[0].app.is_signed_in());
    drive(&mut host, old_logout).await;
    assert!(host.entries[0].app.is_signed_in());
    assert!(*host.auth.session.as_ref().unwrap().get_account_key(id).unwrap().unwrap() == *key);
    assert!(matches!(backends[0].vault_state().await.unwrap(), crate::backend::VaultState::Locked));
    backends[0].lock().await.unwrap();
    assert_eq!(backends[0].unlock(secret(&key)).await.unwrap().unwrap().username, "authalice");
}
