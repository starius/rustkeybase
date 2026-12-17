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
