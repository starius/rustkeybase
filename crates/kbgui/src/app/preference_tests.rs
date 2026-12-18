//! Execute accepted preference saves against the backend. Dropping stale completion
//! messages alone cannot stop an older save from overwriting the durable setting.
use super::*;

fn app() -> App {
    let mut app = super::tests::app();
    drop(app.enter_main(Account { username: "me".into() }));
    app
}

async fn complete(app: &mut App, task: Task<Msg>) {
    let Some(mut actions) = iced_runtime::task::into_stream(task) else { return };
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(action) = actions.next().await {
            if let iced_runtime::Action::Output(message) = action {
                drop(app.update(message));
            }
        }
    }).await.expect("finite preference save");
}

#[tokio::test]
async fn notification_saves_cannot_overtake_each_other() {
    let mut app = app();
    app.backend.set_notify_level(NotifyLevel::Full).await.unwrap();
    app.notify = Some(NotifyLevel::Full);
    let accepted = app.update(Msg::SetNotify(NotifyLevel::Off));
    let rejected = app.update(Msg::SetNotify(NotifyLevel::Full));
    assert!(app.notify_busy);
    assert_eq!(app.notify, Some(NotifyLevel::Off));
    assert_eq!(rejected.units(), 0);
    // Poll in the order that used to leave a stale durable value behind.
    complete(&mut app, rejected).await;
    complete(&mut app, accepted).await;
    assert!(!app.notify_busy);
    assert_eq!(app.notify, Some(app.backend.notify_level().await.unwrap()));
    assert_eq!(app.notify, Some(NotifyLevel::Off));

    let next = app.update(Msg::SetNotify(NotifyLevel::SenderOnly));
    complete(&mut app, next).await;
    assert_eq!(app.notify, Some(app.backend.notify_level().await.unwrap()));
    assert_eq!(app.notify, Some(NotifyLevel::SenderOnly));
}

#[tokio::test]
async fn avatar_saves_cannot_overtake_each_other() {
    let mut app = app();
    app.avatars.shown = Some(true);
    let accepted = app.update(Msg::SetAvatars(false));
    let rejected = app.update(Msg::SetAvatars(true));
    assert!(app.avatars.saving.is_some());
    assert!(!app.avatars.checked());
    assert_eq!(rejected.units(), 0);
    complete(&mut app, rejected).await;
    complete(&mut app, accepted).await;
    assert!(app.avatars.saving.is_none());
    assert_eq!(app.avatars.shown, Some(app.backend.avatars_shown().await.unwrap()));
    assert_eq!(app.avatars.shown, Some(false));

    let next = app.update(Msg::SetAvatars(true));
    complete(&mut app, next).await;
    assert_eq!(app.avatars.shown, Some(app.backend.avatars_shown().await.unwrap()));
    assert_eq!(app.avatars.shown, Some(true));
}

#[tokio::test]
async fn failed_notification_save_waits_for_durable_setting_before_reenabling() {
    let mut app = app();
    app.backend.set_notify_level(NotifyLevel::Full).await.unwrap();
    app.notify = Some(NotifyLevel::Full);
    drop(app.update(Msg::SetNotify(NotifyLevel::Off)));
    let generation = app.notify_gen;
    let reload = app.on_data(Data::Notify(generation, Err(BackendError("synthetic save refusal".into())), true));
    assert!(app.notify_busy);
    assert_eq!(app.notify, None);
    assert_eq!(app.update(Msg::SetNotify(NotifyLevel::SenderOnly)).units(), 0);
    // A stale completion cannot release the pending recovery read.
    drop(app.on_data(Data::Notify(generation, Ok(NotifyLevel::Off), true)));
    assert!(app.notify_busy);
    complete(&mut app, reload).await;
    assert!(!app.notify_busy);
    assert_eq!(app.notify, Some(NotifyLevel::Full));
    assert_eq!(app.notify, Some(app.backend.notify_level().await.unwrap()));
}
