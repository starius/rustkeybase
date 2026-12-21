//! Escape follows the visible dialog's cancel action without editing the covered chat.
//! All backend/window tasks stay unpolled; exchange handles are inert test doubles.

use super::*;
use crate::teams::DialogKind;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

fn app() -> (App, ConvId) {
    let (mut app, initial) = App::new(Handle(Arc::new(crate::mock::MockBackend::new_account())));
    drop(initial);
    drop(app.enter_main(Account {
        username: "escape_test".into(),
    }));
    let conv = ConvId("covered-chat".into());
    app.inbox.data = Some(vec![super::tests::summary(&conv)]);
    app.selected = Some(conv.clone());
    app.foreground = true;
    app.set_draft(&conv, "draft must survive");
    app.compose.insert(conv.clone(), Compose::Reply(42));
    drop(app.search_update(SearchMsg::Toggle));
    drop(app.search_update(SearchMsg::Input("local query".into())));
    app.filter = "global query".into();
    app.filter_active = true;
    app.all_from = "alice".into();
    (app, conv)
}

fn assert_covered_chat_untouched(app: &App, conv: &ConvId) {
    assert_eq!(app.drafts[conv].text().trim_end(), "draft must survive");
    assert_eq!(app.compose.get(conv), Some(&Compose::Reply(42)));
    assert_eq!(
        app.search.as_ref().map(|search| search.input.as_str()),
        Some("local query")
    );
    assert_eq!(app.filter, "global query");
    assert!(app.filter_active);
    assert_eq!(app.all_from, "alice");
}

fn escape(app: &mut App, conv: &ConvId) {
    drop(app.update(Msg::CancelCompose));
    assert_covered_chat_untouched(app, conv);
}

#[test]
fn about_and_team_dialogs_close_without_cancelling_the_covered_reply_or_search() {
    let (mut app, conv) = app();
    app.about = true;
    escape(&mut app, &conv);
    assert!(!app.about);

    for kind in [
        DialogKind::Team,
        DialogKind::Channel("synthetic_team".into()),
    ] {
        drop(app.team_update(TeamMsg::Dialog(Some(kind.clone()))));
        assert_eq!(app.dialog.as_ref().unwrap().kind, kind);
        escape(&mut app, &conv);
        assert!(app.dialog.is_none());

        drop(app.team_update(TeamMsg::Dialog(Some(kind))));
        app.dialog.as_mut().unwrap().busy = true;
        escape(&mut app, &conv);
        assert!(
            app.dialog.as_ref().unwrap().busy,
            "an admitted creation has no enabled Cancel action"
        );
        app.dialog.as_mut().unwrap().busy = false;
        escape(&mut app, &conv);
        assert!(app.dialog.is_none());
    }
}

#[test]
fn escape_only_closes_the_top_visible_dialog_and_a_busy_top_dialog_blocks_fallthrough() {
    let (mut app, conv) = app();
    app.about = true;
    drop(app.team_update(TeamMsg::Dialog(Some(DialogKind::Team))));
    app.new_chat = Some(NewChat::default());
    app.dialog.as_mut().unwrap().busy = true;
    escape(&mut app, &conv);
    assert!(app.dialog.is_some() && app.new_chat.is_some() && app.about);
    app.dialog.as_mut().unwrap().busy = false;
    escape(&mut app, &conv);
    assert!(app.dialog.is_none() && app.new_chat.is_some() && app.about);
    escape(&mut app, &conv);
    assert!(app.new_chat.is_none() && app.about);
    escape(&mut app, &conv);
    assert!(!app.has_modal());
}

#[test]
fn adding_a_device_matches_close_button_guards_including_the_unrecorded_paper_key() {
    let stages = [
        (AddStage::Checking, false, true),
        (AddStage::Choose, false, true),
        (
            AddStage::OldDevice {
                fetch_failed: false,
            },
            false,
            true,
        ),
        (AddStage::OldDevice { fetch_failed: true }, false, true),
        (AddStage::Starting { phone: false }, false, true),
        (AddStage::Starting { phone: true }, false, true),
        (AddStage::Starting { phone: false }, true, false),
        (
            AddStage::Password {
                input: Zeroizing::new("synthetic password".into()),
                changed: false,
                busy: false,
            },
            false,
            true,
        ),
        (
            AddStage::Password {
                input: Zeroizing::new("synthetic password".into()),
                changed: true,
                busy: true,
            },
            false,
            false,
        ),
        (
            AddStage::PaperShown {
                key: CreatedPaperKey { id: "p".into(), phrase: Secret::new("synthetic paper phrase".into()) },
                wrote: false,
                busy: false,
            },
            true,
            false,
        ),
        (
            AddStage::PaperShown {
                key: CreatedPaperKey { id: "p".into(), phrase: Secret::new("synthetic paper phrase".into()) },
                wrote: true,
                busy: false,
            },
            true,
            true,
        ),
    ];
    for (stage, paper, closable) in stages {
        let (mut app, conv) = app();
        app.people.devices.add = Some(AddFlow {
            attempt: 1,
            stage,
            error: None,
            paper,
        });
        escape(&mut app, &conv);
        if paper && closable {
            assert!(matches!(app.people.devices.add.as_ref().unwrap().stage, AddStage::PaperShown { busy: true, .. }));
            drop(app.add_update(AddMsg::PaperSaved(1, Ok(()))));
        }
        assert_eq!(app.people.devices.add.is_none(), closable);
    }
}

#[derive(Clone, Default)]
struct ExchangeObservation {
    cancelled: Arc<AtomicBool>,
    rejected: Arc<AtomicUsize>,
}

struct InertExchange(ExchangeObservation);
impl AddDeviceOps for InertExchange {
    fn phrase(&self) -> &str {
        "synthetic linking phrase"
    }
    fn enter_phrase(&self, _: Secret) -> BoxFuture<()> {
        Box::pin(async { Ok(()) })
    }
    fn hello(&self) -> BoxFuture<NewDevice> {
        Box::pin(std::future::pending())
    }
    fn finish(&self, approve: bool) -> BoxFuture<NewDevice> {
        assert!(!approve, "Escape must never approve a new device");
        self.0.rejected.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    }
    fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::SeqCst);
    }
}

#[test]
fn closing_link_exchange_cancels_waiting_and_rejects_idle_confirmation_without_approving() {
    for busy in [false, true] {
        for confirming in [false, true] {
            let (mut app, conv) = app();
            let observed = ExchangeObservation::default();
            let handle = AddDevice(Arc::new(InertExchange(observed.clone())));
            let stage = if confirming {
                AddStage::Confirm {
                    handle,
                    dev: NewDevice {
                        name: "Test device".into(),
                        typ: "desktop".into(),
                    },
                    busy,
                }
            } else {
                AddStage::Code {
                    handle,
                    phone: false,
                    qr: None,
                    input: Zeroizing::new(String::new()),
                    busy,
                    entered: busy,
                }
            };
            app.people.devices.add = Some(AddFlow {
                attempt: 1,
                stage,
                error: None,
                paper: false,
            });
            escape(&mut app, &conv);
            let closable = !confirming || !busy;
            assert_eq!(app.people.devices.add.is_none(), closable);
            assert_eq!(observed.cancelled.load(Ordering::SeqCst), closable);
            assert_eq!(
                observed.rejected.load(Ordering::SeqCst),
                usize::from(confirming && !busy)
            );
        }
    }
}

#[test]
fn profile_device_revocation_and_new_chat_keep_their_busy_cancel_guards() {
    for busy in [false, true] {
        let (mut app, conv) = app();
        drop(app.on_people(PeopleMsg::OpenProfile("alice".into())));
        app.people.profile.as_mut().unwrap().busy = busy;
        escape(&mut app, &conv);
        assert_eq!(app.people.profile.is_none(), !busy);

        app.people.profile = None;
        app.people.devices.confirm = Some(DeviceRow {
            id: "other-device".into(),
            name: "Other device".into(),
            typ: "desktop".into(),
            active: true,
            unconfirmed: false,
            revocation_pending: false,
            added: 0,
            revoked: None,
            last_used: None,
            current: false,
        });
        app.people.devices.busy = busy;
        escape(&mut app, &conv);
        assert_eq!(app.people.devices.confirm.is_none(), !busy);

        app.people.devices.confirm = None;
        app.new_chat = Some(NewChat {
            starting: busy,
            ..Default::default()
        });
        escape(&mut app, &conv);
        assert_eq!(app.new_chat.is_none(), !busy);
    }
}

#[test]
fn scheduled_discard_closes_before_editor_and_saving_editor_cannot_close() {
    let (mut app, conv) = app();
    drop(app.scheduled_update(ScheduledMsg::Compose));
    assert!(app.schedules.editor.is_some());
    app.schedules.discard = Some(([7; 16], 1));
    escape(&mut app, &conv);
    assert!(app.schedules.discard.is_none() && app.schedules.editor.is_some());
    app.schedules.saving = true;
    escape(&mut app, &conv);
    assert!(app.schedules.editor.is_some());
    app.schedules.saving = false;
    escape(&mut app, &conv);
    assert!(app.schedules.editor.is_none());
}

#[test]
fn join_emoji_and_delete_cancel_routes_leave_underlying_chat_state_intact() {
    let (mut app, conv) = app();
    drop(app.join_update(JoinMsg::Open));
    assert!(app.team_join.is_some());
    app.team_join.as_mut().unwrap().busy = true;
    escape(&mut app, &conv);
    assert!(
        app.team_join.is_none(),
        "Join Team remains closable while its cancellable task runs"
    );

    drop(app.open_reacji(conv.clone(), 42));
    let stale = app.picker.clone().unwrap();
    escape(&mut app, &conv);
    assert!(app.picker.is_none());
    drop(app.update(Msg::Reacji(stale, ReacjiMsg::Close)));
    assert_covered_chat_untouched(&app, &conv);

    drop(app.update(Msg::AskDelete(42)));
    assert!(app.confirm_delete.is_some());
    escape(&mut app, &conv);
    assert!(app.confirm_delete.is_none());
}

#[test]
fn built_in_file_picker_closes_before_attachment_dialog_and_invalidates_its_callbacks() {
    let (mut app, conv) = app();
    app.files.last_dir = Some(std::env::temp_dir());
    drop(app.on_attach(AttachMsg::Open));
    let context = app.files.picking.as_ref().unwrap().clone();
    drop(app.show_picker(context));
    assert!(app.files.picker.is_some() && app.files.dialog.is_some());
    let stale = app
        .files
        .picker
        .as_ref()
        .unwrap()
        .message(picker::PickerMsg::Location("stale path".into()));
    escape(&mut app, &conv);
    assert!(app.files.picker.is_none() && app.files.picking.is_none());
    assert!(app.files.dialog.is_some());
    drop(app.update(stale));
    assert!(app.files.picker.is_none());
    escape(&mut app, &conv);
    assert!(app.files.dialog.is_none());
}

#[test]
fn one_escape_is_dispatched_once_even_when_the_covered_composer_is_replying() {
    use iced::keyboard::{Modifiers, key};
    let (mut app, conv) = app();
    app.about = true;
    for suggesting in [false, true] {
        let press = text_editor::KeyPress {
            key: Key::Named(Named::Escape),
            modified_key: Key::Named(Named::Escape),
            physical_key: key::Physical::Code(key::Code::Escape),
            modifiers: Modifiers::default(),
            text: None,
            status: text_editor::Status::Focused { is_hovered: false },
        };
        let Some(text_editor::Binding::Custom(Msg::Ignore)) =
            composer_keys(false, true, suggesting, false)(press)
        else {
            panic!("the composer must leave Escape to the window subscription");
        };
    }
    let main = app.main_window;
    drop(app.update(Msg::OnWindow(main, Box::new(Msg::CancelCompose))));
    assert!(!app.about);
    assert_covered_chat_untouched(&app, &conv);
}
