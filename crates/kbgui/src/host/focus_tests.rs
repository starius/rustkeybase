//! Account switching must deliver focus through the host's epoch guard and into the
//! newly rendered composer, without moving focus behind a dialog or another page.

use super::*;
use iced::advanced::widget::{Id, Operation, operation::focusable::Focusable};
use iced::{Rectangle, Renderer, Size, Theme};
use iced_runtime::user_interface::{Cache, UserInterface};

#[derive(Default)]
struct FocusProbe(Vec<Option<Id>>);
impl Operation for FocusProbe {
    fn focusable(&mut self, id: Option<&Id>, _: Rectangle, state: &mut dyn Focusable) {
        if state.is_focused() { self.0.push(id.cloned()); }
    }
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) { operate(self); }
}

fn fixture() -> (Host, AccountId) {
    let mut host = super::tests::host();
    host.focused = true;
    let id = host.entries[1].id;
    let conv = super::tests::conversation();
    let app = &mut host.entries[1].app;
    app.inbox.data = Some(vec![conv.clone()]);
    drop(app.update(AppMsg::Select(conv.id.clone())));
    app.threads.get_mut(&conv.id).unwrap().msgs.data = Some(Vec::new());
    (host, id)
}

async fn widget_actions(host: &mut Host, task: Task<Msg>) -> Vec<Box<dyn Operation>> {
    let mut operations = Vec::new();
    for action in super::tests::actions(task).await {
        if let Action::Output(message @ Msg::Effect(..)) = action {
            for admitted in super::tests::actions(host.update(message)).await {
                if let Action::Widget(operation) = admitted { operations.push(operation); }
            }
        }
    }
    operations
}

#[tokio::test]
async fn switching_to_an_open_chat_focuses_the_new_accounts_composer() {
    let (mut host, id) = fixture();
    host.menu = true;
    let switched = host.update(Msg::Switch(host.epoch, id));
    let operations = widget_actions(&mut host, switched).await;
    assert_eq!(host.active, Some(id));
    assert!(!host.menu);
    assert!(!operations.is_empty(), "the explicit switch requests focus");
    let mut renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
    let mut ui = UserInterface::<Msg, Theme, Renderer>::build(host.view(host.main_window), Size::new(1100.0, 720.0), Cache::new(), &mut renderer);
    for mut operation in operations { ui.operate(&renderer, operation.as_mut()); }
    let mut probe = FocusProbe::default();
    ui.operate(&renderer, &mut probe);
    assert_eq!(probe.0, [Some(Id::new(app::COMPOSER_ID))]);
}

#[tokio::test]
async fn the_account_menu_blocks_a_focused_composers_typing_and_send() {
    use iced::{keyboard::{self, Key, key}, mouse};
    let (mut host, id) = fixture();
    let conv = host.entries[1].app.selected.clone().unwrap();
    host.entries[1].app.drafts.insert(conv.clone(), iced::widget::text_editor::Content::with_text("keep this draft"));
    let switched = host.switch(id);
    let operations = widget_actions(&mut host, switched).await;
    // Let the previously requested composer focus land after opening the menu.
    drop(host.update(Msg::Ui(id, host.epoch, AppMsg::AccountMenu)));
    let mut renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
    let mut ui = UserInterface::<Msg, Theme, Renderer>::build(host.view(host.main_window), Size::new(1100.0, 720.0), Cache::new(), &mut renderer);
    for mut operation in operations { ui.operate(&renderer, operation.as_mut()); }
    let mut messages = Vec::new();
    for (key, text) in [(Key::Character("x".into()), Some("x".into())), (Key::Named(key::Named::Enter), None)] {
        let event = iced::Event::Keyboard(keyboard::Event::KeyPressed {
            key: key.clone(), modified_key: key,
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::default(), text, repeat: false,
        });
        let _ = ui.update(&[event], mouse::Cursor::Unavailable, &mut renderer,
            &mut iced::advanced::clipboard::Null, &mut messages);
    }
    drop(ui);
    assert!(messages.iter().any(|m| matches!(m, Msg::Ui(_, _, msg) if matches!(unwrapped(msg), AppMsg::Edit(_)))));
    assert!(messages.iter().any(|m| matches!(m, Msg::Ui(_, _, msg) if matches!(unwrapped(msg), AppMsg::Send))));
    for message in messages { drop(host.update(message)); }
    assert!(host.menu);
    assert_eq!(host.entries[1].app.drafts[&conv].text(), "keep this draft");
    assert!(host.entries[1].app.outboxes.is_empty());
}

#[tokio::test]
async fn switching_does_not_focus_hidden_or_disabled_composers() {
    for case in 0..7 {
        let (mut host, id) = fixture();
        let app = &mut host.entries[1].app;
        let conv = app.selected.clone().unwrap();
        match case {
            0 => app.about = true,
            1 => app.people.tab = app::Tab::Devices,
            2 => app.inbox.data.as_mut().unwrap()[0].reset.push("reset-user".into()),
            3 => app.inbox.data.as_mut().unwrap()[0].finalized_by = Some("reset-user".into()),
            4 => app.threads.get_mut(&conv).unwrap().msgs.data = None,
            5 => app.suspended = true,
            6 => app.selected = None,
            _ => unreachable!(),
        }
        let switched = host.update(Msg::Switch(host.epoch, id));
        assert!(widget_actions(&mut host, switched).await.is_empty(), "case {case} must not redirect focus");
    }
}

#[tokio::test]
async fn a_queued_switch_focus_cannot_land_after_selecting_another_account() {
    let (mut host, id) = fixture();
    let previous = host.active.unwrap();
    let switched = host.update(Msg::Switch(host.epoch, id));
    let queued = super::tests::actions(switched).await;
    drop(host.switch(previous));
    for action in queued {
        if let Action::Output(message @ Msg::Effect(..)) = action {
            assert!(super::tests::actions(host.update(message)).await.is_empty());
        }
    }
}
