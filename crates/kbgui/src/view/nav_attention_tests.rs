use super::*;
use crate::backend::{Body, ChatMessage, NotificationMode, NotifyLevel, Verification};

fn labels(app: &App) -> Vec<String> {
    use iced::advanced::widget::{Id, Operation};
    use iced::{Rectangle, Size};
    use iced_runtime::user_interface::{Cache, UserInterface};
    #[derive(Default)]
    struct Labels(Vec<String>);
    impl Operation for Labels {
        fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) { visit(self); }
        fn text(&mut self, _: Option<&Id>, _: Rectangle, value: &str) { self.0.push(value.into()); }
    }
    let mut renderer = iced::Renderer::new(style::REGULAR, 14.0.into());
    let mut ui = UserInterface::build(app.tab_bar(), Size::new(TAB_WIDTH, 720.0), Cache::new(), &mut renderer);
    let mut labels = Labels::default();
    ui.operate(&renderer, &mut labels);
    labels.0
}

#[test]
fn chat_tab_has_no_orange_badge_when_only_nonnotifying_messages_are_unread() {
    for dark in [false, true] {
        for (mode, mentioned, muted, expected) in [
            (NotificationMode::Mentions, false, false, false),
            (NotificationMode::Mentions, true, false, true),
            (NotificationMode::AnyActivity, false, false, true),
            (NotificationMode::Never, true, false, false),
            (NotificationMode::AnyActivity, true, true, false),
        ] {
            let mut app = crate::app::tests::app();
            drop(app.update(Msg::LoggedIn(Ok(Account { username: "me".into() }))));
            app.dark = dark;
            app.foreground = false;
            app.notify = Some(NotifyLevel::Off);
            let conv = ConvId("unread-chat".into());
            let mut chat = crate::app::tests::summary(&conv);
            chat.read_upto = 10;
            chat.max_id = 20;
            chat.unread = true;
            chat.unread_count = 0;
            chat.unread_total = Some(3);
            chat.muted = muted;
            chat.notifications.desktop = mode;
            app.inbox.data = Some(vec![chat]);
            let mut thread = crate::app::Thread::default();
            thread.msgs.data = Some(vec![ChatMessage {
                id: 11, sender: "other".into(), sender_device: String::new(), outbox_id: None, ts: 1,
                body: Body::Text(if mentioned { "hello @me" } else { "ordinary message" }.into()),
                edited: false, verification: Verification::Verified, reactions: vec![], reply_to: None,
                explode: None, sender_is_bot: false, bot: None,
            }]);
            app.threads.insert(conv.clone(), thread);
            assert_eq!(app.account_unread_count(), 3);
            assert!(app.chat_has_unread(app.conv(&conv).unwrap()));
            assert_eq!(labels(&app).iter().any(|label| label == "3"), expected,
                "dark={dark}, mode={mode:?}, mentioned={mentioned}, muted={muted}");
        }
    }
}
