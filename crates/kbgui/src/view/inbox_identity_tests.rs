//! A held press cannot migrate to another destination when a live list changes.
use super::*;
use crate::app::press_test_util::PointerUi;
use iced::mouse;

fn chat(id: &str, name: &str, at: i64) -> ConvSummary {
    let mut chat = crate::app::tests::summary(&ConvId(id.into()));
    chat.name = name.into();
    chat.last_ts = at;
    chat
}

fn channel(id: &str, team: &str, name: &str) -> ConvSummary {
    let mut chat = chat(id, team, 0);
    chat.is_team = true;
    chat.channel = Some(name.into());
    chat
}

fn app(account: &str, chats: Vec<ConvSummary>) -> App {
    let mut app = crate::app::tests::app();
    drop(app.update(Msg::LoggedIn(Ok(Account { username: account.into() }))));
    app.new_chat = None;
    app.inbox.data = Some(chats);
    app
}

fn destination(message: &Msg) -> Option<String> {
    match message {
        Msg::Select(id) | Msg::SelectForSearch(id) => Some(format!("chat:{}", id.0)),
        Msg::Team(TeamMsg::OpenTeam(name)) => Some(format!("team:{name}")),
        Msg::Team(TeamMsg::Open(id)) => Some(format!("open:{}", id.0)),
        Msg::Team(TeamMsg::Join(id)) => Some(format!("join:{}", id.0)),
        Msg::Pick(user) => Some(format!("pick:{user}")),
        Msg::InTeamPanel(_, inner) | Msg::InConversation(_, inner) => destination(inner),
        _ => None,
    }
}

fn destinations(messages: &[Msg]) -> Vec<String> { messages.iter().filter_map(destination).collect() }

#[test]
fn an_inbox_reorder_cannot_transfer_a_held_press_to_another_chat() {
    for reorder in [false, true] {
        let mut app = app("me", vec![chat("a", "inbox_alice", 20), chat("b", "inbox_bob", 10)]);
        let mut ui = PointerUi::new();
        let point = ui.label(&app, "inbox_alice");
        assert!(destinations(&ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point)).is_empty());
        if reorder { app.apply_summary(chat("b", "inbox_bob", 30)); }
        let released = destinations(&ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point));
        if reorder {
            assert!(released.is_empty(), "the old press must not choose inbox_bob: {released:?}");
            drop(ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point));
            assert_eq!(destinations(&ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point)), ["chat:b"]);
        } else {
            assert_eq!(released, ["chat:a"], "the original control still opens normally");
        }
    }
}

#[test]
fn a_held_shared_conversation_row_does_not_carry_into_another_account() {
    let first = app("first_account", vec![chat("shared", "shared_group", 20)]);
    let second = app("second_account", vec![chat("shared", "shared_group", 20)]);
    let mut ui = PointerUi::new();
    let point = ui.label(&first, "shared_group");
    drop(ui.event(&first, mouse::Event::ButtonPressed(mouse::Button::Left), point));
    assert!(destinations(&ui.event(&second, mouse::Event::ButtonReleased(mouse::Button::Left), point)).is_empty());
    drop(ui.event(&second, mouse::Event::ButtonPressed(mouse::Button::Left), point));
    assert_eq!(destinations(&ui.event(&second, mouse::Event::ButtonReleased(mouse::Button::Left), point)), ["chat:shared"]);
}

#[test]
fn held_team_and_channel_rows_do_not_select_replacements() {
    for team_heading in [false, true] {
        let chats = if team_heading {
            vec![channel("b", "team_b", "general"), channel("c", "team_c", "general")]
        } else {
            vec![channel("a", "team", "alpha"), channel("b", "team", "beta")]
        };
        let mut app = app("me", chats);
        let mut ui = PointerUi::new();
        let point = ui.label(&app, if team_heading { "team_b" } else { "#alpha" });
        drop(ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point));
        if team_heading { app.apply_summary(channel("a", "team_a", "general")); }
        else { app.apply_summary(channel("b", "team", "aardvark")); }
        assert!(destinations(&ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point)).is_empty());
        drop(ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point));
        assert_eq!(destinations(&ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point)),
            [if team_heading { "team:team_a" } else { "chat:b" }]);
    }
}

#[test]
fn a_new_chat_search_refresh_cannot_replace_the_pressed_recipient() {
    let mut app = app("me", vec![]);
    drop(app.update(Msg::NewChat(true)));
    let picker = app.new_chat.as_mut().unwrap();
    picker.query = "shared query".into();
    picker.results = Some(["alice", "bob"].into_iter().map(|username| UserHit {
        username: username.into(), full_name: None,
    }).collect());
    let mut ui = PointerUi::new();
    let point = ui.label(&app, "alice");
    drop(ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point));
    app.new_chat.as_mut().unwrap().results.as_mut().unwrap().reverse();
    assert!(destinations(&ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point)).is_empty());
    drop(ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point));
    assert_eq!(destinations(&ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point)), ["pick:bob"]);
}

#[test]
fn a_channel_browser_refresh_cannot_redirect_open_or_join() {
    use iced::advanced::widget::{Id, Operation};
    use iced::{Point, Rectangle, Renderer, Size};
    use iced_runtime::user_interface::{Cache, UserInterface};
    struct Label<'a> { name: &'a str, point: Option<Point> }
    impl Operation for Label<'_> {
        fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) { visit(self); }
        fn text(&mut self, _: Option<&Id>, bounds: Rectangle, text: &str) {
            if text == self.name && self.point.is_none() { self.point = Some(bounds.center()); }
        }
    }
    for joined in [false, true] {
        let mut app = app("me", vec![channel("g", "team", "general"), channel("a", "team", "alpha"), channel("b", "team", "beta")]);
        drop(app.open_info(ConvId("g".into()), InfoTab::Channels));
        app.info.as_mut().unwrap().channels = Some(Ok([("a", "alpha"), ("b", "beta")].into_iter().map(|(id, name)| ChannelInfo {
            conv: ConvId(id.into()), name: name.into(), headline: String::new(), joined,
        }).collect()));
        fn build<'a>(app: &'a App, cache: Cache, renderer: &mut Renderer) -> UserInterface<'a, Msg, iced::Theme, Renderer> {
            let info = app.info.as_ref().unwrap();
            let origin = app.panel_context(info);
            UserInterface::build(app.info_panel(info).map(move |message| origin.wrap(message)),
                Size::new(INFO_WIDTH, 900.0), cache, renderer)
        }
        let mut renderer = Renderer::new(style::REGULAR, 14.0.into());
        let mut ui = build(&app, Cache::new(), &mut renderer);
        let mut label = Label { name: if joined { "#alpha" } else { "Join" }, point: None };
        ui.operate(&renderer, &mut label);
        let point = label.point.unwrap();
        let mut messages = vec![];
        let press = iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
        let release = iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left));
        let cursor = mouse::Cursor::Available(point);
        let _ = ui.update(std::slice::from_ref(&press), cursor, &mut renderer, &mut iced::advanced::clipboard::Null, &mut messages);
        let cache = ui.into_cache();
        app.info.as_mut().unwrap().channels.as_mut().unwrap().as_mut().unwrap().reverse();
        let mut ui = build(&app, cache, &mut renderer);
        let _ = ui.update(std::slice::from_ref(&release), cursor, &mut renderer, &mut iced::advanced::clipboard::Null, &mut messages);
        assert!(destinations(&messages).is_empty());
        let _ = ui.update(&[press, release], cursor, &mut renderer, &mut iced::advanced::clipboard::Null, &mut messages);
        assert_eq!(destinations(&messages), [if joined { "open:b" } else { "join:b" }]);
    }
}
