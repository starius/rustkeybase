//! Execute completion-task widget operations against the actual GUI tree. State-only
//! assertions miss focus stealing: both searches can look correct while Enter sends a chat.

use super::*;
use iced::advanced::widget::{Id, Operation, operation::focusable::Focusable};
use iced::{Point, Rectangle, Renderer, Size, Theme, mouse};
use iced_runtime::user_interface::{Cache, UserInterface};

type Ui<'a> = UserInterface<'a, Msg, Theme, Renderer>;

#[derive(Default)]
struct CopyClipboard(Vec<String>);
impl iced::advanced::Clipboard for CopyClipboard {
    fn read(&self, _: iced::advanced::clipboard::Kind) -> Option<String> { self.0.last().cloned() }
    fn write(&mut self, _: iced::advanced::clipboard::Kind, value: String) { self.0.push(value); }
}

fn control_key(character: &str) -> iced::Event {
    use iced::keyboard::{key, Location, Modifiers};
    iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
        key: Key::Character(character.into()), modified_key: Key::Character(character.into()),
        physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
        location: Location::Standard, modifiers: Modifiers::CTRL, text: None, repeat: false,
    })
}

#[tokio::test]
async fn window_shortcuts_use_non_latin_keys_without_overriding_latin_layouts() {
    use iced::advanced::subscription::{self, Event};
    use iced::keyboard::{Location, Modifiers, key};
    let (app, _, _) = fixture();
    let window = iced::window::Id::unique();
    let cases = [
        ("n", key::Code::KeyQ, Modifiers::CTRL, Some(0)),
        ("f", key::Code::KeyQ, Modifiers::CTRL, Some(1)),
        ("q", key::Code::KeyF, Modifiers::CTRL, None),
        ("т", key::Code::KeyN, Modifiers::CTRL, Some(0)),
        ("а", key::Code::KeyF, Modifiers::CTRL, Some(1)),
        ("п", key::Code::KeyG, Modifiers::CTRL, Some(2)),
        ("П", key::Code::KeyG, Modifiers::CTRL | Modifiers::SHIFT, Some(3)),
        ("G", key::Code::KeyQ, Modifiers::CTRL | Modifiers::SHIFT, Some(3)),
        ("F", key::Code::KeyF, Modifiers::CTRL | Modifiers::SHIFT, None),
        ("а", key::Code::KeyF, Modifiers::empty(), None),
        ("а", key::Code::KeyF, Modifiers::CTRL | Modifiers::ALT, None),
    ];
    let events = cases.into_iter().map(move |(logical, physical, modifiers, _)| Event::Interaction {
        window, status: iced::event::Status::Captured,
        event: iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
            key: Key::Character(logical.into()), modified_key: Key::Character(logical.into()),
            physical_key: key::Physical::Code(physical), location: Location::Standard,
            modifiers, text: None, repeat: false,
        }),
    });
    let recipe = subscription::into_recipes(app.ui_subscription()).pop().unwrap();
    let messages = recipe.stream(iced::futures::stream::iter(events).boxed()).collect::<Vec<_>>().await;
    let actual = messages.into_iter().map(|message| match message {
        Msg::OnWindow(id, message) if id == window => match *message {
            Msg::NewChat(true) => 0,
            Msg::Search(SearchMsg::Toggle) => 1,
            Msg::Search(SearchMsg::Step(true)) => 2,
            Msg::Search(SearchMsg::Step(false)) => 3,
            _ => panic!("unexpected window shortcut"),
        },
        _ => panic!("shortcuts retain their originating window"),
    }).collect::<Vec<_>>();
    let expected = cases.into_iter().filter_map(|(_, _, _, expected)| expected).collect::<Vec<_>>();
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn window_shortcuts_do_not_replace_focused_chat_fields_with_cyrillic_text() {
    use iced::advanced::subscription::{self, Event};
    use iced::keyboard::{Location, Modifiers, key};
    let press = |logical: &str, physical, modifiers, text: Option<&str>| iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
        key: Key::Character(logical.into()), modified_key: Key::Character(logical.into()),
        physical_key: key::Physical::Code(physical), location: Location::Standard,
        modifiers, text: text.map(Into::into), repeat: false,
    });
    for field in [COMPOSER_ID, SEARCH_ID] {
        for (logical, physical, modifiers, action) in [
            ("а", key::Code::KeyF, Modifiers::CTRL, Some(1)),
            ("п", key::Code::KeyG, Modifiers::CTRL, Some(2)),
            ("т", key::Code::KeyN, Modifiers::CTRL, Some(0)),
            ("а", key::Code::KeyF, Modifiers::empty(), None),
            ("а", key::Code::KeyF, Modifiers::CTRL | Modifiers::ALT, None),
        ] {
            let (mut app, conv, mut renderer) = fixture();
            drop(app.update(Msg::Select(conv.clone())));
            drop(deliver_first_page(&mut app, &conv));
            app.set_draft(&conv, "untouched draft");
            drop(app.search_update(SearchMsg::Toggle));
            drop(app.search_update(SearchMsg::Input("untouched query".into())));
            let mut ui = build(&app, Cache::new(), &mut renderer);
            run(&mut ui, &renderer, operation::focus(field)).await;
            assert_eq!(probe(&mut ui, &renderer).focused, [Some(Id::new(field))]);
            let keypress = press(logical, physical, modifiers, Some(logical));
            // Text can remain printable on command-modified non-Latin key events.
            let events = [
                iced::Event::Keyboard(iced::keyboard::Event::ModifiersChanged(Modifiers::CTRL)),
                press("a", key::Code::KeyA, Modifiers::CTRL, None),
                iced::Event::Keyboard(iced::keyboard::Event::ModifiersChanged(modifiers)),
                keypress.clone(),
            ];
            let mut messages = Vec::new();
            let (_, statuses) = ui.update(&events, mouse::Cursor::Unavailable, &mut renderer,
                &mut iced::advanced::clipboard::Null, &mut messages);
            drop(ui);
            for message in messages { drop(app.update(message)); }
            let edits = action.is_none();
            let draft = if edits && field == COMPOSER_ID { logical } else { "untouched draft" };
            let query = if edits && field == SEARCH_ID { logical } else { "untouched query" };
            assert_eq!(app.drafts[&conv].text(), draft, "field={field}, key={logical}, modifiers={modifiers:?}");
            assert_eq!(app.search.as_ref().unwrap().input, query, "field={field}, key={logical}, modifiers={modifiers:?}");
            let recipe = subscription::into_recipes(app.ui_subscription()).pop().unwrap();
            let input = Event::Interaction { window: app.main_window, event: keypress, status: *statuses.last().unwrap() };
            let messages = recipe.stream(iced::futures::stream::iter([input]).boxed()).collect::<Vec<_>>().await;
            assert_eq!(messages.len(), usize::from(action.is_some()));
            for message in messages { drop(app.update(message)); }
            match action {
                Some(0) => assert!(app.new_chat.is_some()),
                Some(1) => assert!(app.search.is_none()),
                Some(2) => assert_eq!(app.search.as_ref().unwrap().input, "untouched query"),
                None => {},
                _ => unreachable!(),
            }
            assert_eq!(app.drafts[&conv].text(), draft);
        }
    }
}

async fn focus_with_tab(app: &mut App, mut cache: Cache, renderer: &mut Renderer, target: &'static str, back: bool) -> Cache {
    for _ in 0..5 {
        let task = app.update(Msg::Tab(back));
        let mut ui = build(app, cache, renderer);
        run(&mut ui, renderer, task).await;
        let focused = probe(&mut ui, renderer).focused;
        cache = ui.into_cache();
        if focused == [Some(Id::new(target))] { return cache; }
    }
    panic!("keyboard focus did not reach {target}");
}

#[tokio::test]
async fn keyboard_focused_search_and_composer_copy_their_selection_instead_of_old_chat_text() {
    for path in ["search-tab", "composer-tab", "composer-shift-tab", "close-search", "escape-search", "open-search", "account", "first-page"] {
        let (mut app, conv, mut renderer) = fixture();
        drop(app.update(Msg::Select(conv.clone())));
        let request = app.threads[&conv].msgs.in_flight.unwrap();
        let message = ChatMessage {
            id: 1, sender: "alice".into(), sender_device: String::new(), outbox_id: None, ts: 1,
            body: Body::Text("retained message selection".into()), edited: false,
            verification: Verification::Verified, reactions: vec![], reply_to: None, explode: None,
            sender_is_bot: false, bot: None,
        };
        let data = if path == "first-page" {
            Data::ThreadCached(conv.clone(), request, Ok(Some((vec![message.clone()], None))))
        } else { Data::Thread(conv.clone(), request, Ok((vec![message.clone()], None))) };
        drop(app.update(Msg::Data(app.generation, Box::new(data))));
        app.set_draft(&conv, "draft copy target");
        if matches!(path, "search-tab" | "close-search" | "escape-search") {
            drop(app.search_update(SearchMsg::Toggle));
            drop(app.search_update(SearchMsg::Input("query copy target".into())));
        }
        let mut ui = build(&app, Cache::new(), &mut renderer);
        struct Author(Option<Rectangle>);
        impl Operation for Author {
            fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) { visit(self); }
            fn text(&mut self, _: Option<&Id>, bounds: Rectangle, value: &str) {
                if value == "alice" { self.0 = Some(bounds); }
            }
        }
        let mut author = Author(None);
        ui.operate(&renderer, &mut author);
        let author = author.0.expect("message author is rendered");
        let cursor = mouse::Cursor::Available(Point::new(author.x + 30.0, author.y + author.height + 8.0));
        let mut messages = Vec::new();
        let mut clipboard = CopyClipboard::default();
        // Triple-click selects the actual message paragraph, retaining its widget state.
        for _ in 0..3 {
            let events = [iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
                iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))];
            let _ = ui.update(&events, cursor, &mut renderer, &mut clipboard, &mut messages);
        }
        let cache = ui.into_cache();
        for message in messages.drain(..) { drop(app.update(message)); }
        assert!(app.text_selection.is_some());
        let mut ui = build(&app, cache, &mut renderer);
        let _ = ui.update(&[control_key("c")], mouse::Cursor::Unavailable, &mut renderer, &mut clipboard, &mut messages);
        assert_eq!(clipboard.0.last().map(String::as_str), Some("retained message selection"));
        let cache = ui.into_cache();

        // Use the real keyboard/account/first-page focus paths, with no later input edit.
        let target = if matches!(path, "search-tab" | "open-search") { SEARCH_ID } else { COMPOSER_ID };
        let cache = if path.ends_with("tab") {
            focus_with_tab(&mut app, cache, &mut renderer, target, path == "composer-shift-tab").await
        } else {
            let focus = match path {
                "open-search" | "close-search" => app.update(Msg::Search(SearchMsg::Toggle)),
                "escape-search" => app.update(Msg::CancelCompose),
                "account" => {
                    drop(app.set_foreground(false, false));
                    drop(app.set_foreground(true, true));
                    app.focus_open_chat()
                }
                "first-page" => app.update(Msg::Data(app.generation, Box::new(Data::Thread(conv.clone(), request, Ok((vec![message], None)))))),
                _ => unreachable!(),
            };
            let mut ui = build(&app, cache, &mut renderer);
            run(&mut ui, &renderer, focus).await;
            assert_eq!(probe(&mut ui, &renderer).focused, [Some(Id::new(target))], "{path}");
            ui.into_cache()
        };
        let mut ui = build(&app, cache, &mut renderer);
        messages.clear();
        let events = [iced::Event::Keyboard(iced::keyboard::Event::ModifiersChanged(iced::keyboard::Modifiers::CTRL)), control_key("a")];
        let _ = ui.update(&events, mouse::Cursor::Unavailable, &mut renderer, &mut clipboard, &mut messages);
        let cache = ui.into_cache();
        for message in messages.drain(..) { drop(app.update(message)); }
        let mut ui = build(&app, cache, &mut renderer);
        clipboard.0.clear();
        let _ = ui.update(&[control_key("c")], mouse::Cursor::Unavailable, &mut renderer, &mut clipboard, &mut messages);
        let expected = match path { "search-tab" => vec!["query copy target"], "open-search" => vec![], _ => vec!["draft copy target"] };
        assert_eq!(clipboard.0.iter().map(|value| value.trim_end()).collect::<Vec<_>>(), expected, "{path}");
    }
}

#[derive(Default)]
struct FocusProbe {
    focused: Vec<Option<Id>>,
    anonymous_inputs: Vec<Rectangle>,
}

impl Operation for FocusProbe {
    fn focusable(&mut self, id: Option<&Id>, bounds: Rectangle, state: &mut dyn Focusable) {
        if id.is_none() {
            self.anonymous_inputs.push(bounds);
        }
        if state.is_focused() {
            self.focused.push(id.cloned());
        }
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

fn probe(ui: &mut Ui<'_>, renderer: &Renderer) -> FocusProbe {
    let mut probe = FocusProbe::default();
    ui.operate(renderer, &mut probe);
    probe
}

fn build<'a>(app: &'a App, cache: Cache, renderer: &mut Renderer) -> Ui<'a> {
    UserInterface::build(app.view(), Size::new(1100.0, 720.0), cache, renderer)
}

async fn run(ui: &mut Ui<'_>, renderer: &Renderer, task: Task<Msg>) {
    let Some(mut actions) = iced_runtime::task::into_stream(task) else { return };
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(action) = actions.next().await {
            if let iced_runtime::Action::Widget(mut operation) = action {
                loop {
                    ui.operate(renderer, operation.as_mut());
                    match operation.finish() {
                        iced::advanced::widget::operation::Outcome::Chain(next) => operation = next,
                        _ => break,
                    }
                }
            }
            // Backend completions are deliberately not dispatched here: each test delivers
            // the first thread page itself, after its chosen input has gained focus.
        }
    }).await.expect("finite mock GUI task should finish");
}

fn fixture() -> (App, ConvId, Renderer) {
    let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
    let (mut app, initial) = App::new(Handle(backend));
    drop(initial);
    drop(app.enter_main(Account { username: "me".into() }));
    let conv = ConvId("focus-conversation".into());
    app.inbox.data = Some(vec![super::tests::summary(&conv)]);
    (app, conv, Renderer::new(crate::style::REGULAR, 14.0.into()))
}

#[tokio::test]
async fn chat_shortcuts_leave_the_visible_modal_and_its_input_focused() {
    let (mut app, conv, mut renderer) = fixture();
    drop(app.update(Msg::Select(conv.clone())));
    drop(deliver_first_page(&mut app, &conv));
    drop(app.search_update(SearchMsg::Toggle));
    drop(app.search_update(SearchMsg::Input("Keep this query".into())));
    let context = app.search.as_ref().unwrap().context();
    let opening = app.update(Msg::Team(TeamMsg::Dialog(Some(crate::teams::DialogKind::Team))));
    let mut ui = build(&app, Cache::new(), &mut renderer);
    run(&mut ui, &renderer, opening).await;
    assert_eq!(probe(&mut ui, &renderer).focused, [Some(Id::new(crate::teams::DIALOG_NAME_ID))]);
    let mut cache = ui.into_cache();
    for shortcut in [Msg::NewChat(true), Msg::Search(SearchMsg::Toggle), Msg::Search(SearchMsg::Step(true))] {
        app.filter_active = true;
        let task = app.update(Msg::OnWindow(app.main_window, Box::new(shortcut)));
        let mut ui = build(&app, cache, &mut renderer);
        run(&mut ui, &renderer, task).await;
        assert_eq!(probe(&mut ui, &renderer).focused, [Some(Id::new(crate::teams::DIALOG_NAME_ID))]);
        cache = ui.into_cache();
        assert!(app.new_chat.is_none() && app.dialog.is_some());
        assert_eq!(app.search.as_ref().unwrap().context(), context);
        assert_eq!(app.search.as_ref().unwrap().input, "Keep this query");
        assert!(app.filter_active, "a blocked shortcut cannot transfer focus ownership from the inbox");
    }
    // Escape retains the visible modal's normal dismissal path.
    drop(app.update(Msg::CancelCompose));
    assert!(app.dialog.is_none() && app.new_chat.is_none());
}

#[tokio::test]
async fn new_chat_shortcut_refocuses_its_own_dialog_and_cannot_hide_a_lower_priority_modal() {
    let (mut app, _, mut renderer) = fixture();
    app.about = true;
    drop(app.update(Msg::OnWindow(app.main_window, Box::new(Msg::NewChat(true)))));
    assert!(app.about && app.new_chat.is_none());
    app.about = false;
    drop(app.update(Msg::NewChat(true)));
    drop(app.update(Msg::NewChatQuery("alice".into())));
    let task = app.update(Msg::OnWindow(app.main_window, Box::new(Msg::NewChat(true))));
    let mut ui = build(&app, Cache::new(), &mut renderer);
    run(&mut ui, &renderer, task).await;
    assert_eq!(probe(&mut ui, &renderer).focused, [Some(Id::new(NEW_CHAT_ID))]);
    drop(ui);
    assert_eq!(app.new_chat.as_ref().unwrap().query, "alice");
    // A higher-priority modal must win even if a New chat model already exists.
    drop(app.on_people(PeopleMsg::OpenProfile("bob".into())));
    assert!(app.people.profile.is_some());
    drop(app.update(Msg::OnWindow(app.main_window, Box::new(Msg::NewChat(true)))));
    assert_eq!(app.new_chat.as_ref().unwrap().query, "alice");
}

fn deliver_first_page(app: &mut App, conv: &ConvId) -> Task<Msg> {
    let thread = &app.threads[conv];
    assert!(thread.msgs.data.is_none(), "exercise the first-load completion path");
    let request = thread.msgs.in_flight.expect("a genuine selection started the load");
    let generation = app.session.as_ref().unwrap().generation;
    app.update(Msg::Data(generation, Box::new(Data::Thread(conv.clone(), request, Ok((Vec::new(), None))))))
}

fn click_global_input(ui: &mut Ui<'_>, renderer: &mut Renderer) {
    let inputs = probe(ui, renderer).anonymous_inputs;
    assert_eq!(inputs.len(), 1, "the global search is the only unnamed text input on this page");
    let bounds = inputs[0];
    let cursor = mouse::Cursor::Available(Point::new(bounds.center_x(), bounds.center_y()));
    let events = [iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
        iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))];
    let mut messages = Vec::new();
    let _ = ui.update(&events, cursor, renderer, &mut iced::advanced::clipboard::Null, &mut messages);
    assert!(messages.is_empty(), "focusing without typing does not change the query");
    assert_eq!(probe(ui, renderer).focused, [None]);
}

#[tokio::test]
async fn more_into_an_unloaded_chat_keeps_the_pattern_focused_after_its_first_page() {
    let (mut app, conv, mut renderer) = fixture();
    drop(app.update(Msg::Filter("needle".into())));
    drop(app.all_update(AllMsg::Start));
    let handoff = app.all_update(AllMsg::More(conv.clone()));
    assert!(app.search.is_some() && app.threads[&conv].msgs.loading());

    let mut ui = build(&app, Cache::new(), &mut renderer);
    run(&mut ui, &renderer, handoff).await;
    assert_eq!(probe(&mut ui, &renderer).focused, [Some(Id::new(SEARCH_ID))]);
    let cache = ui.into_cache();

    let completed = deliver_first_page(&mut app, &conv);
    let mut ui = build(&app, cache, &mut renderer);
    run(&mut ui, &renderer, completed).await;
    assert_eq!(probe(&mut ui, &renderer).focused, [Some(Id::new(SEARCH_ID))],
        "a late thread page must not redirect the next pattern keystroke into the composer");
}

#[tokio::test]
async fn an_ordinary_new_conversation_focuses_the_composer_on_its_first_page() {
    let (mut app, conv, mut renderer) = fixture();
    drop(app.update(Msg::Select(conv.clone())));
    let mut ui = build(&app, Cache::new(), &mut renderer);
    assert!(probe(&mut ui, &renderer).focused.is_empty());
    let cache = ui.into_cache();

    let completed = deliver_first_page(&mut app, &conv);
    let mut ui = build(&app, cache, &mut renderer);
    run(&mut ui, &renderer, completed).await;
    assert_eq!(probe(&mut ui, &renderer).focused, [Some(Id::new(COMPOSER_ID))]);
}

#[tokio::test]
async fn a_delayed_first_page_keeps_an_active_global_search_input_focused() {
    let (mut app, conv, mut renderer) = fixture();
    drop(app.update(Msg::Select(conv.clone())));
    drop(app.update(Msg::Filter("needle".into())));
    let mut ui = build(&app, Cache::new(), &mut renderer);
    click_global_input(&mut ui, &mut renderer);
    let cache = ui.into_cache();

    let completed = deliver_first_page(&mut app, &conv);
    let mut ui = build(&app, cache, &mut renderer);
    run(&mut ui, &renderer, completed).await;
    assert_eq!(probe(&mut ui, &renderer).focused, [None]);
}

#[tokio::test]
async fn a_delayed_first_page_does_not_take_focus_from_a_modal_input() {
    let (mut app, conv, mut renderer) = fixture();
    drop(app.update(Msg::Select(conv.clone())));
    let opened = app.update(Msg::NewChat(true));
    assert!(app.has_modal());
    let mut ui = build(&app, Cache::new(), &mut renderer);
    run(&mut ui, &renderer, opened).await;
    assert_eq!(probe(&mut ui, &renderer).focused, [Some(Id::new(NEW_CHAT_ID))]);
    let cache = ui.into_cache();

    let completed = deliver_first_page(&mut app, &conv);
    let mut ui = build(&app, cache, &mut renderer);
    run(&mut ui, &renderer, completed).await;
    assert_eq!(probe(&mut ui, &renderer).focused, [Some(Id::new(NEW_CHAT_ID))]);
}

#[tokio::test]
async fn a_queued_up_arrow_only_edits_from_a_still_empty_plain_composer() {
    use iced::keyboard::{self, key};
    let (mut app, conv, mut renderer) = fixture();
    app.inbox.data.as_mut().unwrap()[0].participants = vec!["me".into(), "alice".into()];
    drop(app.update(Msg::Select(conv.clone())));
    let request = app.threads[&conv].msgs.in_flight.unwrap();
    let previous = ChatMessage {
        id: 8, sender: "me".into(), sender_device: String::new(), outbox_id: None, ts: 1,
        body: Body::Text("previous message".into()), edited: false,
        verification: Verification::Verified, reactions: vec![], reply_to: None, explode: None,
        sender_is_bot: false, bot: None,
    };
    drop(app.update(Msg::Data(app.generation, Box::new(Data::Thread(conv.clone(), request, Ok((vec![previous], None)))))));
    let mut ui = build(&app, Cache::new(), &mut renderer);
    run(&mut ui, &renderer, operation::focus(COMPOSER_ID)).await;
    let press = |key: Key, text| iced::Event::Keyboard(keyboard::Event::KeyPressed {
        key: key.clone(), modified_key: key,
        physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
        location: keyboard::Location::Standard,
        modifiers: keyboard::Modifiers::default(), text, repeat: false,
    });
    // Both bindings see the empty editor before either action reaches App.
    let events = [press(Key::Character("@".into()), Some("@".into())), press(Key::Named(Named::ArrowUp), None)];
    let mut messages = Vec::new();
    let _ = ui.update(&events, mouse::Cursor::Unavailable, &mut renderer, &mut iced::advanced::clipboard::Null, &mut messages);
    drop(ui);
    let [insert, up] = messages.as_slice() else { panic!("expected insert and Up from the focused editor") };
    assert!(matches!(up, Msg::InConversation(_, inner) if matches!(inner.as_ref(), Msg::EditLast)));
    drop(app.update(insert.clone()));
    assert_eq!(app.drafts[&conv].text(), "@");
    drop(app.update(up.clone()));
    assert_eq!(app.drafts[&conv].text(), "@", "a stale Up must not open the previous message");
    assert!(app.mention_token(&conv).is_some());
    assert!(!app.compose.contains_key(&conv) && !app.stash.contains_key(&conv));

    app.set_draft(&conv, "");
    drop(app.update(Msg::StartReply(8)));
    drop(app.update(up.clone()));
    assert_eq!(app.compose.get(&conv), Some(&Compose::Reply(8)));
    drop(app.update(Msg::CancelCompose));
    drop(app.update(up.clone()));
    assert_eq!(app.compose.get(&conv), Some(&Compose::Edit(8)));
    assert_eq!(app.drafts[&conv].text(), "previous message");
    app.set_draft(&conv, "");
    drop(app.update(up.clone()));
    assert!(app.drafts[&conv].is_empty(), "Up must not refill an edit the user cleared");
    drop(app.update(Msg::CancelCompose));
    assert_eq!(app.compose.get(&conv), Some(&Compose::Edit(8)), "clearing an edit is still unsaved work");
    drop(app.update(app.composer_context(&conv).wrap(Msg::DiscardCompose)));
    app.drafts.remove(&conv);
    drop(app.update(up.clone()));
    assert!(!app.drafts.contains_key(&conv) && !app.compose.contains_key(&conv));
}

#[tokio::test]
async fn composer_arrow_and_enter_keys_insert_a_mention_without_sending() {
    use iced::keyboard::{self, key};
    let (mut app, conv, mut renderer) = fixture();
    app.inbox.data.as_mut().unwrap()[0].participants = vec!["me".into(), "bob".into(), "alice".into()];
    drop(app.update(Msg::Select(conv.clone())));
    drop(deliver_first_page(&mut app, &conv));
    app.set_draft(&conv, "Hello @");
    let mut ui = build(&app, Cache::new(), &mut renderer);
    run(&mut ui, &renderer, operation::focus(COMPOSER_ID)).await;
    assert_eq!(probe(&mut ui, &renderer).focused, [Some(Id::new(COMPOSER_ID))]);
    let mut cache = ui.into_cache();
    for key in [Key::Named(Named::ArrowDown), Key::Named(Named::Enter)] {
        let event = iced::Event::Keyboard(keyboard::Event::KeyPressed {
            key: key.clone(), modified_key: key,
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::default(), text: None, repeat: false,
        });
        let mut ui = build(&app, cache, &mut renderer);
        let mut messages = Vec::new();
        let _ = ui.update(&[event], mouse::Cursor::Unavailable, &mut renderer,
            &mut iced::advanced::clipboard::Null, &mut messages);
        assert_eq!(messages.len(), 1, "the focused editor captures a single mention-list action");
        cache = ui.into_cache();
        for message in messages { drop(app.update(message)); }
    }
    assert_eq!(app.drafts[&conv].text(), "Hello @bob ");
    assert!(app.outboxes.is_empty(), "the selection Enter must not send the draft");
}

#[tokio::test]
async fn modal_tab_cannot_focus_and_send_from_the_hidden_composer() {
    use iced::keyboard::{self, key};
    let (mut app, conv, mut renderer) = fixture();
    drop(app.update(Msg::Select(conv.clone())));
    drop(deliver_first_page(&mut app, &conv));
    app.set_draft(&conv, "A private unfinished draft");
    let opening = app.update(Msg::Team(TeamMsg::Dialog(Some(crate::teams::DialogKind::Team))));
    let mut ui = build(&app, Cache::new(), &mut renderer);
    run(&mut ui, &renderer, opening).await;
    assert_eq!(probe(&mut ui, &renderer).focused, [Some(Id::new(crate::teams::DIALOG_NAME_ID))]);
    let cache = ui.into_cache();
    let tab = app.update(Msg::OnWindow(app.main_window, Box::new(Msg::Tab(true))));
    let mut ui = build(&app, cache, &mut renderer);
    run(&mut ui, &renderer, tab).await;
    let focused = probe(&mut ui, &renderer).focused;
    assert!(!focused.contains(&Some(Id::new(COMPOSER_ID))), "modal Tab must stay within the dialog");
    let enter = iced::Event::Keyboard(keyboard::Event::KeyPressed {
        key: Key::Named(Named::Enter), modified_key: Key::Named(Named::Enter),
        physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
        location: keyboard::Location::Standard,
        modifiers: keyboard::Modifiers::default(), text: None, repeat: false,
    });
    let mut messages = Vec::new();
    let _ = ui.update(&[enter], mouse::Cursor::Unavailable, &mut renderer,
        &mut iced::advanced::clipboard::Null, &mut messages);
    drop(ui);
    for message in messages { drop(app.update(message)); }
    assert!(app.outboxes.is_empty(), "modal Tab/Enter must not send a hidden draft; focus was {focused:?}");
    assert_eq!(app.drafts[&conv].text(), "A private unfinished draft");
    assert!(app.dialog.is_some());
}

#[tokio::test]
async fn modal_tab_still_moves_between_the_dialogs_fields() {
    let (mut app, conv, mut renderer) = fixture();
    drop(app.update(Msg::Select(conv.clone())));
    drop(deliver_first_page(&mut app, &conv));
    let opening = app.update(Msg::Team(TeamMsg::Dialog(Some(crate::teams::DialogKind::Channel("example".into())))));
    let mut ui = build(&app, Cache::new(), &mut renderer);
    run(&mut ui, &renderer, opening).await;
    assert_eq!(probe(&mut ui, &renderer).focused, [Some(Id::new(crate::teams::DIALOG_NAME_ID))]);
    let cache = ui.into_cache();
    let forward = app.update(Msg::Tab(false));
    let mut ui = build(&app, cache, &mut renderer);
    run(&mut ui, &renderer, forward).await;
    assert_eq!(probe(&mut ui, &renderer).focused, [None], "Tab reaches the dialog's description field");
    let cache = ui.into_cache();
    let backward = app.update(Msg::Tab(true));
    let mut ui = build(&app, cache, &mut renderer);
    run(&mut ui, &renderer, backward).await;
    assert_eq!(probe(&mut ui, &renderer).focused, [Some(Id::new(crate::teams::DIALOG_NAME_ID))]);
}

#[tokio::test]
async fn a_modal_prevents_a_retained_composer_focus_from_copying_or_sending() {
    use iced::keyboard::{self, key};
    let (mut app, conv, mut renderer) = fixture();
    drop(app.update(Msg::Select(conv.clone())));
    drop(deliver_first_page(&mut app, &conv));
    app.set_draft(&conv, "Private text behind the modal");
    let mut ui = build(&app, Cache::new(), &mut renderer);
    run(&mut ui, &renderer, operation::focus(COMPOSER_ID)).await;
    let mut messages = Vec::new();
    let mut clipboard = CopyClipboard::default();
    let _ = ui.update(&[control_key("a")], mouse::Cursor::Unavailable, &mut renderer, &mut clipboard, &mut messages);
    let cache = ui.into_cache();
    for message in messages { drop(app.update(message)); }
    // A modal can retain the page's widget state, including its previous focus/selection.
    drop(app.update(Msg::ToggleAbout));
    let mut ui = build(&app, cache, &mut renderer);
    let enter = iced::Event::Keyboard(keyboard::Event::KeyPressed {
        key: Key::Named(Named::Enter), modified_key: Key::Named(Named::Enter),
        physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
        location: keyboard::Location::Standard,
        modifiers: keyboard::Modifiers::default(), text: None, repeat: false,
    });
    let mut messages = Vec::new();
    let _ = ui.update(&[control_key("c"), enter], mouse::Cursor::Unavailable, &mut renderer, &mut clipboard, &mut messages);
    drop(ui);
    for message in messages { drop(app.update(message)); }
    assert!(clipboard.0.is_empty());
    assert!(app.outboxes.is_empty());
    assert_eq!(app.drafts[&conv].text(), "Private text behind the modal");
}

#[tokio::test]
async fn queued_editor_enter_cannot_send_a_draft_restored_after_its_target_disappears() {
    use iced::keyboard::{Location, Modifiers, key};
    for deleted in [false, true] {
        for suggestion in [false, true] {
            let (mut app, conv, mut renderer) = fixture();
            drop(app.update(Msg::Select(conv.clone())));
            drop(deliver_first_page(&mut app, &conv));
            let mut original = ChatMessage {
                id: 3, sender: "me".into(), sender_device: String::new(), outbox_id: None, ts: 1,
                body: Body::Text("original editable message".into()), edited: false,
                verification: Verification::Verified, reactions: vec![], reply_to: None,
                explode: None, sender_is_bot: false, bot: None,
            };
            app.threads.get_mut(&conv).unwrap().msgs.data = Some(vec![original.clone()]);
            if suggestion {
                app.set_draft(&conv, "!p");
                app.bot_cmds.insert(conv.clone(), BotCommands { commands: vec![BotCommand {
                    bot: "helperbot".into(), name: "ping".into(), description: String::new(),
                    usage: String::new(), help: None, listening: true,
                }], ..Default::default() });
            } else {
                app.set_draft(&conv, "unfinished ordinary draft");
                drop(app.update(Msg::StartEdit(3)));
                app.set_draft(&conv, "submitted edit");
            }
            // Capture the real message the focused editor emits before the background
            // expiry/deletion is processed, just as iced can batch both events.
            let mut ui = build(&app, Cache::new(), &mut renderer);
            run(&mut ui, &renderer, operation::focus(COMPOSER_ID)).await;
            let press = iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
                key: Key::Named(Named::Enter), modified_key: Key::Named(Named::Enter),
                physical_key: key::Physical::Code(key::Code::Enter), location: Location::Standard,
                modifiers: Modifiers::empty(), text: Some("\r".into()), repeat: false,
            });
            let mut messages = Vec::new();
            let _ = ui.update(&[press], mouse::Cursor::Unavailable, &mut renderer,
                &mut iced::advanced::clipboard::Null, &mut messages);
            assert!(!messages.is_empty(), "a real queued submission is required");
            let cache = ui.into_cache();
            if suggestion {
                app.set_draft(&conv, "unfinished ordinary draft");
                drop(app.update(Msg::StartEdit(3)));
                app.set_draft(&conv, "submitted edit");
            }
            original.body = if deleted { Body::Deleted } else { Body::Exploded { by: None } };
            drop(app.update(Msg::Data(app.generation, Box::new(Data::Event(Event::Changed(conv.clone(), original))))));
            assert_eq!(app.drafts[&conv].text().trim_end(), "unfinished ordinary draft");
            for message in messages { drop(app.update(message)); }
            assert!(app.outboxes.is_empty(), "a queued edit or suggestion Enter cannot send the restored draft");
            assert_eq!(app.drafts[&conv].text().trim_end(), "unfinished ordinary draft");
            assert!(!app.compose.contains_key(&conv));
            // A fresh Enter from the replacement editor retains ordinary send behavior.
            let mut ui = build(&app, cache, &mut renderer);
            run(&mut ui, &renderer, operation::focus(COMPOSER_ID)).await;
            let mut fresh = Vec::new();
            let press = iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
                key: Key::Named(Named::Enter), modified_key: Key::Named(Named::Enter),
                physical_key: key::Physical::Code(key::Code::Enter), location: Location::Standard,
                modifiers: Modifiers::empty(), text: None, repeat: false,
            });
            let _ = ui.update(&[press], mouse::Cursor::Unavailable, &mut renderer,
                &mut iced::advanced::clipboard::Null, &mut fresh);
            drop(ui);
            for message in fresh { drop(app.update(message)); }
            assert_eq!(app.outboxes[&conv][0].text, "unfinished ordinary draft");
        }
    }
}

#[tokio::test]
async fn typing_after_submit_or_completion_in_the_same_batch_starts_the_next_draft() {
    use iced::keyboard::{Location, Modifiers, key};
    for mode in ["send", "reply", "completion"] {
        let completion = mode == "completion";
        let (mut app, conv, mut renderer) = fixture();
        drop(app.update(Msg::Select(conv.clone())));
        drop(deliver_first_page(&mut app, &conv));
        app.set_draft(&conv, if completion { "!p" } else { "first message" });
        if mode == "reply" { drop(app.update(Msg::StartReply(2))); }
        if completion {
            app.bot_cmds.insert(conv.clone(), BotCommands { commands: vec![BotCommand {
                bot: "helperbot".into(), name: "ping".into(), description: String::new(),
                usage: String::new(), help: None, listening: true,
            }], ..Default::default() });
        }
        let mut ui = build(&app, Cache::new(), &mut renderer);
        run(&mut ui, &renderer, operation::focus(COMPOSER_ID)).await;
        let named = if completion { Named::Tab } else { Named::Enter };
        let events = [
            iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
                key: Key::Named(named), modified_key: Key::Named(named),
                physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified), location: Location::Standard,
                modifiers: Modifiers::empty(), text: None, repeat: false,
            }),
            iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
                key: Key::Character("b".into()), modified_key: Key::Character("b".into()),
                physical_key: key::Physical::Code(key::Code::KeyB), location: Location::Standard,
                modifiers: Modifiers::empty(), text: Some("b".into()), repeat: false,
            }),
        ];
        let mut messages = Vec::new();
        let _ = ui.update(&events, mouse::Cursor::Unavailable, &mut renderer,
            &mut iced::advanced::clipboard::Null, &mut messages);
        drop(ui);
        for message in messages { drop(app.update(message)); }
        if completion {
            assert_eq!(app.drafts[&conv].text().trim_end(), "!ping b");
            assert!(app.outboxes.is_empty());
        } else {
            assert_eq!(app.drafts[&conv].text().trim_end(), "b");
            assert_eq!(app.outboxes[&conv][0].text, "first message");
            assert_eq!(app.outboxes[&conv][0].reply_to, (mode == "reply").then_some(2));
        }
    }
}

#[tokio::test]
async fn escape_in_global_search_without_typing_preserves_the_working_message_edit() {
    use iced::advanced::subscription::{self, Event};
    use iced::keyboard::{Location, Modifiers, key};
    let (mut app, conv, mut renderer) = fixture();
    drop(app.update(Msg::Select(conv.clone())));
    let request = app.threads[&conv].msgs.in_flight.unwrap();
    let message = ChatMessage {
        id: 1, sender: "me".into(), sender_device: String::new(), outbox_id: None, ts: 1,
        body: Body::Text("original message".into()), edited: false,
        verification: Verification::Verified, reactions: vec![], reply_to: None, explode: None,
        sender_is_bot: false, bot: None,
    };
    drop(app.on_data(Data::Thread(conv.clone(), request, Ok((vec![message], None)))));
    app.set_draft(&conv, "ordinary unsent draft");
    drop(app.update(Msg::StartEdit(1)));
    app.set_draft(&conv, "unfinished edit");
    assert!(!app.filter_active && app.search.is_none());
    let mut ui = build(&app, Cache::new(), &mut renderer);
    click_global_input(&mut ui, &mut renderer);
    let escape = iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
        key: Key::Named(Named::Escape), modified_key: Key::Named(Named::Escape),
        physical_key: key::Physical::Code(key::Code::Escape), location: Location::Standard,
        modifiers: Modifiers::empty(), text: None, repeat: false,
    });
    let mut messages = Vec::new();
    let (_, statuses) = ui.update(std::slice::from_ref(&escape), mouse::Cursor::Unavailable, &mut renderer,
        &mut iced::advanced::clipboard::Null, &mut messages);
    drop(ui);
    for message in messages { drop(app.update(message)); }
    let recipe = subscription::into_recipes(app.ui_subscription()).pop().unwrap();
    let input = Event::Interaction { window: app.main_window, event: escape, status: statuses[0] };
    let messages = recipe.stream(iced::futures::stream::iter([input]).boxed()).collect::<Vec<_>>().await;
    assert!(!messages.is_empty(), "the actual window Escape subscription handles the key");
    for message in messages { drop(app.update(message)); }
    assert_eq!(app.compose.get(&conv), Some(&Compose::Edit(1)));
    assert_eq!(app.drafts[&conv].text().trim_end(), "unfinished edit");
    assert_eq!(app.stash[&conv].0.trim_end(), "ordinary unsent draft");
}


#[tokio::test]
async fn popup_opened_pending_chats_keep_recipient_privacy_and_retention_on_send() {
    use iced::advanced::graphics::text::Text;
    use iced::keyboard::{key, Location, Modifiers};

    #[derive(Default)]
    struct Labels(Vec<String>);
    impl Operation for Labels {
        fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) { visit(self); }
        fn text(&mut self, _: Option<&Id>, _: Rectangle, value: &str) { self.0.push(value.into()); }
    }

    for dark in [false, true] {
        for (public, lifetime) in [(true, None), (false, Some(30))] {
            let (mut app, conv, mut renderer) = fixture();
            let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
            app.backend = Handle(backend.clone());
            app.dark = dark;
            app.new_chat = None;
            app.focused = false;
            app.notify = Some(NotifyLevel::Full);
            let mut summary = app.inbox.data.take().unwrap().pop().unwrap();
            summary.participants = vec!["me".into(), "alice".into()];
            summary.public = public;
            summary.retention.conv = lifetime.map(kbcore::chat::retention::Policy::Ephemeral);
            let generation = app.generation;
            let event = |event| Msg::Data(generation, Box::new(Data::Event(event)));
            drop(app.update(event(Event::NewMessage(conv.clone(), ChatMessage {
                id: 1, sender: "alice".into(), sender_device: String::new(), outbox_id: None, ts: 1,
                body: Body::Text("new message while the inbox loads".into()), edited: false,
                verification: Verification::Verified, reactions: vec![], reply_to: None, explode: None,
                sender_is_bot: false, bot: None,
            }))));
            drop(app.update(event(Event::ConvUpdated(summary))));
            assert_eq!(app.popups.len(), 1);
            let popup = app.popups[0].window;
            drop(app.update(Msg::Popup(PopupMsg::Open(popup))));
            drop(deliver_first_page(&mut app, &conv));
            assert!(app.inbox.loading() && app.inbox.data.is_none(), "the full inbox must still be pending");
            assert_eq!(app.selected.as_ref(), Some(&conv));

            let mut ui = build(&app, Cache::new(), &mut renderer);
            let mut labels = Labels::default();
            ui.operate(&renderer, &mut labels);
            assert!(labels.0.iter().any(|label| label == "alice"), "the recipient header must be present");
            assert_eq!(labels.0.iter().any(|label| label == "public"), public);
            ui.draw(&mut renderer, &Theme::Light, &Default::default(), mouse::Cursor::Unavailable);
            let hint = renderer.layers().iter().flat_map(|layer| &layer.text)
                .flat_map(|item| item.as_slice()).find_map(|text| match text {
                    Text::Cached { content, .. } if content.contains("Message @alice")
                        || content.contains("Write an exploding message") => Some(content.clone()),
                    _ => None,
                }).expect("the actual editor must render its destination or exploding-message hint");
            assert_eq!(hint.contains("public: anyone can read it"), public);
            let cache = ui.into_cache();

            app.set_draft(&conv, "reply to the intended conversation");
            let mut ui = build(&app, cache, &mut renderer);
            run(&mut ui, &renderer, operation::focus(COMPOSER_ID)).await;
            assert_eq!(probe(&mut ui, &renderer).focused, [Some(Id::new(COMPOSER_ID))]);
            let enter = iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
                key: Key::Named(Named::Enter), modified_key: Key::Named(Named::Enter),
                physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified), location: Location::Standard,
                modifiers: Modifiers::empty(), text: None, repeat: false,
            });
            let mut messages = Vec::new();
            let _ = ui.update(&[enter], mouse::Cursor::Unavailable, &mut renderer,
                &mut iced::advanced::clipboard::Null, &mut messages);
            drop(ui);
            for message in messages { drop(app.update(message)); }
            let sent = backend.send_requests();
            assert_eq!(sent.len(), 1, "the rendered editor's Enter must submit exactly once");
            assert_eq!(sent[0].conv, conv);
            assert_eq!(sent[0].text, "reply to the intended conversation");
            assert_eq!(sent[0].lifetime, lifetime, "the pending policy must constrain the actual send");
        }
    }
}

#[tokio::test]
async fn unavailable_pending_metadata_cannot_render_or_submit_a_composer() {
    for state in ["missing", "error", "reset", "finalized"] {
        let (mut app, conv, mut renderer) = fixture();
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
        app.backend = Handle(backend.clone());
        let mut summary = app.inbox.data.take().unwrap().pop().unwrap();
        match state {
            "missing" => {},
            "error" => summary.error = Some("synthetic verification failure".into()),
            "reset" => summary.reset = vec!["alice".into()],
            "finalized" => summary.finalized_by = Some("alice".into()),
            _ => unreachable!(),
        }
        // Selection may already have loaded a thread before its metadata is known.
        drop(app.update(Msg::Select(conv.clone())));
        drop(deliver_first_page(&mut app, &conv));
        app.set_draft(&conv, "keep this unsent draft");
        let rendered = app.composer_context(&conv).wrap(Msg::Send);
        if state != "missing" { app.apply_summary(summary); }
        assert!(app.inbox.data.is_none());
        let mut ui = build(&app, Cache::new(), &mut renderer);
        run(&mut ui, &renderer, operation::focus(COMPOSER_ID)).await;
        assert!(probe(&mut ui, &renderer).focused.is_empty(), "{state}: no enabled editor may be shown");
        drop(ui);
        drop(app.update(rendered));
        assert_eq!(app.drafts[&conv].text(), "keep this unsent draft", "{state}");
        assert!(app.outboxes.is_empty() && backend.send_requests().is_empty(), "{state}");
    }
}

#[tokio::test]
async fn delayed_first_and_preview_sync_preserve_an_empty_global_search_focus() {
    use iced::keyboard::{Location, Modifiers, key};
    for preview in [false, true] {
        let (mut app, conv, mut renderer) = fixture();
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
        app.backend = Handle(backend.clone());
        drop(app.update(Msg::Select(conv.clone())));
        let request = app.threads[&conv].msgs.in_flight.unwrap();
        if preview {
            drop(app.on_data(Data::ThreadCached(conv.clone(), request, Ok(Some((vec![], None))))));
            assert!(app.threads[&conv].previewed);
        }
        assert!(app.filter.is_empty() && !app.filter_active);
        let mut ui = build(&app, Cache::new(), &mut renderer);
        click_global_input(&mut ui, &mut renderer);
        let cache = ui.into_cache();
        let completed = app.on_data(Data::Thread(conv.clone(), request, Ok((vec![], None))));
        let mut ui = build(&app, cache, &mut renderer);
        run(&mut ui, &renderer, completed).await;
        assert_eq!(probe(&mut ui, &renderer).focused, [None], "preview={preview}");

        let mut clipboard = CopyClipboard(vec!["private search query".into()]);
        let mut messages = vec![];
        let events = [iced::Event::Keyboard(iced::keyboard::Event::ModifiersChanged(Modifiers::CTRL)), control_key("v")];
        let _ = ui.update(&events, mouse::Cursor::Unavailable, &mut renderer, &mut clipboard, &mut messages);
        let cache = ui.into_cache();
        for message in messages.drain(..) { drop(app.update(message)); }
        let mut ui = build(&app, cache, &mut renderer);
        let enter = iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
            key: Key::Named(Named::Enter), modified_key: Key::Named(Named::Enter),
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard, modifiers: Modifiers::empty(), text: None, repeat: false,
        });
        let _ = ui.update(&[iced::Event::Keyboard(iced::keyboard::Event::ModifiersChanged(Modifiers::empty())), enter],
            mouse::Cursor::Unavailable, &mut renderer, &mut clipboard, &mut messages);
        drop(ui);
        for message in messages { drop(app.update(message)); }
        assert_eq!(app.filter, "private search query");
        assert!(app.drafts[&conv].text().is_empty());
        assert!(app.outboxes.is_empty() && backend.send_requests().is_empty());
    }
}

#[tokio::test]
async fn queued_first_page_focus_cannot_target_a_later_navigation_or_modal() {
    for modal in [false, true] {
        let (mut app, conv, mut renderer) = fixture();
        drop(app.update(Msg::Select(conv.clone())));
        let completed = deliver_first_page(&mut app, &conv);
        if modal {
            // Deliberately leave the modal field unfocused: even an empty modal
            // must prevent the already queued operation reaching its underlay.
            drop(app.update(Msg::NewChat(true)));
        } else {
            let other = ConvId("later-conversation".into());
            app.inbox.data.as_mut().unwrap().push(super::tests::summary(&other));
            drop(app.update(Msg::Select(other.clone())));
            drop(deliver_first_page(&mut app, &other));
        }
        let mut ui = build(&app, Cache::new(), &mut renderer);
        run(&mut ui, &renderer, completed).await;
        assert!(probe(&mut ui, &renderer).focused.is_empty(), "modal={modal}");
    }
}
