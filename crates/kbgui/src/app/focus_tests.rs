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
