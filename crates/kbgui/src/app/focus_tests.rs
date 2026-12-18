//! Execute completion-task widget operations against the actual GUI tree. State-only
//! assertions miss focus stealing: both searches can look correct while Enter sends a chat.

use super::*;
use iced::advanced::widget::{Id, Operation, operation::focusable::Focusable};
use iced::{Point, Rectangle, Renderer, Size, Theme, mouse};
use iced_runtime::user_interface::{Cache, UserInterface};

type Ui<'a> = UserInterface<'a, Msg, Theme, Renderer>;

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
