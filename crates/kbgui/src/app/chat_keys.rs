//! Reading keys navigate the history; focused draft/search fields keep their editing keys.

use super::*;
use iced::advanced::widget::{Operation, operation::Outcome, operation::focusable::Focusable};
use iced::Rectangle;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrollKey { PageUp, PageDown, Home, End }

impl ScrollKey {
    pub(super) fn from_named(key: Named) -> Option<Self> {
        match key {
            Named::PageUp => Some(Self::PageUp),
            Named::PageDown => Some(Self::PageDown),
            Named::Home => Some(Self::Home),
            Named::End => Some(Self::End),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum ChatScrollMsg {
    /// A window key left unhandled by its widgets: check for a focused field first.
    Check(ScrollKey),
    /// The focused, empty composer explicitly yielded this reading key.
    Composer(ScrollKey),
    /// The focus query found no focused field in the original conversation.
    Apply(ScrollKey),
}

#[derive(Default)]
struct AnyFocus(bool);

impl Operation<bool> for AnyFocus {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation<bool>)) { operate(self); }
    fn focusable(&mut self, _: Option<&iced::widget::Id>, _: Rectangle, state: &mut dyn Focusable) {
        self.0 |= state.is_focused();
    }
    fn finish(&self) -> Outcome<bool> { Outcome::Some(self.0) }
}

impl App {
    pub(super) fn scrolling_chat(&self) -> Option<ConvId> {
        if !self.foreground || !self.is_signed_in() || self.suspended || self.secret_clip.closing
            || self.people.tab != Tab::Chat || self.has_modal() || self.all_from_open
            || self.search.as_ref().is_some_and(|search| search.from_open) || self.explode_menu
        { return None; }
        let conv = self.selected.as_ref()?;
        if self.conv(conv).is_some_and(|c| c.error.is_some())
            || !self.threads.get(conv).is_some_and(|thread| thread.msgs.data.is_some())
        { return None; }
        Some(conv.clone())
    }

    pub(super) fn keep_pending_page_up(&mut self) {
        if let Some(request) = self.pending_page_up
            && self.scrolling_chat().and_then(|conv| self.threads.get(&conv))
                .is_none_or(|thread| thread.older_req != request || !thread.older_loading) {
            self.pending_page_up = None;
        }
    }

    pub(super) fn chat_scroll_update(&mut self, message: ChatScrollMsg) -> Task<Msg> {
        let Some(conv) = self.scrolling_chat() else { return Task::none(); };
        let key = match message {
            ChatScrollMsg::Check(key) => {
                let origin = self.conversation_context(&conv);
                return iced_runtime::task::widget(AnyFocus::default()).map(move |focused| {
                    if focused { Msg::Ignore } else { origin.wrap(Msg::ChatScroll(ChatScrollMsg::Apply(key))) }
                });
            }
            ChatScrollMsg::Composer(key) => {
                // A key binding from the previous render must not take over a new draft.
                if !self.drafts.get(&conv).is_some_and(|draft| draft.is_empty()) {
                    return Task::none();
                }
                key
            }
            ChatScrollMsg::Apply(key) => key,
        };
        self.pending_page_up = None;
        if key == ScrollKey::End { return self.go_recent(conv); }
        let thread = self.threads.get_mut(&conv).expect("checked above");
        if thread.around.is_some() { return Task::none(); }
        thread.jump = None;
        let height = thread.viewport_h();
        let max = (thread.content_h - height).max(0.0);
        if key == ScrollKey::PageUp && thread.from_bottom >= max - 0.5 && thread.more && thread.older_error.is_none() {
            // Coalesce repeated keys at this boundary; a single accepted page consumes it.
            let load = self.load_older(conv.clone());
            self.pending_page_up = self.threads.get(&conv).filter(|thread| thread.older_loading).map(|thread| thread.older_req);
            return load;
        }
        match key {
            ScrollKey::PageUp | ScrollKey::PageDown => {
                // One page with a little context retained at the edge.
                let distance = 0.9 * height * if key == ScrollKey::PageUp { 1.0 } else { -1.0 };
                thread.from_bottom = (thread.from_bottom + distance).clamp(0.0, max);
                operation::scroll_by(thread_id(&conv), scrollable::AbsoluteOffset { x: 0.0, y: distance })
            }
            ScrollKey::Home => {
                // The beginning of the loaded window, then ordinary bounded prefetch.
                // Repeated Home presses can continue into older history without fetching
                // the entire conversation in the background.
                thread.from_bottom = max;
                let snap = operation::snap_to(thread_id(&conv), scrollable::RelativeOffset { x: 0.0, y: 1.0 });
                Task::batch([snap, self.load_older(conv)])
            }
            ScrollKey::End => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced::advanced::widget::{Id, operation::scrollable::Scrollable};
    use iced::keyboard::{Modifiers, key};
    use iced::{Renderer, Size, Theme, Vector};
    use iced_runtime::user_interface::{Cache, UserInterface};

    type Ui<'a> = UserInterface<'a, Msg, Theme, Renderer>;

    fn fixture() -> (App, ConvId) {
        let (mut app, task) = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        drop(task);
        drop(app.enter_main(Account { username: "me".into() }));
        let conv = ConvId("scroll-keys".into());
        app.inbox.data = Some(vec![super::super::tests::summary(&conv)]);
        app.selected = Some(conv.clone());
        app.drafts.insert(conv.clone(), text_editor::Content::new());
        let mut thread = Thread::default();
        thread.msgs.data = Some(Vec::new());
        thread.view_h = 300.0;
        thread.content_h = 2000.0;
        app.threads.insert(conv.clone(), thread);
        (app, conv)
    }

    fn press(key: Named, modifiers: Modifiers) -> text_editor::KeyPress {
        text_editor::KeyPress {
            key: Key::Named(key), modified_key: Key::Named(key),
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            modifiers, text: None, status: text_editor::Status::Focused { is_hovered: false },
        }
    }

    async fn run(ui: &mut Ui<'_>, renderer: &Renderer, task: Task<Msg>) -> Vec<Msg> {
        let Some(mut actions) = iced_runtime::task::into_stream(task) else { return Vec::new(); };
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut messages = Vec::new();
            while let Some(action) = actions.next().await {
                match action {
                    iced_runtime::Action::Widget(mut operation) => loop {
                        ui.operate(renderer, operation.as_mut());
                        match operation.finish() {
                            Outcome::Chain(next) => operation = next,
                            _ => break,
                        }
                    },
                    iced_runtime::Action::Output(message) => messages.push(message),
                    _ => {}
                }
            }
            messages
        }).await.expect("finite widget operations")
    }

    struct Translation { target: Id, y: Option<f32> }
    impl Operation for Translation {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) { operate(self); }
        fn scrollable(&mut self, id: Option<&Id>, _: Rectangle, _: Rectangle, translation: Vector, _: &mut dyn Scrollable) {
            if id == Some(&self.target) { self.y = Some(translation.y); }
        }
    }

    fn translation(ui: &mut Ui<'_>, renderer: &Renderer, conv: &ConvId) -> f32 {
        let mut probe = Translation { target: thread_id(conv), y: None };
        ui.operate(renderer, &mut probe);
        probe.y.expect("thread scrollable present")
    }

    fn scroll_ui<'a>(conv: &ConvId, renderer: &mut Renderer) -> Ui<'a> {
        let view: iced::widget::Scrollable<'_, Msg, Theme, Renderer> = iced::widget::scrollable(iced::widget::space().height(2000))
            .anchor_bottom().height(300).width(600).id(thread_id(conv));
        UserInterface::build(view, Size::new(600.0, 300.0), Cache::new(), renderer)
    }

    fn history_message(id: MsgId) -> ChatMessage {
        ChatMessage {
            id, sender: "alice".into(), sender_device: String::new(), outbox_id: None,
            ts: 1_700_000_000_000 + id as i64 * 1000, body: Body::Text("history".into()),
            edited: false, verification: Verification::Verified, reactions: vec![], reply_to: None,
            explode: None, sender_is_bot: false, bot: None,
        }
    }

    fn history_height(app: &App, conv: &ConvId) -> f32 {
        let thread = &app.threads[conv];
        thread.positions().span(0..thread.rows.len()) + 8.0
    }

    fn history_ui(conv: &ConvId, height: f32, cache: Cache, renderer: &mut Renderer) -> Ui<'static> {
        let target = conv.clone();
        let view: iced::widget::Scrollable<'_, Msg, Theme, Renderer> = iced::widget::scrollable(iced::widget::space().height(height))
            .anchor_bottom().height(300).width(600).id(thread_id(conv)).on_scroll(move |vp| Msg::Scrolled(target.clone(), vp));
        UserInterface::build(view, Size::new(600.0, 300.0), cache, renderer)
    }

    fn loaded_history(count: u64, latest_height: Option<f32>) -> (App, ConvId, f32) {
        let (mut app, conv) = fixture();
        let thread = app.threads.get_mut(&conv).unwrap();
        thread.msgs.data = Some((1000..1000 + count).map(history_message).collect());
        thread.msgs.touch();
        thread.more = true;
        thread.cursor = Some(1000);
        thread.sync_rows("me");
        if let Some(height) = latest_height {
            let last = *thread.rows.last().unwrap();
            thread.heights.set(&last, height);
        }
        let height = history_height(&app, &conv);
        let thread = app.threads.get_mut(&conv).unwrap();
        thread.content_h = height;
        thread.from_bottom = height - 300.0;
        (app, conv, height)
    }

    fn pending_history(count: u64, latest_height: Option<f32>) -> (App, ConvId, u64, f32) {
        let (mut app, conv, height) = loaded_history(count, latest_height);
        drop(app.load_older_for_test(&conv));
        let request = app.threads[&conv].older_req;
        let blocked = app.chat_scroll_update(ChatScrollMsg::Composer(ScrollKey::PageUp));
        assert_eq!(blocked.units(), 0, "a blocked key must not also queue a normal scroll into the expanded page");
        assert_eq!(app.pending_page_up, Some(request));
        (app, conv, request, height)
    }

    #[tokio::test]
    async fn a_blocked_key_starts_one_missing_prefetch_without_a_second_deferred_scroll() {
        let (mut app, conv, initial_height) = loaded_history(20, None);
        let mut renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        let mut ui = history_ui(&conv, initial_height, Cache::new(), &mut renderer);
        run(&mut ui, &renderer, operation::scroll_to(thread_id(&conv), scrollable::AbsoluteOffset { x: None, y: Some(initial_height - 300.0) })).await;
        let cache = ui.into_cache();
        let load = app.chat_scroll_update(ChatScrollMsg::Composer(ScrollKey::PageUp));
        assert!(app.threads[&conv].older_loading);
        let request = app.threads[&conv].older_req;
        assert_eq!(app.pending_page_up, Some(request));
        assert_eq!(app.chat_scroll_update(ChatScrollMsg::Composer(ScrollKey::PageUp)).units(), 0);
        assert_eq!(app.threads[&conv].older_req, request);
        let page = app.update(Msg::Data(app.generation, Box::new(Data::Older(conv.clone(), request,
            Ok(((980..1000).map(history_message).collect(), Some(980)))))));
        let height = history_height(&app, &conv);
        let mut ui = history_ui(&conv, height, cache, &mut renderer);
        // Even if the initial task is polled after expansion, it must contain only the
        // fetch, not the original scroll_by in addition to the page's deferred movement.
        drop(run(&mut ui, &renderer, load).await);
        assert!((height - 300.0 - translation(&mut ui, &renderer, &conv) - (initial_height - 300.0)).abs() < 0.1);
        run(&mut ui, &renderer, page).await;
        assert!((height - 300.0 - translation(&mut ui, &renderer, &conv) - (initial_height - 300.0 + 270.0)).abs() < 0.1);

        let (mut failed, conv, _) = loaded_history(20, None);
        failed.threads.get_mut(&conv).unwrap().older_error = Some("synthetic page failure".into());
        drop(failed.chat_scroll_update(ChatScrollMsg::Composer(ScrollKey::PageUp)));
        assert!(!failed.threads[&conv].older_loading, "only the explicit Retry action retries a failed request");
        assert!(failed.pending_page_up.is_none());

        let (mut reading, conv, _) = loaded_history(20, None);
        reading.set_draft(&conv, "An unrelated unsent draft");
        drop(reading.chat_scroll_update(ChatScrollMsg::Apply(ScrollKey::PageUp)));
        assert!(reading.threads[&conv].older_loading, "reading from the message pane does not require an empty draft");
        assert_eq!(reading.pending_page_up, Some(reading.threads[&conv].older_req));
    }

    #[tokio::test]
    async fn blocked_page_up_moves_the_widget_once_after_the_inflight_older_page_arrives() {
        let (mut app, conv) = fixture();
        let thread = app.threads.get_mut(&conv).unwrap();
        thread.msgs.data = Some((100..120).map(history_message).collect());
        thread.msgs.touch();
        thread.more = true;
        thread.cursor = Some(100);
        thread.sync_rows("me");
        let initial_height = history_height(&app, &conv);
        let initial_max = initial_height - 300.0;
        let thread = app.threads.get_mut(&conv).unwrap();
        thread.content_h = initial_height;
        thread.from_bottom = initial_max;
        drop(app.load_older_for_test(&conv));
        let request = app.threads[&conv].older_req;
        let mut renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        let mut ui = history_ui(&conv, initial_height, Cache::new(), &mut renderer);
        run(&mut ui, &renderer, operation::scroll_to(thread_id(&conv), scrollable::AbsoluteOffset { x: None, y: Some(initial_max) })).await;
        assert_eq!(translation(&mut ui, &renderer, &conv), 0.0, "the viewport is already at the loaded history's top");
        run(&mut ui, &renderer, app.chat_scroll_update(ChatScrollMsg::Composer(ScrollKey::PageUp))).await;
        assert_eq!(translation(&mut ui, &renderer, &conv), 0.0, "the key is blocked until more history exists");
        let cache = ui.into_cache();
        let page = app.update(Msg::Data(app.generation, Box::new(Data::Older(conv.clone(), request,
            Ok(((80..100).map(history_message).collect(), Some(80)))))));
        assert_eq!(app.threads[&conv].content_h, initial_height, "the old content height remains until the widget reports its new viewport");
        let height = history_height(&app, &conv);
        let mut ui = history_ui(&conv, height, cache, &mut renderer);
        run(&mut ui, &renderer, page).await;
        let actual_offset = height - 300.0 - translation(&mut ui, &renderer, &conv);
        assert!((actual_offset - (initial_max + 270.0)).abs() < 0.1,
            "the original blocked PageUp must resume after its page arrives: offset={actual_offset}, before={initial_max}");
    }

    #[tokio::test]
    async fn pending_page_up_is_coalesced_consumed_once_and_clamped_by_the_new_widget_content() {
        for case in ["empty", "deleted", "short", "failure"] {
            let (mut app, conv, request, initial_height) = pending_history(20, None);
            for _ in 0..3 {
                assert_eq!(app.chat_scroll_update(ChatScrollMsg::Composer(ScrollKey::PageUp)).units(), 0);
                assert_eq!(app.pending_page_up, Some(request));
            }
            // A stale page cannot consume the current request's intent.
            drop(app.update(Msg::Data(app.generation, Box::new(Data::Older(conv.clone(), request.wrapping_sub(1),
                Ok((vec![history_message(998)], Some(998))))))));
            assert_eq!(app.pending_page_up, Some(request));
            let mut renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
            let mut ui = history_ui(&conv, initial_height, Cache::new(), &mut renderer);
            run(&mut ui, &renderer, operation::scroll_to(thread_id(&conv), scrollable::AbsoluteOffset { x: None, y: Some(initial_height - 300.0) })).await;
            let cache = ui.into_cache();
            let mut deleted = history_message(999);
            deleted.body = Body::Deleted;
            let response = match case {
                "failure" => Err(BackendError("synthetic page failure".into())),
                "empty" => Ok((vec![], Some(999))),
                "deleted" => Ok((vec![deleted], Some(999))),
                _ => Ok((vec![history_message(999)], Some(999))),
            };
            let page = app.update(Msg::Data(app.generation, Box::new(Data::Older(conv.clone(), request, response))));
            assert!(app.pending_page_up.is_none());
            assert!(!app.threads[&conv].older_loading);
            assert_eq!(app.threads[&conv].older_req, request, "no empty-page request chain");
            let height = history_height(&app, &conv);
            let mut ui = history_ui(&conv, height, cache, &mut renderer);
            run(&mut ui, &renderer, page).await;
            let actual = height - 300.0 - translation(&mut ui, &renderer, &conv);
            let expected = if case == "short" { height - 300.0 } else { initial_height - 300.0 };
            assert!((actual - expected).abs() < 0.1, "case={case}, actual={actual}, expected={expected}");
            let duplicate = app.update(Msg::Data(app.generation, Box::new(Data::Older(conv.clone(), request,
                Ok((vec![history_message(998)], Some(998)))))));
            run(&mut ui, &renderer, duplicate).await;
            assert!((height - 300.0 - translation(&mut ui, &renderer, &conv) - expected).abs() < 0.1);
        }
    }

    #[test]
    fn contrary_navigation_retires_a_blocked_page_up_before_the_page_arrives() {
        for action in ["down", "end", "home", "tab", "modal", "account", "reload", "jump", "chat", "focus", "edit", "search", "filter"] {
            let (mut app, conv, request, _) = pending_history(20, None);
            match action {
                "down" => drop(app.update(Msg::ChatScroll(ChatScrollMsg::Composer(ScrollKey::PageDown)))),
                "end" => drop(app.update(Msg::ChatScroll(ChatScrollMsg::Composer(ScrollKey::End)))),
                "home" => drop(app.update(Msg::ChatScroll(ChatScrollMsg::Composer(ScrollKey::Home)))),
                "tab" => {
                    drop(app.update(Msg::People(PeopleMsg::SetTab(Tab::Devices))));
                    drop(app.update(Msg::People(PeopleMsg::SetTab(Tab::Chat))));
                }
                "modal" => { drop(app.update(Msg::ToggleAbout)); drop(app.update(Msg::ToggleAbout)); }
                "account" => { drop(app.set_foreground(false, true)); drop(app.set_foreground(true, true)); }
                "reload" => drop(app.update(Msg::RetryThread(conv.clone()))),
                "jump" => drop(app.update(Msg::JumpTo(1002))),
                "chat" => { drop(app.update(Msg::Select(ConvId("another-chat".into())))); drop(app.update(Msg::Select(conv.clone()))); }
                "focus" => drop(app.update(Msg::Tab(false))),
                "edit" => drop(app.update(Msg::Edit(text_editor::Action::Edit(text_editor::Edit::Insert('x'))))),
                "search" => drop(app.update(Msg::Search(SearchMsg::Toggle))),
                "filter" => drop(app.update(Msg::Filter("another chat".into()))),
                _ => unreachable!(),
            }
            assert!(app.pending_page_up.is_none(), "action={action}");
            let page = app.on_data(Data::Older(conv.clone(), request, Ok((vec![history_message(999)], Some(999)))));
            assert_eq!(page.units(), 0, "a canceled key cannot resume after action={action}");
        }
    }

    #[tokio::test]
    async fn scrolling_down_in_the_widget_cancels_the_waiting_page_up() {
        let (mut app, conv, _, height) = pending_history(20, None);
        let mut renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        let mut ui = history_ui(&conv, height, Cache::new(), &mut renderer);
        run(&mut ui, &renderer, operation::scroll_to(thread_id(&conv), scrollable::AbsoluteOffset { x: None, y: Some(height - 300.0) })).await;
        let mut messages = Vec::new();
        let _ = ui.update(&[iced::Event::Mouse(iced::mouse::Event::WheelScrolled {
            delta: iced::mouse::ScrollDelta::Pixels { x: 0.0, y: -60.0 },
        })], iced::mouse::Cursor::Available(iced::Point::new(100.0, 100.0)), &mut renderer,
            &mut iced::advanced::clipboard::Null, &mut messages);
        assert!(!messages.is_empty(), "the actual wheel changed the viewport");
        for message in messages { drop(app.update(message)); }
        assert!(app.pending_page_up.is_none());
        assert!(app.threads[&conv].from_bottom < height - 300.0);
    }

    #[tokio::test]
    async fn deferred_page_up_restores_the_post_trim_anchor_before_short_page_clamping() {
        let (mut app, conv, request, initial_height) = pending_history(1500, Some(600.0));
        let mut renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        let mut ui = history_ui(&conv, initial_height, Cache::new(), &mut renderer);
        run(&mut ui, &renderer, operation::scroll_to(thread_id(&conv), scrollable::AbsoluteOffset { x: None, y: Some(initial_height - 300.0) })).await;
        let cache = ui.into_cache();
        let page = app.update(Msg::Data(app.generation, Box::new(Data::Older(conv.clone(), request,
            Ok((vec![history_message(999)], Some(999)))))));
        assert_eq!(app.threads[&conv].msgs.data.as_ref().unwrap().len(), 1500);
        assert!(app.threads[&conv].newer, "the large newest row was trimmed");
        let height = history_height(&app, &conv);
        assert!(height < initial_height, "the trimmed row is taller than the added short page");
        let mut ui = history_ui(&conv, height, cache, &mut renderer);
        run(&mut ui, &renderer, page).await;
        assert!(translation(&mut ui, &renderer, &conv).abs() < 0.1, "all available older content should be shown without an extra clamp from trimming");
    }

    #[test]
    fn empty_composer_yields_unmodified_reading_keys_while_drafts_keep_editing_keys() {
        for (named, expected) in [(Named::PageUp, ScrollKey::PageUp), (Named::PageDown, ScrollKey::PageDown), (Named::Home, ScrollKey::Home), (Named::End, ScrollKey::End)] {
            assert!(matches!(composer_keys(true, false, false, false)(press(named, Modifiers::default())),
                Some(text_editor::Binding::Custom(Msg::ChatScroll(ChatScrollMsg::Composer(actual)))) if actual == expected));
            for modifiers in [Modifiers::SHIFT, Modifiers::CTRL, Modifiers::ALT, Modifiers::LOGO] {
                assert!(!matches!(composer_keys(true, false, false, false)(press(named, modifiers)),
                    Some(text_editor::Binding::Custom(Msg::ChatScroll(_)))));
            }
            assert!(!matches!(composer_keys(false, false, false, false)(press(named, Modifiers::default())),
                Some(text_editor::Binding::Custom(Msg::ChatScroll(_)))));
        }
    }

    #[tokio::test]
    async fn reading_keys_move_the_actual_bottom_anchored_widget_in_both_directions() {
        let (mut app, conv) = fixture();
        let mut renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        let mut ui = scroll_ui(&conv, &mut renderer);
        let newest = translation(&mut ui, &renderer, &conv);
        assert_eq!(newest, 1700.0);
        run(&mut ui, &renderer, app.chat_scroll_update(ChatScrollMsg::Apply(ScrollKey::PageUp))).await;
        assert_eq!(translation(&mut ui, &renderer, &conv), newest - 270.0);
        run(&mut ui, &renderer, app.chat_scroll_update(ChatScrollMsg::Apply(ScrollKey::PageDown))).await;
        assert_eq!(translation(&mut ui, &renderer, &conv), newest);
        run(&mut ui, &renderer, app.chat_scroll_update(ChatScrollMsg::Apply(ScrollKey::Home))).await;
        assert_eq!(translation(&mut ui, &renderer, &conv), 0.0);
        assert_eq!(app.threads[&conv].from_bottom, 1700.0);
        run(&mut ui, &renderer, app.chat_scroll_update(ChatScrollMsg::Apply(ScrollKey::End))).await;
        assert_eq!(translation(&mut ui, &renderer, &conv), newest);
        assert_eq!(app.threads[&conv].from_bottom, 0.0);
    }

    #[tokio::test]
    async fn ignored_keys_do_not_scroll_behind_a_focused_search_or_composer() {
        let (mut app, conv) = fixture();
        let mut renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        struct Anonymous;
        impl Operation for Anonymous {
            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) { operate(self); }
            fn focusable(&mut self, id: Option<&Id>, _: Rectangle, state: &mut dyn Focusable) {
                if id.is_none() { state.focus(); } else { state.unfocus(); }
            }
        }
        for anonymous in [false, true] {
            let query = app.chat_scroll_update(ChatScrollMsg::Check(ScrollKey::PageUp));
            let mut ui = UserInterface::build(app.view(), Size::new(1100.0, 720.0), Cache::new(), &mut renderer);
            if anonymous { ui.operate(&renderer, &mut Anonymous); }
            else { run(&mut ui, &renderer, operation::focus(COMPOSER_ID)).await; }
            let messages = run(&mut ui, &renderer, query).await;
            assert!(matches!(messages.as_slice(), [Msg::Ignore]));
        }
        // With no field focused, the reading key is scoped to the current chat.
        let query = app.chat_scroll_update(ChatScrollMsg::Check(ScrollKey::PageUp));
        let mut ui = scroll_ui(&conv, &mut renderer);
        let messages = run(&mut ui, &renderer, query).await;
        assert!(matches!(messages.as_slice(), [Msg::InConversation(origin, message)]
            if origin.conv == conv && matches!(message.as_ref(), Msg::ChatScroll(ChatScrollMsg::Apply(ScrollKey::PageUp)))));
    }

    #[tokio::test]
    async fn queued_keys_and_widget_operations_cannot_move_a_different_chat() {
        let (mut app, conv) = fixture();
        let key = app.conversation_context(&conv).wrap(Msg::ChatScroll(ChatScrollMsg::Apply(ScrollKey::PageUp)));
        let task = app.chat_scroll_update(ChatScrollMsg::Apply(ScrollKey::Home));
        let other = ConvId("different-chat".into());
        app.selected = Some(other.clone());
        assert_eq!(app.update_inner(key).units(), 0);
        let mut renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        let mut ui = scroll_ui(&other, &mut renderer);
        let before = translation(&mut ui, &renderer, &other);
        run(&mut ui, &renderer, task).await;
        assert_eq!(translation(&mut ui, &renderer, &other), before);
        assert_ne!(thread_id(&conv), thread_id(&other));
    }

    #[test]
    fn home_prefetches_one_older_page_and_end_reloads_a_detached_window() {
        let (mut app, conv) = fixture();
        let thread = app.threads.get_mut(&conv).unwrap();
        thread.more = true;
        thread.cursor = Some(500);
        drop(app.chat_scroll_update(ChatScrollMsg::Apply(ScrollKey::Home)));
        assert!(app.threads[&conv].older_loading);
        let request = app.threads[&conv].older_req;
        drop(app.chat_scroll_update(ChatScrollMsg::Apply(ScrollKey::Home)));
        assert_eq!(app.threads[&conv].older_req, request, "repeated keys must not duplicate a page load");
        app.threads.get_mut(&conv).unwrap().newer = true;
        drop(app.chat_scroll_update(ChatScrollMsg::Apply(ScrollKey::End)));
        assert!(app.threads[&conv].msgs.loading());
        assert_eq!(app.threads[&conv].from_bottom, 0.0);
    }

    #[test]
    fn hidden_pages_modals_and_new_drafts_do_not_accept_reading_keys() {
        for case in 0..8 {
            let (mut app, conv) = fixture();
            match case {
                0 => app.about = true,
                1 => app.people.tab = Tab::Settings,
                2 => app.foreground = false,
                3 => app.suspended = true,
                4 => app.threads.get_mut(&conv).unwrap().msgs.data = None,
                5 => app.selected = None,
                6 => app.set_draft(&conv, "new draft"),
                7 => app.set_draft(&conv, " \n "),
                _ => unreachable!(),
            }
            assert_eq!(app.chat_scroll_update(ChatScrollMsg::Composer(ScrollKey::Home)).units(), 0, "case {case}");
        }
    }
}
