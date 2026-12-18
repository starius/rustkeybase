//! Preserve row widget state while a virtualized thread window moves at both ends.
//!
//! Iced's keyed column adjusts state for one insertion/removal, then diffs by index.
//! A virtual window can remove rows at one end and add others at the other end in
//! the same frame. Match its sorted message IDs before delegating to a normal Column.
use iced::advanced::widget::{self, Tree, tree};
use iced::advanced::{Clipboard, Layout, Shell, Widget, layout, overlay, renderer};
use iced::{Element, Event, Fill, Length, Rectangle, Renderer, Size, Theme, Vector, mouse};

pub(crate) fn column<'a, Message: 'a>(
    rows: impl IntoIterator<Item = (u64, Element<'a, Message>)>,
) -> Element<'a, Message> {
    let (keys, children): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
    debug_assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
    Element::new(Rows {
        keys,
        content: iced::widget::Column::with_children(children)
            .width(Fill)
            .into(),
    })
}

struct Rows<'a, Message> {
    keys: Vec<u64>,
    content: Element<'a, Message>,
}

struct Keys(Vec<u64>);

impl<Message> Widget<Message, Theme, Renderer> for Rows<'_, Message> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<Keys>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(Keys(self.keys.clone()))
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        let keys = &mut tree.state.downcast_mut::<Keys>().0;
        let column = &mut tree.children[0];
        let old_children = std::mem::take(&mut column.children);
        let mut old = keys.iter().copied().zip(old_children).peekable();
        column.children = self
            .keys
            .iter()
            .map(|&key| {
                while old.peek().is_some_and(|(previous, _)| *previous < key) {
                    old.next();
                }
                if old.peek().is_some_and(|(previous, _)| *previous == key) {
                    old.next().expect("matched row").1
                } else {
                    Tree::empty()
                }
            })
            .collect();
        self.content.as_widget().diff(column);
        keys.clone_from(&self.keys);
    }

    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.content.as_widget().size_hint()
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits)
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        self.content.as_widget_mut().update(
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        );
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        self.content.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        self.content
            .as_widget_mut()
            .operate(&mut tree.children[0], layout, renderer, operation);
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.content.as_widget().mouse_interaction(
            &tree.children[0],
            layout,
            cursor,
            viewport,
            renderer,
        )
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        self.content.as_widget_mut().overlay(
            &mut tree.children[0],
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced::{Size, Theme, mouse};
    use iced_runtime::user_interface::{Cache, UserInterface};

    fn rows(ids: &[u64]) -> Element<'static, u64> {
        column(ids.iter().map(|&id| {
            (
                id,
                iced::widget::sensor(iced::widget::space().height(20).width(100))
                    .key(id)
                    .anticipate(f32::INFINITY)
                    .on_show(move |_| id)
                    .into(),
            )
        }))
    }

    fn shows(ids: &[u64], cache: Cache, renderer: &mut iced::Renderer) -> (Cache, Vec<u64>) {
        let mut ui = UserInterface::build(rows(ids), Size::new(200.0, 100.0), cache, renderer);
        let mut messages = Vec::new();
        let _ = ui.update(
            &[iced::Event::Window(iced::window::Event::RedrawRequested(
                iced::time::Instant::now(),
            ))],
            mouse::Cursor::Unavailable,
            renderer,
            &mut iced::advanced::clipboard::Null,
            &mut messages,
        );
        ui.draw(
            renderer,
            &Theme::Light,
            &iced::advanced::renderer::Style::default(),
            mouse::Cursor::Unavailable,
        );
        (ui.into_cache(), messages)
    }

    #[test]
    fn shifting_equal_size_virtual_window_only_shows_new_rows() {
        let mut renderer = iced::Renderer::new(crate::style::REGULAR, 14.0.into());
        let (cache, events) = shows(&[1, 2, 3], Cache::new(), &mut renderer);
        assert_eq!(events, [1, 2, 3]);
        let (cache, events) = shows(&[2, 3, 4], cache, &mut renderer);
        assert_eq!(
            events,
            [4],
            "retained rows must preserve their laid-out widget state"
        );
        let (_, events) = shows(&[1, 2, 3], cache, &mut renderer);
        assert_eq!(events, [1]);
    }

    #[test]
    fn growing_shrinking_and_replaced_windows_drop_only_departing_rows() {
        let mut renderer = iced::Renderer::new(crate::style::REGULAR, 14.0.into());
        let (mut cache, _) = shows(&[10, 20, 30, 40], Cache::new(), &mut renderer);
        for (ids, expected) in [
            (&[5, 10, 20, 30][..], &[5][..]),
            (&[20, 30, 40, 50, 60], &[40, 50, 60]),
            (&[20, 40, 60], &[]),
            (&[70, 80], &[70, 80]),
            (&[], &[]),
            (&[70, 80], &[70, 80]),
        ] {
            let (next, events) = shows(ids, cache, &mut renderer);
            assert_eq!(events, expected, "window {ids:?}");
            cache = next;
        }
    }

    #[derive(Default)]
    struct Clipboard(Option<String>);

    impl iced::advanced::Clipboard for Clipboard {
        fn read(&self, _: iced::advanced::clipboard::Kind) -> Option<String> {
            self.0.clone()
        }
        fn write(&mut self, _: iced::advanced::clipboard::Kind, text: String) {
            self.0 = Some(text);
        }
    }

    fn selected_rows(ids: &[u64]) -> Element<'static, u64> {
        use crate::selectable::{Look, SelKey, selectable};
        let selected = SelKey {
            kind: 0,
            id: 2,
            block: 0,
        };
        let look = Look {
            selection: iced::Color::BLACK,
            menu_bg: iced::Color::WHITE,
            menu_hover: iced::Color::WHITE,
            menu_border: iced::Color::BLACK,
            menu_text: iced::Color::BLACK,
        };
        column(ids.iter().map(|&id| {
            let key = SelKey { id, ..selected };
            let text = selectable(
                vec![iced::widget::span("selectme".to_string())],
                look,
                key,
                Some(selected),
                |key| key.id,
            )
            .width(Fill);
            (
                id,
                iced::widget::container(text).height(25).width(Fill).into(),
            )
        }))
    }

    #[test]
    fn a_retained_rows_text_selection_survives_scrolling_but_not_removal() {
        use iced::keyboard::{self, Key, key};
        let mut renderer = iced::Renderer::new(crate::style::REGULAR, 14.0.into());
        let mut ui = UserInterface::build(
            selected_rows(&[1, 2, 3]),
            Size::new(200.0, 100.0),
            Cache::new(),
            &mut renderer,
        );
        let cursor = mouse::Cursor::Available(iced::Point::new(20.0, 33.0));
        let mut messages = Vec::new();
        let mut clipboard = Clipboard::default();
        let click = [
            iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
        ];
        for _ in 0..2 {
            let _ = ui.update(&click, cursor, &mut renderer, &mut clipboard, &mut messages);
        }
        let copy = [iced::Event::Keyboard(keyboard::Event::KeyPressed {
            key: Key::Character("c".into()),
            modified_key: Key::Character("c".into()),
            physical_key: key::Physical::Code(key::Code::KeyC),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::COMMAND,
            text: None,
            repeat: false,
        })];
        let _ = ui.update(&copy, cursor, &mut renderer, &mut clipboard, &mut messages);
        assert_eq!(clipboard.0.as_deref(), Some("selectme"));
        let mut cache = ui.into_cache();
        for (ids, expected) in [
            (&[2, 3, 4][..], Some("selectme")),
            (&[3, 4, 5][..], None),
            (&[2, 3, 4][..], None),
        ] {
            clipboard.0 = None;
            let mut ui = UserInterface::build(
                selected_rows(ids),
                Size::new(200.0, 100.0),
                cache,
                &mut renderer,
            );
            let _ = ui.update(
                &copy,
                mouse::Cursor::Unavailable,
                &mut renderer,
                &mut clipboard,
                &mut messages,
            );
            assert_eq!(clipboard.0.as_deref(), expected, "window {ids:?}");
            cache = ui.into_cache();
        }
    }
}
