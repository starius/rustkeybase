//! A sender selector's floating menu. Outside clicks dismiss it without activating the
//! page below; the selector itself remains interactive so chips can be removed while open.

use iced::advanced::{Clipboard, Layout, Shell, Widget, layout, overlay, renderer};
use iced::advanced::widget::{Operation, Tree, tree};
use iced::{Event, Length, Point, Rectangle, Renderer, Size, Theme, Vector, keyboard, mouse, touch};

use crate::app::Msg;
use super::El;

pub(super) fn sender_menu<'a>(anchor: El<'a>, menu: El<'a>, open: bool, identity: String, close: Msg) -> El<'a> {
    iced::Element::new(SenderMenu { anchor, menu, open, identity, close })
}

/// A row's pressed state belongs to its logical identity, even if its list index changes.
pub(in crate::view) fn identified<'a>(content: El<'a>, identity: String) -> El<'a> {
    sender_menu(content, iced::widget::space().into(), false, identity, Msg::Ignore)
}

struct SenderMenu<'a> {
    anchor: El<'a>,
    menu: El<'a>,
    open: bool,
    identity: String,
    close: Msg,
}

struct State {
    open: bool,
    identity: String,
}

impl Widget<Msg, Theme, Renderer> for SenderMenu<'_> {
    fn tag(&self) -> tree::Tag { tree::Tag::of::<State>() }
    fn state(&self) -> tree::State { tree::State::new(State { open: self.open, identity: self.identity.clone() }) }
    fn children(&self) -> Vec<Tree> { vec![Tree::new(&self.anchor), Tree::new(&self.menu)] }
    fn diff(&self, tree: &mut Tree) {
        let state = tree.state.downcast_mut::<State>();
        if state.identity != self.identity {
            tree.children[0] = Tree::new(&self.anchor);
        } else {
            tree.children[0].diff(&self.anchor);
        }
        if state.open != self.open || state.identity != self.identity {
            // A new selection starts at the top, matching the app's virtual row window.
            tree.children[1] = Tree::new(&self.menu);
            state.open = self.open;
            state.identity.clone_from(&self.identity);
        } else {
            tree.children[1].diff(&self.menu);
        }
    }
    fn size(&self) -> Size<Length> { self.anchor.as_widget().size() }
    fn layout(&mut self, tree: &mut Tree, renderer: &Renderer, limits: &layout::Limits) -> layout::Node {
        self.anchor.as_widget_mut().layout(&mut tree.children[0], renderer, limits)
    }
    fn operate(&mut self, tree: &mut Tree, layout: Layout<'_>, renderer: &Renderer, operation: &mut dyn Operation) {
        self.anchor.as_widget_mut().operate(&mut tree.children[0], layout, renderer, operation);
    }
    fn update(&mut self, tree: &mut Tree, event: &Event, layout: Layout<'_>, cursor: mouse::Cursor,
        renderer: &Renderer, clipboard: &mut dyn Clipboard, shell: &mut Shell<'_, Msg>, viewport: &Rectangle) {
        self.anchor.as_widget_mut().update(&mut tree.children[0], event, layout, cursor, renderer, clipboard, shell, viewport);
    }
    fn draw(&self, tree: &Tree, renderer: &mut Renderer, theme: &Theme, style: &renderer::Style,
        layout: Layout<'_>, cursor: mouse::Cursor, viewport: &Rectangle) {
        self.anchor.as_widget().draw(&tree.children[0], renderer, theme, style, layout, cursor, viewport);
    }
    fn mouse_interaction(&self, tree: &Tree, layout: Layout<'_>, cursor: mouse::Cursor,
        viewport: &Rectangle, renderer: &Renderer) -> mouse::Interaction {
        self.anchor.as_widget().mouse_interaction(&tree.children[0], layout, cursor, viewport, renderer)
    }
    fn overlay<'b>(&'b mut self, tree: &'b mut Tree, layout: Layout<'b>, renderer: &Renderer,
        viewport: &Rectangle, translation: Vector) -> Option<overlay::Element<'b, Msg, Theme, Renderer>> {
        if !self.open {
            return self.anchor.as_widget_mut().overlay(&mut tree.children[0], layout, renderer, viewport, translation);
        }
        let anchor = layout.bounds() + translation;
        anchor.intersection(viewport)?;
        Some(overlay::Element::new(Box::new(Menu {
            content: &mut self.menu,
            tree: &mut tree.children[1],
            anchor,
            close: self.close.clone(),
        })))
    }
}

struct Menu<'b, 'a> {
    content: &'b mut El<'a>,
    tree: &'b mut Tree,
    anchor: Rectangle,
    close: Msg,
}

fn menu_bounds(anchor: Rectangle, bounds: Size) -> Rectangle {
    let width = anchor.width.min(bounds.width).max(0.0);
    let height = (super::SENDER_MENU_HEIGHT + 2.0).min(bounds.height).max(0.0);
    let x = anchor.x.clamp(0.0, (bounds.width - width).max(0.0));
    let below = anchor.y + anchor.height + 2.0;
    let y = if below + height <= bounds.height { below } else { anchor.y - height - 2.0 };
    let y = y.clamp(0.0, (bounds.height - height).max(0.0));
    Rectangle::new(Point::new(x, y), Size::new(width, height))
}

fn dismisses(event: &Event, cursor: mouse::Cursor, anchor: Rectangle, menu: Rectangle) -> bool {
    match event {
        Event::Mouse(mouse::Event::ButtonPressed(_)) => !cursor.is_over(anchor) && !cursor.is_over(menu),
        Event::Touch(touch::Event::FingerPressed { position, .. }) => !anchor.contains(*position) && !menu.contains(*position),
        _ => false,
    }
}

impl overlay::Overlay<Msg, Theme, Renderer> for Menu<'_, '_> {
    fn layout(&mut self, renderer: &Renderer, bounds: Size) -> layout::Node {
        let rect = menu_bounds(self.anchor, bounds);
        self.content.as_widget_mut().layout(self.tree, renderer,
            &layout::Limits::new(rect.size(), rect.size())).move_to(rect.position())
    }
    fn draw(&self, renderer: &mut Renderer, theme: &Theme, style: &renderer::Style,
        layout: Layout<'_>, cursor: mouse::Cursor) {
        self.content.as_widget().draw(self.tree, renderer, theme, style, layout, cursor, &layout.bounds());
    }
    fn operate(&mut self, layout: Layout<'_>, renderer: &Renderer, operation: &mut dyn Operation) {
        self.content.as_widget_mut().operate(self.tree, layout, renderer, operation);
    }
    fn update(&mut self, event: &Event, layout: Layout<'_>, cursor: mouse::Cursor,
        renderer: &Renderer, clipboard: &mut dyn Clipboard, shell: &mut Shell<'_, Msg>) {
        if matches!(event, Event::Keyboard(keyboard::Event::KeyPressed { key: keyboard::Key::Named(keyboard::key::Named::Escape), .. })) {
            // App::subscription dispatches CancelCompose even for captured Escape events.
            // It owns the single close action so one key cannot close the whole search.
            shell.capture_event();
            return;
        }
        if dismisses(event, cursor, self.anchor, layout.bounds()) {
            shell.publish(self.close.clone());
            shell.capture_event();
            return;
        }
        self.content.as_widget_mut().update(self.tree, event, layout, cursor, renderer, clipboard, shell, &layout.bounds());
    }
    fn mouse_interaction(&self, layout: Layout<'_>, cursor: mouse::Cursor, renderer: &Renderer) -> mouse::Interaction {
        if !cursor.is_over(layout.bounds()) { return mouse::Interaction::None; }
        self.content.as_widget().mouse_interaction(self.tree, layout, cursor, &layout.bounds(), renderer)
            .max(mouse::Interaction::Idle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AllMsg;

    #[test]
    fn identified_search_results_preserve_the_selected_text_copy_menu() {
        use crate::selectable::{SelKey, selectable};
        let renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        let key = SelKey { kind: 2, id: 7, block: 0 };
        let look = crate::view::selection_look(crate::style::Pal::new(false));
        let text = selectable(vec![iced::widget::text::Span::new("copyable search result".to_string())],
            look, key, Some(key), Msg::SelectText).size(14).width(iced::Fill).on_copy(Msg::Copied);
        let mut element = identified(text.into(), "search:conversation:7".into());
        let mut tree = Tree::new(&element);
        let node = element.as_widget_mut().layout(&mut tree, &renderer,
            &layout::Limits::new(Size::ZERO, Size::new(240.0, 100.0)));
        let viewport = Rectangle::new(Point::ORIGIN, Size::new(500.0, 400.0));
        let cursor = mouse::Cursor::Available(Layout::new(&node).bounds().center());
        let mut clipboard = iced::advanced::clipboard::Null;
        let mut messages = Vec::new();
        for _ in 0..3 {
            for event in [mouse::Event::ButtonPressed(mouse::Button::Left), mouse::Event::ButtonReleased(mouse::Button::Left)] {
                element.as_widget_mut().update(&mut tree, &Event::Mouse(event), Layout::new(&node), cursor,
                    &renderer, &mut clipboard, &mut Shell::new(&mut messages), &viewport);
            }
        }
        element.as_widget_mut().update(&mut tree, &Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right)),
            Layout::new(&node), cursor, &renderer, &mut clipboard, &mut Shell::new(&mut messages), &viewport);

        assert!(element.as_widget_mut().overlay(&mut tree, Layout::new(&node), &renderer, &viewport, Vector::ZERO).is_some(),
            "a selected search result still exposes its right-click Copy menu");
    }

    #[test]
    fn identified_rows_preserve_their_embedded_pick_list_menu() {
        let renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        let roles = iced::widget::pick_list(["reader", "writer"], Some("reader"), |role| Msg::CopyValue(role.into()));
        let mut element = identified(roles.into(), "member:bob".into());
        let mut tree = Tree::new(&element);
        let node = element.as_widget_mut().layout(&mut tree, &renderer,
            &layout::Limits::new(Size::ZERO, Size::new(240.0, 100.0)));
        let viewport = Rectangle::new(Point::ORIGIN, Size::new(500.0, 400.0));
        let cursor = mouse::Cursor::Available(Layout::new(&node).bounds().center());
        element.as_widget_mut().update(&mut tree, &Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            Layout::new(&node), cursor, &renderer, &mut iced::advanced::clipboard::Null, &mut Shell::new(&mut Vec::new()), &viewport);

        assert!(element.as_widget_mut().overlay(&mut tree, Layout::new(&node), &renderer, &viewport, Vector::ZERO).is_some(),
            "stable row identity must not disable the inner role menu");
    }

    fn escape() -> Event {
        Event::Keyboard(keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(keyboard::key::Named::Escape),
            modified_key: keyboard::Key::Named(keyboard::key::Named::Escape),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::Escape),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::empty(),
            text: None,
            repeat: false,
        })
    }

    #[test]
    fn overlay_consumes_outside_click_and_escape_has_no_duplicate_close_message() {
        let renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        let mut content: El<'_> = iced::widget::button(iced::widget::space().width(80).height(24))
            .on_press(Msg::All(AllMsg::AddFrom("alice".into()))).into();
        let mut tree = Tree::new(&content);
        let mut menu = Menu { content: &mut content, tree: &mut tree,
            anchor: Rectangle::new(Point::new(40.0, 20.0), Size::new(200.0, 32.0)),
            close: Msg::All(AllMsg::CloseFrom) };
        let node = overlay::Overlay::layout(&mut menu, &renderer, Size::new(500.0, 400.0));
        let mut messages = Vec::new();
        let mut clipboard = iced::advanced::clipboard::Null;
        let press = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
        {
            let mut shell = Shell::new(&mut messages);
            overlay::Overlay::update(&mut menu, &press, Layout::new(&node),
                mouse::Cursor::Available(Point::ORIGIN), &renderer, &mut clipboard, &mut shell);
            assert!(shell.is_event_captured());
        }
        assert!(matches!(messages.as_slice(), [Msg::All(AllMsg::CloseFrom)]));
        messages.clear();
        {
            let mut shell = Shell::new(&mut messages);
            overlay::Overlay::update(&mut menu, &escape(), Layout::new(&node),
                mouse::Cursor::Unavailable, &renderer, &mut clipboard, &mut shell);
            assert!(shell.is_event_captured());
        }
        assert!(messages.is_empty(), "the app's CancelCompose subscription owns Escape");
    }

    #[test]
    fn replacing_a_virtual_row_cannot_activate_a_different_sender_on_release() {
        let renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        let row = |name: &str| identified(iced::widget::button(iced::widget::space().width(80).height(24))
            .on_press(Msg::All(AllMsg::AddFrom(name.to_string()))).into(), name.to_string());
        let mut element = row("alice");
        let mut tree = Tree::new(&element);
        let limits = layout::Limits::new(Size::ZERO, Size::new(200.0, 80.0));
        let node = element.as_widget_mut().layout(&mut tree, &renderer, &limits);
        let viewport = Rectangle::new(Point::ORIGIN, Size::new(200.0, 80.0));
        let cursor = mouse::Cursor::Available(Layout::new(&node).bounds().center());
        let mut clipboard = iced::advanced::clipboard::Null;
        let mut messages = Vec::new();
        element.as_widget_mut().update(&mut tree, &Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            Layout::new(&node), cursor, &renderer, &mut clipboard, &mut Shell::new(&mut messages), &viewport);
        element = row("bob");
        tree.diff(&element);
        let node = element.as_widget_mut().layout(&mut tree, &renderer, &limits);
        element.as_widget_mut().update(&mut tree, &Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
            Layout::new(&node), cursor, &renderer, &mut clipboard, &mut Shell::new(&mut messages), &viewport);
        assert!(messages.is_empty(), "the press on Alice is never transferred to Bob");
        for event in [mouse::Event::ButtonPressed(mouse::Button::Left), mouse::Event::ButtonReleased(mouse::Button::Left)] {
            element.as_widget_mut().update(&mut tree, &Event::Mouse(event), Layout::new(&node), cursor,
                &renderer, &mut clipboard, &mut Shell::new(&mut messages), &viewport);
        }
        assert!(matches!(messages.as_slice(), [Msg::All(AllMsg::AddFrom(name))] if name == "bob"));
    }

    #[test]
    fn chip_remove_does_not_toggle_the_parent_selector() {
        let renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        let remove = iced::widget::button(iced::widget::space().width(24).height(20))
            .on_press(Msg::All(AllMsg::RemoveFrom("alice".into())));
        let mut element: El<'_> = iced::widget::mouse_area(remove).on_press(Msg::All(AllMsg::ToggleFrom)).into();
        let mut tree = Tree::new(&element);
        let node = element.as_widget_mut().layout(&mut tree, &renderer,
            &layout::Limits::new(Size::ZERO, Size::new(200.0, 80.0)));
        let viewport = Rectangle::new(Point::ORIGIN, Size::new(200.0, 80.0));
        let cursor = mouse::Cursor::Available(Layout::new(&node).bounds().center());
        let mut clipboard = iced::advanced::clipboard::Null;
        let mut messages = Vec::new();
        for event in [mouse::Event::ButtonPressed(mouse::Button::Left), mouse::Event::ButtonReleased(mouse::Button::Left)] {
            element.as_widget_mut().update(&mut tree, &Event::Mouse(event), Layout::new(&node), cursor,
                &renderer, &mut clipboard, &mut Shell::new(&mut messages), &viewport);
        }
        assert!(matches!(messages.as_slice(), [Msg::All(AllMsg::RemoveFrom(name))] if name == "alice"));
    }

    #[test]
    fn outside_press_is_consumed_but_selector_and_menu_stay_interactive() {
        let anchor = Rectangle::new(Point::new(40.0, 20.0), Size::new(200.0, 32.0));
        let menu = menu_bounds(anchor, Size::new(500.0, 400.0));
        let press = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
        assert!(dismisses(&press, mouse::Cursor::Available(Point::new(20.0, 20.0)), anchor, menu));
        assert!(!dismisses(&press, mouse::Cursor::Available(anchor.center()), anchor, menu));
        assert!(!dismisses(&press, mouse::Cursor::Available(menu.center()), anchor, menu));
        let touch = Event::Touch(touch::Event::FingerPressed { id: touch::Finger(1), position: Point::ORIGIN });
        assert!(dismisses(&touch, mouse::Cursor::Unavailable, anchor, menu));
    }

    #[test]
    fn dropdown_geometry_stays_inside_the_window() {
        for (anchor, size) in [
            (Rectangle::new(Point::new(40.0, 20.0), Size::new(200.0, 32.0)), Size::new(500.0, 400.0)),
            (Rectangle::new(Point::new(400.0, 360.0), Size::new(200.0, 32.0)), Size::new(500.0, 400.0)),
            (Rectangle::new(Point::new(0.0, 10.0), Size::new(200.0, 32.0)), Size::new(100.0, 120.0)),
            (Rectangle::new(Point::new(-20.0, -180.0), Size::new(800.0, 32.0)), Size::new(100.0, 120.0)),
        ] {
            let menu = menu_bounds(anchor, size);
            assert!(menu.x >= 0.0 && menu.y >= 0.0);
            assert!(menu.x + menu.width <= size.width && menu.y + menu.height <= size.height);
        }
    }
}
