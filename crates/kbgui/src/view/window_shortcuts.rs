//! Window shortcuts remove printable key text before focused fields handle the command.
//! The subscription performs the action, including when this boundary captured the event.

use super::El;
use crate::app::{Msg, window_shortcut};
use iced::advanced::{Clipboard, Layout, Shell, Widget, layout, overlay, renderer};
use iced::advanced::widget::{Operation, Tree, tree};
use iced::{Event, Length, Rectangle, Renderer, Size, Theme, Vector, mouse};

pub(super) fn guard(content: El<'_>) -> El<'_> {
    iced::Element::new(WindowShortcuts(content))
}

struct WindowShortcuts<'a>(El<'a>);

// Delegate the same state and layout trees so installing this boundary cannot reset
// scrolling, selections, focus or the overlays of any child widget.
impl Widget<Msg, Theme, Renderer> for WindowShortcuts<'_> {
    fn tag(&self) -> tree::Tag { self.0.as_widget().tag() }
    fn state(&self) -> tree::State { self.0.as_widget().state() }
    fn children(&self) -> Vec<Tree> { self.0.as_widget().children() }
    fn diff(&self, tree: &mut Tree) { self.0.as_widget().diff(tree); }
    fn size(&self) -> Size<Length> { self.0.as_widget().size() }
    fn size_hint(&self) -> Size<Length> { self.0.as_widget().size_hint() }
    fn layout(&mut self, tree: &mut Tree, renderer: &Renderer, limits: &layout::Limits) -> layout::Node {
        self.0.as_widget_mut().layout(tree, renderer, limits)
    }
    fn operate(&mut self, tree: &mut Tree, layout: Layout<'_>, renderer: &Renderer, operation: &mut dyn Operation) {
        self.0.as_widget_mut().operate(tree, layout, renderer, operation);
    }
    fn update(&mut self, tree: &mut Tree, event: &Event, layout: Layout<'_>, cursor: mouse::Cursor,
        renderer: &Renderer, clipboard: &mut dyn Clipboard, shell: &mut Shell<'_, Msg>, viewport: &Rectangle) {
        if window_shortcut(event).is_some() {
            let mut command = event.clone();
            if let Event::Keyboard(iced::keyboard::Event::KeyPressed { text, .. }) = &mut command { *text = None; }
            // Children still observe the key, e.g. to cancel a pending delayed click.
            self.0.as_widget_mut().update(tree, &command, layout, cursor, renderer, clipboard, shell, viewport);
            shell.capture_event();
            return;
        }
        self.0.as_widget_mut().update(tree, event, layout, cursor, renderer, clipboard, shell, viewport);
    }
    fn draw(&self, tree: &Tree, renderer: &mut Renderer, theme: &Theme, style: &renderer::Style,
        layout: Layout<'_>, cursor: mouse::Cursor, viewport: &Rectangle) {
        self.0.as_widget().draw(tree, renderer, theme, style, layout, cursor, viewport);
    }
    fn mouse_interaction(&self, tree: &Tree, layout: Layout<'_>, cursor: mouse::Cursor,
        viewport: &Rectangle, renderer: &Renderer) -> mouse::Interaction {
        self.0.as_widget().mouse_interaction(tree, layout, cursor, viewport, renderer)
    }
    fn overlay<'b>(&'b mut self, tree: &'b mut Tree, layout: Layout<'b>, renderer: &Renderer,
        viewport: &Rectangle, translation: Vector) -> Option<overlay::Element<'b, Msg, Theme, Renderer>> {
        self.0.as_widget_mut().overlay(tree, layout, renderer, viewport, translation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::selectable::{SelKey, selectable};
    use iced::keyboard::{Key, Location, Modifiers, key};
    use iced::{Point, time::Instant};
    use iced_runtime::user_interface::{Cache, UserInterface};

    #[test]
    fn a_window_shortcut_still_cancels_the_childs_pending_click() {
        let selection = SelKey { kind: 2, id: 8, block: 0 };
        let look = crate::view::selection_look(crate::style::Pal::new(false));
        let mut renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        for shortcut in [false, true] {
            let content = selectable(vec![iced::widget::span("delayed copy")], look, selection, Some(selection), Msg::SelectText)
                .width(Length::Fill).on_click(Msg::CopyValue("delayed copy".into()));
            let mut ui = UserInterface::build(guard(content.into()), Size::new(400.0, 80.0), Cache::new(), &mut renderer);
            let cursor = mouse::Cursor::Available(Point::new(6.0, 7.0));
            let mut messages = Vec::new();
            let mut clipboard = iced::advanced::clipboard::Null;
            let _ = ui.update(&[
                Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
                Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
            ], cursor, &mut renderer, &mut clipboard, &mut messages);
            assert!(messages.is_empty(), "the plain click waits for the double-click window");
            if shortcut {
                let event = Event::Keyboard(iced::keyboard::Event::KeyPressed {
                    key: Key::Character("а".into()), modified_key: Key::Character("а".into()),
                    physical_key: key::Physical::Code(key::Code::KeyF), location: Location::Standard,
                    modifiers: Modifiers::CTRL, text: Some("а".into()), repeat: false,
                });
                let _ = ui.update(&[event], cursor, &mut renderer, &mut clipboard, &mut messages);
            }
            let later = Instant::now() + std::time::Duration::from_secs(1);
            let _ = ui.update(&[Event::Window(iced::window::Event::RedrawRequested(later))], cursor,
                &mut renderer, &mut clipboard, &mut messages);
            let copied = messages.iter().any(|message| matches!(message, Msg::CopyValue(value) if value == "delayed copy"));
            assert_eq!(copied, !shortcut, "a shortcut overtakes the pending click");
        }
    }
}
