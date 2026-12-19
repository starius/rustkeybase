//! Real widget state retained across pointer events and intervening application updates.
use super::*;
use iced::advanced::widget::{Id, Operation};
use iced::{Point, Rectangle, Renderer, Size, mouse};
use iced_runtime::user_interface::{Cache, UserInterface};

pub(crate) struct PointerUi {
    renderer: Renderer,
    cache: Option<Cache>,
}

impl PointerUi {
    pub(crate) fn new() -> Self {
        Self { renderer: Renderer::new(crate::style::REGULAR, 14.0.into()), cache: Some(Cache::new()) }
    }

    pub(crate) fn label(&mut self, app: &App, text: &str) -> Point {
        struct Label<'a> { text: &'a str, bounds: Option<Rectangle> }
        impl Operation for Label<'_> {
            fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) { visit(self); }
            fn text(&mut self, _: Option<&Id>, bounds: Rectangle, value: &str) {
                if value == self.text && self.bounds.is_none_or(|old| bounds.y < old.y) { self.bounds = Some(bounds); }
            }
        }
        let mut ui = UserInterface::build(app.view(), Size::new(1100.0, 720.0), self.cache.take().unwrap(), &mut self.renderer);
        let mut label = Label { text, bounds: None };
        ui.operate(&self.renderer, &mut label);
        let point = label.bounds.unwrap_or_else(|| panic!("label {text:?} is rendered")).center();
        self.cache = Some(ui.into_cache());
        point
    }

    pub(crate) fn label_nth(&mut self, app: &App, text: &str, index: usize) -> Point {
        struct Labels<'a> { text: &'a str, points: Vec<Point> }
        impl Operation for Labels<'_> {
            fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) { visit(self); }
            fn text(&mut self, _: Option<&Id>, bounds: Rectangle, value: &str) {
                if value == self.text { self.points.push(bounds.center()); }
            }
        }
        let mut ui = UserInterface::build(app.view(), Size::new(1100.0, 720.0), self.cache.take().unwrap(), &mut self.renderer);
        let mut labels = Labels { text, points: Vec::new() };
        ui.operate(&self.renderer, &mut labels);
        labels.points.sort_by(|a, b| a.y.total_cmp(&b.y).then(a.x.total_cmp(&b.x)));
        let point = *labels.points.get(index).unwrap_or_else(|| panic!("label {text:?} occurrence {index} is rendered"));
        self.cache = Some(ui.into_cache());
        point
    }

    pub(crate) fn event(&mut self, app: &App, event: mouse::Event, point: Point) -> Vec<Msg> {
        let mut ui = UserInterface::build(app.view(), Size::new(1100.0, 720.0), self.cache.take().unwrap(), &mut self.renderer);
        let mut messages = Vec::new();
        let _ = ui.update(&[iced::Event::Mouse(event)], mouse::Cursor::Available(point), &mut self.renderer,
            &mut iced::advanced::clipboard::Null, &mut messages);
        self.cache = Some(ui.into_cache());
        messages
    }
}
