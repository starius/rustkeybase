//! Rich text whose text can be selected with the mouse and copied: iced's `rich_text` (spans,
//! links, highlights) plus a selection. Drag to select, double-click selects a word, triple-click
//! everything; Ctrl+C or the right-click menu's "Copy" puts the selection on the clipboard (only
//! then: nothing is copied by selecting alone).
//!
//! At most one selection is active: the app keeps the [`SelKey`] of the widget that last started
//! one, and every widget is told which that is. A widget whose key is not it drops its
//! selection, even if it never saw the click that started the other one.
//!
//! The selection lives in the widget's state, as cosmic-text cursors into the laid out
//! paragraph; it survives re-layouts (resizes, scrolling within the virtualized thread) and
//! goes when the text changes or the row leaves the rendered range.

use iced::advanced::graphics::text::Paragraph;
use iced::advanced::graphics::text::cosmic_text::{Affinity, Buffer, Cursor};
use iced::advanced::layout::{self, Layout};
use iced::advanced::text::{Alignment, LineHeight, Paragraph as _, Renderer as _, Shaping, Span, Text, Wrapping};
use iced::advanced::widget::tree::{self, Tree};
use iced::advanced::{Clipboard, Shell, Widget, clipboard, overlay, renderer};
use iced::alignment::Vertical;
use iced::keyboard::{self, Key};
use iced::time::Instant;
use iced::{Border, Color, Element, Event, Font, Length, Pixels, Point, Rectangle, Shadow, Size, Theme, Vector, mouse};

type Renderer = iced::Renderer;

/// Which selectable text a selection belongs to: what it shows (`kind`: a thread message, an
/// unsent one, a search hit…), its id, and the block of the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SelKey {
    pub kind: u8,
    pub id: u64,
    pub block: u32,
}

/// Colors of the selection and of its context menu.
#[derive(Debug, Clone, Copy)]
pub struct Look {
    pub selection: Color,
    pub menu_bg: Color,
    pub menu_hover: Color,
    pub menu_border: Color,
    pub menu_text: Color,
}

/// Makes the message of a copy from the text copied.
type CopyText<'a, Message> = Box<dyn Fn(&str) -> Message + 'a>;

pub struct Selectable<'a, Message> {
    spans: Vec<Span<'a, String, Font>>,
    size: Pixels,
    font: Option<Font>,
    color: Option<Color>,
    width: Length,
    look: Look,
    on_link: Option<Box<dyn Fn(String) -> Message + 'a>>,
    on_copy: Option<Message>,
    /// Published for every copy (Ctrl+C or the menu), made from the very text copied.
    on_copy_text: Option<CopyText<'a, Message>>,
    on_click: Option<Message>,
    wrapping: Wrapping,
    key: SelKey,
    /// The app's active selection.
    current: Option<SelKey>,
    on_select: Box<dyn Fn(SelKey) -> Message + 'a>,
    /// Behind a modal: the selection is kept (and drawn) but cannot be copied.
    suspended: bool,
}

/// Selectable rich text of `spans`, known as `key`; `current` is the app's active selection
/// and `on_select` claims it for a widget starting a selection.
pub fn selectable<'a, Message>(
    spans: Vec<Span<'a, String, Font>>,
    look: Look,
    key: SelKey,
    current: Option<SelKey>,
    on_select: impl Fn(SelKey) -> Message + 'a,
) -> Selectable<'a, Message> {
    Selectable {
        spans,
        size: Pixels(14.0),
        font: None,
        color: None,
        width: Length::Shrink,
        look,
        on_link: None,
        on_copy: None,
        on_copy_text: None,
        on_click: None,
        wrapping: Wrapping::default(),
        key,
        current,
        on_select: Box::new(on_select),
        suspended: false,
    }
}

impl<'a, Message> Selectable<'a, Message> {
    pub fn size(mut self, size: impl Into<Pixels>) -> Self {
        self.size = size.into();
        self
    }
    pub fn font(mut self, font: Font) -> Self {
        self.font = Some(font);
        self
    }
    pub fn color(mut self, color: Color) -> Self {
        self.color = Some(color);
        self
    }
    pub fn width(mut self, width: impl Into<Length>) -> Self {
        self.width = width.into();
        self
    }
    /// The message of a clicked link (a click, not the end of a selection).
    pub fn on_link(mut self, f: impl Fn(String) -> Message + 'a) -> Self {
        self.on_link = Some(Box::new(f));
        self
    }
    /// Published after the selection was copied.
    /// Behind a modal: keep the selection, but copy nothing (the modal has the keyboard).
    pub fn suspended(mut self, suspended: bool) -> Self {
        self.suspended = suspended;
        self
    }

    pub fn on_copy(mut self, m: Message) -> Self {
        self.on_copy = Some(m);
        self
    }

    /// The message for every copy (Ctrl+C or the menu), made from the very text copied (e.g. to
    /// watch what a secret's copy put on the clipboard), instead of `on_copy`.
    pub fn on_copy_text(mut self, f: impl Fn(&str) -> Message + 'a) -> Self {
        self.on_copy_text = Some(Box::new(f));
        self
    }

    /// Published on a plain click (no drag, double click or link): e.g. copy the whole text.
    pub fn on_click(mut self, m: Message) -> Self {
        self.on_click = Some(m);
        self
    }

    /// How lines break (`WordOrGlyph` breaks a long path that has no spaces).
    pub fn wrapping(mut self, wrapping: Wrapping) -> Self {
        self.wrapping = wrapping;
        self
    }
}

#[derive(Default)]
struct State {
    key: Option<SelKey>,
    spans: Vec<Span<'static, String, Font>>,
    paragraph: Paragraph,
    hovered_link: Option<usize>,
    pressed_link: Option<usize>,
    /// Anchor and head of the selection.
    sel: Option<(Cursor, Cursor)>,
    dragging: bool,
    last_click: Option<iced::advanced::mouse::Click>,
    /// The context menu, at this point of the widget.
    menu: Option<Point>,
    /// A plain click under way, for `on_click`.
    click: PendingClick,
    /// This widget claimed the selection while the app's was this: until the app has taken
    /// the claim (or another one), the selection here stands.
    claim: Option<Option<SelKey>>,
}

/// How far the pointer may move between press and release for a click (not a drag).
const CLICK_SLOP: f32 = 3.0;
/// iced's double-click window: a click counts only once no second one can follow.
const DOUBLE_CLICK: std::time::Duration = std::time::Duration::from_millis(300);

/// A plain click (for `on_click`): pressed, then released in place without a selection, and
/// not followed by a second press within the double-click window. Any drag ends it for good.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
enum PendingClick {
    #[default]
    None,
    Pressed(Point),
    /// Released; it counts at this time unless another press comes first.
    Due(Instant),
}

impl PendingClick {
    /// A press: a single one (not on a link) may become a click; any press cancels one due.
    fn press(&mut self, single_at: Option<Point>) {
        *self = single_at.map_or(PendingClick::None, PendingClick::Pressed);
    }

    /// The pointer moved while the button is down: beyond the slop it is a drag.
    fn moved(&mut self, to: Point) {
        if let PendingClick::Pressed(at) = *self
            && at.distance(to) > CLICK_SLOP
        {
            *self = PendingClick::None;
        }
    }

    /// The button went up; returns when the click counts, if it may.
    fn release(&mut self, at: Option<Point>, selected: bool, now: Instant) -> Option<Instant> {
        *self = match (*self, at) {
            (PendingClick::Pressed(p), Some(at)) if !selected && p.distance(at) <= CLICK_SLOP => {
                PendingClick::Due(now + DOUBLE_CLICK)
            }
            _ => PendingClick::None,
        };
        match *self {
            PendingClick::Due(t) => Some(t),
            _ => None,
        }
    }

    /// Whether the click counts now (once).
    fn fire(&mut self, now: Instant) -> bool {
        match *self {
            PendingClick::Due(t) if now >= t => {
                *self = PendingClick::None;
                true
            }
            _ => false,
        }
    }
}

impl State {
    fn adopt_key(&mut self, key: SelKey) {
        if self.key == Some(key) { return; }
        self.clear();
        self.claim = None;
        self.last_click = None;
        self.pressed_link = None;
        self.hovered_link = None;
        self.key = Some(key);
    }

    /// The selection, ordered, if not empty.
    fn range(&self) -> Option<(Cursor, Cursor)> {
        let (a, b) = self.sel?;
        let (s, e) = if (a.line, a.index) <= (b.line, b.index) { (a, b) } else { (b, a) };
        ((s.line, s.index) != (e.line, e.index)).then_some((s, e))
    }

    fn selected_text(&self) -> Option<String> {
        let (s, e) = self.range()?;
        Some(text_between(self.paragraph.buffer(), s, e))
    }

    /// The cursor nearest to `p` (a point of the widget; outside it, the nearest edge).
    fn hit(&self, p: Point, bounds: Size) -> Option<Cursor> {
        let x = p.x.clamp(0.0, bounds.width);
        let y = p.y.clamp(0.0, (bounds.height - 1.0).max(0.0));
        self.paragraph.buffer().hit(x, y)
    }

    fn clear(&mut self) -> bool {
        let had = self.sel.is_some() || self.menu.is_some();
        self.sel = None;
        self.menu = None;
        self.dragging = false;
        // A click still waiting to count is overtaken too.
        self.click = PendingClick::None;
        had
    }
}

/// The text from `s` to `e` (lines joined by newlines).
fn text_between(buffer: &Buffer, s: Cursor, e: Cursor) -> String {
    let mut out = String::new();
    for line in s.line..=e.line {
        let Some(l) = buffer.lines.get(line) else { break };
        let t = l.text();
        let from = if line == s.line { s.index.min(t.len()) } else { 0 };
        let to = if line == e.line { e.index.min(t.len()) } else { t.len() };
        out.push_str(t.get(from..to.max(from)).unwrap_or_default());
        if line != e.line {
            out.push('\n');
        }
    }
    out
}

/// The word (or the single other character) at `c`.
fn word_at(buffer: &Buffer, c: Cursor) -> (Cursor, Cursor) {
    let Some(t) = buffer.lines.get(c.line).map(|l| l.text()) else { return (c, c) };
    let word = |ch: char| ch.is_alphanumeric() || ch == '_';
    let i = c.index.min(t.len());
    let at = t[i..].chars().next().or_else(|| t[..i].chars().next_back());
    let (mut s, mut e) = (i, i);
    match at {
        Some(ch) if word(ch) => {
            for (k, ch) in t[..i].char_indices().rev() {
                if !word(ch) {
                    break;
                }
                s = k;
            }
            for (k, ch) in t[i..].char_indices() {
                if !word(ch) {
                    break;
                }
                e = i + k + ch.len_utf8();
            }
        }
        Some(ch) if i < t.len() => e = i + ch.len_utf8(),
        _ => {}
    }
    (Cursor::new(c.line, s), Cursor::new_with_affinity(c.line, e, Affinity::Before))
}

fn whole(buffer: &Buffer) -> (Cursor, Cursor) {
    let last = buffer.lines.len().saturating_sub(1);
    let end = buffer.lines.get(last).map_or(0, |l| l.text().len());
    (Cursor::new(0, 0), Cursor::new_with_affinity(last, end, Affinity::Before))
}

fn is_copy(event: &Event) -> bool {
    matches!(event, Event::Keyboard(keyboard::Event::KeyPressed { key, physical_key, modifiers, .. })
        if modifiers.command() && !modifiers.alt() && key.to_latin(*physical_key).is_some_and(|c| c.eq_ignore_ascii_case(&'c')))
}

impl<Message> Selectable<'_, Message> {
    /// Whether this widget's selection is the active one (or claimed and not yet overtaken).
    fn owns(&self, state: &State) -> bool {
        self.current == Some(self.key) || state.claim.is_some_and(|c| c == self.current)
    }

    /// A pending click that counts now: only while this widget holds the app's selection and
    /// is not behind a modal (else it is dropped).
    fn click_now(&self, state: &mut State, now: Instant) -> Option<Message>
    where
        Message: Clone,
    {
        if !self.can_copy(state) {
            state.click = PendingClick::None;
            return None;
        }
        if state.click.fire(now) { self.on_click.clone() } else { None }
    }

    /// Whether Ctrl+C or the menu may copy this widget's selection.
    fn can_copy(&self, state: &State) -> bool {
        !self.suspended && self.owns(state)
    }
}

impl<Message: Clone> Widget<Message, Theme, Renderer> for Selectable<'_, Message> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<State>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(State::default())
    }

    fn size(&self) -> Size<Length> {
        Size { width: self.width, height: Length::Shrink }
    }

    fn layout(&mut self, tree: &mut Tree, renderer: &Renderer, limits: &layout::Limits) -> layout::Node {
        let state = tree.state.downcast_mut::<State>();
        state.adopt_key(self.key);
        let spans = &self.spans;
        let (size, font, wrapping) = (self.size, self.font.unwrap_or_else(|| renderer.default_font()), self.wrapping);
        layout::sized(limits, self.width, Length::Shrink, |limits| {
            let bounds = limits.max();
            fn text<C>(content: C, bounds: Size, size: Pixels, font: Font, wrapping: Wrapping) -> Text<C, Font> {
                Text {
                content,
                bounds,
                size,
                line_height: LineHeight::default(),
                font,
                align_x: Alignment::Default,
                align_y: Vertical::Top,
                shaping: Shaping::Advanced,
                wrapping,
                }
            }
            // Iced's span equality omits link destinations.
            if state.spans.len() != spans.len()
                || state.spans.iter().zip(spans).any(|(old, new)| old != new || old.link != new.link) {
                state.paragraph = Paragraph::with_spans(text(spans.as_slice(), bounds, size, font, wrapping));
                state.spans = spans.iter().cloned().map(Span::to_static).collect();
                // Selection and pointer targets belonged to the old text and links.
                state.clear();
                state.pressed_link = None;
                state.hovered_link = None;
                state.last_click = None;
            } else {
                match state.paragraph.compare(text((), bounds, size, font, wrapping)) {
                    iced::advanced::text::Difference::None => {}
                    iced::advanced::text::Difference::Bounds => state.paragraph.resize(bounds),
                    iced::advanced::text::Difference::Shape => {
                        state.paragraph = Paragraph::with_spans(text(spans.as_slice(), bounds, size, font, wrapping));
                    }
                }
            }
            state.paragraph.min_bounds()
        })
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        _theme: &Theme,
        defaults: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        use iced::advanced::Renderer as _;
        let bounds = layout.bounds();
        if !bounds.intersects(viewport) {
            return;
        }
        let state = tree.state.downcast_ref::<State>();
        let translation = bounds.position() - Point::ORIGIN;
        let color = self.color.unwrap_or(defaults.text_color);
        // Span decorations, as iced's rich text draws them.
        for (index, span) in self.spans.iter().enumerate() {
            let hovered_link = self.on_link.is_some() && state.hovered_link == Some(index);
            if span.highlight.is_none() && !span.underline && !span.strikethrough && !hovered_link {
                continue;
            }
            let regions = state.paragraph.span_bounds(index);
            if let Some(h) = span.highlight {
                for r in &regions {
                    let r = Rectangle::new(
                        r.position() - Vector::new(span.padding.left, span.padding.top),
                        r.size() + Size::new(span.padding.x(), span.padding.y()),
                    );
                    renderer.fill_quad(renderer::Quad { bounds: r + translation, border: h.border, ..Default::default() }, h.background);
                }
            }
            let size = span.size.unwrap_or(self.size);
            let line_height = span.line_height.unwrap_or_default().to_absolute(size);
            let c = span.color.unwrap_or(color);
            let baseline = translation + Vector::new(0.0, size.0 + (line_height.0 - size.0) / 2.0);
            for r in &regions {
                if span.underline || hovered_link {
                    let at = r.position() + baseline - Vector::new(0.0, size.0 * 0.08);
                    renderer.fill_quad(renderer::Quad { bounds: Rectangle::new(at, Size::new(r.width, 1.0)), ..Default::default() }, c);
                }
                if span.strikethrough {
                    let at = r.position() + baseline - Vector::new(0.0, size.0 / 2.0);
                    renderer.fill_quad(renderer::Quad { bounds: Rectangle::new(at, Size::new(r.width, 1.0)), ..Default::default() }, c);
                }
            }
        }
        // The selection, under the text.
        if let Some((s, e)) = state.range().filter(|_| self.owns(state)) {
            for run in state.paragraph.buffer().layout_runs() {
                if run.line_i < s.line || run.line_i > e.line {
                    continue;
                }
                let (x, w) = match run.highlight(s, e) {
                    Some(h) => h,
                    // An empty line inside the selection.
                    None if run.line_i > s.line && run.line_i < e.line => (0.0, 0.0),
                    None => continue,
                };
                // A line break inside the selection shows as a little extra width.
                let w = if run.line_i < e.line { w + 4.0 } else { w };
                let r = Rectangle::new(Point::new(x, run.line_top), Size::new(w, run.line_height));
                renderer.fill_quad(renderer::Quad { bounds: r + translation, ..Default::default() }, self.look.selection);
            }
        }
        iced::widget::text::draw(
            renderer,
            defaults,
            bounds,
            &state.paragraph,
            iced::widget::text::Style { color: self.color },
            viewport,
        );
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        _viewport: &Rectangle,
    ) {
        let state = tree.state.downcast_mut::<State>();
        let bounds = layout.bounds();
        let inside = cursor.position_in(bounds);
        // The app took our claim, or another widget's selection is active now.
        if self.current == Some(self.key) {
            state.claim = None;
        } else if !self.owns(state) {
            state.claim = None;
            if state.clear() {
                shell.request_redraw();
            }
        }
        if let Event::Mouse(_) = event {
            let was = state.hovered_link;
            state.hovered_link = match inside {
                Some(p) if self.on_link.is_some() => state
                    .paragraph
                    .hit_span(p)
                    .filter(|&i| self.spans.get(i).is_some_and(|s| s.link.is_some())),
                _ => None,
            };
            if was != state.hovered_link {
                shell.request_redraw();
            }
        }
        // Anything else done meanwhile (another button, a key) overtakes a pending click; a
        // left press is handled below (it cancels one due, or arms a new one).
        if matches!(
            event,
            Event::Mouse(mouse::Event::ButtonPressed(b)) if *b != mouse::Button::Left
        ) || matches!(event, Event::Keyboard(keyboard::Event::KeyPressed { .. }))
        {
            state.click = PendingClick::None;
        }
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => match inside {
                Some(p) => {
                    let click = iced::advanced::mouse::Click::new(p, mouse::Button::Left, state.last_click);
                    state.last_click = Some(click);
                    state.menu = None;
                    let single = matches!(click.kind(), iced::advanced::mouse::click::Kind::Single);
                    state.click.press((single && state.hovered_link.is_none() && self.on_click.is_some()).then_some(p));
                    let buffer = state.paragraph.buffer();
                    match click.kind() {
                        iced::advanced::mouse::click::Kind::Single => {
                            state.pressed_link = state.hovered_link;
                            state.sel = state.hit(p, bounds.size()).map(|c| (c, c));
                            state.dragging = true;
                        }
                        iced::advanced::mouse::click::Kind::Double => {
                            state.sel = state.hit(p, bounds.size()).map(|c| word_at(buffer, c));
                            state.dragging = false;
                        }
                        iced::advanced::mouse::click::Kind::Triple => {
                            state.sel = Some(whole(buffer));
                            state.dragging = false;
                        }
                    }
                    if self.current != Some(self.key) {
                        state.claim = Some(self.current);
                        shell.publish((self.on_select)(self.key));
                    }
                    shell.capture_event();
                    shell.request_redraw();
                }
                None => {
                    if state.clear() {
                        shell.request_redraw();
                    }
                }
            },
            Event::Mouse(mouse::Event::CursorMoved { .. }) if state.dragging => {
                if let Some(p) = cursor.position() {
                    state.click.moved(p - (bounds.position() - Point::ORIGIN));
                }
                if let (Some((a, _)), Some(p)) = (state.sel, cursor.position()) {
                    let head = state.hit(p - (bounds.position() - Point::ORIGIN), bounds.size()).unwrap_or(a);
                    state.sel = Some((a, head));
                    if state.range().is_some() {
                        // A drag is a selection, not a click on a link.
                        state.pressed_link = None;
                    }
                    shell.request_redraw();
                }
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
                if state.dragging {
                    state.dragging = false;
                    if state.range().is_none() {
                        state.sel = None;
                    }
                }
                if let Some(due) = state.click.release(inside, state.range().is_some(), Instant::now()) {
                    shell.request_redraw_at(due);
                }
                if let (Some(i), Some(f)) = (state.pressed_link.take(), &self.on_link)
                    && state.hovered_link == Some(i)
                    && let Some(link) = self.spans.get(i).and_then(|s| s.link.clone())
                {
                    shell.publish(f(link));
                }
            }
            Event::Window(iced::window::Event::RedrawRequested(now)) => {
                if let PendingClick::Due(due) = state.click {
                    match self.click_now(state, *now) {
                        Some(m) => shell.publish(m),
                        None if state.click != PendingClick::None => shell.request_redraw_at(due),
                        None => {}
                    }
                }
            }
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right)) => {
                state.menu = match inside {
                    Some(p) if state.range().is_some() && !self.suspended => {
                        shell.capture_event();
                        Some(p)
                    }
                    _ => None,
                };
                shell.request_redraw();
            }
            Event::Keyboard(keyboard::Event::KeyPressed { key: Key::Named(keyboard::key::Named::Escape), .. })
                if state.menu.is_some() =>
            {
                state.menu = None;
                shell.request_redraw();
            }
            _ if is_copy(event) => {
                if let Some(t) = state.selected_text().filter(|_| self.can_copy(state)) {
                    let m = self.on_copy_text.as_ref().map(|f| f(&t));
                    crate::app::note_clipboard_write();
                    clipboard.write(clipboard::Kind::Standard, t);
                    shell.capture_event();
                    if let Some(m) = m {
                        shell.publish(m);
                    }
                }
            }
            _ => {}
        }
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _viewport: &Rectangle,
        _renderer: &Renderer,
    ) -> mouse::Interaction {
        let state = tree.state.downcast_ref::<State>();
        if state.hovered_link.is_some() || (self.on_click.is_some() && !state.dragging && cursor.is_over(layout.bounds())) {
            mouse::Interaction::Pointer
        } else if state.dragging || cursor.is_over(layout.bounds()) {
            mouse::Interaction::Text
        } else {
            mouse::Interaction::None
        }
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        _renderer: &Renderer,
        _viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        let state = tree.state.downcast_mut::<State>();
        if !self.can_copy(state) {
            return None;
        }
        let at = state.menu?;
        let position = layout.position() + Vector::new(at.x, at.y) + translation;
        let on_copy_text = self.on_copy_text.as_deref();
        Some(overlay::Element::new(Box::new(Menu { state, position, look: self.look, on_copy: self.on_copy.clone(), on_copy_text })))
    }
}

/// The context menu of a selection: "Copy".
struct Menu<'b, Message> {
    state: &'b mut State,
    position: Point,
    look: Look,
    on_copy: Option<Message>,
    on_copy_text: Option<&'b dyn Fn(&str) -> Message>,
}

const MENU: Size = Size::new(96.0, 30.0);

impl<Message> overlay::Overlay<Message, Theme, Renderer> for Menu<'_, Message>
where
    Message: Clone,
{
    fn layout(&mut self, _renderer: &Renderer, bounds: Size) -> layout::Node {
        let x = self.position.x.min(bounds.width - MENU.width).max(0.0);
        let y = self.position.y.min(bounds.height - MENU.height).max(0.0);
        layout::Node::new(MENU).move_to(Point::new(x, y))
    }

    fn draw(&self, renderer: &mut Renderer, _theme: &Theme, _style: &renderer::Style, layout: Layout<'_>, cursor: mouse::Cursor) {
        use iced::advanced::Renderer as _;
        let b = layout.bounds();
        let bg = if cursor.is_over(b) { self.look.menu_hover } else { self.look.menu_bg };
        renderer.fill_quad(
            renderer::Quad {
                bounds: b,
                border: Border { color: self.look.menu_border, width: 1.0, radius: 4.0.into() },
                shadow: Shadow { color: Color { a: 0.2, ..Color::BLACK }, offset: Vector::new(0.0, 2.0), blur_radius: 6.0 },
                ..Default::default()
            },
            bg,
        );
        renderer.fill_text(
            Text {
                content: "Copy".to_string(),
                bounds: Size::new(b.width - 24.0, b.height),
                size: Pixels(14.0),
                line_height: LineHeight::default(),
                font: crate::style::REGULAR,
                align_x: Alignment::Default,
                align_y: Vertical::Center,
                shaping: Shaping::Basic,
                wrapping: Wrapping::None,
            },
            Point::new(b.x + 12.0, b.center_y()),
            self.look.menu_text,
            b,
        );
    }

    fn update(
        &mut self,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(_)) => {
                if cursor.is_over(layout.bounds()) {
                    if let Some(t) = self.state.selected_text() {
                        let m = match self.on_copy_text {
                            Some(f) => Some(f(&t)),
                            None => self.on_copy.clone(),
                        };
                        crate::app::note_clipboard_write();
                        clipboard.write(clipboard::Kind::Standard, t);
                        if let Some(m) = m {
                            shell.publish(m);
                        }
                    }
                    shell.capture_event();
                }
                self.state.menu = None;
                shell.request_redraw();
            }
            Event::Mouse(mouse::Event::CursorMoved { .. }) => shell.request_redraw(),
            _ => {}
        }
    }

    fn mouse_interaction(&self, layout: Layout<'_>, cursor: mouse::Cursor, _renderer: &Renderer) -> mouse::Interaction {
        if cursor.is_over(layout.bounds()) { mouse::Interaction::Pointer } else { mouse::Interaction::None }
    }
}

impl<'a, Message: Clone + 'a> From<Selectable<'a, Message>> for Element<'a, Message, Theme, Renderer> {
    fn from(s: Selectable<'a, Message>) -> Self {
        Element::new(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copying_selected_text_uses_non_latin_shortcuts_without_overriding_latin_layouts() {
        use iced::keyboard::{Location, Modifiers, key};
        use iced_runtime::user_interface::{Cache, UserInterface};
        #[derive(Default)]
        struct Copies(Vec<String>);
        impl Clipboard for Copies {
            fn read(&self, _: clipboard::Kind) -> Option<String> { self.0.last().cloned() }
            fn write(&mut self, _: clipboard::Kind, value: String) { self.0.push(value); }
        }
        let selection = SelKey { kind: 0, id: 8, block: 0 };
        let look = Look { selection: Color::BLACK, menu_bg: Color::BLACK, menu_hover: Color::BLACK, menu_border: Color::BLACK, menu_text: Color::BLACK };
        let view = selectable(vec![iced::widget::span("selected message")], look, selection, Some(selection), |_| ())
            .width(Length::Fill);
        let mut renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        let mut ui = UserInterface::build(view, Size::new(400.0, 80.0), Cache::new(), &mut renderer);
        let mut clipboard = Copies::default();
        let mut messages = Vec::new();
        let cursor = mouse::Cursor::Available(Point::new(6.0, 7.0));
        for _ in 0..3 {
            let _ = ui.update(&[
                Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
                Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
            ], cursor, &mut renderer, &mut clipboard, &mut messages);
        }
        for (logical, physical, modifiers, copies) in [
            ("c", key::Physical::Code(key::Code::KeyQ), Modifiers::CTRL, true),
            ("q", key::Physical::Code(key::Code::KeyC), Modifiers::CTRL, false),
            ("с", key::Physical::Code(key::Code::KeyC), Modifiers::CTRL, true),
            ("С", key::Physical::Code(key::Code::KeyC), Modifiers::CTRL, true),
            ("с", key::Physical::Code(key::Code::KeyC), Modifiers::empty(), false),
            ("с", key::Physical::Code(key::Code::KeyC), Modifiers::CTRL | Modifiers::ALT, false),
            ("с", key::Physical::Unidentified(key::NativeCode::Unidentified), Modifiers::CTRL, false),
        ] {
            clipboard.0.clear();
            let event = Event::Keyboard(keyboard::Event::KeyPressed {
                key: Key::Character(logical.into()), modified_key: Key::Character(logical.into()), physical_key: physical,
                location: Location::Standard, modifiers, text: None, repeat: false,
            });
            let _ = ui.update(&[event], mouse::Cursor::Unavailable, &mut renderer, &mut clipboard, &mut messages);
            let expected = if copies { vec!["selected message".to_owned()] } else { Vec::new() };
            assert_eq!(clipboard.0, expected, "logical={logical}, physical={physical:?}");
        }
    }

    #[test]
    fn editing_a_link_cancels_the_held_click_without_disabling_fresh_clicks() {
        use iced_runtime::user_interface::{Cache, UserInterface};
        let key = SelKey { kind: 0, id: 8, block: 0 };
        let look = Look { selection: Color::BLACK, menu_bg: Color::BLACK, menu_hover: Color::BLACK, menu_border: Color::BLACK, menu_text: Color::BLACK };
        let view = |label: &'static str, url: &'static str| -> Element<'static, String, Theme, Renderer> {
            selectable(vec![iced::widget::span(label).link(url.to_owned())], look, key, Some(key), |_| "selection".to_owned())
                .on_link(|url| url).width(Length::Fill).into()
        };
        let at = Point::new(6.0, 7.0);
        let cursor = mouse::Cursor::Available(at);
        let mut renderer = Renderer::new(crate::style::REGULAR, 14.0.into());
        for (label, next, replacement) in [
            ("https://old.test", "https://old.test", false),
            ("https://new.test", "https://new.test", true),
            ("https://old.test", "https://new.test", true),
        ] {
            let mut messages = Vec::new();
            let mut ui = UserInterface::build(view("https://old.test", "https://old.test"), Size::new(400.0, 80.0), Cache::new(), &mut renderer);
            let _ = ui.update(&[Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))], cursor,
                &mut renderer, &mut clipboard::Null, &mut messages);
            let mut ui = UserInterface::build(view(label, next), Size::new(400.0, 80.0), ui.into_cache(), &mut renderer);
            let _ = ui.update(&[Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))], cursor,
                &mut renderer, &mut clipboard::Null, &mut messages);
            if replacement {
                assert!(messages.is_empty(), "the edited URL was never pressed: {messages:?}");
                let _ = ui.update(&[
                    Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
                    Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
                ], cursor, &mut renderer, &mut clipboard::Null, &mut messages);
                assert_eq!(messages, [next], "a fresh click must open the edited link");
            } else {
                assert_eq!(messages, [next], "an unchanged link retains its ordinary click");
            }
        }
    }

    #[test]
    fn changing_widget_identity_clears_a_pending_click_even_when_the_text_is_identical() {
        let first = SelKey { kind: 3, id: 8, block: 1 };
        let next = SelKey { block: 2, ..first };
        let mut state = State::default();
        state.adopt_key(first);
        state.spans = vec![iced::widget::span("identical snippet".to_string())];
        let spans = state.spans.clone();
        let now = Instant::now();
        state.click.press(Some(Point::ORIGIN));
        state.click.release(Some(Point::ORIGIN), false, now);
        state.claim = Some(None);
        state.dragging = true;
        state.pressed_link = Some(0);
        state.hovered_link = Some(0);
        state.adopt_key(first);
        assert!(matches!(state.click, PendingClick::Due(_)), "the same hit keeps its pending click");
        state.adopt_key(next);
        assert_eq!(state.spans, spans, "no text change is needed to invalidate the old identity");
        assert_eq!(state.click, PendingClick::None);
        assert!(state.claim.is_none() && state.pressed_link.is_none() && state.hovered_link.is_none());
        assert!(!state.dragging);
        assert_eq!(state.key, Some(next));
    }

    fn buffer(text: &str) -> Buffer {
        use iced::advanced::graphics::text::cosmic_text::{Attrs, Metrics, Shaping};
        let mut fs = iced::advanced::graphics::text::font_system().write().unwrap();
        let mut b = Buffer::new(fs.raw(), Metrics::new(14.0, 18.0));
        b.set_text(fs.raw(), text, &Attrs::new(), Shaping::Advanced, None);
        b
    }

    /// A click counts only after the double-click window, never for a double click, and
    /// never once the pointer dragged (even back to where it started).
    #[test]
    fn click_waits_for_double_click_and_drag_cancels_it() {
        let t0 = Instant::now();
        let ms = |n| t0 + std::time::Duration::from_millis(n);
        let at = Point::new(10.0, 5.0);
        // A plain click: not at release, only once the window is over, and once.
        let mut c = PendingClick::default();
        c.press(Some(at));
        let due = c.release(Some(at), false, t0).unwrap();
        assert!(!c.fire(ms(100)));
        assert!(c.fire(due));
        assert!(!c.fire(ms(1000)));
        // A double click: the second press cancels the first click.
        c.press(Some(at));
        c.release(Some(at), false, t0);
        c.press(None);
        assert!(c.release(Some(at), true, ms(100)).is_none());
        assert!(!c.fire(ms(1000)));
        // A drag away and back to the anchor is no click.
        c.press(Some(at));
        c.moved(Point::new(60.0, 5.0));
        c.moved(at);
        assert!(c.release(Some(at), false, t0).is_none());
        assert!(!c.fire(ms(1000)));
        // Nor is a release outside, or one that leaves a selection.
        c.press(Some(at));
        assert!(c.release(None, false, t0).is_none());
        c.press(Some(at));
        assert!(c.release(Some(at), true, t0).is_none());
        // A small jitter is still a click.
        c.press(Some(at));
        c.moved(Point::new(11.5, 6.0));
        assert!(c.release(Some(Point::new(11.5, 6.0)), false, t0).is_some());
    }

    /// A pending click is dropped when another selection takes over (clear), and counts only
    /// while the widget owns the app's selection and is not behind a modal.
    #[test]
    fn pending_click_needs_ownership() {
        let key = |id| SelKey { kind: 0, id, block: 0 };
        let look = Look { selection: Color::BLACK, menu_bg: Color::BLACK, menu_hover: Color::BLACK, menu_border: Color::BLACK, menu_text: Color::BLACK };
        let w = |current, suspended| selectable::<u8>(vec![], look, key(1), current, |_| 0).on_click(7).suspended(suspended);
        let t0 = Instant::now();
        let later = t0 + std::time::Duration::from_secs(1);
        let armed = || {
            let mut st = State::default();
            st.click.press(Some(Point::ORIGIN));
            st.click.release(Some(Point::ORIGIN), false, t0);
            st
        };
        // Owned, not suspended: counts once.
        let mut st = armed();
        assert_eq!(w(Some(key(1)), false).click_now(&mut st, later), Some(7));
        assert_eq!(w(Some(key(1)), false).click_now(&mut st, later), None);
        // Another widget's selection is active: dropped, and stays dropped.
        let mut st = armed();
        assert_eq!(w(Some(key(2)), false).click_now(&mut st, later), None);
        assert_eq!(w(Some(key(1)), false).click_now(&mut st, later), None);
        // Behind a modal: dropped.
        let mut st = armed();
        assert_eq!(w(Some(key(1)), true).click_now(&mut st, later), None);
        assert_eq!(st.click, PendingClick::None);
        // Cleared (another selection started, a press elsewhere): dropped.
        let mut st = armed();
        st.clear();
        assert_eq!(w(Some(key(1)), false).click_now(&mut st, later), None);
    }

    /// A later row's selection is gone (not drawn, not copied) as soon as the app makes an
    /// earlier row's the active one, even though it never saw that click.
    #[test]
    fn one_active_selection() {
        let key = |id| SelKey { kind: 0, id, block: 0 };
        let w = |id, current| selectable::<()>(vec![], Look { selection: Color::BLACK, menu_bg: Color::BLACK, menu_hover: Color::BLACK, menu_border: Color::BLACK, menu_text: Color::BLACK }, key(id), current, |_| ());
        let mut st = State::default();
        // Row 2 selected and active.
        assert!(w(2, Some(key(2))).owns(&st));
        // Row 1 clicked: its claim stands until the app answers.
        st.claim = Some(Some(key(2)));
        assert!(w(1, Some(key(2))).owns(&st));
        let fresh = State::default();
        assert!(!w(2, Some(key(1))).owns(&fresh), "row 2 lost it");
        assert!(w(1, Some(key(1))).owns(&fresh));
        // A claim overtaken by a third row's is void.
        assert!(!w(1, Some(key(3))).owns(&st));
        assert!(!w(1, None).owns(&fresh));
        // Behind a modal: still its selection, but not copied.
        assert!(w(1, Some(key(1))).can_copy(&fresh));
        assert!(!w(1, Some(key(1))).suspended(true).can_copy(&fresh));
        assert!(w(1, Some(key(1))).suspended(true).owns(&fresh));
    }

    #[test]
    fn text_between_lines() {
        let b = buffer("hello world\nsecond line\nthird");
        assert_eq!(text_between(&b, Cursor::new(0, 6), Cursor::new(1, 6)), "world\nsecond");
        assert_eq!(text_between(&b, Cursor::new(0, 0), Cursor::new(0, 5)), "hello");
        let (s, e) = whole(&b);
        assert_eq!(text_between(&b, s, e), "hello world\nsecond line\nthird");
    }

    #[test]
    fn words() {
        let b = buffer("see https://x.io, ok_go é!");
        let w = |i| {
            let (s, e) = word_at(&b, Cursor::new(0, i));
            text_between(&b, s, e)
        };
        assert_eq!(w(1), "see");
        assert_eq!(w(19), "ok_go");
        assert_eq!(w(3), " ");
        assert_eq!(w(24), "é");
    }
}
