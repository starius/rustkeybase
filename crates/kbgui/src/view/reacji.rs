//! The emoji picker ([`crate::app::Reacji`]): search, category tabs, a virtual grid, and the
//! hovered emoji's name with the skin tone choice under it.

use iced::widget::{Column, button, column, container, mouse_area, row, scrollable, space, text_input};
use iced::widget::text::Wrapping;
use iced::{Alignment, Fill};

use super::{El, t, thin_scroll, tip};
use crate::app::*;
use crate::emoji::{Cat, EMOJI};
use crate::style::{self, Icon, icon};

/// The grid's height: eight rows.
const GRID_H: f32 = 8.0 * REACJI_ROW_H;
/// An emoji in the grid (the official desktop picker's 26 px in a 36 px cell).
const GLYPH: f32 = 26.0;
/// The scrollbar's room at the right of the grid.
const BAR_W: f32 = 10.0;

fn wrap(context: &ReacjiContext, m: ReacjiMsg) -> Msg {
    Msg::Reacji(context.clone(), m)
}

/// The tabs: "Frequently used", then [`Cat::PICKER`]'s.
const TABS: [Icon; 10] = [
    Icon::Clock,
    Icon::Emoji,
    Icon::HandWave,
    Icon::Pawprint,
    Icon::Apple,
    Icon::Airplane,
    Icon::Basketball,
    Icon::Music,
    Icon::Checkbox,
    Icon::Flag,
];

impl App {
    pub(super) fn reacji_picker<'a>(&'a self, context: ReacjiContext) -> El<'a> {
        let p = self.pal();
        let r = &self.reacji;
        let searching = !self.picker_query.trim().is_empty();
        let width = REACJI_COLS as f32 * REACJI_ROW_H + BAR_W;
        let query_context = context.clone();
        let search = text_input("Search emoji", &self.picker_query)
            .id(PICKER_ID)
            .on_input(move |q| wrap(&query_context, ReacjiMsg::Query(q)))
            .on_submit(wrap(&context, ReacjiMsg::Submit))
            .size(14)
            .font(style::REGULAR)
            .padding([6, 8])
            .style(style::input(p));
        // While searching the tabs stay (greyed out), so the grid does not move.
        let active = (!searching).then(|| r.active_section());
        let tabs = row(TABS.iter().enumerate().map(|(i, ic)| -> El<'a> {
            let on = active == Some(i);
            let title = if i == 0 { "Frequently used" } else { Cat::PICKER[i - 1].title() };
            let color = if on { p.blue } else if searching { p.black_20 } else { p.black_50 };
            let b = button(container(icon(*ic, 16.0, color)).center(30))
                .padding(0)
                .on_press_maybe((!searching).then_some(wrap(&context, ReacjiMsg::Jump(i))))
                .style(style::choice(on.then_some(p.blue_lighter2), p.blue_grey));
            tip(p, b.into(), title.into())
        }))
        .spacing(2);

        let rows = r.rows(searching);
        let first = ((r.scroll / REACJI_ROW_H) as usize).saturating_sub(1).min(rows.len());
        let last = (((r.scroll + GRID_H) / REACJI_ROW_H).ceil() as usize + 1).clamp(first, rows.len());
        let mut grid = Column::new().width(Fill).push(space().height(first as f32 * REACJI_ROW_H));
        for row_ in &rows[first..last] {
            grid = grid.push(match *row_ {
                GridRow::Header(title) => container(t(title, 13.0, style::SEMIBOLD, p.black_50))
                    .height(REACJI_ROW_H)
                    .padding([0, 6])
                    .align_y(Alignment::End)
                    .into(),
                GridRow::Emoji(ids) => self.reacji_row(&context, ids),
            });
        }
        grid = grid.push(space().height((rows.len() - last) as f32 * REACJI_ROW_H));
        let scroll_context = context.clone();
        let body: El<'a> = if searching && rows.is_empty() {
            container(t("No emoji found.", 13.0, style::REGULAR, p.black_50)).center_x(Fill).padding(24).height(GRID_H).into()
        } else {
            thin_scroll(scrollable(grid).id(REACJI_GRID_ID).height(GRID_H), p)
                .on_scroll(move |vp| wrap(&scroll_context, ReacjiMsg::Scrolled(vp.absolute_offset().y)))
                .into()
        };

        column![search, tabs, body, self.reacji_footer(&context)].spacing(8).width(width).into()
    }

    fn reacji_row<'a>(&self, context: &ReacjiContext, ids: &[crate::emoji::Idx]) -> El<'a> {
        let p = self.pal();
        let tone = self.reacji.tone;
        row(ids.iter().map(|&i| -> El<'a> {
            let b = button(container(t(EMOJI[i as usize].glyph(tone), GLYPH, style::EMOJI, p.black)).center(REACJI_ROW_H))
                .padding(0)
                .on_press(wrap(context, ReacjiMsg::Pick(i)))
                .style(style::plain(Some(p.blue_grey)));
            mouse_area(b).on_enter(wrap(context, ReacjiMsg::Hover(i))).into()
        }))
        .height(REACJI_ROW_H)
        .into()
    }

    /// The hovered emoji (or the first result) with its name and shortcode, and the skin tones.
    fn reacji_footer<'a>(&self, context: &ReacjiContext) -> El<'a> {
        let p = self.pal();
        let r = &self.reacji;
        let shown = r.hover.or_else(|| r.results.first().copied()).and_then(|i| EMOJI.get(i as usize));
        let info: El<'a> = match shown {
            Some(e) => row![
                t(e.glyph(r.tone), 26.0, style::EMOJI, p.black),
                column![
                    t(e.name, 13.0, style::SEMIBOLD, p.black).wrapping(Wrapping::None),
                    t(e.code(r.tone), 11.0, style::REGULAR, p.black_50).wrapping(Wrapping::None),
                ]
                .spacing(1),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
            .into(),
            None => space().into(),
        };
        let tones = row((0..=5u8).map(|tone| -> El<'a> {
            let on = tone == r.tone;
            let hand = EMOJI[crate::emoji::by_name("hand").unwrap_or(0) as usize].glyph(tone);
            let b = button(container(t(hand, 16.0, style::EMOJI, p.black)).center(22))
                .padding(0)
                .on_press(wrap(context, ReacjiMsg::Tone(tone)))
                .style(style::choice(on.then_some(p.blue_lighter2), p.blue_grey));
            tip(p, b.into(), TONE_NAMES[tone as usize].into())
        }))
        .spacing(1);
        row![container(info).width(Fill).height(36).align_y(Alignment::Center).clip(true), tones].spacing(4).align_y(Alignment::Center).into()
    }
}

const TONE_NAMES: [&str; 6] = ["No skin tone", "Light skin tone", "Medium-light skin tone", "Medium skin tone", "Medium-dark skin tone", "Dark skin tone"];
