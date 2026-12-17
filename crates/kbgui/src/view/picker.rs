//! The built-in file browser ([`crate::app::FilePicker`]).

use iced::widget::{Column, button, checkbox, column, container, row, scrollable, space, text_input};
use iced::{Alignment, Color, Fill, Length};

use super::attach::human_size;
use super::{El, t};
use crate::app::*;
use crate::style::{self, Btn, Icon, icon};

fn wrap(f: &FilePicker, m: PickerMsg) -> Msg {
    f.message(m)
}

impl App {
    pub(super) fn file_picker<'a>(&'a self, f: &'a FilePicker) -> El<'a> {
        let p = self.pal();
        let save = matches!(f.mode, PickMode::Save(..));
        let tool = |i: Icon, tip: &'a str, m: PickerMsg| -> El<'a> {
            button(
                row![icon(i, 14.0, p.blue_dark), t(tip, 12.0, style::SEMIBOLD, p.blue_dark)]
                    .spacing(4)
                    .align_y(Alignment::Center),
            )
            .padding([6, 10])
            .on_press(wrap(f, m))
            .style(style::btn(p, Btn::Secondary))
            .into()
        };
        let mut col = column![
            t(
                if save { "Save attachment" } else { "Attach files" },
                18.0,
                style::BOLD,
                p.black
            ),
            row![
                tool(Icon::FolderUp, "Up", PickerMsg::Up),
                tool(Icon::Folder, "Home", PickerMsg::Home),
                tool(Icon::FolderDownloads, "Downloads", PickerMsg::Downloads),
                space::horizontal(),
                checkbox(f.show_hidden)
                    .label("Hidden files")
                    .on_toggle(move |on| wrap(f, PickerMsg::Hidden(on)))
                    .size(14)
                    .text_size(12),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
            text_input("Folder or file path; Enter to go there", &f.location)
                .id(LOCATION_ID)
                .on_input(move |s| wrap(f, PickerMsg::Location(s)))
                .on_submit(wrap(f, PickerMsg::GoLocation))
                .size(13)
                .font(style::REGULAR)
                .padding([6, 8])
                .style(style::input(p)),
        ]
        .spacing(10)
        .width(512);

        let list: El<'a> = match &f.listing {
            None => container(t("Loading…", 13.0, style::REGULAR, p.black_35))
                .center_x(Fill)
                .padding(16)
                .into(),
            Some(Err(e)) => container(t(e.as_str(), 13.0, style::SEMIBOLD, p.red_dark))
                .padding(16)
                .into(),
            Some(Ok(l)) if l.entries.is_empty() && l.more == 0 => {
                container(t("This folder is empty.", 13.0, style::REGULAR, p.black_35))
                    .center_x(Fill)
                    .padding(16)
                    .into()
            }
            Some(Ok(l)) => {
                let mut rows = Column::new();
                for (i, e) in l.entries.iter().enumerate() {
                    let selected = f.selected.contains(&e.path)
                        || (save && e.kind == Kind::File && e.name == f.filename);
                    let (ic, fg) = match e.kind {
                        Kind::Dir => (Icon::Folder, p.blue_dark),
                        Kind::File => (Icon::File, p.black_50),
                        Kind::Other => (Icon::File, p.black_20),
                    };
                    let name_color = match (e.kind, e.hidden) {
                        (Kind::Other, _) | (_, true) => p.black_50,
                        _ => p.black,
                    };
                    let mut r = row![
                        icon(ic, 14.0, fg),
                        t(e.name.as_str(), 13.0, style::REGULAR, name_color).width(Fill),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center);
                    if e.symlink {
                        r = r.push(t("link", 11.0, style::SEMIBOLD, p.black_35));
                    }
                    if e.kind == Kind::File {
                        r = r.push(t(human_size(e.size), 11.0, style::REGULAR, p.black_35));
                    }
                    rows = rows.push(
                        button(r)
                            .width(Fill)
                            .padding([4, 8])
                            .on_press(wrap(f, PickerMsg::Entry(i)))
                            .style(style::choice(selected.then_some(p.blue_lighter), p.black_05)),
                    );
                }
                if l.more > 0 {
                    rows = rows.push(
                        container(t(
                            format!("{} more not shown: type a path above.", l.more),
                            12.0,
                            style::REGULAR,
                            p.black_50,
                        ))
                        .padding([4, 8]),
                    );
                }
                scrollable(rows).height(Fill).into()
            }
        };
        col = col.push(
            container(list)
                .width(Fill)
                .height(Length::Fixed(300.0))
                .style(style::rounded(p.white, 4.0, Some(p.black_10))),
        );

        if save {
            col = col.push(
                row![
                    t("Save as", 13.0, style::SEMIBOLD, p.black_50),
                    text_input("File name", &f.filename)
                        .id(FILENAME_ID)
                        .on_input(move |s| wrap(f, PickerMsg::Filename(s)))
                        .on_submit(wrap(f, PickerMsg::Accept))
                        .size(14)
                        .font(style::REGULAR)
                        .padding([6, 8])
                        .style(style::input(p)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            );
        } else {
            let n = f.selected.len();
            col = col.push(t(
                match n {
                    0 => "Click files to choose them.".to_string(),
                    1 => "1 file chosen.".to_string(),
                    n => format!("{n} files chosen."),
                },
                12.0,
                style::REGULAR,
                p.black_50,
            ));
        }
        if let Some(e) = &f.error {
            col = col.push(t(e.as_str(), 12.0, style::SEMIBOLD, p.red_dark));
        }
        let buttons: El<'a> = if f.confirm.is_some() {
            row![
                t("A file with this name exists. Replace it?", 13.0, style::SEMIBOLD, p.red_dark)
                    .width(Fill),
                button(t("Keep it", 14.0, style::SEMIBOLD, p.blue_dark))
                    .padding([8, 20])
                    .on_press_maybe(f.overwrite_message(false))
                    .style(style::btn(p, Btn::Secondary)),
                button(t("Replace", 14.0, style::SEMIBOLD, Color::WHITE))
                    .padding([8, 20])
                    .on_press_maybe(f.overwrite_message(true))
                    .style(style::btn(p, Btn::Danger)),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
            .into()
        } else {
            row![
                space::horizontal(),
                button(t("Cancel", 14.0, style::SEMIBOLD, p.blue_dark))
                    .padding([8, 24])
                    .on_press(wrap(f, PickerMsg::Cancel))
                    .style(style::btn(p, Btn::Secondary)),
                button(t(
                    if save { "Save" } else { "Attach" },
                    14.0,
                    style::SEMIBOLD,
                    Color::WHITE
                ))
                .padding([8, 24])
                .on_press_maybe(
                    (save || !f.selected.is_empty()).then_some(wrap(f, PickerMsg::Accept))
                )
                .style(style::btn(p, Btn::Primary)),
            ]
            .spacing(8)
            .into()
        };
        col.push(buttons).into()
    }
}
