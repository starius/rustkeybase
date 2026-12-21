//! Logging in with another device (kex2): the login form's device mode and the code page, after
//! the official `provision/select-other-device` and `provision/code-page`.

use iced::widget::{button, column, container, image, row, scrollable, space, text_input};
use iced::{Alignment, Color, Fill};

use super::secret::SecretKind;
use super::{El, t};
use crate::app::*;
use crate::style::{self, Btn, Icon, icon};

impl App {
    fn link_button<'a>(&self, label: &'a str, on: Option<Msg>) -> El<'a> {
        let p = self.pal();
        button(t(label, 13.0, style::SEMIBOLD, p.blue_dark)).padding(0).on_press_maybe(on).style(style::plain(None)).into()
    }

    /// The login form's link to device mode (shown in paper-key mode).
    pub(super) fn use_device_link<'a>(&self, f: &'a Form) -> El<'a> {
        self.link_button("Use another device instead of a paper key", (!f.busy).then_some(Msg::Link(LinkMsg::Toggle)))
    }

    /// The login form in device mode: username, this computer's name, the other device's type.
    pub(super) fn device_login_view<'a>(&'a self, f: &'a Form) -> El<'a> {
        let p = self.pal();
        let kind = |label: &'a str, phone: bool| -> El<'a> {
            let on = f.phone == phone;
            button(t(label, 13.0, style::SEMIBOLD, if on { Color::WHITE } else { p.blue_dark }))
                .padding([6, 14])
                .on_press_maybe((!f.busy).then_some(Msg::Link(LinkMsg::Phone(phone))))
                .style(style::btn(p, if on { Btn::Primary } else { Btn::Secondary }))
                .into()
        };
        let fields = vec![
            self.field("Username", &f.a, false, true),
            column![
                text_input("Device name", &f.c)
                    .on_input(Msg::FieldC)
                    .on_submit(Msg::Submit)
                    .padding([10, 12])
                    .size(15)
                    .font(style::REGULAR)
                    .style(style::input(p)),
                t("Your device name will be public and can not be changed in the future.", 12.0, style::REGULAR, p.black_50),
            ]
            .spacing(4)
            .into(),
            row![t("Your other device is a", 13.0, style::REGULAR, p.black), kind("Computer", false), kind("Phone", true)]
                .spacing(8)
                .align_y(Alignment::Center)
                .into(),
            self.link_button("Use a paper key instead", (!f.busy).then_some(Msg::Link(LinkMsg::Toggle))),
        ];
        let subtitle = "For security reasons, you need to authorize this computer with another device of your account. You'll see a secret phrase here; type it on the other device, or type the one it shows. No password is needed: this computer becomes a normal device of your account.";
        self.card("Log in", subtitle.into(), fields, f, "Continue")
    }

    /// After unlocking: an interrupted login is being finished, or is not confirmed yet.
    pub(super) fn finishing_view<'a>(&self, busy: bool, error: Option<&'a str>) -> El<'a> {
        let p = self.pal();
        let mut col = column![
            container(icon(Icon::Lock, 40.0, p.blue)).padding(4),
            t("Finishing login…", 22.0, style::BOLD, p.black),
        ]
        .spacing(14)
        .align_x(Alignment::Center)
        .max_width(460);
        if busy {
            col = col.push(t("Checking your account for this computer…", 14.0, style::REGULAR, p.black_50));
        }
        if let Some(e) = error {
            col = col
                .push(t(e, 14.0, style::REGULAR, p.black).align_x(Alignment::Center))
                .push(
                    t(
                        "A login or account creation on this computer was interrupted after it was sent. Its keys stay in this vault until Keybase shows this computer on your account (then the app opens) or shows it can no longer be added (then you log in again). For a new account these are its only keys: keep this vault.",
                        13.0,
                        style::REGULAR,
                        p.black_50,
                    )
                    .align_x(Alignment::Center),
                )
                .push(
                    button(t("Retry", 13.0, style::SEMIBOLD, Color::WHITE))
                        .padding([8, 20])
                        .on_press(Msg::Link(LinkMsg::Finish))
                        .style(style::btn(p, Btn::Primary)),
                );
        }
        if self.embedded {
            col = col.push(button(t("Accounts", 13.0, style::SEMIBOLD, p.blue_dark))
                .padding([8, 20]).on_press(Msg::AccountMenu).style(style::btn(p, Btn::Secondary)));
        }
        scrollable(container(col).center(Fill).padding(24)).height(Fill).into()
    }

    /// The code page: our phrase and QR code, and a field for the other device's phrase.
    pub(super) fn device_link_view<'a>(&'a self, pg: &'a LinkPage) -> El<'a> {
        let p = self.pal();
        let phone = pg.form.phone;
        let (other, place) = if phone { ("phone", "☰ → Devices") } else { ("other computer", "Devices") };
        let phrase = pg.login.0.phrase();
        let mut col = column![
            container(icon(Icon::Lock, 40.0, p.blue)).padding(4),
            t("Authorize this computer", 22.0, style::BOLD, p.black),
            t(
                format!(
                    "On your {other}, go to {place} and authorize a new computer (on the command line: keybase device add). Then {} this secret phrase there:",
                    if phone { "scan the QR code, or type" } else { "type" }
                ),
                14.0,
                style::REGULAR,
                p.black_50,
            )
            .align_x(Alignment::Center),
            self.secret_phrase(phrase, SecretKind::LinkPhrase),
        ]
        .spacing(14)
        .align_x(Alignment::Center)
        .max_width(460);
        if let Some(h) = &pg.qr {
            col = col.push(image(h.clone()).width(220).height(220));
        }
        let words = if phone { 9 } else { 8 };
        let placeholder = format!("Type the {words}-word secret code");
        let input = text_input(&placeholder, &pg.input)
            .id(PHRASE_ID)
            .on_input_maybe((!pg.busy && !pg.entered).then_some(|s| Msg::Link(LinkMsg::Input(s))))
            .on_submit(Msg::Link(LinkMsg::Submit))
            .padding([10, 12])
            .size(14)
            .font(style::MONO)
            .style(style::input(p));
        col = col
            .push(t(format!("Or, if your {other} shows a secret phrase, type it here:"), 13.0, style::REGULAR, p.black_50))
            .push(
                row![
                    container(input).width(Fill),
                    button(t(if pg.busy { "…" } else { "Continue" }, 13.0, style::SEMIBOLD, Color::WHITE))
                        .padding([10, 16])
                        .on_press_maybe((!pg.busy && !pg.entered && !pg.input.trim().is_empty()).then_some(Msg::Link(LinkMsg::Submit)))
                        .style(style::btn(p, Btn::Primary)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            );
        if let Some(e) = &pg.error {
            col = col.push(t(e, 13.0, style::SEMIBOLD, p.red_dark));
        }
        let status = if pg.entered { "Connecting to your other device…" } else { "Waiting for your other device…" };
        col = col.push(t(status, 13.0, style::REGULAR, p.black_50)).push(
            button(t("Cancel", 13.0, style::SEMIBOLD, p.blue_dark))
                .padding([8, 20])
                .on_press(Msg::Link(LinkMsg::Cancel))
                .style(style::btn(p, Btn::Secondary)),
        );
        scrollable(container(column![space().height(24), col, space().height(24)].align_x(Alignment::Center)).center_x(Fill).padding(24))
            .height(Fill)
            .into()
    }
}
