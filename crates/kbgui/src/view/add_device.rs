//! Devices → "Add a device", after the official `devices/add-device` and the code page as an
//! existing device shows it (`provision/code-page`).

use iced::widget::{Column, button, checkbox, column, container, image, row, space, text_input};
use iced::{Alignment, Color, Fill};

use super::secret::SecretKind;
use super::{El, t};
use crate::app::*;
use crate::style::{self, Btn, Icon, icon};

impl App {
    fn add_btn<'a>(&self, label: &'a str, kind: Btn, on: Option<Msg>) -> El<'a> {
        let p = self.pal();
        let fg = if matches!(kind, Btn::Secondary) { p.blue_dark } else { Color::WHITE };
        button(t(label, 14.0, style::SEMIBOLD, fg)).padding([8, 20]).on_press_maybe(on).style(style::btn(p, kind)).into()
    }

    /// The "Add a device" dialog.
    pub(super) fn add_device_view<'a>(&'a self, f: &'a AddFlow) -> El<'a> {
        let p = self.pal();
        let body = |s: String| t(s, 14.0, style::REGULAR, p.black_50);
        let close = |label: &'a str, enabled: bool| self.add_btn(label, Btn::Secondary, enabled.then_some(Msg::Add(AddMsg::Close)));
        let mut col: Column<'a, Msg> = Column::new().spacing(12);
        let mut actions = row![space::horizontal()].spacing(8);
        match &f.stage {
            AddStage::Checking => {
                col = col
                    .push(t(if f.paper { "Create a paper key" } else { "Add a device" }, 20.0, style::BOLD, p.black))
                    .push(t("Checking that this device can add devices\u{2026}", 13.0, style::REGULAR, p.black_50));
                actions = actions.push(close("Cancel", true));
            }
            AddStage::OldDevice { fetch_failed } => {
                let why = if *fetch_failed { kbcore::client::LKS_FETCH_FAILED } else { kbcore::client::NO_PASSWORD };
                col = col
                    .push(t("This device can't add devices", 20.0, style::BOLD, p.black))
                    .push(body(why.into()))
                    .push(body(
                        "Your account has no password, so a new device needs a secret that only your other devices and paper keys hold, and this device doesn't have it."
                            .into(),
                    ));
                actions = actions.push(close("Close", true));
            }
            AddStage::Choose | AddStage::Starting { .. } => {
                let busy = matches!(f.stage, AddStage::Starting { .. });
                col = col
                    .push(t("Add a device", 20.0, style::BOLD, p.black))
                    .push(body("Protect your account by having more devices and paper keys.".into()))
                    .push(body(
                        "A new computer or phone signs in with this device's approval: it gets its own keys and can read and send everything you can."
                            .into(),
                    ));
                let choice = |label: &'a str, phone: bool| -> El<'a> {
                    let on = matches!(f.stage, AddStage::Starting { phone: x } if x == phone);
                    button(
                        column![
                            icon(if phone { Icon::IdDevices } else { Icon::Devices }, 28.0, p.blue),
                            t(if on { "…" } else { label }, 14.0, style::SEMIBOLD, p.black),
                        ]
                        .spacing(6)
                        .align_x(Alignment::Center),
                    )
                    .padding([16, 20])
                    .width(200)
                    .on_press_maybe((!busy).then_some(Msg::Add(AddMsg::Choose(phone))))
                    .style(style::btn(p, Btn::Secondary))
                    .into()
                };
                col = col.push(row![choice("Add a computer", false), choice("Add a phone or tablet", true)].spacing(16));
                let making = busy && f.paper;
                col = col.push(
                    button(
                        column![
                            icon(Icon::Lock, 28.0, p.blue),
                            t(if making { "Creating…" } else { "Create a paper key" }, 14.0, style::SEMIBOLD, p.black),
                        ]
                        .spacing(6)
                        .align_x(Alignment::Center),
                    )
                    .padding([16, 20])
                    .width(416)
                    .on_press_maybe((!busy).then_some(Msg::Add(AddMsg::Paper)))
                    .style(style::btn(p, Btn::Secondary)),
                );
                col = col.push(t(
                    "A paper key is 13 words you write down. It is a full key to your account: it can sign in new devices and get you back in if you lose your devices.",
                    12.0,
                    style::REGULAR,
                    p.black_50,
                ));
                actions = actions.push(close("Cancel", !(busy && f.paper)));
            }
            AddStage::PaperShown { key, wrote, busy } => {
                col = col
                    .push(t("Paper key generated!", 20.0, style::BOLD, p.black))
                    .push(body(
                        "Here is your unique paper key, it will allow you to perform important Keybase tasks in the future. This is the only time you'll see this so be sure to write it down."
                            .into(),
                    ))
                    .push(self.secret_phrase(&key.phrase, SecretKind::PaperKey))
                    .push(body("The first two words are its public name in your devices. It is a full key to your account: anyone who has it can add devices and read everything, so this app never stores it. Keep it offline. If you lose a computer, sign in elsewhere with it and revoke that device; a device signed in with it is a normal device.".into()))
                    .push(
                        checkbox(*wrote)
                            .label("Yes, I wrote this down.")
                            .on_toggle_maybe((!*busy).then_some(|on| Msg::Add(AddMsg::Wrote(on))))
                            .size(16)
                            .text_size(14),
                    );
                actions = actions.push(self.add_btn("Done", Btn::Primary, (*wrote && !*busy).then_some(Msg::Add(AddMsg::Close))));
            }
            AddStage::Password { input, changed, busy } => {
                col = col.push(t("Enter your Keybase password", 20.0, style::BOLD, p.black));
                if *changed {
                    col = col.push(body("Your Keybase password changed since rustkeybase last had it. Enter the new one.".into()));
                }
                col = col.push(body(
                    "A new device protects its keys with a secret derived from your Keybase password, which the approving device must send it. rustkeybase checks the password with Keybase once and keeps only that derived secret in its vault, never the password."
                        .into(),
                ));
                let submit = (!*busy && !input.is_empty()).then_some(Msg::Add(AddMsg::PwSubmit));
                col = col.push(
                    text_input("Keybase password", input)
                        .id(ADD_PASSWORD_ID)
                        .secure(true)
                        .on_input_maybe((!*busy).then_some(|s| Msg::Add(AddMsg::PwInput(s))))
                        .on_submit_maybe(submit.clone())
                        .padding([10, 12])
                        .size(15)
                        .font(style::REGULAR)
                        .style(style::input(p)),
                );
                actions = actions.push(close("Cancel", !*busy)).push(self.add_btn(
                    if *busy { "Checking…" } else { "Continue" },
                    Btn::Primary,
                    submit,
                ));
            }
            AddStage::Code { handle, phone, qr, input, busy, entered } => {
                let other = if *phone { "phone" } else { "computer" };
                let me = self.device.as_ref().map(|d| d.name.as_str()).unwrap_or("this device");
                col = col
                    .push(t(format!("Add a {other}"), 20.0, style::BOLD, p.black))
                    .push(body(format!("Ready to authorize using {me}.")))
                    .push(body(format!(
                        "On the new {other}, log in to Keybase and choose to authorize it with {me}. {} this secret phrase there:",
                        if *phone { "Scan this QR code, or type" } else { "Type" }
                    )))
                    .push(self.secret_phrase(handle.0.phrase(), SecretKind::LinkPhrase));
                if *phone && let Some(h) = qr {
                    col = col.push(container(image(h.clone()).width(220).height(220)).center_x(Fill));
                }
                let words = if *phone { 9 } else { 8 };
                let placeholder = format!("Type the {words}-word secret code");
                let submit = (!*busy && !*entered && !input.trim().is_empty()).then_some(Msg::Add(AddMsg::Submit));
                col = col.push(body(format!("Or, if the new {other} shows a secret phrase, type it here:"))).push(
                    row![
                        container(
                            text_input(&placeholder, input)
                                .id(ADD_PHRASE_ID)
                                .on_input_maybe((!*busy && !*entered).then_some(|s| Msg::Add(AddMsg::Input(s))))
                                .on_submit_maybe(submit.clone())
                                .padding([10, 12])
                                .size(14)
                                .font(style::MONO)
                                .style(style::input(p))
                        )
                        .width(Fill),
                        self.add_btn(if *busy { "…" } else { "Continue" }, Btn::Primary, submit),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                );
                let status = if *entered { format!("Connecting to the new {other}…") } else { format!("Waiting for the new {other}…") };
                col = col.push(t(status, 13.0, style::REGULAR, p.black_50));
                actions = actions.push(close("Cancel", true));
            }
            AddStage::Confirm { dev, busy, .. } => {
                let k = add_kind(&dev.typ);
                col = col.push(t(format!("Add device \u{201c}{}\u{201d}?", dev.name), 20.0, style::BOLD, p.black)).push(body(format!(
                    "A new {k} named \u{201c}{}\u{201d} wants to join your account. Add it only if it is yours and you are setting it up right now: it will be able to read and send everything you can.",
                    dev.name
                )));
                if *busy {
                    col = col.push(t(format!("Adding the {k}: it posts its keys, then your sigchain must show it…"), 13.0, style::REGULAR, p.black_50));
                }
                actions = actions.push(close("Cancel", !*busy)).push(self.add_btn(
                    if *busy { "Adding…" } else { "Yes, add it" },
                    Btn::Primary,
                    (!*busy).then_some(Msg::Add(AddMsg::Confirm(true))),
                ));
            }
            AddStage::ApprovalFailed { name } => {
                col = col.push(t("Couldn’t confirm the new device", 20.0, style::BOLD, p.black))
                    .push(body(format!("“{name}” may already have been added. Close this dialog and check your device list before starting a new pairing.")));
                actions = actions.push(close("Close", true));
            }
        }
        if let Some(e) = &f.error {
            col = col.push(t(e.clone(), 13.0, style::SEMIBOLD, p.red_dark));
        }
        col.push(actions).width(520).into()
    }
}
