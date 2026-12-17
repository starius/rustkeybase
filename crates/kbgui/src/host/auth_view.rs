//! App-wide password gates and the shared password-change dialog.

use super::auth::{AuthMsg, Phase};
use super::*;
use crate::style::{Btn, Icon, icon};
use iced::widget::{Column, column, opaque, text_input};

fn label<'a>(
    value: impl text::IntoFragment<'a>,
    size: f32,
    font: iced::Font,
    color: Color,
) -> text::Text<'a> {
    text(value).size(size).font(font).color(color)
}

fn password_field<'a>(
    p: Pal,
    placeholder: &str,
    value: &str,
    input: Option<fn(u64, String) -> AuthMsg>,
    submit: Option<AuthMsg>,
    nonce: u64,
    first: bool,
) -> Element<'a, Msg> {
    let field = text_input(placeholder, value)
        .secure(true)
        .on_input_maybe(input.map(move |input| move |value| Msg::Global(input(nonce, value))))
        .on_submit_maybe(submit.map(Msg::Global))
        .padding([10, 12])
        .size(15)
        .font(style::REGULAR)
        .style(style::input(p));
    if first {
        field.id("global-password").into()
    } else {
        field.into()
    }
}

impl Host {
    pub(super) fn global_gate(&self) -> Element<'_, Msg> {
        let p = Pal::new(self.dark);
        let form = &self.auth.form;
        let nonce = self.auth.modal_nonce;
        let unavailable = self.store.is_none() || self.auth.phase == Phase::Failed;
        let (title, hint) = if unavailable {
            ("App storage unavailable", "Your encrypted account files have been kept. Retry after the storage problem is resolved.".to_string())
        } else {
            match self.auth.phase {
                Phase::Setup => (
                    "Set an app password",
                    format!(
                        "One password unlocks all your accounts on this computer. Use at least {} characters. This is separate from your Keybase account password.",
                        app::MIN_PASSWORD
                    ),
                ),
                Phase::Locked => (
                    "Unlock rustkeybase",
                    "Enter your app password to unlock all your accounts on this computer.".into(),
                ),
                Phase::Opening => (
                    "Unlocking accounts…",
                    "Opening the encrypted app vault.".into(),
                ),
                Phase::Locking => (
                    "Locking rustkeybase…",
                    "Closing every account and clearing unlocked keys.".into(),
                ),
                _ => (
                    "Opening rustkeybase…",
                    "Checking encrypted app storage.".into(),
                ),
            }
        };
        let mut card = Column::new()
            .spacing(16)
            .align_x(Alignment::Center)
            .max_width(400)
            .push(container(icon(Icon::Lock, 48.0, p.blue)).padding(8))
            .push(label(title, 24.0, style::BOLD, p.black))
            .push(label(hint, 14.0, style::REGULAR, p.black_50).align_x(Alignment::Center));
        if !unavailable {
            let idle = !form.busy;
            match self.auth.phase {
                Phase::Setup => {
                    let submit = idle.then_some(AuthMsg::Submit(nonce));
                    card = card
                        .push(password_field(
                            p,
                            "App password",
                            &form.new,
                            idle.then_some(AuthMsg::New),
                            submit.clone(),
                            nonce,
                            true,
                        ))
                        .push(password_field(
                            p,
                            "Confirm app password",
                            &form.confirm,
                            idle.then_some(AuthMsg::Confirm),
                            submit,
                            nonce,
                            false,
                        ))
                        .push(
                            button(
                                label("Continue", 14.0, style::SEMIBOLD, Color::WHITE)
                                    .align_x(Alignment::Center)
                                    .width(Fill),
                            )
                            .padding([10, 24])
                            .width(Fill)
                            .on_press_maybe(
                                (idle && !form.new.is_empty() && !form.confirm.is_empty())
                                    .then_some(Msg::Global(AuthMsg::Submit(nonce))),
                            )
                            .style(style::btn(p, Btn::Primary)),
                        );
                }
                Phase::Locked => {
                    card = card
                        .push(password_field(
                            p,
                            "App password",
                            &form.current,
                            idle.then_some(AuthMsg::Current),
                            idle.then_some(AuthMsg::Submit(nonce)),
                            nonce,
                            true,
                        ))
                        .push(
                            button(
                                label("Unlock", 14.0, style::SEMIBOLD, Color::WHITE)
                                    .align_x(Alignment::Center)
                                    .width(Fill),
                            )
                            .padding([10, 24])
                            .width(Fill)
                            .on_press_maybe(
                                (idle && !form.current.is_empty())
                                    .then_some(Msg::Global(AuthMsg::Submit(nonce))),
                            )
                            .style(style::btn(p, Btn::Primary)),
                        );
                }
                _ => {}
            }
        }
        if let Some(error) = &form.error {
            card = card.push(label(error, 13.0, style::SEMIBOLD, p.red_dark));
        }
        if let Some(error) = &self.error {
            card = card.push(label(error, 13.0, style::SEMIBOLD, p.red_dark));
        }
        if unavailable {
            card = card.push(
                row![
                    button(label("Retry", 14.0, style::SEMIBOLD, Color::WHITE))
                        .padding([10, 24])
                        .on_press(Msg::Retry)
                        .style(style::btn(p, Btn::Primary)),
                    button(label("Quit", 14.0, style::SEMIBOLD, p.blue_dark))
                        .padding([10, 24])
                        .on_press(Msg::Quit)
                        .style(style::btn(p, Btn::Secondary)),
                ]
                .spacing(12),
            );
        }
        let header = container(
            column![
                row![
                    label(crate::APP_NAME, 18.0, style::BOLD, p.black),
                    space::horizontal(),
                    button(label(
                        if self.dark { "Light mode" } else { "Dark mode" },
                        13.0,
                        style::SEMIBOLD,
                        p.blue_dark
                    ))
                    .on_press(Msg::ToggleTheme)
                    .style(style::plain(None)),
                ]
                .align_y(Alignment::Center),
                label(crate::CLIENT_NOTICE, 12.0, style::REGULAR, p.black_50),
            ]
            .spacing(4),
        )
        .padding([12, 24])
        .width(Fill);
        container(column![
            header,
            scrollable(container(card).center(Fill).padding(24)).height(Fill)
        ])
        .width(Fill)
        .height(Fill)
        .style(style::bg(p.white))
        .into()
    }

    pub(super) fn global_password_modal(&self) -> Element<'_, Msg> {
        let Some(form) = &self.auth.password else {
            return space().into();
        };
        let p = Pal::new(self.dark);
        let nonce = self.auth.modal_nonce;
        let idle = !form.busy;
        let mut content = column![
            label("Change app password", 22.0, style::BOLD, p.black),
            label("This changes the one password that unlocks every account on this computer. Your accounts keep their separate encrypted vaults and caches.", 14.0, style::REGULAR, p.black_50),
        ].spacing(14);
        if form.done {
            content = content.push(label("App password changed. The new password now unlocks every account on this computer.", 14.0, style::SEMIBOLD, p.green_dark));
        } else {
            let submit = idle.then_some(AuthMsg::Change(nonce));
            content = content
                .push(password_field(
                    p,
                    "Current app password",
                    &form.current,
                    idle.then_some(AuthMsg::Current),
                    submit.clone(),
                    nonce,
                    true,
                ))
                .push(password_field(
                    p,
                    "New app password",
                    &form.new,
                    idle.then_some(AuthMsg::New),
                    submit.clone(),
                    nonce,
                    false,
                ))
                .push(password_field(
                    p,
                    "Confirm new app password",
                    &form.confirm,
                    idle.then_some(AuthMsg::Confirm),
                    submit,
                    nonce,
                    false,
                ))
                .push(label(
                    format!("Use at least {} characters.", app::MIN_PASSWORD),
                    13.0,
                    style::REGULAR,
                    p.black_50,
                ));
        }
        if let Some(error) = &form.error {
            content = content.push(label(error, 13.0, style::SEMIBOLD, p.red_dark));
        }
        let mut controls = row![
            button(label(
                if form.done { "Close" } else { "Cancel" },
                14.0,
                style::SEMIBOLD,
                p.blue_dark
            ))
            .padding([8, 16])
            .on_press_maybe(idle.then_some(Msg::Global(AuthMsg::CancelChange(nonce))))
            .style(style::btn(p, Btn::Secondary)),
            space::horizontal(),
        ]
        .spacing(10);
        if !form.done {
            let ready = idle
                && !form.current.is_empty()
                && !form.new.is_empty()
                && !form.confirm.is_empty();
            controls = controls.push(
                button(label(
                    if form.busy {
                        "Changing…"
                    } else {
                        "Change password"
                    },
                    14.0,
                    style::SEMIBOLD,
                    Color::WHITE,
                ))
                .padding([8, 16])
                .on_press_maybe(ready.then_some(Msg::Global(AuthMsg::Change(nonce))))
                .style(style::btn(p, Btn::Primary)),
            );
        }
        let dialog = container(content.push(controls))
            .padding(24)
            .max_width(500)
            .style(style::rounded(p.white, 12.0, Some(p.black_20)));
        let shade = Color {
            a: 0.6,
            ..Color::BLACK
        };
        opaque(
            container(scrollable(container(opaque(dialog)).center(Fill).padding(24)).height(Fill))
                .width(Fill)
                .height(Fill)
                .style(style::bg(shade)),
        )
    }
}
