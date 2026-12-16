//! Creating an account, after the official `shared/signup` pages (username, "Name this
//! computer") and the paper key page (`shared/devices/paper-key.tsx`).

use iced::widget::{Column, button, checkbox, column, container, row, scrollable, space, text_input};
use iced::{Alignment, Color, Fill};

use super::{El, t};
use crate::app::*;
use crate::style::{self, Btn, Icon, icon};

/// What the official CLI says about a paper key (`DisplayPrimaryPaperKey`).
const PAPER_POINTS: [&str; 5] = [
    "You must write it down.",
    "The first two words are a public label (the paper key's name in your devices).",
    "It can be used to recover data.",
    "It can provision new keys and devices, so keep it as safe as a wallet.",
    "Just like any other device, it can be revoked and replaced if you lose it.",
];

impl App {
    fn signup_btn<'a>(&self, label: &'a str, kind: Btn, on: Option<Msg>) -> El<'a> {
        let p = self.pal();
        let fg = if matches!(kind, Btn::Secondary) { p.blue_dark } else { Color::WHITE };
        button(t(label, 14.0, style::SEMIBOLD, fg).align_x(Alignment::Center).width(Fill))
            .padding([10, 24])
            .width(Fill)
            .on_press_maybe(on)
            .style(style::btn(p, kind))
            .into()
    }

    fn signup_link<'a>(&self, label: &'a str, on: Option<Msg>) -> El<'a> {
        let p = self.pal();
        button(t(label, 13.0, style::SEMIBOLD, p.blue_dark)).padding(0).on_press_maybe(on).style(style::plain(None)).into()
    }

    /// The login screen's way into sign-up.
    pub(super) fn create_account_link<'a>(&self, f: &'a Form) -> El<'a> {
        let p = self.pal();
        row![
            t("New to Keybase?", 13.0, style::REGULAR, p.black_50),
            self.signup_link("Create an account", (!f.busy).then_some(Msg::Signup(SignupMsg::Open))),
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .into()
    }

    pub(super) fn signup_view<'a>(&'a self, pg: &'a SignupPage) -> El<'a> {
        let p = self.pal();
        let idle = !pg.busy;
        let body = |s: String| t(s, 14.0, style::REGULAR, p.black_50).align_x(Alignment::Center);
        let mut col = Column::new().spacing(14).align_x(Alignment::Center).max_width(400);
        let back = matches!(pg.step, SignupStep::Username | SignupStep::Device);
        let head_icon = match pg.step {
            SignupStep::Username => Icon::Person,
            SignupStep::Device => Icon::Devices,
            _ => Icon::Lock,
        };
        col = col.push(container(icon(head_icon, 44.0, p.blue)).padding(6));
        match pg.step {
            SignupStep::Username => {
                col = col.push(t("Create account", 24.0, style::BOLD, p.black));
                col = col.push(
                    text_input("Pick a username", &pg.username)
                        .id(SIGNUP_USERNAME_ID)
                        .on_input_maybe(idle.then_some(|s| Msg::Signup(SignupMsg::Username(s))))
                        .on_submit(Msg::Signup(SignupMsg::Continue))
                        .padding([10, 12])
                        .size(15)
                        .font(style::REGULAR)
                        .style(style::input(p)),
                );
                let name = pg.username.trim();
                let current = pg.checked == name && !name.is_empty();
                let status: El<'a> = match &pg.check {
                    NameCheck::Checking if current => t("Checking…", 12.0, style::REGULAR, p.black_50).into(),
                    NameCheck::Available if current => {
                        t(format!("{name} is available."), 12.0, style::SEMIBOLD, p.green_dark).into()
                    }
                    NameCheck::Taken if current => container(
                        row![
                            t("Sorry, this username is already taken. Did you mean to", 13.0, style::REGULAR, p.black),
                            self.signup_link("log in as", idle.then(|| Msg::Signup(SignupMsg::LogInAs(name.to_string())))),
                            t(format!("{name}?"), 13.0, style::SEMIBOLD, p.black),
                        ]
                        .spacing(4)
                        .wrap(),
                    )
                    .padding([8, 10])
                    .width(Fill)
                    .style(style::rounded(p.blue_lighter2, 4.0, None))
                    .into(),
                    NameCheck::Unavailable(m) if current => t(m, 12.0, style::SEMIBOLD, p.red_dark).into(),
                    NameCheck::Failed(m) if current => {
                        t(format!("Could not check the name: {m}"), 12.0, style::REGULAR, p.black_50).into()
                    }
                    _ => t("Your username is unique and can not be changed in the future.", 12.0, style::REGULAR, p.black_50).into(),
                };
                col = col.push(container(status).width(Fill));
                col = col.push(
                    row![
                        checkbox(pg.aup)
                            .label("I accept the")
                            .on_toggle_maybe(idle.then_some(|on| Msg::Signup(SignupMsg::Aup(on))))
                            .size(16)
                            .text_size(14),
                        self.signup_link(
                            "Keybase Acceptable Use Policy",
                            Some(Msg::OpenUrl(kbcore::signup::AUP_URL.to_string())),
                        ),
                    ]
                    .spacing(4)
                    .align_y(Alignment::Center),
                );
            }
            SignupStep::Device => {
                col = col.push(t("Name this computer", 24.0, style::BOLD, p.black));
                col = col.push(body(format!("This computer will be the first device of {}.", pg.username.trim())));
                col = col.push(
                    column![
                        text_input("Name", &pg.device)
                            .id(SIGNUP_DEVICE_ID)
                            .on_input_maybe(idle.then_some(|s| Msg::Signup(SignupMsg::Device(s))))
                            .on_submit(Msg::Signup(SignupMsg::Continue))
                            .padding([10, 12])
                            .size(15)
                            .font(style::REGULAR)
                            .style(style::input(p)),
                        t("Your device name will be public and can not be changed in the future.", 12.0, style::REGULAR, p.black_50),
                    ]
                    .spacing(4),
                );
                col = col.push(t(
                    "As in the official app, the account gets a random password nobody knows; this computer's keys stay in this app's encrypted vault. Next you can make a paper key to back it up.",
                    12.0,
                    style::REGULAR,
                    p.black_50,
                )
                .width(Fill));
            }
            SignupStep::PaperIntro => {
                col = col.push(t("Back up your account", 24.0, style::BOLD, p.black));
                col = col.push(body(format!(
                    "Your account {} was created, and this computer is its only device.",
                    pg.account.as_ref().map_or("", |a| a.username.as_str())
                )));
                col = col.push(body(
                    "Make a paper key now: 13 words you write down and keep somewhere safe. It is the only way back into your account if you lose this computer or this app's password: it can sign in new devices and recover your data. Nobody, not even Keybase, can do that for you."
                        .into(),
                ));
            }
            SignupStep::PaperSkip => {
                col = col.push(t("Skip the paper key?", 24.0, style::BOLD, p.black));
                col = col.push(
                    t(
                        "Without a paper key, this computer is the only key to your account. If you lose it, reinstall it, or forget this app's password, you lose your account and your encrypted messages for good: nobody, not even Keybase, can recover them.",
                        14.0,
                        style::SEMIBOLD,
                        p.red_dark,
                    )
                    .align_x(Alignment::Center),
                );
                col = col.push(body("You can make one later: Devices → Add a device → Create a paper key.".into()));
            }
            SignupStep::PaperShown => {
                col = col.push(t("Paper key generated!", 24.0, style::BOLD, p.black));
                col = col.push(body(
                    "Here is your unique paper key, it will allow you to perform important Keybase tasks in the future. This is the only time you'll see this so be sure to write it down."
                        .into(),
                ));
                if let Some(ph) = &pg.phrase {
                    col = col.push(self.paper_phrase_box(ph));
                }
                let mut points = Column::new().spacing(3);
                for (i, s) in PAPER_POINTS.iter().enumerate() {
                    points = points.push(t(format!("{}. {s}", i + 1), 12.0, style::REGULAR, p.black_50));
                }
                col = col.push(container(points).width(Fill));
                col = col.push(
                    checkbox(pg.wrote)
                        .label("Yes, I wrote this down.")
                        .on_toggle(|on| Msg::Signup(SignupMsg::Wrote(on)))
                        .size(16)
                        .text_size(14),
                );
            }
        }
        if let Some(e) = &pg.error {
            col = col.push(t(e, 13.0, style::SEMIBOLD, p.red_dark).align_x(Alignment::Center));
        }
        let make = (idle).then_some(Msg::Signup(SignupMsg::MakePaperKey));
        match pg.step {
            SignupStep::Username => {
                let label = if pg.busy { "Checking…" } else { "Continue" };
                col = col.push(self.signup_btn(label, Btn::Primary, pg.can_continue().then_some(Msg::Signup(SignupMsg::Continue))));
            }
            SignupStep::Device => {
                let label = if pg.busy { "Creating your account…" } else { "Create account" };
                col = col.push(self.signup_btn(label, Btn::Primary, idle.then_some(Msg::Signup(SignupMsg::Continue))));
            }
            SignupStep::PaperIntro => {
                let label = if pg.busy { "Creating your paper key…" } else { "Create a paper key" };
                col = col.push(self.signup_btn(label, Btn::Primary, make));
                col = col.push(self.signup_link("Skip for now", idle.then_some(Msg::Signup(SignupMsg::AskSkip(true)))));
            }
            SignupStep::PaperSkip => {
                let label = if pg.busy { "Creating your paper key…" } else { "Create a paper key" };
                col = col.push(self.signup_btn(label, Btn::Primary, make));
                col = col.push(self.signup_btn("Skip anyway", Btn::Secondary, idle.then_some(Msg::Signup(SignupMsg::Done))));
            }
            SignupStep::PaperShown => {
                col = col.push(self.signup_btn("Done", Btn::Primary, pg.wrote.then_some(Msg::Signup(SignupMsg::Done))));
            }
        }
        let top: El<'a> = if back {
            container(self.signup_link("← Back", idle.then_some(Msg::Signup(SignupMsg::Back)))).padding([12, 16]).into()
        } else {
            space().height(40).into()
        };
        column![
            top,
            scrollable(container(col).center_x(Fill).padding(24)).height(Fill),
        ]
        .into()
    }

    /// A paper key's phrase, large and selectable-looking, in the official blue box.
    pub(super) fn paper_phrase_box<'a>(&self, phrase: &'a str) -> El<'a> {
        let p = self.pal();
        container(
            t(phrase, 20.0, style::MONO, p.blue_dark)
                .align_x(Alignment::Center)
                .width(Fill),
        )
        .padding(18)
        .width(Fill)
        .style(style::rounded(p.white, 4.0, Some(p.blue_dark)))
        .into()
    }
}
