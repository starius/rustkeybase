//! Views, laid out after the official desktop client (shared/chat/*,
//! shared/router-v2/tab-bar.*).

use chrono::{DateTime, Datelike, Local, TimeZone};
use iced::widget::text::Wrapping;
use iced::widget::text::Span;
use iced::widget::{
    Column, button, column, container, mouse_area, radio, rich_text, row, scrollable, space, span, stack, text,
    text_editor, text_input,
};
use iced::{Alignment, Color, Element, Fill, Length, Padding};

use crate::app::*;
use crate::backend::*;
use crate::markdown::{self, Block, Inline};
use crate::style::{self, Btn, Icon, Pal, icon};

mod attach;

type El<'a> = Element<'a, Msg>;

const TAB_WIDTH: f32 = 160.0;
const INBOX_WIDTH: f32 = 260.0;

fn t<'a>(s: impl text::IntoFragment<'a>, size: f32, font: iced::Font, c: Color) -> text::Text<'a> {
    text(s).size(size).font(font).color(c)
}

fn hline<'a>(c: Color) -> El<'a> {
    container(space()).width(Fill).height(1).style(style::bg(c)).into()
}

fn vline<'a>(c: Color) -> El<'a> {
    container(space()).width(1).height(Fill).style(style::bg(c)).into()
}

/// Colored circle (or rounded square for teams) with the initial.
fn avatar<'a>(p: Pal, name: &str, size: f32, square: bool) -> El<'a> {
    let initial = name.chars().find(|c| c.is_alphanumeric()).unwrap_or('?').to_uppercase().to_string();
    let radius = if square { size / 4.0 } else { size / 2.0 };
    container(t(initial, size * 0.45, style::BOLD, Color::WHITE))
        .center(size)
        .style(style::rounded(p.avatar(name), radius, None))
        .into()
}

fn local(ts: Timestamp) -> DateTime<Local> {
    Local.timestamp_millis_opt(ts).single().unwrap_or_default()
}

fn clock(ts: Timestamp) -> String {
    local(ts).format("%-I:%M %p").to_string()
}

/// Inbox timestamp, like formatTimeForConversationList.
fn inbox_time(ts: Timestamp) -> String {
    let (d, now) = (local(ts), Local::now());
    let days = (now.date_naive() - d.date_naive()).num_days();
    match days {
        0 => clock(ts),
        1..=6 => d.format("%a").to_string(),
        _ if d.year() == now.year() => d.format("%b %-d").to_string(),
        _ => d.format("%b %-d, %Y").to_string(),
    }
}

fn day_label(ts: Timestamp) -> String {
    let (d, now) = (local(ts), Local::now());
    match (now.date_naive() - d.date_naive()).num_days() {
        0 => "Today".into(),
        1 => "Yesterday".into(),
        2..=6 => d.format("%A").to_string(),
        _ if d.year() == now.year() => d.format("%A, %B %-d").to_string(),
        _ => d.format("%B %-d, %Y").to_string(),
    }
}

fn truncate(s: &str, max: usize) -> String {
    let line = s.lines().next().unwrap_or("");
    match line.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &line[..i]),
        None if s.lines().nth(1).is_some() => format!("{line}…"),
        None => line.to_string(),
    }
}

const ABOUT: [&str; 6] = [
    "At login this computer becomes a new device of your account, signed in by your paper key (its keys never leave the encrypted vault, and the paper key is not kept). Only if you choose so, the app acts as the paper key itself.",
    "Users and teams are anchored in Keybase's signed Merkle tree: the root is checked against Keybase's pinned key, and every newer root must link back to the last one stored in your vault. Pins from first use are kept as defence in depth. Not yet done: team and box audits, and identity-proof checks. The hidden team chain's length is stated by the server, as in the official client.",
    "Chat messages are kept in memory only and never written to disk. The vault holds only your account, device keys (or the paper key in paper-key-only mode), pins, the last Merkle root and settings, encrypted with your password.",
    "Signatures of every message are verified; messages from later-revoked keys are flagged.",
    "Attachments are verified and decrypted like the official client (signed, hash-checked chunks); previews are kept in memory only, and plaintext is written only to the file you choose.",
    "Not supported yet: video/audio playback, exploding messages, public chats, chats with users who have no per-user key or with social-network identities.",
];

/// Reactions arrive as shortcodes; show them as emoji when known.
fn emoji_glyph(code: &str) -> String {
    markdown::shortcode_glyph(code).unwrap_or_else(|| code.to_string())
}

/// The picker's first page (the official client's default reacji, then
/// common ones).
const COMMON_EMOJI: [&str; 32] = [
    "+1", "-1", "tada", "joy", "sunglasses", "heart", "fire", "eyes", "pray", "ok_hand", "100", "white_check_mark",
    "wave", "rocket", "smile", "slightly_smiling_face", "thinking_face", "clap", "muscle", "heart_eyes", "grin",
    "wink", "sob", "cry", "scream", "rage", "thumbsup", "raised_hands", "star", "sparkles", "coffee", "beers",
];

const PICKER_MAX: usize = 64;

/// "alice is typing…" as in the official client.
fn typing_text(users: &[String]) -> String {
    match users {
        [] => String::new(),
        [a] => format!("{a} is typing…"),
        [a, b] => format!("{a} and {b} are typing…"),
        _ => "Multiple people are typing…".into(),
    }
}

fn error_panel<'a>(p: Pal, title: &'a str, detail: &'a str, retry: Msg) -> El<'a> {
    container(
        column![
            icon(Icon::Exclamation, 32.0, p.red),
            t(title, 15.0, style::SEMIBOLD, p.black),
            t(detail, 13.0, style::REGULAR, p.black_50).align_x(Alignment::Center),
            button(t("Retry", 14.0, style::SEMIBOLD, Color::WHITE))
                .padding([8, 24])
                .on_press(retry)
                .style(style::btn(p, Btn::Primary)),
        ]
        .spacing(12)
        .max_width(420)
        .align_x(Alignment::Center),
    )
    .center(Fill)
    .into()
}

/// Thin, unobtrusive scrollbar like the Electron app's. Note: `direction`
/// replaces the scrollbar and with it the anchor, so anchor afterwards.
fn thin_scroll<'a>(s: scrollable::Scrollable<'a, Msg>, p: Pal) -> scrollable::Scrollable<'a, Msg> {
    let bar = scrollable::Scrollbar::new().width(6).scroller_width(6).margin(2);
    s.direction(scrollable::Direction::Vertical(bar))
        .style(move |th, st| {
            let mut s = scrollable::default(th, st);
            s.vertical_rail.background = None;
            s.vertical_rail.border = Default::default();
            s.vertical_rail.scroller.background = p.black_20.into();
            s.vertical_rail.scroller.border = iced::Border { radius: 3.0.into(), ..Default::default() };
            s
        })
}

fn display_name(c: &ConvSummary) -> String {
    match &c.channel {
        Some(ch) => format!("{}#{ch}", c.name),
        None => c.name.clone(),
    }
}

impl App {
    pub fn pal(&self) -> Pal {
        Pal::new(self.dark)
    }

    pub fn view(&self) -> El<'_> {
        let p = self.pal();
        let body = match &self.screen {
            Screen::Loading => container(t("Loading…", 14.0, style::REGULAR, p.black_50)).center(Fill).into(),
            Screen::VaultError(e) => container(
                column![
                    icon(Icon::Exclamation, 32.0, p.red),
                    t("Couldn't read the local vault.", 15.0, style::SEMIBOLD, p.black),
                    t(e, 13.0, style::REGULAR, p.black_50).align_x(Alignment::Center),
                    button(t("Retry", 14.0, style::SEMIBOLD, Color::WHITE))
                        .padding([8, 24])
                        .on_press(Msg::RetryVault)
                        .style(style::btn(p, Btn::Primary)),
                ]
                .spacing(12)
                .max_width(420)
                .align_x(Alignment::Center),
            )
            .center(Fill)
            .into(),
            Screen::Setup(f) => self.setup_view(f),
            Screen::Unlock(f) => self.unlock_view(f),
            Screen::Login(f) => self.login_view(f),
            Screen::Main => self.main_view(),
        };
        container(body).width(Fill).height(Fill).style(style::bg(p.white)).into()
    }

    // ---------- vault / login screens ----------

    fn card<'a>(&self, title: &'a str, subtitle: String, fields: Vec<El<'a>>, f: &'a Form, action: &'a str) -> El<'a> {
        let p = self.pal();
        let mut col = Column::new()
            .spacing(16)
            .align_x(Alignment::Center)
            .max_width(360)
            .push(container(icon(Icon::Lock, 48.0, p.blue)).padding(8))
            .push(t(title, 24.0, style::BOLD, p.black))
            .push(t(subtitle, 14.0, style::REGULAR, p.black_50).align_x(Alignment::Center))
            .push(space().height(8));
        for fld in fields {
            col = col.push(fld);
        }
        if let Some(e) = &f.error {
            col = col.push(t(e, 13.0, style::SEMIBOLD, p.red_dark));
        }
        let label = if f.busy {
            "…"
        } else if f.lock_failed {
            "Retry lock"
        } else {
            action
        };
        col = col.push(
            button(t(label, 14.0, style::SEMIBOLD, Color::WHITE).align_x(Alignment::Center).width(Fill))
                .padding([10, 24])
                .width(Fill)
                .on_press_maybe((!f.busy).then_some(Msg::Submit))
                .style(style::btn(p, Btn::Primary)),
        );
        let footer = row![
            space::horizontal(),
            button(t(if self.dark { "Light mode" } else { "Dark mode" }, 13.0, style::SEMIBOLD, p.blue_dark))
                .on_press(Msg::ToggleTheme)
                .style(style::plain(None)),
        ]
        .padding(8);
        column![
            container(col).center(Fill).padding(24),
            container(footer).style(style::bg(p.blue_grey)),
        ]
        .into()
    }

    fn field<'a>(&self, placeholder: &str, value: &str, secure: bool, first: bool) -> El<'a> {
        let input = text_input(placeholder, value);
        let input = if first { input.id(FIRST_FIELD) } else { input };
        input
            .secure(secure)
            .on_input(if first { Msg::FieldA } else { Msg::FieldB })
            .on_submit(Msg::Submit)
            .padding([10, 12])
            .size(15)
            .font(style::REGULAR)
            .style(style::input(self.pal()))
            .into()
    }

    fn setup_view<'a>(&'a self, f: &'a Form) -> El<'a> {
        let hint = format!(
            "This password protects your Keybase keys on this computer. It is required every time the app starts. At least {MIN_PASSWORD} characters."
        );
        let fields = vec![
            self.field("Password", &f.a, true, true),
            self.field("Confirm password", &f.b, true, false),
        ];
        self.card("Set a password", hint, fields, f, "Continue")
    }

    fn unlock_view<'a>(&'a self, f: &'a Form) -> El<'a> {
        let fields = vec![self.field("Password", &f.a, true, true)];
        self.card("Unlock Keybase", "Enter your local password.".into(), fields, f, "Unlock")
    }

    fn login_view<'a>(&'a self, f: &'a Form) -> El<'a> {
        let p = self.pal();
        let link = |label: &'static str| -> El<'a> {
            button(t(label, 13.0, style::SEMIBOLD, p.blue_dark))
                .padding(0)
                .on_press_maybe((!f.busy).then_some(Msg::TogglePaperOnly))
                .style(style::plain(None))
                .into()
        };
        let mut fields = vec![
            self.field("Username", &f.a, false, true),
            row![
                container(self.field("Paper key", &f.b, !f.reveal, false)).width(Fill),
                button(t(if f.reveal { "Hide" } else { "Show" }, 13.0, style::SEMIBOLD, p.blue_dark))
                    .on_press(Msg::ToggleReveal)
                    .style(style::plain(None)),
            ]
            .spacing(4)
            .align_y(Alignment::Center)
            .into(),
        ];
        let subtitle = if f.paper_only {
            fields.push(link("Provision this computer as a device instead"));
            "This app will act as your paper key itself: nothing is added to your account, the paper key is kept in this app's encrypted vault, and revoking it stops this app."
        } else {
            fields.push(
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
            );
            fields.push(link("Use the paper key without provisioning a device"));
            "Your paper key signs in this computer as a new device of your account. The paper key itself is not kept."
        };
        self.card("Log in", subtitle.into(), fields, f, "Log in")
    }

    // ---------- main ----------

    /// A centered dialog over a dimmed background; clicking outside sends `close`.
    fn modal<'a>(&self, under: El<'a>, dialog: El<'a>, close: Msg) -> El<'a> {
        let p = self.pal();
        let dialog = container(dialog).max_width(560).padding(24).style(style::rounded(p.white, 8.0, Some(p.black_10)));
        let shade = Color { a: 0.5, ..Color::BLACK };
        stack![
            under,
            iced::widget::opaque(mouse_area(container(iced::widget::opaque(dialog)).center(Fill).style(style::bg(shade))).on_press(close)),
        ]
        .into()
    }

    fn settings_view<'a>(&'a self) -> El<'a> {
        let p = self.pal();
        let opt = |label: &'static str, l: NotifyLevel| -> El<'a> {
            radio(label, l, self.notify, Msg::SetNotify).size(16).text_size(14).font(style::REGULAR).into()
        };
        let small = |s: String| t(s, 13.0, style::REGULAR, p.black_50);
        let mut device = Column::new().spacing(8).push(t("Device", 15.0, style::SEMIBOLD, p.black));
        match &self.device {
            Some(d) if d.paper_only => {
                device = device
                    .push(small("This app acts as your paper key; this computer has no device of its own. Provision it to stop keeping the paper key here.".into()))
                    .push(
                        row![
                            text_input("Device name", &self.provision_name)
                                .on_input(Msg::ProvisionName)
                                .on_submit(Msg::Provision)
                                .padding([8, 10])
                                .size(14)
                                .font(style::REGULAR)
                                .style(style::input(p)),
                            button(t(if self.provision_busy { "…" } else { "Provision this computer" }, 14.0, style::SEMIBOLD, Color::WHITE))
                                .padding([8, 16])
                                .on_press_maybe((!self.provision_busy).then_some(Msg::Provision))
                                .style(style::btn(p, Btn::Primary)),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    );
                if let Some(e) = &self.provision_error {
                    device = device.push(t(e, 13.0, style::SEMIBOLD, p.red_dark));
                }
            }
            Some(d) => device = device.push(small(format!("This computer is the device \u{201c}{}\u{201d} of {}.", d.name, self.me))),
            None => {}
        }
        let logout: El<'a> = if self.confirm_logout {
            column![
                small("Logging out deletes this app's vault, including its device keys. The device is not revoked: it stays on your account until you revoke it from another device.".into()),
                row![
                    button(t("Log out", 14.0, style::SEMIBOLD, Color::WHITE)).padding([8, 16]).on_press(Msg::Logout).style(style::btn(p, Btn::Danger)),
                    button(t("Cancel", 14.0, style::SEMIBOLD, p.blue_dark)).padding([8, 16]).on_press(Msg::AskLogout(false)).style(style::btn(p, Btn::Secondary)),
                ]
                .spacing(8),
            ]
            .spacing(8)
            .into()
        } else {
            button(t("Log out…", 14.0, style::SEMIBOLD, p.blue_dark)).padding([8, 16]).on_press(Msg::AskLogout(true)).style(style::btn(p, Btn::Secondary)).into()
        };
        column![
            t("Settings", 20.0, style::BOLD, p.black),
            t("Desktop notifications", 15.0, style::SEMIBOLD, p.black),
            t(
                "Notifications are shown by your desktop, outside this app's encrypted storage. Nothing is notified while the app is locked.",
                13.0,
                style::REGULAR,
                p.black_50,
            ),
            opt("Show sender and message text", NotifyLevel::Full),
            opt("Show only the sender", NotifyLevel::SenderOnly),
            opt("No notifications", NotifyLevel::Off),
            device,
            logout,
            row![
                space::horizontal(),
                button(t("Close", 14.0, style::SEMIBOLD, Color::WHITE)).padding([8, 24]).on_press(Msg::ToggleSettings).style(style::btn(p, Btn::Primary)),
            ],
        ]
        .spacing(12)
        .into()
    }

    /// "New chat": search Keybase users, pick one or more, Start (shared/team-building).
    fn new_chat_view<'a>(&'a self, n: &'a NewChat) -> El<'a> {
        let p = self.pal();
        let chips = row(n.picked.iter().map(|u| -> El<'a> {
            container(
                row![
                    avatar(p, u, 20.0, false),
                    t(u, 13.0, style::SEMIBOLD, p.black),
                    button(icon(Icon::Close, 10.0, p.black_50))
                        .padding([2, 4])
                        .on_press_maybe((!n.starting).then(|| Msg::Unpick(u.clone())))
                        .style(style::plain(Some(p.black_10))),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            )
            .padding([3, 6])
            .style(style::rounded(p.blue_grey, 14.0, Some(p.black_10)))
            .into()
        }))
        .spacing(6)
        .wrap();
        let search = text_input("Search Keybase", &n.query)
            .id(NEW_CHAT_ID)
            .on_input_maybe((!n.starting).then_some(Msg::NewChatQuery))
            .on_submit(Msg::NewChatSubmit)
            .icon(text_input::Icon {
                font: iced::Font::with_name("kb"),
                code_point: char::from_u32(Icon::Search as u32).unwrap_or(' '),
                size: Some(14.into()),
                spacing: 6.0,
                side: text_input::Side::Left,
            })
            .size(14)
            .font(style::REGULAR)
            .padding([8, 10])
            .style(style::input(p));
        let note = |s: String, c: Color| -> El<'a> { container(t(s, 13.0, style::REGULAR, c)).padding([12, 4]).into() };
        let body: El<'a> = match (&n.error, &n.results) {
            (Some(e), _) => note(e.clone(), p.red_dark),
            _ if n.searching => note("Searching…".into(), p.black_50),
            (None, Some(r)) if r.is_empty() => note(format!("No Keybase users match \"{}\".", n.query.trim()), p.black_50),
            (None, Some(r)) => {
                let rows = r.iter().map(|h| -> El<'a> {
                    let picked = n.picked.contains(&h.username);
                    let mut who = column![t(&h.username, 14.0, style::BOLD, if picked { p.black_50 } else { p.blue_dark })];
                    if let Some(f) = &h.full_name {
                        who = who.push(t(f, 13.0, style::REGULAR, p.black_50).wrapping(Wrapping::None));
                    }
                    let mut line = row![avatar(p, &h.username, 32.0, false), container(who).width(Fill).clip(true)]
                        .spacing(10)
                        .align_y(Alignment::Center);
                    if picked {
                        line = line.push(t("Added", 12.0, style::SEMIBOLD, p.black_50));
                    }
                    button(line.padding([6, 8]))
                        .width(Fill)
                        .padding(0)
                        .on_press_maybe((!picked && !n.starting).then(|| Msg::Pick(h.username.clone())))
                        .style(style::plain(Some(p.blue_grey)))
                        .into()
                });
                thin_scroll(scrollable(Column::with_children(rows)).height(Fill), p).into()
            }
            (None, None) => note("Search for people by their Keybase username or full name.".into(), p.black_50),
        };
        let hint = if n.picked.is_empty() {
            String::new()
        } else {
            "Keep adding people, or click Start when done.".into()
        };
        let start_label = if n.starting { "Starting…" } else { "Start" };
        column![
            t("New chat", 20.0, style::BOLD, p.black),
            chips,
            search,
            container(body).height(280).width(Fill),
            row![
                t(hint, 12.0, style::REGULAR, p.black_50).width(Fill),
                button(t("Cancel", 14.0, style::SEMIBOLD, p.blue_dark))
                    .padding([8, 20])
                    .on_press_maybe((!n.starting).then_some(Msg::NewChat(false)))
                    .style(style::btn(p, Btn::Secondary)),
                button(t(start_label, 14.0, style::SEMIBOLD, Color::WHITE))
                    .padding([8, 24])
                    .on_press_maybe((!n.picked.is_empty() && !n.starting).then_some(Msg::StartChat))
                    .style(style::btn(p, Btn::Primary)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(12)
        .width(460)
        .into()
    }

    fn delete_view<'a>(&self) -> El<'a> {
        let p = self.pal();
        column![
            t("Delete this message?", 18.0, style::BOLD, p.black),
            t("It will be deleted for everyone in the conversation.", 14.0, style::REGULAR, p.black_50),
            row![
                space::horizontal(),
                button(t("Cancel", 14.0, style::SEMIBOLD, p.blue_dark)).padding([8, 24]).on_press(Msg::CancelDelete).style(style::btn(p, Btn::Secondary)),
                button(t("Delete", 14.0, style::SEMIBOLD, Color::WHITE)).padding([8, 24]).on_press(Msg::ConfirmDelete).style(style::btn(p, Btn::Danger)),
            ]
            .spacing(8),
        ]
        .spacing(16)
        .into()
    }

    /// Emoji picker: common emoji, or shortcode search.
    fn picker_view<'a>(&'a self, target: MsgId) -> El<'a> {
        let p = self.pal();
        let q = self.picker_query.trim().trim_matches(':').to_lowercase();
        let found: Vec<(String, String)> = if q.is_empty() {
            COMMON_EMOJI
                .iter()
                .filter_map(|c| Some((emojis::get_by_shortcode(c)?.as_str().to_string(), c.to_string())))
                .collect()
        } else {
            let mut v: Vec<(String, String)> = emojis::iter()
                .filter_map(|e| Some((e, e.shortcodes().find(|s| s.contains(&q))?)))
                .map(|(e, s)| (e.as_str().to_string(), s.to_string()))
                .collect();
            v.sort_by_key(|(_, s)| (!s.starts_with(&q), s.len()));
            v.truncate(PICKER_MAX);
            v
        };
        let grid = row(found.into_iter().map(|(glyph, code)| {
            button(container(t(glyph, 22.0, style::EMOJI, p.black)).center(32))
                .padding(0)
                .on_press(Msg::React(target, format!(":{code}:")))
                .style(style::plain(Some(p.blue_grey)))
                .into()
        }))
        .spacing(2)
        .wrap();
        let search = text_input("Search emoji (e.g. tada)", &self.picker_query)
            .id(PICKER_ID)
            .on_input(Msg::PickerQuery)
            .size(14)
            .font(style::REGULAR)
            .padding([6, 8])
            .style(style::input(p));
        column![search, scrollable(grid).height(220)].spacing(8).width(320).into()
    }

    fn main_view(&self) -> El<'_> {
        let p = self.pal();
        let main: El<'_> = row![self.tab_bar(), self.inbox_view(), vline(p.black_10), self.conversation_view()].into();
        if let Some((_, target)) = &self.picker {
            return self.modal(main, self.picker_view(*target), Msg::ClosePicker);
        }
        if self.confirm_delete.is_some() {
            return self.modal(main, self.delete_view(), Msg::CancelDelete);
        }
        if self.settings {
            return self.modal(main, self.settings_view(), Msg::ToggleSettings);
        }
        if let Some(n) = &self.new_chat {
            return self.modal(main, self.new_chat_view(n), Msg::NewChat(false));
        }
        if let Some(d) = &self.files.dialog {
            return self.modal(main, self.attach_dialog(d), Msg::Attach(AttachMsg::Cancel));
        }
        if !self.about {
            return main;
        }
        let mut col = column![t("About security", 20.0, style::BOLD, p.black)].spacing(10);
        for line in ABOUT {
            col = col.push(
                row![t("•", 14.0, style::BOLD, p.blue), t(line, 14.0, style::REGULAR, p.black).width(Fill)].spacing(8),
            );
        }
        col = col.push(
            row![
                space::horizontal(),
                button(t("Close", 14.0, style::SEMIBOLD, Color::WHITE))
                    .padding([8, 24])
                    .on_press(Msg::ToggleAbout)
                    .style(style::btn(p, Btn::Primary)),
            ],
        );
        let dialog = container(col).max_width(560)
            .padding(24)
            .style(style::rounded(p.white, 8.0, Some(p.black_10)));
        let shade = Color { a: 0.5, ..Color::BLACK };
        iced::widget::stack![
            main,
            iced::widget::opaque(
                iced::widget::mouse_area(container(dialog).center(Fill).style(style::bg(shade))).on_press(Msg::ToggleAbout)
            ),
        ]
        .into()
    }

    fn tab_bar(&self) -> El<'_> {
        let p = self.pal();
        let tab = |ic: Icon, label: &'static str, selected: bool, msg: Msg, badge: u32| -> El<'_> {
            let fg = if selected { Color::WHITE } else { p.tab_label };
            let mut content = row![
                container(if selected { space().width(3).height(24) } else { space().width(3) })
                    .style(style::rounded(if selected { Color::WHITE } else { Color::TRANSPARENT }, 2.0, None)),
                space().width(21),
                icon(ic, 24.0, fg),
                space().width(12),
                t(label, 13.0, style::SEMIBOLD, fg).width(Fill),
            ]
            .align_y(Alignment::Center)
            .height(40);
            if badge > 0 {
                let n = if badge > 99 { "99+".to_string() } else { badge.to_string() };
                content = content.push(
                    container(t(n, 11.0, style::BOLD, Color::WHITE)).padding([0, 6]).style(style::rounded(p.orange, 9.0, None)),
                );
                content = content.push(space().width(12));
            }
            button(content)
                .padding(0)
                .width(Fill)
                .on_press(msg)
                .style(style::plain(Some(Color { a: 0.2, ..p.blue })))
                .into()
        };
        // Badge: the server's count of unread messages that notify on desktop (as the official badger).
        let unread: u32 = self.inbox.data.iter().flatten().map(|c| c.unread_count).sum();
        let selected_tab = container(tab(Icon::Chat, "Chat", true, Msg::Ignore, unread))
            .style(style::bg(p.tab_selected))
            .width(Fill);
        let header = row![
            avatar(p, &self.me, 32.0, false),
            t(&self.me, 14.0, style::BOLD, if self.dark { p.black } else { Color::WHITE }),
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .padding(Padding { top: 24.0, bottom: 20.0, left: 14.0, right: 8.0 });
        let theme = if self.dark { "Light mode" } else { "Dark mode" };
        container(column![
            header,
            selected_tab,
            space::vertical(),
            tab(Icon::Info, "About security", false, Msg::ToggleAbout, 0),
            tab(Icon::Settings, "Settings", false, Msg::ToggleSettings, 0),
            tab(Icon::Settings, theme, false, Msg::ToggleTheme, 0),
            tab(Icon::Lock, "Lock", false, Msg::Lock, 0),
            space().height(8),
        ])
        .width(TAB_WIDTH)
        .height(Fill)
        .style(style::bg(p.tab_bg))
        .into()
    }

    fn inbox_view(&self) -> El<'_> {
        let p = self.pal();
        let filter = container(
            text_input("Search", &self.filter)
                .on_input(Msg::Filter)
                .icon(text_input::Icon {
                    font: iced::Font::with_name("kb"),
                    code_point: char::from_u32(Icon::Search as u32).unwrap_or(' '),
                    size: Some(14.into()),
                    spacing: 6.0,
                    side: text_input::Side::Left,
                })
                .size(14)
                .font(style::REGULAR)
                .padding([5, 8])
                .style(style::filter_input(p)),
        )
        .width(Fill);
        // The official desktop inbox header: filter plus a small primary "New chat" button.
        let new_chat = button(
            row![icon(Icon::Compose, 12.0, Color::WHITE), t("New chat", 13.0, style::SEMIBOLD, Color::WHITE)]
                .spacing(6)
                .align_y(Alignment::Center),
        )
        .padding([5, 10])
        .on_press(Msg::NewChat(true))
        .style(style::btn(p, Btn::Primary));
        let filter = row![filter, new_chat].spacing(8).align_y(Alignment::Center).padding([8, 8]);

        let error = self.inbox.error.as_ref().filter(|_| !self.inbox.loading()).map(|e| {
            column![
                t(if self.inbox.data.is_some() { "Couldn't refresh your inbox." } else { "Couldn't load your inbox." }, 13.0, style::SEMIBOLD, p.red_dark),
                t(e, 12.0, style::REGULAR, p.black_50),
                button(t("Retry", 13.0, style::SEMIBOLD, p.blue_dark)).on_press(Msg::Resync).style(style::btn(p, Btn::Secondary)),
            ]
            .spacing(8)
            .padding(16)
        });
        let list: El<'_> = match &self.inbox.data {
            Some(convs) => self.inbox_rows(convs),
            None if error.is_some() => space().into(),
            None => container(t("Loading conversations…", 13.0, style::REGULAR, p.black_50)).center_x(Fill).padding(24).into(),
        };
        container(column![filter].push(error).push(list))
            .width(INBOX_WIDTH)
            .height(Fill)
            .style(style::bg(p.blue_grey))
            .into()
    }

    fn inbox_rows<'a>(&'a self, convs: &'a [ConvSummary]) -> El<'a> {
        let p = self.pal();
        let needle = self.filter.to_lowercase();
        let mut visible: Vec<&ConvSummary> =
            convs.iter().filter(|c| display_name(c).to_lowercase().contains(&needle)).collect();
        visible.sort_by_key(|c| std::cmp::Reverse(c.last_ts));
        let (big, small): (Vec<&ConvSummary>, Vec<&ConvSummary>) = visible.into_iter().partition(|c| c.channel.is_some());

        let mut col = Column::new();
        for c in &small {
            col = col.push(self.small_row(c));
        }
        if !big.is_empty() {
            let mut teams: Vec<&str> = big.iter().map(|c| c.name.as_str()).collect();
            teams.sort();
            teams.dedup();
            col = col.push(
                container(row![t("Big teams", 12.0, style::SEMIBOLD, p.black_50), container(hline(p.black_10)).width(Fill)].spacing(8).align_y(Alignment::Center))
                    .padding([12, 12]),
            );
            for team in teams {
                col = col.push(
                    row![avatar(p, team, 24.0, true), t(team, 14.0, style::SEMIBOLD, p.black)]
                        .spacing(10)
                        .align_y(Alignment::Center)
                        .height(32)
                        .padding([0, 12]),
                );
                let mut chans: Vec<&&ConvSummary> = big.iter().filter(|c| c.name == team).collect();
                chans.sort_by(|a, b| a.channel.cmp(&b.channel));
                for c in chans {
                    col = col.push(self.channel_row(c));
                }
            }
        }
        if small.is_empty() && big.is_empty() {
            col = col.push(container(t("No conversations.", 13.0, style::REGULAR, p.black_50)).padding(16));
        }
        thin_scroll(scrollable(col).height(Fill), p).into()
    }

    fn small_row<'a>(&'a self, c: &'a ConvSummary) -> El<'a> {
        let p = self.pal();
        let selected = self.selected.as_ref() == Some(&c.id);
        let bold = c.unread && !selected;
        let (name_c, sub_c) = match (selected, c.unread) {
            (true, _) => (Color::WHITE, Color::WHITE),
            (false, true) => (p.black, p.black),
            (false, false) => (p.black, p.black_50),
        };
        let ts_c = if selected { Color::WHITE } else if c.unread { p.blue_dark } else { p.black_50 };
        let mut top = row![
            container(t(display_name(c), 14.0, if bold { style::BOLD } else { style::SEMIBOLD }, name_c).wrapping(Wrapping::None))
                .width(Fill)
                .clip(true),
            t(inbox_time(c.last_ts), 11.0, if bold { style::BOLD } else { style::REGULAR }, ts_c),
        ]
        .spacing(4)
        .align_y(Alignment::Center);
        if c.unread && !selected {
            top = top.push(container(space()).width(8).height(8).style(style::rounded(p.orange, 4.0, None)));
        }
        let snippet: El<'a> = match &c.error {
            Some(e) => {
                let fg = if selected { Color::WHITE } else { p.red_dark };
                row![icon(Icon::Exclamation, 12.0, fg), t(truncate(e, 60), 13.0, style::REGULAR, fg).wrapping(Wrapping::None)]
                    .spacing(4)
                    .align_y(Alignment::Center)
                    .into()
            }
            None => t(truncate(&c.snippet, 60), 13.0, style::REGULAR, sub_c).wrapping(Wrapping::None).into(),
        };
        let snippet = container(snippet).width(Fill).clip(true);
        let ava = if c.is_team {
            avatar(p, &c.name, 48.0, true)
        } else {
            let first = c.participants.iter().find(|u| **u != self.me).map_or(c.name.as_str(), |s| s.as_str());
            avatar(p, first, 48.0, false)
        };
        let content = row![ava, column![top, snippet].spacing(2).width(Fill)]
            .spacing(12)
            .align_y(Alignment::Center)
            .height(56)
            .padding([0, 12]);
        let hover = if selected { None } else { Some(p.blue_grey_dark) };
        button(content)
            .padding(0)
            .width(Fill)
            .on_press(Msg::Select(c.id.clone()))
            .style(move |th, st| {
                let mut s = style::plain(hover)(th, st);
                if selected {
                    s.background = Some(p.blue.into());
                }
                s
            })
            .into()
    }

    fn channel_row<'a>(&'a self, c: &'a ConvSummary) -> El<'a> {
        let p = self.pal();
        let selected = self.selected.as_ref() == Some(&c.id);
        let fg = if selected { Color::WHITE } else if c.unread { p.black } else { p.black_50 };
        let font = if c.unread && !selected { style::BOLD } else { style::SEMIBOLD };
        let mut r = row![t(format!("#{}", c.channel.as_deref().unwrap_or("")), 14.0, font, fg).width(Fill)]
            .align_y(Alignment::Center)
            .height(24)
            .padding(Padding { left: 46.0, right: 12.0, ..Padding::ZERO });
        if c.unread && !selected {
            r = r.push(container(space()).width(8).height(8).style(style::rounded(p.orange, 4.0, None)));
        }
        let hover = if selected { None } else { Some(p.blue_grey_dark) };
        button(r)
            .padding(0)
            .width(Fill)
            .on_press(Msg::Select(c.id.clone()))
            .style(move |th, st| {
                let mut s = style::plain(hover)(th, st);
                if selected {
                    s.background = Some(p.blue.into());
                }
                s
            })
            .into()
    }

    // ---------- conversation ----------

    fn banners(&self) -> El<'_> {
        let p = self.pal();
        let bar = |msg: String, bgc: Color, fg: Color, close: bool| -> El<'_> {
            let mut r = row![t(msg, 13.0, style::SEMIBOLD, fg).width(Fill)].align_y(Alignment::Center);
            if close {
                r = r.push(button(icon(Icon::Close, 12.0, fg)).on_press(Msg::DismissBanner).style(style::plain(None)));
            }
            container(r).padding([6, 16]).width(Fill).style(style::bg(bgc)).into()
        };
        let mut col = Column::new();
        if let Some(e) = &self.banner {
            col = col.push(bar(e.clone(), p.red, Color::WHITE, true));
        }
        match self.connection {
            Connection::Connected => {}
            Connection::Connecting => col = col.push(bar("Connecting to Keybase…".into(), p.blue_grey_dark, p.black_50, false)),
            Connection::Offline => {
                col = col.push(bar("You are offline. Trying to reconnect…".into(), p.yellow, p.brown_75, false))
            }
        }
        col.into()
    }

    fn conversation_view(&self) -> El<'_> {
        let p = self.pal();
        let banners = self.banners();
        let Some(id) = &self.selected else {
            let empty = container(
                column![icon(Icon::Chat, 64.0, p.black_10), t("All caught up! Pick a conversation.", 14.0, style::SEMIBOLD, p.black_35)]
                    .spacing(16)
                    .align_x(Alignment::Center),
            )
            .center(Fill);
            return column![].push(banners).push(empty).into();
        };
        let conv = self.conv(id);
        let title = conv.map(display_name).unwrap_or_default();
        let subtitle = match conv {
            Some(c) if c.is_team => "Team conversation".to_string(),
            Some(c) => c.participants.iter().filter(|u| **u != self.me).cloned().collect::<Vec<_>>().join(", "),
            None => String::new(),
        };
        let header = container(
            column![t(title, 15.0, style::BOLD, p.black), t(subtitle, 12.0, style::REGULAR, p.black_50)].spacing(0),
        )
        .padding([8, 16])
        .height(52)
        .align_y(Alignment::Center)
        .width(Fill);

        let thread = self.threads.get(id);
        let outbox = self.outboxes.get(id).map_or(&[][..], |v| v.as_slice());
        let body: El<'_> = match (conv.and_then(|c| c.error.as_ref()), thread) {
            (Some(e), _) => error_panel(p, "This conversation couldn't be verified.", e, Msg::Resync),
            (None, Some(Thread { msgs: Loadable { data: Some(msgs), error, .. }, new_after, .. })) => {
                let mut col = Column::new();
                if let Some(e) = error {
                    col = col.push(
                        container(
                            row![
                                t(format!("Couldn't refresh: {e}"), 12.0, style::SEMIBOLD, p.red_dark).width(Fill),
                                button(t("Retry", 12.0, style::BOLD, p.blue_dark))
                                    .padding(0)
                                    .on_press(Msg::RetryThread(id.clone()))
                                    .style(style::plain(None)),
                            ]
                            .align_y(Alignment::Center),
                        )
                        .padding([4, 16]),
                    );
                }
                col.push(self.thread_view(id, msgs, outbox, *new_after)).push(self.composer(id, conv)).into()
            }
            (None, Some(Thread { msgs: Loadable { error: Some(e), .. }, .. })) if !thread.is_some_and(|t| t.msgs.loading()) => {
                error_panel(p, "This conversation couldn't be loaded.", e, Msg::RetryThread(id.clone()))
            }
            (None, _) => container(t("Loading messages…", 13.0, style::REGULAR, p.black_50)).center(Fill).into(),
        };
        column![header, hline(p.black_10)].push(banners).push(body).into()
    }

    fn thread_view<'a>(
        &'a self,
        id: &'a ConvId,
        msgs: &'a [ChatMessage],
        outbox: &'a [Outgoing],
        new_after: Option<MsgId>,
    ) -> El<'a> {
        let p = self.pal();
        let mut col = Column::new().padding(Padding { top: 16.0, bottom: 8.0, ..Padding::ZERO });
        if let Some(th) = self.threads.get(id) {
            let note: Option<El<'a>> = if th.older_loading {
                Some(t("Loading older messages…", 12.0, style::REGULAR, p.black_50).into())
            } else if let Some(e) = &th.older_error {
                Some(
                    row![
                        t(format!("Couldn't load older messages: {e}"), 12.0, style::SEMIBOLD, p.red_dark),
                        button(t("Retry", 12.0, style::BOLD, p.blue_dark)).padding(0).on_press(Msg::LoadOlder(id.clone())).style(style::plain(None)),
                    ]
                    .spacing(8)
                    .into(),
                )
            } else if !th.more {
                Some(t("This is the beginning of the conversation.", 12.0, style::REGULAR, p.black_35).into())
            } else {
                None
            };
            if let Some(n) = note {
                col = col.push(container(n).center_x(Fill).padding([4, 0]));
            }
        }
        let mut prev: Option<&ChatMessage> = None;
        let mut orange_done = false;
        // Deleted messages disappear, as in the official client.
        for m in msgs.iter().filter(|m| m.body != Body::Deleted) {
            let new_day = prev.is_none_or(|q| local(q.ts).date_naive() != local(m.ts).date_naive());
            if new_day {
                col = col.push(
                    container(t(day_label(m.ts), 12.0, style::SEMIBOLD, p.black_50)).center_x(Fill).padding([8, 0]),
                );
            }
            let orange = !orange_done && new_after.is_some_and(|n| m.id > n) && m.sender != self.me;
            if orange {
                orange_done = true;
                col = col.push(
                    row![container(hline(p.orange)).width(Fill), t("NEW", 10.0, style::BOLD, p.orange)]
                        .spacing(6)
                        .align_y(Alignment::Center)
                        .padding([2, 16]),
                );
            }
            let show_author =
                new_day || orange || prev.is_none_or(|q| q.sender != m.sender || m.ts - q.ts > 10 * 60_000);
            col = col.push(self.message_row(m, show_author));
            prev = Some(m);
        }
        let mut first = prev.is_none_or(|q| q.sender != self.me);
        for o in outbox {
            let mut c = Column::new();
            if let Some(r) = o.reply_to {
                c = c.push(self.reply_quote(&self.quote_of(id, r)));
            }
            c = c.push(self.markdown(&o.text, self.channels(), p.black_35, false));
            if let Some(e) = &o.error {
                c = c.push(
                    row![
                        t(format!("Failed to send: {e}"), 12.0, style::SEMIBOLD, p.red_dark),
                        button(t("Retry", 12.0, style::BOLD, p.blue_dark))
                            .padding(0)
                            .on_press(Msg::Resend(id.clone(), o.id))
                            .style(style::plain(None)),
                    ]
                    .spacing(8),
                );
            }
            col = col.push(if std::mem::take(&mut first) {
                self.with_author(&self.me, Local::now().timestamp_millis(), c.into())
            } else {
                container(c).padding(Padding { left: 56.0, right: 16.0, top: 2.0, bottom: 2.0 }).into()
            });
        }
        if let Some(u) = self.uploads_view(id) {
            col = col.push(u);
        }
        // Bottom-anchored: offset 0 is the newest message, and older pages
        // prepended at the top do not move the view.
        let conv = id.clone();
        thin_scroll(scrollable(col).id(THREAD_ID).height(Fill).width(Fill), p)
            .anchor_bottom()
            .on_scroll(move |vp| Msg::Scrolled(conv.clone(), vp))
            .into()
    }

    /// Avatar on the left; username + time on top of the first message body.
    fn with_author<'a>(&self, sender: &str, ts: Timestamp, body: El<'a>) -> El<'a> {
        let p = self.pal();
        let name_c = if sender == self.me { p.black } else { p.blue_dark };
        let name = row![t(sender.to_string(), 13.0, style::BOLD, name_c), t(clock(ts), 11.0, style::REGULAR, p.black_35)]
            .spacing(6)
            .align_y(Alignment::Center);
        row![avatar(p, sender, 32.0, false), column![name, body].width(Fill)]
            .spacing(8)
            .padding(Padding { left: 16.0, right: 16.0, top: 8.0, bottom: 2.0 })
            .into()
    }

    /// Markdown body of a message.
    /// Rendered markdown; `edited` adds the official client's inline "EDITED" after the text.
    fn markdown<'a>(&self, src: &str, channels: bool, color: Color, edited: bool) -> El<'a> {
        let p = self.pal();
        let blocks = markdown::parse(src, channels);
        let big = markdown::emoji_only(&blocks);
        let me = self.me.clone();
        let spans = move |inl: &[Inline]| -> Vec<Span<'static, String>> {
            inl.iter()
                .map(|i| match i {
                    Inline::Text(t, st) => {
                        let font = if st.bold { style::BOLD } else if st.italic { style::ITALIC } else { style::REGULAR };
                        span(t.clone()).font(font).color(color).strikethrough(st.strike).size(if big { 32.0 } else { 14.0 })
                    }
                    Inline::Code(c) => span(c.clone())
                        .font(style::MONO)
                        .size(13.0)
                        .color(color)
                        .background(p.black_05)
                        .border(iced::Border { radius: 2.0.into(), width: 1.0, color: p.black_10 })
                        .padding([0, 3]),
                    Inline::Link(u, st) => span(u.clone())
                        .font(if st.bold { style::BOLD } else { style::REGULAR })
                        .color(p.blue_dark)
                        .underline(true)
                        .link(u.clone()),
                    Inline::Mention(n) => {
                        let you = *n == me || n == "here" || n == "channel" || n == "everyone";
                        span(format!("@{n}"))
                            .font(style::SEMIBOLD)
                            .color(if you { p.black } else { p.blue_dark })
                            .background(if you { p.yellow_alt } else { p.blue_lighter2 })
                            .border(iced::Border { radius: 2.0.into(), ..Default::default() })
                            .padding([0, 2])
                    }
                    Inline::Channel(c) => span(format!("#{c}")).font(style::SEMIBOLD).color(p.blue_dark),
                    Inline::Emoji(e) => span(e.clone()).font(style::EMOJI).size(if big { 32.0 } else { 15.0 }),
                    Inline::LineBreak => span("\n"),
                })
                .collect()
        };
        let edited_span = || span("  EDITED".to_string()).font(style::SEMIBOLD).size(10.0).color(p.black_20);
        let para = |inl: &[Inline], suffix: bool| -> El<'a> {
            let mut sp = spans(inl);
            if suffix {
                sp.push(edited_span());
            }
            rich_text(sp).size(14).on_link_click(Msg::OpenUrl).width(Fill).into()
        };
        let suffix_inline = edited && matches!(blocks.last(), Some(Block::Para(_)));
        let mut col = Column::new().spacing(4);
        for (i, b) in blocks.iter().enumerate() {
            let last = i + 1 == blocks.len();
            col = col.push(match b {
                Block::Para(inl) => para(inl, last && suffix_inline),
                Block::Code(code) => container(text(code.clone()).font(style::MONO).size(13).color(color))
                    .padding([6, 8])
                    .width(Fill)
                    .style(style::rounded(p.black_05, 4.0, Some(p.black_10)))
                    .into(),
                Block::Quote(inl) => row![
                    container(space()).width(3).height(Length::Fill).style(style::rounded(p.black_20, 1.5, None)),
                    para(inl, false),
                ]
                .spacing(8)
                .height(Length::Shrink)
                .into(),
            });
        }
        if edited && !suffix_inline {
            col = col.push(rich_text(vec![edited_span()]));
        }
        col.into()
    }

    /// The quoted parent of a reply, above the message (or the composer).
    /// The quote of message `r` of the loaded thread `conv` (with its verification warning).
    fn quote_of(&self, conv: &ConvId, r: MsgId) -> ReplyRef {
        let m = self.threads.get(conv).and_then(|t| t.msgs.data.as_ref()?.iter().find(|m| m.id == r));
        ReplyRef {
            id: r,
            parent: m.and_then(|m| match &m.body {
                Body::Text(t) => Some((m.sender.clone(), t.clone())),
                Body::Attachment(a) => {
                    Some((m.sender.clone(), format!("[attachment: {}]", if a.title.is_empty() { &a.filename } else { &a.title })))
                }
                _ => None,
            }),
            warnings: match m.map(|m| &m.verification) {
                Some(Verification::Warning(w)) => vec![w.clone()],
                _ => vec![],
            },
        }
    }

    fn reply_quote<'a>(&self, r: &ReplyRef) -> El<'a> {
        let p = self.pal();
        let inner: El<'a> = match &r.parent {
            Some((who, txt)) => {
                let mut c = column![
                    row![avatar(p, who, 16.0, false), t(who.clone(), 12.0, style::BOLD, p.black)].spacing(4).align_y(Alignment::Center),
                    t(truncate(txt, 120), 13.0, style::REGULAR, p.black_50).wrapping(Wrapping::None),
                ]
                .spacing(2);
                for w in &r.warnings {
                    c = c.push(
                        row![icon(Icon::Exclamation, 10.0, p.brown_75), t(truncate(w, 120), 11.0, style::SEMIBOLD, p.brown_75).wrapping(Wrapping::None)]
                            .spacing(4)
                            .align_y(Alignment::Center),
                    );
                }
                c.into()
            }
            None => t("The original message is unavailable.", 13.0, style::REGULAR, p.black_35).into(),
        };
        row![container(space()).width(3).height(Length::Fill).style(style::rounded(p.black_20, 1.5, None)), container(inner).clip(true)]
            .spacing(8)
            .height(Length::Shrink)
            .into()
    }

    fn channels(&self) -> bool {
        self.selected.as_ref().and_then(|id| self.conv(id)).is_some_and(|c| c.is_team)
    }

    fn message_row<'a>(&'a self, m: &'a ChatMessage, show_author: bool) -> El<'a> {
        let p = self.pal();
        let mut body = Column::new();
        if let Some(r) = &m.reply_to {
            body = body.push(container(self.reply_quote(r)).padding(Padding { bottom: 4.0, ..Padding::ZERO }));
        }
        let content: El<'a> = match &m.body {
            Body::Text(s) => self.markdown(s, self.channels(), p.black, m.edited),
            Body::Placeholder(s) => t(s.as_str(), 14.0, style::REGULAR, p.black_50).into(),
            Body::Attachment(a) => match &self.selected {
                Some(conv) => self.attachment_view(conv, m.id, a),
                None => space().into(),
            },
            Body::Deleted => t("This message was deleted.", 14.0, style::REGULAR, p.black_35).into(),
        };
        body = body.push(content);
        if let Verification::Warning(w) = &m.verification {
            body = body.push(
                container(
                    row![icon(Icon::Exclamation, 11.0, p.brown_75), t(w.as_str(), 11.0, style::SEMIBOLD, p.brown_75)]
                        .spacing(4)
                        .align_y(Alignment::Center),
                )
                .padding([2, 6])
                .style(style::rounded(p.yellow, 3.0, None)),
            );
        }
        if !m.reactions.is_empty() {
            body = body.push(self.reactions(m.id, &m.reactions));
        }
        let body = body.spacing(3);
        let hovered = self.hovered == Some(m.id);
        let actions = self.message_actions(m, hovered);
        let main: El<'a> = if show_author {
            self.with_author(&m.sender, m.ts, body.into())
        } else {
            container(body).padding(Padding { left: 56.0, right: 16.0, top: 2.0, bottom: 2.0 }).width(Fill).into()
        };
        let line = row![container(main).width(Fill), actions].align_y(Alignment::Start);
        let bgc = if hovered { p.blue_grey } else { Color::TRANSPARENT };
        mouse_area(container(line).width(Fill).style(style::bg(bgc)))
            .on_enter(Msg::Hover(m.id))
            .on_exit(Msg::Unhover(m.id))
            .into()
    }

    /// React / reply / edit / delete, shown while the message is hovered (a
    /// same-sized blank otherwise, so nothing reflows).
    fn message_actions<'a>(&self, m: &ChatMessage, visible: bool) -> El<'a> {
        let p = self.pal();
        let own_text = m.sender == self.me && matches!(m.body, Body::Text(_));
        let mut acts: Vec<(Icon, Msg)> = Vec::new();
        if matches!(m.body, Body::Text(_) | Body::Placeholder(_) | Body::Attachment(_)) && !m.sender.is_empty() {
            acts.push((Icon::Reacji, Msg::OpenPicker(m.id)));
            acts.push((Icon::Reply, Msg::StartReply(m.id)));
        }
        if own_text {
            acts.push((Icon::Edit, Msg::StartEdit(m.id)));
        }
        if m.sender == self.me && !matches!(m.body, Body::Deleted) {
            acts.push((Icon::Trash, Msg::AskDelete(m.id)));
        }
        let w = 28.0 * 4.0 + 12.0;
        if !visible || acts.is_empty() {
            return space().width(w).into();
        }
        let buttons = acts.into_iter().map(|(ic, msg)| {
            button(container(icon(ic, 14.0, p.black_50)).center(24))
                .padding(2)
                .on_press(msg)
                .style(style::plain(Some(p.black_05)))
                .into()
        });
        container(
            container(row(buttons).spacing(2)).padding(2).style(style::rounded(p.white, 4.0, Some(p.black_10))),
        )
        .width(w)
        .align_x(Alignment::End)
        .padding(Padding { top: 4.0, right: 12.0, ..Padding::ZERO })
        .into()
    }

    /// Reaction pills: click to add or remove ours (ours are highlighted).
    fn reactions<'a>(&self, id: MsgId, rs: &'a [(String, Vec<String>)]) -> El<'a> {
        let p = self.pal();
        let pills = rs.iter().map(|(emoji, users)| {
            let mine = users.contains(&self.me);
            let (bgc, border) = if mine { (p.blue_lighter_20, p.blue) } else { (p.white, p.black_10) };
            button(
                container(
                    row![t(emoji_glyph(emoji), 13.0, style::EMOJI, p.black), t(users.len().to_string(), 12.0, style::BOLD, p.black_50)]
                        .spacing(4)
                        .align_y(Alignment::Center),
                )
                .padding([1, 8])
                .style(style::rounded(bgc, 12.0, Some(border))),
            )
            .padding(0)
            .on_press(Msg::React(id, emoji.clone()))
            .style(style::plain(None))
            .into()
        });
        let add = button(
            container(icon(Icon::Reacji, 13.0, p.black_50)).padding([3, 8]).style(style::rounded(p.white, 12.0, Some(p.black_10))),
        )
        .padding(0)
        .on_press(Msg::OpenPicker(id))
        .style(style::plain(None));
        row(pills).push(add).spacing(4).wrap().into()
    }

    fn composer<'a>(&'a self, id: &'a ConvId, conv: Option<&'a ConvSummary>) -> El<'a> {
        let p = self.pal();
        let hint = match conv {
            Some(c) if c.channel.is_some() => format!("Write in @{}#{}", c.name, c.channel.as_deref().unwrap_or("")),
            Some(c) if c.is_team => format!("Write in @{}", c.name),
            Some(c) => {
                let others: Vec<&String> = c.participants.iter().filter(|u| **u != self.me).collect();
                match others.as_slice() {
                    [] => "Message yourself".into(),
                    [o] => format!("Message @{o}"),
                    _ => "Message group".into(),
                }
            }
            None => "Write a message".into(),
        };
        let Some(content) = self.drafts.get(id) else { return space().into() };
        let compose = self.compose.get(id).copied();
        let empty = content.text().trim().is_empty();
        let editor = text_editor(content)
            .id(COMPOSER_ID)
            .placeholder(hint)
            .on_action(Msg::Edit)
            .key_binding(composer_keys(empty, compose.is_some()))
            .font(style::REGULAR)
            .size(14)
            .padding(Padding { top: 6.0, bottom: 4.0, left: 6.0, right: 6.0 })
            .max_height(160)
            .style(style::editor(p));
        let mut col = Column::new();
        let bar = |label: El<'a>| -> El<'a> {
            container(
                row![
                    container(label).width(Fill).clip(true),
                    button(icon(Icon::Close, 12.0, p.black_50)).on_press(Msg::CancelCompose).style(style::plain(None)),
                ]
                .align_y(Alignment::Center),
            )
            .padding([4, 8])
            .style(style::rounded(p.blue_grey, 4.0, None))
            .into()
        };
        match compose {
            Some(Compose::Edit(_)) => col = col.push(bar(t("Editing message — Esc to cancel", 12.0, style::SEMIBOLD, p.blue_dark).into())),
            Some(Compose::Reply(r)) => {
                col = col.push(bar(column![
                    t("Replying to", 11.0, style::SEMIBOLD, p.black_50),
                    self.reply_quote(&self.quote_of(id, r)),
                ].spacing(2).into()));
            }
            None => {}
        }
        let border = if matches!(compose, Some(Compose::Edit(_))) { p.blue } else { p.black_20 };
        let boxed = container(row![self.attach_button(), editor].spacing(2).align_y(Alignment::Center))
            .padding(2)
            .style(style::rounded(p.white, 4.0, Some(border)));
        let typers: Vec<String> = self.typing.get(id).map(|v| v.iter().map(|(u, _)| u.clone()).collect()).unwrap_or_default();
        let hints: El<'a> = if typers.is_empty() {
            t("*bold*  _italics_  `code`  >quote    Shift+Enter for a new line", 11.0, style::REGULAR, p.black_35).into()
        } else {
            t(typing_text(&typers), 11.0, style::SEMIBOLD, p.black_50).into()
        };
        col.push(boxed)
            .push(container(hints).padding([2, 4]))
            .spacing(4)
            .padding(Padding { left: 16.0, right: 16.0, top: 4.0, bottom: 6.0 })
            .into()
    }
}
