//! Views, laid out after the official desktop client (shared/chat/*,
//! shared/router-v2/tab-bar.*).

use jiff::Zoned;
use iced::widget::text::Wrapping;
use iced::widget::text::Span;
use iced::widget::{
    Column, button, checkbox, column, container, mouse_area, pick_list, rich_text, row, scrollable, space,
    radio, span, stack, text, text_editor, text_input, tooltip,
};
use iced::{Alignment, Color, Element, Fill, Length, Padding};

use crate::app::*;
use crate::backend::*;
use crate::markdown::{self, Block, Inline};
use crate::selectable::selectable;
use crate::style::{self, Btn, Icon, Pal, icon};
use crate::teams::{ADD_MEMBER_ID, Confirm, DIALOG_NAME_ID, DialogKind, Info, InfoTab, TeamDialog, TeamMsg};

mod add_device;
mod attach;
pub(crate) use attach::{MAX_PREVIEW, fit};
mod device_login;
mod highlight;
mod people;
mod profile_follows;
mod full_name;
mod picker;
mod reacji;
mod scheduled;
mod search;
mod secret;
mod signup;
mod team_join;
mod window_shortcuts;
#[cfg(test)]
mod channel_settings_tests;
#[cfg(test)]
mod formatting_tests;
#[cfg(test)]
mod nav_attention_tests;
#[cfg(test)]
mod inbox_identity_tests;
#[cfg(test)]
mod inbox_visibility_tests;
use people::to_profile;

pub(crate) type El<'a> = Element<'a, Msg>;

pub(crate) const MODAL_ID: &str = "app-modal";

const TAB_WIDTH: f32 = 160.0;
const INBOX_WIDTH: f32 = 260.0;
const INFO_WIDTH: f32 = 320.0;
/// A message action button (square); the bar is this plus 2 px, which must not exceed the
/// shortest message row (one 14 px line: 18.2 px plus 4 px of padding).
const ACTION_PX: f32 = 20.0;
/// Most actions a message can have.
const MAX_ACTIONS: f32 = 7.0;
/// The column reserved at the right of every message row for the action bar.
const ACTIONS_W: f32 = ACTION_PX * MAX_ACTIONS + 2.0 * (MAX_ACTIONS - 1.0) + 2.0 + 12.0;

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
/// The letter avatar (until, or instead of, a profile picture).
pub(crate) fn letter_avatar<'a>(p: Pal, name: &str, size: f32, square: bool) -> El<'a> {
    let initial = name.chars().find(|c| c.is_alphanumeric()).unwrap_or('?').to_uppercase().to_string();
    let radius = if square { size / 4.0 } else { size / 2.0 };
    container(t(initial, size * 0.45, style::BOLD, Color::WHITE))
        .center(size)
        .style(style::rounded(p.avatar(name), radius, None))
        .into()
}

/// `ts` in the system's local time zone.
pub(crate) fn local(ts: Timestamp) -> Zoned {
    jiff::Timestamp::from_millisecond(ts)
        .unwrap_or_default()
        .to_zoned(jiff::tz::TimeZone::system())
}

/// The local calendar date of `ts` in time zone `tz`.
pub(crate) fn local_date(tz: &jiff::tz::TimeZone, ts: Timestamp) -> jiff::civil::Date {
    tz.to_datetime(jiff::Timestamp::from_millisecond(ts).unwrap_or_default()).date()
}

/// Whole calendar days from `d` to `now` (local dates).
fn days_ago(d: &Zoned, now: &Zoned) -> i32 {
    d.date().until(now.date()).map_or(0, |s| s.get_days())
}

/// Milliseconds since the Unix epoch, now.
pub(crate) fn now_ms() -> Timestamp {
    jiff::Timestamp::now().as_millisecond()
}

fn clock(ts: Timestamp) -> String {
    local(ts).strftime("%-I:%M %p").to_string()
}

/// Inbox timestamp, like formatTimeForConversationList.
fn inbox_time(ts: Timestamp) -> String {
    let (d, now) = (local(ts), Zoned::now());
    match days_ago(&d, &now) {
        0 => clock(ts),
        1..=6 => d.strftime("%a").to_string(),
        _ if d.year() == now.year() => d.strftime("%b %-d").to_string(),
        _ => d.strftime("%b %-d, %Y").to_string(),
    }
}

fn day_label(ts: Timestamp) -> String {
    let (d, now) = (local(ts), Zoned::now());
    match days_ago(&d, &now) {
        0 => "Today".into(),
        1 => "Yesterday".into(),
        2..=6 => d.strftime("%A").to_string(),
        _ if d.year() == now.year() => d.strftime("%A, %B %-d").to_string(),
        _ => d.strftime("%B %-d, %Y").to_string(),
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

const ABOUT: [&str; 14] = [
    "At login this computer becomes a new device of your account, signed in by your paper key or by another of your devices after the two exchange a one-time secret phrase (its keys never leave the encrypted vault; the phrase is never kept, and the paper key only until this device is on your sigchain). A device signed in with a paper key is a normal device. The other device must be a current device of your account in Keybase's signed Merkle tree. This app can also approve a new device (Devices → Add a device): nothing is signed before you confirm its name. It never revokes the device you are using; do that from another device after logging out.",
    "Accounts created here (and on phones) have a random password that nobody knows: no password exists, so new devices sign in, and a lost account is recovered, only with a paper key or another of your devices. A paper key is a full key to your account (anyone who has it can add devices and read everything), so this app never keeps it; keep it offline. If you lose a computer, revoke just that device from another device or from a new one signed in with your paper key: the paper key was never on the lost computer, so it stays valid. Revoking a device stops its keys; messages it sent before stay readable, marked as sent from a revoked device.",
    "Users and teams are anchored in Keybase's signed Merkle tree: the root is checked against Keybase's pinned key, and every newer root must link back to the last one stored in your vault. Pins from first use are kept as defence in depth. Identity proofs are checked in the background as the official client does (PVL), and followed users whose proofs broke are flagged. Profiles also show follower/following counts and clickable lists. These are server display data; opening a person runs the usual identity checks. Teams are audited in the background against the tree's history and for keys boxed to members' current keys, as the official client does; a failed audit is shown on the team, and keys are rotated when a box audit or the server asks for it. The hidden team chain's length is stated by the server, as in the official client.",
    "One app password unlocks all your accounts on this computer. It protects an encrypted key vault holding a separate random key for each account's encrypted vault. Each account keeps its own message cache and vault containing its device keys (or the paper key in paper-key-only mode), ephemeral keys for exploding messages, pins, the last Merkle root, private settings and cache key. The account selector keeps usernames and random storage identifiers outside the vault; appearance and search preferences are also plaintext. Saved attachments are written to the files you choose.",
    "Click your name at the top left to switch accounts or add one. Accounts stay connected together and deliver notifications while the app is unlocked; an orange dot and unread badges show activity in other accounts. Locking locks every account; signing out affects only the selected account. The theme and app password are shared; Settings → App security changes that password. Notification privacy, cache and avatar fetching are per account. Group-chat notification settings synchronize desktop/mobile choices with Keybase.",
    "Messages of the conversations you open are kept in an encrypted message cache next to the vault (on by default, at most 1 GiB), so they reopen at once and can be searched without downloading them again. Exploding messages are never stored in the message cache. Deleted and edited-away text is removed from it, and text past the conversation's retention is removed at the next sync. Someone who reads the disk learns no message content, only roughly how much is cached per conversation and when it changed. Settings → This computer shows where the vault and the cache are, and turns the cache off (deleting it at once); then received messages are kept in memory only. User-created ordinary drafts, unconfirmed sends, attachment captions and scheduled messages remain in the encrypted account vault until sent or discarded. Exploding unsent work is restored only as a content-free status after lock or restart.",
    "Scheduled texts, including unsent exploding drafts, are encrypted in the current account's vault. The app must be running with that account unlocked to send. Missed times are held for review by default; Settings can enable automatic delivery. Confirmed sends retain unread attention until you read them. An uncertain delivery is checked or retried only when you choose, using the same outgoing identifier; removing its local copy cannot undo a message already delivered. An attempted exploding draft's local copy expires at its earliest preparation deadline.",
    "Every message is authenticated when it is downloaded (signed by the sender's device key, or for exploding messages a MAC between the sender's device and this one); cached messages keep that result. Messages from later-revoked keys are flagged.",
    "Attachments are verified and decrypted like the official client (signed, hash-checked chunks); previews are kept in memory only, and plaintext is written only to the file you choose.",
    "Exploding messages use ephemeral keys as the official client: this device's key secrets are kept only in the vault and deleted on the official schedule (but may linger in old disk blocks until overwritten). Messages explode on time and their text is wiped from memory; they are never written to the message cache, and their content never appears in notifications. Not available in paper-key-only mode.",
    "Profile pictures of the people and teams on screen are looked up on Keybase and downloaded from Keybase's image store, so Keybase and Amazon see whose pictures this computer asks for. They are kept in memory only. Settings → This computer → Show profile pictures turns this off: then none are requested.",
    "A paper key or a device-linking phrase goes to the clipboard only when you click Copy (or copy a selection of it). The clipboard is cleared 60 seconds later, and sooner when the phrase leaves the screen, the app locks or you close it, but only if it still holds the phrase (checked against a salted hash, the app keeps no copy). A clipboard manager may keep its own history.",
    "Join team accepts a team name or a modern Keybase invitation link. Private teams require an admin's approval; open teams and accepted invitations can still need an admin's device online to provide your keys. The app shows membership as pending until it verifies the team chain and chat access. A team admin can also add your Keybase username directly in the Members panel. Invitation details shown before joining are supplied by Keybase, not proof of membership.",
    "Not supported yet: issuing team invitations, accepting email, phone or legacy invitation tokens, creating, renaming or deleting subteams, sending exploding attachments, starting public chats, chats with users who have no per-user key or with social-network identities, and video/audio playback.",
];

/// Reactions arrive as shortcodes; show them as emoji when known (else as they are: a typed
/// emoji, or a bot's text).
fn emoji_glyph(code: &str) -> String {
    crate::emoji::shortcodes_glyph(code).unwrap_or_else(|| code.to_string())
}

/// The picker's names for lifetimes (`set-explode-popup/hooks.tsx`).
fn lifetime_label(secs: u64) -> String {
    match secs {
        30 => "30 seconds".into(),
        300 => "5 minutes".into(),
        3600 => "60 minutes".into(),
        21_600 => "6 hours".into(),
        86_400 => "24 hours".into(),
        259_200 => "3 days".into(),
        604_800 => "7 days".into(),
        s => kbcore::ephemeral::format_short(s as i64 * 1000),
    }
}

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

    /// Chat username styling is a cache lookup; rendering never identifies or fetches users.
    pub(crate) fn chat_username_color(&self, username: &str) -> Color {
        let p = self.pal();
        if username.eq_ignore_ascii_case(&self.me) { p.black }
        else if self.follows_user(username) { p.followed_username }
        else { p.blue_dark }
    }

    /// A notification popup's window: the conversation (or "Keybase") and what the privacy
    /// setting allows, two lines at most. A click opens the conversation.
    pub fn popup_view(&self, window: iced::window::Id) -> El<'_> {
        let p = self.pal();
        let Some(n) = self.popup_of(window) else {
            return container(space()).width(Fill).height(Fill).style(style::bg(p.white)).into();
        };
        let card = container(
            row![
                container(icon(Icon::Chat, 20.0, Color::WHITE))
                    .center(36)
                    .style(style::rounded(p.blue, 18.0, None)),
                column![
                    t(n.title.as_str(), 14.0, style::BOLD, p.black).wrapping(Wrapping::None),
                    container(t(n.body.as_str(), 13.0, style::REGULAR, p.black_50)).max_height(36).clip(true),
                ]
                .spacing(2)
                .width(Fill),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
        )
        .padding([10, 14])
        .width(Fill)
        .height(Fill)
        .clip(true)
        .style(style::rounded(if n.hovered { p.blue_lighter2 } else { p.white }, 0.0, Some(p.black_20)));
        mouse_area(card)
            .on_press(Msg::Popup(PopupMsg::Open(window)))
            .on_enter(Msg::Popup(PopupMsg::Hover(window, true)))
            .on_exit(Msg::Popup(PopupMsg::Hover(window, false)))
            .interaction(iced::mouse::Interaction::Pointer)
            .into()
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
            Screen::Revoked(pg) => {
                let mut content = column![
                    icon(Icon::Exclamation, 32.0, p.red),
                    t("This computer's device was revoked", 21.0, style::BOLD, p.black),
                    t("The account session is locked and its messages and previews have been closed. A copied secret phrase is cleared when the clipboard can still be read and matches it; clipboard managers may keep history. This device cannot be used to access the account again.", 14.0, style::REGULAR, p.black_50),
                    t("Your encrypted local vault is retained. To sign in as a new device with a paper key or another device, you can explicitly remove this revoked local vault. This does not revoke or remove anything on Keybase.", 14.0, style::REGULAR, p.black_50),
                ].spacing(14).max_width(500);
                if pg.confirm {
                    content = content.push(t("Remove this encrypted vault and its cached history from this computer? You will need a paper key or another active device to sign in again.", 14.0, style::BOLD, p.red));
                    content = content.push(row![
                        self.small_btn("Cancel", Btn::Secondary, (!pg.busy).then_some(Msg::Revoked(RevokedMsg::AskForget(pg.token, pg.nonce, false)))),
                        self.small_btn(if pg.busy { "Removing…" } else { "Remove local vault" }, Btn::Danger, (!pg.busy).then_some(Msg::Revoked(RevokedMsg::Forget(pg.token, pg.nonce)))),
                    ].spacing(10));
                } else {
                    content = content.push(self.small_btn("Remove revoked local vault…", Btn::Secondary, Some(Msg::Revoked(RevokedMsg::AskForget(pg.token, pg.nonce, true)))));
                }
                if let Some(e) = &pg.error { content = content.push(t(e, 13.0, style::REGULAR, p.red)); }
                container(content).center(Fill).into()
            }
            Screen::Setup(_) if self.embedded => container(column![t("Preparing account…", 20.0, style::BOLD, p.black), self.small_btn("Retry", Btn::Secondary, Some(Msg::RetryVault))].spacing(16)).center(Fill).into(),
            Screen::Setup(f) => self.setup_view(f),
            Screen::Unlock(_) if self.embedded => container(column![t("This account is locked", 20.0, style::BOLD, p.black), self.small_btn("Unlock account", Btn::Primary, Some(Msg::Submit))].spacing(16)).center(Fill).into(),
            Screen::Unlock(f) => self.unlock_view(f),
            Screen::Login(f) => self.login_view(f),
            Screen::DeviceLink(pg) => self.device_link_view(pg),
            Screen::Signup(pg) => self.signup_view(pg),
            Screen::Finishing { busy, error } => self.finishing_view(*busy, error.as_deref()),
            Screen::Main => window_shortcuts::guard(self.main_view()),
        };
        let body = if matches!(self.screen, Screen::Main) {
            body
        } else {
            column![
                container(column![
                    row![t(crate::APP_NAME, 18.0, style::BOLD, p.black), space::horizontal(),
                        button(t(self.account_label.as_deref().unwrap_or("Accounts"), 14.0, style::SEMIBOLD, p.black)).on_press(Msg::AccountMenu).style(style::plain(Some(p.blue_grey)))
                    ].align_y(Alignment::Center),
                    t(crate::CLIENT_NOTICE, 12.0, style::REGULAR, p.black_50),
                ].spacing(4)).padding([12, 24]).width(Fill),
                body,
            ].into()
        };
        let body = container(body).width(Fill).height(Fill).style(style::bg(p.white));
        // Always a stack, so showing a toast does not rebuild the widget tree under it.
        let toast: El<'_> = match self.toast {
            Some((s, _)) => container(
                container(t(s, 13.0, style::SEMIBOLD, p.white)).padding([6, 14]).style(style::rounded(p.black, 14.0, None)),
            )
            .align_bottom(Fill)
            .center_x(Fill)
            .padding(Padding { bottom: 72.0, ..Padding::ZERO })
            .into(),
            None => space().into(),
        };
        stack![body, toast].into()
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
            // The independent-client notice uses some vertical space above this card.
            // Keep every field and the submit action reachable on short windows.
            scrollable(container(col).center(Fill).padding(24)).height(Fill),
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
        self.card("Unlock rustkeybase", "Enter your local password.".into(), fields, f, "Unlock")
    }

    fn login_view<'a>(&'a self, f: &'a Form) -> El<'a> {
        if f.device {
            return self.device_login_view(f);
        }
        let p = self.pal();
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
        fields.push(self.use_device_link(f));
        fields.push(self.create_account_link(f));
        let subtitle = "Your paper key signs in this computer as a new device of your account: a normal device with its own keys. The paper key is a full key to your account, so it is not kept here; keep it offline. Lost a computer? Sign in here with your paper key, then revoke that device in Devices.";
        self.card("Log in", subtitle.into(), fields, f, "Log in")
    }

    // ---------- main ----------

    /// A centered dialog over a dimmed background; clicking outside sends `close`.
    /// A dialog centered over a shade; a click on the shade sends `close`.
    fn modal<'a>(&self, dialog: El<'a>, close: Msg) -> El<'a> {
        let p = self.pal();
        let dialog = container(dialog).id(MODAL_ID).max_width(560).padding(24).style(style::rounded(p.white, 8.0, Some(p.black_10)));
        let shade = Color { a: 0.5, ..Color::BLACK };
        iced::widget::opaque(mouse_area(container(iced::widget::opaque(dialog)).center(Fill).style(style::bg(shade))).on_press(close))
    }

    /// "New chat": search Keybase users, pick one or more, Start (shared/team-building).
    fn new_chat_view<'a>(&'a self, n: &'a NewChat) -> El<'a> {
        let p = self.pal();
        let chips = row(n.picked.iter().map(|u| -> El<'a> {
            container(
                row![
                    self.avatar(u, 20.0, false),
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
            .size(14)
            .font(style::REGULAR)
            .padding([8, 10])
            .style(style::input(p));
        let search = row![icon(Icon::Search, 14.0, p.black_50), search]
            .spacing(6)
            .align_y(Alignment::Center);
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
                    let mut line = row![self.avatar(&h.username, 32.0, false), container(who).width(Fill).clip(true)]
                        .spacing(10)
                        .align_y(Alignment::Center);
                    if picked {
                        line = line.push(t("Added", 12.0, style::SEMIBOLD, p.black_50));
                    }
                    let choice = button(line.padding([6, 8]))
                        .width(Fill)
                        .padding(0)
                        .on_press_maybe((!picked && !n.starting).then(|| Msg::Pick(h.username.clone())))
                        .style(style::plain(Some(p.blue_grey)))
                        .into();
                    search::sender_menu::identified(choice,
                        format!("new-chat:{}:{}:{}", self.me, n.query, h.username))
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

    fn delete_view<'a>(&self, request: u64) -> El<'a> {
        let p = self.pal();
        column![
            t("Delete this message?", 18.0, style::BOLD, p.black),
            t("It will be deleted for everyone in the conversation.", 14.0, style::REGULAR, p.black_50),
            row![
                space::horizontal(),
                button(t("Cancel", 14.0, style::SEMIBOLD, p.blue_dark)).padding([8, 24]).on_press(Msg::CancelDelete(request)).style(style::btn(p, Btn::Secondary)),
                button(t("Delete", 14.0, style::SEMIBOLD, Color::WHITE)).padding([8, 24]).on_press(Msg::ConfirmDelete(request)).style(style::btn(p, Btn::Danger)),
            ]
            .spacing(8),
        ]
        .spacing(16)
        .into()
    }

    fn main_view(&self) -> El<'_> {
        let p = self.pal();
        let mut chat = row![self.inbox_view(), vline(p.black_10), self.conversation_view()];
        if let Some(info) = &self.info {
            let origin = self.panel_context(info);
            chat = chat.push(vline(p.black_10)).push(self.info_panel(info).map(move |msg| origin.wrap(msg)));
        }
        let page: El<'_> = match self.people.tab {
            Tab::Chat => chat.into(),
            Tab::Scheduled => self.scheduled_page(),
            Tab::Devices => self.devices_page(),
            Tab::Settings => self.settings_page(),
        };
        // The page, and under it the full-cache bar's place (always there, empty without it,
        // so the bar coming or going does not rebuild the page's widgets). It takes room: it
        // covers no message and no composer.
        let main: El<'_> = row![self.tab_bar(), column![container(page).height(Fill), self.cache_full_bar()]].into();
        // Always a stack of the page and a layer above it (a modal, or nothing): opening a
        // dialog must not change the page's place in the widget tree, or its widget state (the
        // thread's scroll offset, a text selection) would be lost.
        stack![main, self.modal_layer()].into()
    }

    /// Muted warning colours (text and background), light and dark.
    pub(crate) fn warn_fg(&self, p: Pal) -> Color {
        if self.dark { iced::color!(0xE8D9A0) } else { p.brown_75 }
    }

    fn warn_bg(&self, p: Pal) -> Color {
        if self.dark { iced::color!(0x3A3420) } else { p.yellow_alt }
    }

    /// One slim line while the message cache is full (nothing otherwise).
    fn cache_full_bar(&self) -> El<'_> {
        let Some(c) = self.cache_full_notice() else { return space().into() };
        let p = self.pal();
        let fg = self.warn_fg(p);
        let msg = format!(
            "Message cache is full ({}): older history isn't kept, so searching it is slower.",
            people::cap_label(c.cap)
        );
        let link = |label: &'static str, m: Msg| {
            button(t(label, 12.0, style::BOLD, fg)).padding([2, 6]).on_press(m).style(style::plain(Some(Color { a: 0.12, ..fg })))
        };
        container(
            row![
                icon(Icon::Exclamation, 12.0, fg),
                t(msg, 12.0, style::SEMIBOLD, fg).width(Fill).wrapping(Wrapping::None),
                link("Increase size", Msg::Cache(CacheMsg::Increase)),
                tip(
                    p,
                    button(icon(Icon::Close, 10.0, fg))
                        .padding([4, 6])
                        .on_press(Msg::Cache(CacheMsg::Dismiss))
                        .style(style::plain(Some(Color { a: 0.12, ..fg })))
                        .into(),
                    "Hide until next time".into(),
                ),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding([3, 12])
        .width(Fill)
        .style(style::bg(self.warn_bg(p)))
        .into()
    }

    /// Whether a dialog is open over the page (as [`App::modal_layer`] shows one).
    pub(crate) fn has_modal(&self) -> bool {
        self.people.devices.add.is_some()
            || self.people.devices.confirm.is_some()
            || self.people.profile.is_some()
            || self.dialog.is_some()
            || self.picker.is_some()
            || self.confirm_delete.is_some()
            || self.new_chat.is_some()
            || self.files.picker.is_some()
            || self.files.dialog.is_some()
            || self.about
            || self.team_join.is_some()
            || self.schedules.editor.is_some()
            || self.schedules.discard.is_some()
            || self.recovery_dialog_open()
    }

    /// Shared by the backdrop and Escape. Dismissal handlers retain their busy,
    /// identity and acknowledgement guards; a blocked dismissal must not reach the page.
    pub(crate) fn modal_close_message(&self) -> Option<Msg> {
        if let Some((id, revision)) = self.schedules.discard {
            Some(self.schedule_message(ScheduledMsg::Keep(id, revision)))
        } else if let Some(editor) = &self.schedules.editor {
            Some(self.schedule_message(ScheduledMsg::Close(editor.token)))
        } else if let Some(d) = &self.team_join {
            Some(Msg::Join(JoinMsg::Close(d.context)))
        } else if self.people.devices.add.is_some() {
            Some(Msg::Add(AddMsg::Close))
        } else if self.people.devices.confirm.is_some() {
            Some(Msg::People(PeopleMsg::AskRevoke(None)))
        } else if let Some(profile) = &self.people.profile {
            Some(self.profile_back_message(profile))
        } else if let Some(d) = &self.dialog {
            Some(self.team_dialog_context(d).wrap(Msg::Team(TeamMsg::Dialog(None))))
        } else if let Some(context) = &self.picker {
            Some(Msg::Reacji(context.clone(), ReacjiMsg::Close))
        } else if let Some(c) = &self.confirm_delete {
            Some(Msg::CancelDelete(c.request))
        } else if self.new_chat.is_some() {
            Some(Msg::NewChat(false))
        } else if let Some(f) = &self.files.picker {
            Some(f.message(PickerMsg::Cancel))
        } else if let Some(d) = &self.files.dialog {
            Some(d.message(AttachMsg::Cancel))
        } else if self.recovery_dialog_open() {
            Some(Msg::RecoveryDialog(false))
        } else if self.about {
            Some(Msg::ToggleAbout)
        } else {
            None
        }
    }

    fn unavailable_recovery_dialog(&self) -> El<'_> {
        let p = self.pal();
        let mut rows = Column::new().spacing(12);
        for (conv, label) in self.unavailable_work() {
            let can_copy = self.unavailable_work_text(&conv).is_some();
            let item = row![
                column![t(label, 14.0, style::BOLD, p.black), t(conv.0.clone(), 10.0, style::REGULAR, p.black_50)].width(Fill),
                button(t("Copy unsent text", 12.0, style::BOLD, p.blue_dark)).padding([4, 8])
                    .on_press_maybe(can_copy.then(|| Msg::CopyUnavailable(conv.clone()))).style(style::btn(p, Btn::Secondary)),
                button(t("Discard", 12.0, style::BOLD, p.red_dark)).padding([4, 8])
                    .on_press_maybe(self.can_discard_unavailable_work(&conv).then(|| Msg::DiscardUnavailable(conv.clone()))).style(style::btn(p, Btn::Secondary)),
            ].spacing(8).align_y(Alignment::Center);
            rows = rows.push(search::sender_menu::identified(item.into(), format!("recovery:{}:{:?}", self.me, self.conversation_context(&conv))));
        }
        if self.unavailable_work().is_empty() { rows = rows.push(t("No unlisted unsent work remains.", 13.0, style::REGULAR, p.black_50)); }
        container(column![
            t("Unsent work for unlisted or unavailable chats", 18.0, style::BOLD, p.black),
            t("These original destinations are not in your current chat list. This page lets you copy or discard local work without sending, joining, or redirecting it. Discard waits for running sends to finish. Cleared exploding work has no text to copy.", 13.0, style::REGULAR, p.black_50),
            container(thin_scroll(scrollable(rows).height(Length::Shrink), p)).max_height(360),
            self.small_btn("Close", Btn::Secondary, Some(Msg::RecoveryDialog(false))),
        ].spacing(16)).padding(24).width(660)
            .style(style::rounded(p.white, 8.0, Some(p.black_10))).into()
    }

    /// The open dialog over the page, if any (keep [`App::has_modal`] in step).
    fn modal_layer(&self) -> El<'_> {
        let Some(close) = self.modal_close_message() else { return space().into() };
        if let Some((id, revision)) = self.schedules.discard {
            return self.modal(self.scheduled_discard(id, revision), close);
        }
        if let Some(editor) = &self.schedules.editor {
            return self.modal(self.scheduled_editor(editor), close);
        }
        if let Some(d) = &self.team_join {
            return self.modal(self.team_join_view(d), close);
        }
        if let Some(f) = &self.people.devices.add {
            return self.modal(self.add_device_view(f), close);
        }
        if let Some(d) = &self.people.devices.confirm {
            return self.modal(self.revoke_view(d), close);
        }
        if let Some(pp) = &self.people.profile {
            return self.modal(self.profile_view(pp), close);
        }
        if let Some(d) = &self.dialog {
            let origin = self.team_dialog_context(d);
            return self.modal(self.dialog_view(d).map(move |msg| origin.wrap(msg)), close);
        }
        if let Some(context) = &self.picker {
            return self.modal(self.reacji_picker(context.clone()), close);
        }
        if let Some(c) = &self.confirm_delete {
            return self.modal(self.delete_view(c.request), close);
        }
        if let Some(n) = &self.new_chat {
            return self.modal(self.new_chat_view(n), close);
        }
        if let Some(f) = &self.files.picker {
            return self.modal(self.file_picker(f), close);
        }
        if let Some(d) = &self.files.dialog {
            return self.modal(self.attach_dialog(d), close);
        }
        if self.recovery_dialog_open() {
            return self.modal(self.unavailable_recovery_dialog(), close);
        }
        let p = self.pal();
        let mut bullets = column![].spacing(10).padding(iced::Padding { right: 12.0, ..Default::default() });
        for line in ABOUT {
            bullets = bullets.push(
                row![t("•", 14.0, style::BOLD, p.blue), t(line, 14.0, style::REGULAR, p.black).width(Fill)].spacing(8),
            );
        }
        // The text is long: it scrolls within the dialog on small windows.
        let mut col = column![
            t("About rustkeybase", 20.0, style::BOLD, p.black),
            t(crate::CLIENT_NOTICE, 13.0, style::REGULAR, p.black_50),
            container(iced::widget::scrollable(bullets)).max_height(480),
        ]
        .spacing(10);
        col = col.push(
            row![
                space::horizontal(),
                button(t("Close", 14.0, style::SEMIBOLD, Color::WHITE))
                    .padding([8, 24])
                    .on_press(Msg::ToggleAbout)
                    .style(style::btn(p, Btn::Primary)),
            ],
        );
        self.modal(col.into(), close)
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
        // The orange badge signals important unread activity, as the chat/account dots do.
        // Ordinary unread messages remain visible through bold conversation titles.
        let unread = if self.account_has_attention() { self.account_unread_count() } else { 0 };
        let cur = self.people.tab;
        let nav = |ic: Icon, label: &'static str, which: Tab, badge: u32| -> El<'_> {
            let selected = cur == which;
            let msg = Msg::People(PeopleMsg::SetTab(which));
            let el = tab(ic, label, selected, msg, badge);
            if selected { container(el).style(style::bg(p.tab_selected)).width(Fill).into() } else { el }
        };
        let mut identity = row![
            self.avatar(&self.me, 32.0, false),
            container(t(&self.me, 14.0, style::BOLD, if self.dark { p.black } else { Color::WHITE }).wrapping(Wrapping::None)).width(Fill).clip(true),
        ].spacing(8).align_y(Alignment::Center);
        if self.other_activity {
            identity = identity.push(container(space().width(8).height(8)).style(style::rounded(p.orange, 4.0, None)));
        }
        let header = button(identity)
            .padding(Padding { top: 24.0, bottom: 20.0, left: 14.0, right: 8.0 })
            .width(Fill).on_press(Msg::AccountMenu).style(style::plain(Some(p.tab_selected)));
        container(column![
            header,
            nav(Icon::Chat, "Chat", Tab::Chat, unread),
            nav(Icon::Clock, "Scheduled\nmessages", Tab::Scheduled, 0),
            nav(Icon::Devices, "Devices", Tab::Devices, 0),
            nav(Icon::Settings, "Settings", Tab::Settings, 0),
            space::vertical(),
            tab(Icon::Compose, "New team", false, Msg::Team(TeamMsg::Dialog(Some(DialogKind::Team))), 0),
            tab(Icon::Person, "Join team", false, Msg::Join(JoinMsg::Open), 0),
            tab(Icon::Info, "About security", false, Msg::ToggleAbout, 0),
            tab(Icon::Lock, "Lock app", false, Msg::Lock, 0),
            space().height(8),
        ])
        .width(TAB_WIDTH)
        .height(Fill)
        .style(style::bg(p.tab_bg))
        .into()
    }

    fn inbox_view(&self) -> El<'_> {
        let p = self.pal();
        let mut filter = row![
            icon(Icon::Search, 14.0, p.black_50),
            text_input("Search", &self.filter)
                .on_input(Msg::Filter)
                .on_submit(Msg::All(AllMsg::Start))
                .size(14)
                .font(style::REGULAR)
                .padding([5, 8])
                .style(style::filter_input(p)),
        ];
        if let Some(clear) = self.all_clear_message() {
            filter = filter.push(button(icon(Icon::Close, 12.0, p.black_50))
                .padding([4, 6]).on_press(clear).style(style::plain(Some(p.black_05))));
        }
        let filter = filter.spacing(6)
        .align_y(Alignment::Center)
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
        let recovery = (!self.unavailable_work().is_empty()).then(|| button(
            t("Unsent work for unlisted chats…", 12.0, style::SEMIBOLD, p.blue_dark))
            .padding([6, 12]).on_press(Msg::RecoveryDialog(true)).style(style::plain(Some(p.black_05))));
        container(column![filter].push(recovery).push(error).push(list))
            .width(INBOX_WIDTH)
            .height(Fill)
            .style(style::bg(p.blue_grey))
            .into()
    }

    /// The inbox as shown: 1:1 and group chats newest first, then each big team (by name)
    /// with its channels (by name). The official inbox lists private chats. Public and
    /// hidden conversations are only found by the name filter, so one with activity or
    /// unsent work stays reachable; an open public chat is marked public in its header
    /// and composer.
    pub(crate) fn inbox_groups<'a>(&self, convs: &'a [ConvSummary]) -> (Vec<&'a ConvSummary>, Vec<(&'a str, Vec<&'a ConvSummary>)>) {
        let needle = self.filter.to_lowercase();
        let mut visible: Vec<&ConvSummary> = convs
            .iter()
            .filter(|c| (!(c.public || c.hidden) || !needle.is_empty())
                && display_name(c).to_lowercase().contains(&needle))
            .collect();
        visible.sort_by_key(|c| std::cmp::Reverse(c.last_ts));
        let (big, small): (Vec<&ConvSummary>, Vec<&ConvSummary>) = visible.into_iter().partition(|c| c.channel.is_some());
        let mut names: Vec<&str> = big.iter().map(|c| c.name.as_str()).collect();
        names.sort();
        names.dedup();
        let teams = names
            .into_iter()
            .map(|team| {
                let mut chans: Vec<&ConvSummary> = big.iter().copied().filter(|c| c.name == team).collect();
                chans.sort_by(|a, b| a.channel.cmp(&b.channel));
                (team, chans)
            })
            .collect();
        (small, teams)
    }

    /// An inbox/search conversation picture: a team, one person, or the first two
    /// distinct other members of a group, in the conversation's participant order.
    pub(crate) fn row_avatar<'a>(&'a self, c: &'a ConvSummary) -> (bool, &'a str, Option<&'a str>) {
        if c.is_team {
            (true, &c.name, None)
        } else {
            // Without a loaded summary (it failed or timed out), the chat's name lists its
            // writers: "me,alice", or "alice,bob#reader".
            let named = c.participants.is_empty().then(|| {
                c.name.split(['#', ' ']).next().unwrap_or_default().split(',')
            });
            let mut members = c.participants.iter().map(String::as_str).chain(named.into_iter().flatten())
                .filter(|user| !user.is_empty() && !user.eq_ignore_ascii_case(&self.me));
            let first = members.next().unwrap_or(&c.name);
            let second = members.find(|user| !user.eq_ignore_ascii_case(first));
            (false, first, second)
        }
    }

    /// Keep the usual avatar footprint while overlapping two smaller circles for groups.
    pub(crate) fn conversation_avatar<'a>(&self, c: &ConvSummary, size: f32) -> El<'a> {
        let (team, first, second) = self.row_avatar(c);
        match second {
            Some(second) => {
                let small = size * (2.0 / 3.0);
                stack![
                    container(self.avatar(first, small, false)).width(size).height(size),
                    container(self.avatar(second, small, false)).width(size).height(size)
                        .align_x(Alignment::End).align_y(Alignment::End),
                ].width(size).height(size).into()
            }
            None => self.avatar(first, size, team),
        }
    }

    fn inbox_rows<'a>(&'a self, convs: &'a [ConvSummary]) -> El<'a> {
        let p = self.pal();
        let (small, teams) = self.inbox_groups(convs);

        let mut col = Column::new();
        // With no message text, keep the filters above the inbox so users can choose
        // senders before searching without scrolling past every conversation.
        let messages_first = self.all_text_is_empty() && self.all_options_visible();
        if messages_first { col = col.push(self.all_section()); }
        for c in &small {
            col = col.push(self.small_row(c));
        }
        if !teams.is_empty() {
            col = col.push(
                container(row![t("Big teams", 12.0, style::SEMIBOLD, p.black_50), container(hline(p.black_10)).width(Fill)].spacing(8).align_y(Alignment::Center))
                    .padding([12, 12]),
            );
            for (team, chans) in &teams {
                let team = *team;
                // The team heading opens the team's channels (the official channel browser).
                let heading = button(
                    row![self.avatar(team, 24.0, true), t(team, 14.0, style::SEMIBOLD, p.black)]
                        .spacing(10)
                        .align_y(Alignment::Center)
                        .height(32)
                        .padding([0, 12]),
                )
                .padding(0)
                .width(Fill)
                .on_press(Msg::Team(TeamMsg::OpenTeam(team.to_string())))
                .style(style::plain(Some(p.blue_grey_dark)))
                .into();
                col = col.push(search::sender_menu::identified(heading,
                    format!("inbox-team:{}:{team}", self.me)));
                for c in chans {
                    col = col.push(self.channel_row(c));
                }
            }
        }
        let searching = self.has_all_input();
        if small.is_empty() && teams.is_empty() {
            let none = if searching { "No conversation names match." } else { "No conversations." };
            col = col.push(container(t(none, 13.0, style::REGULAR, p.black_50)).padding(16));
        }
        // Below the names: the messages of every conversation (Enter, or the button).
        if searching && !messages_first {
            col = col.push(self.all_section());
        }
        thin_scroll(scrollable(col).height(Fill), p)
            .on_scroll(|vp| Msg::InboxScrolled(vp.absolute_offset().y, vp.bounds().height))
            .into()
    }

    fn small_row<'a>(&'a self, c: &'a ConvSummary) -> El<'a> {
        let p = self.pal();
        let selected = self.selected.as_ref() == Some(&c.id);
        let bold = self.chat_has_unread(c);
        let (name_c, sub_c) = match (selected, self.chat_has_unread(c)) {
            (true, _) => (Color::WHITE, Color::WHITE),
            (false, true) => (p.black, p.black),
            (false, false) => (p.black, p.black_50),
        };
        let ts_c = if selected { Color::WHITE } else if self.chat_has_unread(c) { p.blue_dark } else { p.black_50 };
        let mut top = row![
            container(t(display_name(c), 14.0, if bold { style::BOLD } else { style::SEMIBOLD }, name_c).wrapping(Wrapping::None))
                .width(Fill)
                .clip(true),
            t(inbox_time(c.last_ts), 11.0, if bold { style::BOLD } else { style::REGULAR }, ts_c),
        ]
        .spacing(4)
        .align_y(Alignment::Center);
        if self.people.broken_in(c, &self.me).next().is_some() {
            top = top.push(icon(Icon::Exclamation, 12.0, if selected { Color::WHITE } else { p.red }));
        }
        if c.public {
            // Only a name search lists one, possibly beside the private chat of that name.
            top = top.push(t("public", 11.0, style::SEMIBOLD, if selected { Color::WHITE } else { p.black_50 }));
        }
        if !c.reset.is_empty() {
            // The official red "reset" meta.
            top = top.push(container(t("reset", 10.0, style::BOLD, Color::WHITE)).padding([0, 4]).style(style::rounded(p.red, 3.0, None)));
        }
        if self.chat_has_attention(c) {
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
            None => {
                let text = t(truncate(&c.snippet, 60), 13.0, style::REGULAR, sub_c).wrapping(Wrapping::None);
                match &c.snippet_warning {
                    // A warned message: marked as in the thread, its content left out.
                    Some(w) => {
                        let fg = if selected { Color::WHITE } else { p.brown_75 };
                        row![tip(p, icon(Icon::Exclamation, 12.0, fg), w.clone()), text].spacing(4).align_y(Alignment::Center).into()
                    }
                    None => text.into(),
                }
            }
        };
        let snippet = container(snippet).width(Fill).clip(true);
        let ava = self.conversation_avatar(c, 48.0);
        let content = row![ava, column![top, snippet].spacing(2).width(Fill)]
            .spacing(12)
            .align_y(Alignment::Center)
            .height(56)
            .padding([0, 12]);
        let hover = if selected { None } else { Some(p.blue_grey_dark) };
        let choice = button(content)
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
            .into();
        search::sender_menu::identified(choice,
            format!("inbox-conversation:{}:{:?}", self.me, self.conversation_context(&c.id)))
    }

    fn channel_row<'a>(&'a self, c: &'a ConvSummary) -> El<'a> {
        let p = self.pal();
        let selected = self.selected.as_ref() == Some(&c.id);
        let fg = if selected { Color::WHITE } else if self.chat_has_unread(c) { p.black } else { p.black_50 };
        let font = if self.chat_has_unread(c) { style::BOLD } else { style::SEMIBOLD };
        let mut r = row![t(format!("#{}", c.channel.as_deref().unwrap_or("")), 14.0, font, fg).width(Fill)]
            .align_y(Alignment::Center)
            .height(24)
            .padding(Padding { left: 46.0, right: 12.0, ..Padding::ZERO });
        if self.chat_has_attention(c) {
            r = r.push(container(space()).width(8).height(8).style(style::rounded(p.orange, 4.0, None)));
        }
        let hover = if selected { None } else { Some(p.blue_grey_dark) };
        let choice = button(r)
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
            .into();
        search::sender_menu::identified(choice,
            format!("inbox-conversation:{}:{:?}", self.me, self.conversation_context(&c.id)))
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
        let conv = self.conversation_summary(id);
        let title = conv.map(display_name).unwrap_or_default();
        // Team channels show their description, as the official header does.
        let subtitle = match conv {
            Some(c) if c.is_team => c.headline.clone().unwrap_or_default(),
            Some(c) => c.participants.iter().filter(|u| **u != self.me).cloned().collect::<Vec<_>>().join(", "),
            None => String::new(),
        };
        let subtitle: El<'_> = match conv {
            Some(c) if !c.is_team => row(c
                .participants
                .iter()
                .filter(|u| **u != self.me)
                .map(|u| to_profile(t(u.clone(), 12.0, style::SEMIBOLD, self.chat_username_color(u)), u)))
            .spacing(8)
            .into(),
            _ => t(truncate(&subtitle, 120), 12.0, style::REGULAR, p.black_50).wrapping(Wrapping::None).into(),
        };
        let title_user = conv.filter(|c| !c.is_team).and_then(|c| match c.participants.as_slice() {
            [user] => Some(user.as_str()),
            [first, second] if first == &self.me => Some(second.as_str()),
            [first, second] if second == &self.me => Some(first.as_str()),
            _ => None,
        });
        let title = t(title, 15.0, style::BOLD, title_user.map_or(p.black, |user| self.chat_username_color(user)));
        let title: El<'_> = match title_user {
            Some(user) => to_profile(title, user),
            None => title.into(),
        };
        let mut title_row = row![title].spacing(8).align_y(Alignment::Center);
        if conv.is_some_and(|c| c.muted) {
            title_row = title_row.push(t("muted", 11.0, style::SEMIBOLD, p.black_50));
        }
        if conv.is_some_and(|c| c.hidden) {
            title_row = title_row.push(t("hidden", 11.0, style::SEMIBOLD, p.black_50));
        }
        if conv.is_some_and(|c| c.public) {
            title_row = title_row.push(t("public", 11.0, style::SEMIBOLD, p.black_50));
        }
        let info_open = self.info.is_some();
        let info_btn = button(icon(Icon::Info, 18.0, if info_open { p.blue } else { p.black_50 }))
            .padding([4, 6])
            .on_press(Msg::Team(TeamMsg::ToggleInfo))
            .style(style::plain(Some(p.black_05)));
        let searching = self.search.as_ref().is_some_and(|s| &s.conv == id);
        let search_btn: El<'_> = button(icon(Icon::Search, 18.0, if searching { p.blue } else { p.black_50 }))
            .padding([4, 6])
            .on_press(Msg::Search(SearchMsg::Toggle))
            .style(style::plain(Some(p.black_05)))
            .into();
        let mut header = row![
            column![title_row, container(subtitle).clip(true)]
                .spacing(0)
                .width(Fill),
        ]
        .spacing(2)
        .align_y(Alignment::Center);
        if self.schedules.messages.iter().any(|message| message.conv == id.0) {
            header = header.push(self.small_btn(
                "Scheduled",
                Btn::Secondary,
                Some(self.schedule_message(ScheduledMsg::Open(Some(id.clone())))),
            ));
        }
        let header = container(header.push(search_btn).push(info_btn))
        .padding([8, 16])
        .height(52)
        .align_y(Alignment::Center)
        .width(Fill);

        let scheduled_notice = (self.scheduled_unread(id) > 0).then(|| container(row![
            t("Scheduled message sent", 13.0, style::SEMIBOLD, p.blue_dark).width(Fill),
            self.small_btn("Mark read", Btn::Secondary, Some(self.schedule_message(ScheduledMsg::Read(id.clone())))),
        ].spacing(8).align_y(Alignment::Center)).padding([6, 16]).style(style::bg(p.blue_grey)));
        let thread = self.threads.get(id);
        let outbox = self.outboxes.get(id).map_or(&[][..], |v| v.as_slice());
        let body: El<'_> = match (conv.and_then(|c| c.error.as_ref()), thread) {
            (Some(e), _) => error_panel(p, "This conversation couldn't be verified.", e, Msg::Resync),
            (None, Some(Thread { msgs: Loadable { data: Some(_), error, .. }, .. })) => {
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
                let bottom = match (conv, conv.and_then(|c| c.reset.first()), conv.and_then(|c| c.finalized_by.as_ref())) {
                    // As the official client: no composer while someone waits to be let back in,
                    // or in a conversation closed by a reset.
                    (_, Some(who), _) => reset_banner(p, who),
                    (_, None, Some(who)) => finalized_notice(p, who, conv.and_then(|c| c.superseded_by.clone())),
                    (Some(chat), None, None) if !chat.left => self.composer(id, conv),
                    _ => container(t("Loading conversation details…", 13.0, style::REGULAR, p.black_50)).padding([8, 16]).into(),
                };
                col.push(self.thread_view(id, outbox)).push(bottom).into()
            }
            (None, Some(Thread { msgs: Loadable { error: Some(e), .. }, .. })) if !thread.is_some_and(|t| t.msgs.loading()) => {
                error_panel(p, "This conversation couldn't be loaded.", e, Msg::RetryThread(id.clone()))
            }
            (None, _) => container(t("Loading messages…", 13.0, style::REGULAR, p.black_50)).center(Fill).into(),
        };
        // Always a (same-typed) child, so the thread and composer below keep their widget state.
        let search = Column::new().push(self.search.as_ref().filter(|s| &s.conv == id).map(|s| self.search_bar(s, thread)));
        let ids: Option<El<'_>> = conv.map(|c| self.identity_banners(c));
        let origin = self.conversation_context(id);
        let view: El<'_> = column![header, hline(p.black_10), search, Column::new().push(scheduled_notice)].push(banners).push(ids).push(body).into();
        view.map(move |msg| origin.wrap(msg))
    }

    fn thread_view<'a>(&'a self, id: &'a ConvId, outbox: &'a [Outgoing]) -> El<'a> {
        let p = self.pal();
        // The notes above the rows are one child, so the children below keep their places.
        let mut head = Column::new();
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
                // The official retention notice replaces the default header (special-top-message).
                match self.conv(id).and_then(|c| c.retention.notice(c.kind()).map(|n| (c, n))) {
                    Some((c, n)) => {
                        let bomb = matches!(c.retention.effective(), Some(Policy::Ephemeral(_)));
                        Some(
                            container(
                                column![
                                    icon(if bomb { Icon::BombSolid } else { Icon::TimerSolid }, 20.0, p.black_20),
                                    t(n, 12.0, style::SEMIBOLD, p.black),
                                ]
                                .spacing(4)
                                .align_x(Alignment::Center),
                            )
                            .padding([8, 24])
                            .width(Fill)
                            .center_x(Fill)
                            .style(style::bg(p.blue_lighter2))
                            .into(),
                        )
                    }
                    None => Some(t("This is the beginning of the conversation.", 12.0, style::REGULAR, p.black_35).into()),
                }
            } else {
                None
            };
            if let Some(n) = note {
                head = head.push(container(n).center_x(Fill).padding([4, 0]));
            }
            // The official top notice of a conversation that replaced one closed by a reset.
            if let Some((older, c)) = self.conv(id).and_then(|c| c.supersedes.clone().map(|o| (o, c))).filter(|_| !th.more) {
                let who = c.finalized_by.clone().unwrap_or_else(|| "Someone".into());
                head = head.push(
                    container(
                        column![
                            t(format!("{who} reset their profile"), 12.0, style::SEMIBOLD, p.black_50),
                            button(t("View older conversation", 12.0, style::SEMIBOLD, p.blue_dark))
                                .padding(0)
                                .on_press(Msg::Select(older))
                                .style(style::plain(None)),
                        ]
                        .align_x(Alignment::Center),
                    )
                    .center_x(Fill)
                    .padding([4, 0]),
                );
            }
        }
        let mut col = Column::new().padding(Padding { top: 16.0, bottom: 8.0, ..Padding::ZERO }).push(head);
        // Only the rows in and near the viewport are laid out; spacers stand for the others
        // (see `app::window`). Deleted messages have no rows, as in the official client.
        let mut first = true;
        let mut tail = Column::new();
        if let Some(th) = self.threads.get(id) {
            let pos = th.positions();
            let n = th.rows.len();
            let range = th.render_range();
            let (top_gap, bottom_gap) = (pos.span(0..range.start), pos.span(range.end..n));
            // The same structure whatever is laid out, and rows keyed by message: widget state
            // (a row's measured size) stays with its row as the range moves.
            let rows = range.filter_map(|i| Some((th.rows.get(i)?.id, self.row_view(id, th.rows.get(i)?, th.row_msg(i)?))));
            col = col
                .push(space().height(top_gap))
                .push(crate::thread_rows::column(rows))
                .push(space().height(bottom_gap));
            first = n.checked_sub(1).and_then(|i| th.row_msg(i)).is_none_or(|m| m.sender != self.me);
            // A window that stops short of the newest messages pages down.
            let note: Option<El<'a>> = if th.newer_loading {
                Some(t("Loading newer messages…", 12.0, style::REGULAR, p.black_50).into())
            } else {
                th.newer_error.as_ref().map(|e| {
                    row![
                        t(format!("Couldn't load newer messages: {e}"), 12.0, style::SEMIBOLD, p.red_dark),
                        button(t("Retry", 12.0, style::BOLD, p.blue_dark)).padding(0).on_press(Msg::LoadNewer(id.clone())).style(style::plain(None)),
                    ]
                    .spacing(8)
                    .into()
                })
            };
            if let Some(n) = note.filter(|_| th.newer) {
                tail = tail.push(container(n).center_x(Fill).padding([4, 0]));
            }
        }
        if self.has_cleared_recovery(id) {
            tail = tail.push(container(row![
                t("Some exploding work was cleared without confirmed delivery. Check chat history.", 12.0, style::SEMIBOLD, p.red_dark).width(Fill),
                button(t("Discard", 12.0, style::BOLD, p.blue_dark)).padding(0)
                    .on_press(Msg::DismissClearedWork(id.clone())).style(style::plain(None)),
            ].spacing(8)).padding([6, 16]));
        }
        for o in outbox {
            let mut c = Column::new();
            if let Some(r) = o.reply_to {
                c = c.push(self.reply_quote(&self.quote_of(id, r)));
            }
            let oid = u64::from_le_bytes(o.id.0[..8].try_into().unwrap_or_default());
            if !o.expired {
                c = c.push(self.markdown(&o.text, self.channels(), p.black_35, false, None, (1, oid)));
            }
            if let Some(left) = o.remaining() {
                c = c.push(
                    row![icon(Icon::Timer, 11.0, p.black_35), t(format!("Unconfirmed · local copy clears in {}", kbcore::ephemeral::format_short(left)), 10.0, style::BOLD, p.black_35)]
                        .spacing(4)
                        .align_y(Alignment::Center),
                );
            }
            if let Some(e) = &o.error {
                c = c.push(
                    row![
                        t(format!("{}: {e}", if o.rejected { "Not sent" } else { "Delivery unconfirmed" }), 12.0, style::SEMIBOLD, p.red_dark).width(Fill),
                        if o.expired {
                            row![button(t("Discard", 12.0, style::BOLD, p.blue_dark)).padding(0)
                                .on_press(Msg::DiscardOutgoing(id.clone(), o.id)).style(style::plain(None))]
                        } else if o.rejected {
                            row![
                                button(t(if o.reply_unavailable { "Restore without reply" } else { "Restore draft" }, 12.0, style::BOLD, p.blue_dark)).padding(0)
                                    .on_press_maybe(self.can_restore_outgoing(id).then(|| Msg::RestoreOutgoing(id.clone(), o.id)))
                                    .style(style::plain(None)),
                                button(t("Copy full text", 12.0, style::BOLD, p.blue_dark)).padding(0)
                                    .on_press(Msg::CopyOutgoing(id.clone(), o.id)).style(style::plain(None)),
                                button(t("Discard", 12.0, style::BOLD, p.blue_dark)).padding(0)
                                    .on_press(Msg::DiscardOutgoing(id.clone(), o.id)).style(style::plain(None)),
                            ].spacing(8)
                        } else {
                            row![button(t("Retry", 12.0, style::BOLD, p.blue_dark)).padding(0)
                                .on_press(Msg::Resend(id.clone(), o.id)).style(style::plain(None)),
                                button(t("Discard", 12.0, style::BOLD, p.blue_dark)).padding(0)
                                    .on_press(Msg::DiscardOutgoing(id.clone(), o.id)).style(style::plain(None))]
                        },
                    ]
                    .spacing(8),
                );
            }
            tail = tail.push(if std::mem::take(&mut first) {
                self.with_author(&self.me, false, now_ms(), c.into())
            } else {
                container(c).padding(Padding { left: 56.0, right: 16.0, top: 2.0, bottom: 2.0 }).into()
            });
        }
        if let Some(u) = self.uploads_view(id) {
            tail = tail.push(u);
        }
        // What is below the rows reports its height too (the rows' positions start above it).
        let conv = id.clone();
        col = col.push(
            iced::widget::sensor(tail)
                .anticipate(f32::INFINITY)
                .on_show(move |sz| Msg::Measured(conv.clone(), TAIL_ID, 0, sz.height))
                .on_resize({
                    let conv = id.clone();
                    move |sz| Msg::Measured(conv.clone(), TAIL_ID, 0, sz.height)
                }),
        );
        // Bottom-anchored: offset 0 is the newest message, and older pages
        // prepended at the top do not move the view.
        let conv = id.clone();
        let list: El<'a> = thin_scroll(scrollable(col).id(thread_id(id)).height(Fill).width(Fill), p)
            .anchor_bottom()
            .on_scroll(move |vp| Msg::Scrolled(conv.clone(), vp))
            .into();
        // Far from the newest messages (or not holding them): a way back.
        // Always a stack (an empty one when not needed): the list's state (its offset) would
        // be lost if its place in the widget tree changed.
        let away = self.threads.get(id).is_some_and(|th| th.offers_recent() || th.from_bottom > 3.0 * th.viewport_h());
        if !away {
            return stack![list, space()].into();
        }
        let back = button(
            row![t("Jump to recent messages", 12.0, style::SEMIBOLD, p.white), icon(Icon::ArrowDown, 11.0, p.white)]
                .spacing(6)
                .align_y(Alignment::Center),
        )
        .padding([6, 12])
        .on_press(Msg::JumpRecent(id.clone()))
        .style(style::plain(None));
        let float = container(container(back).style(style::rounded(p.blue, 14.0, None)))
            .align_bottom(Fill)
            .align_right(Fill)
            .padding(Padding { bottom: 12.0, right: 24.0, ..Padding::ZERO });
        stack![list, float].into()
    }

    /// One row of the thread: its day separator and "NEW" line if any, and the message; it
    /// reports its laid out height (keyed by the message and its look).
    fn row_view<'a>(&'a self, conv: &ConvId, r: &Row, m: &'a ChatMessage) -> El<'a> {
        let p = self.pal();
        let mut c = Column::new();
        if r.new_day {
            c = c.push(container(t(day_label(m.ts), 12.0, style::SEMIBOLD, p.black_50)).center_x(Fill).padding([8, 0]));
        }
        if r.orange {
            c = c.push(
                row![container(hline(p.orange)).width(Fill), t("NEW", 10.0, style::BOLD, p.orange)]
                    .spacing(6)
                    .align_y(Alignment::Center)
                    .padding([2, 16]),
            );
        }
        c = c.push(self.message_row(m, r.show_author));
        let (id, key) = (m.id, r.key());
        let (show, resize) = (conv.clone(), conv.clone());
        iced::widget::sensor(c)
            .key(id)
            .anticipate(f32::INFINITY)
            .on_show(move |sz| Msg::Measured(show.clone(), id, key, sz.height))
            .on_resize(move |sz| Msg::Measured(resize.clone(), id, key, sz.height))
            .into()
    }

    /// Avatar on the left; username + time on top of the first message body.
    /// A bot sender gets the official bot icon, and its alias as "alias [username]".
    fn with_author<'a>(&self, sender: &str, is_bot: bool, ts: Timestamp, body: El<'a>) -> El<'a> {
        let p = self.pal();
        let name_c = self.chat_username_color(sender);
        let alias = self.selected.as_ref().and_then(|c| self.bot_cmds.get(c)).and_then(|b| b.aliases.get(sender));
        let shown = match alias {
            Some(a) => format!("{a} [{sender}]"),
            None => sender.to_string(),
        };
        let mut name = row![t(shown, 13.0, style::BOLD, name_c)].spacing(6).align_y(Alignment::Center);
        if is_bot {
            name = name.push(tip(p, icon(Icon::Bot, 12.0, p.black_50), "Bot".into()));
        }
        let name = name.push(t(clock(ts), 11.0, style::REGULAR, p.black_35));
        let name = to_profile(name, sender);
        row![to_profile(self.avatar(sender, 32.0, false), sender), column![name, body].width(Fill)]
            .spacing(8)
            .padding(Padding { left: 16.0, right: 16.0, top: 8.0, bottom: 2.0 })
            .into()
    }

    /// Markdown body of a message.
    /// Rendered markdown; `edited` adds the official client's inline "EDITED" after the text.
    /// `highlight`: the query matched once against the original message before markdown parsing.
    /// `sel`: what the text is (kind and id of a [`crate::selectable::SelKey`]), for its selection.
    fn markdown<'a>(&self, src: &str, channels: bool, color: Color, edited: bool, highlight: Option<&kbcore::search::Query>, sel: (u8, u64)) -> El<'a> {
        let p = self.pal();
        // Bounded work per message: an oversized one is shown as (cut) plain text.
        let (blocks, truncated) = match highlight {
            Some(query) => {
                let mut end = src.len().min(markdown::MAX_RENDER_BYTES);
                while !src.is_char_boundary(end) { end -= 1; }
                let ranges = query.ranges_in(src, 0..end, markdown::MAX_RENDER_ITEMS);
                markdown::parse_bounded_highlighted(src, channels, &ranges)
            },
            None => {
                let (blocks, truncated) = markdown::parse_bounded(src, channels);
                (blocks.into_iter().map(|block| markdown::HighlightedBlock { block, highlights: Vec::new() }).collect(), truncated)
            }
        };
        let big = blocks.first().filter(|_| blocks.len() == 1)
            .is_some_and(|b| markdown::emoji_only(std::slice::from_ref(&b.block)));
        let me = self.me.clone();
        let spans = |inl: &[Inline], marks: &[Vec<(usize, usize)>]| -> Vec<Span<'static, String>> {
            inl.iter().enumerate().flat_map(|(i, item)| {
                let mention_color = match item {
                    Inline::Mention(username) => self.chat_username_color(username),
                    _ => p.blue_dark,
                };
                let mut base = inline_span(p, &me, big, color, item, mention_color);
                // Clone only the style; each fragment supplies its own visible text.
                base.text = String::new().into();
                highlight::paint_matches(&item.display_text(), marks.get(i).map_or(&[], Vec::as_slice), |piece, _| {
                    let mut span = base.clone();
                    span.text = piece.to_string().into();
                    span
                }, p.search_match)
            }).collect()
        };
        let look = selection_look(p);
        let current = self.text_selection;
        // Behind a dialog, the dialog has the keyboard: Ctrl+C must not copy from the page.
        let suspended = self.has_modal();
        let key = |block: usize| crate::selectable::SelKey { kind: sel.0, id: sel.1, block: block as u32 };
        let edited_span = || span("  EDITED".to_string()).font(style::SEMIBOLD).size(10.0).color(p.black_20);
        let para = |inl: &[Inline], marks: &[Vec<(usize, usize)>], suffix: bool, i: usize| -> El<'a> {
            let mut sp = spans(inl, marks);
            if suffix {
                sp.push(edited_span());
            }
            selectable(sp, look, key(i), current, Msg::SelectText).suspended(suspended).size(14).on_link(inline_link_message).on_copy(Msg::Copied).width(Fill).into()
        };
        let suffix_inline = edited && matches!(blocks.last().map(|b| &b.block), Some(Block::Para(_)));
        let mut col = Column::new().spacing(4);
        for (i, b) in blocks.iter().enumerate() {
            let last = i + 1 == blocks.len();
            col = col.push(match &b.block {
                Block::Para(inl) => para(inl, &b.highlights, last && suffix_inline, i),
                Block::Code(code) => container(
                    selectable(highlight::paint_matches(code, b.highlights.first().map_or(&[], Vec::as_slice),
                        |piece, _| span(piece.to_string()), p.search_match), look, key(i), current, Msg::SelectText).suspended(suspended).font(style::MONO).size(13).color(color).on_copy(Msg::Copied).width(Fill),
                )
                    .padding([6, 8])
                    .width(Fill)
                    .style(style::rounded(p.black_05, 4.0, Some(p.black_10)))
                    .into(),
                Block::Quote(inl) => row![
                    container(space()).width(3).height(Length::Fill).style(style::rounded(p.black_20, 1.5, None)),
                    para(inl, &b.highlights, false, i),
                ]
                .spacing(8)
                .height(Length::Shrink)
                .into(),
            });
        }
        if truncated {
            col = col.push(t("Message too long: display truncated.", 11.0, style::ITALIC, p.black_50));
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
                Body::Text(_) | Body::Attachment(_) if m.explode.is_some() => Some((m.sender.clone(), "[exploding message]".into())),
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
                    row![self.avatar(who, 16.0, false), t(who.clone(), 12.0, style::BOLD, self.chat_username_color(who))].spacing(4).align_y(Alignment::Center),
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
            // Clicking the quote scrolls to the parent (loading it if needed).
            let quote = button(self.reply_quote(r)).padding(0).on_press(Msg::JumpTo(r.id)).style(style::plain(None));
            body = body.push(container(quote).padding(Padding { bottom: 4.0, ..Padding::ZERO }));
        }
        let content: El<'a> = match &m.body {
            Body::Text(s) => {
                self.markdown(s, self.channels(), p.black, m.edited, self.selected.as_ref().and_then(|conv| self.message_search_query(conv, m.id)), (0, m.id))
            }
            Body::Placeholder(s) => t(s.as_str(), 14.0, style::REGULAR, p.black_50).into(),
            Body::Attachment(a) => match &self.selected {
                Some(conv) => self.attachment_view(conv, m.id, a),
                None => space().into(),
            },
            Body::Deleted => t("This message was deleted.", 14.0, style::REGULAR, p.black_35).into(),
            // The official ash line.
            Body::Exploded { by } => {
                let label = match by {
                    Some(u) => format!("EXPLODED BY {}", u.to_uppercase()),
                    None => "EXPLODED".into(),
                };
                container(
                    row![icon(Icon::Boom, 12.0, p.black_35), t(label, 10.0, style::BOLD, p.black_35)]
                        .spacing(6)
                        .align_y(Alignment::Center),
                )
                .padding([3, 8])
                .style(style::rounded(p.black_05, 3.0, Some(p.black_10)))
                .into()
            }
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
            self.with_author(&m.sender, m.sender_is_bot, m.ts, body.into())
        } else {
            container(body).padding(Padding { left: 56.0, right: 16.0, top: 2.0, bottom: 2.0 }).width(Fill).into()
        };
        // The official per-message bot icon: also readable by a restricted bot.
        let bot: El<'a> = match &m.bot {
            Some(b) => container(tip(p, icon(Icon::Bot, 12.0, p.black_35), format!("Encrypted for @{b}")))
                .padding(Padding { top: 8.0, ..Padding::ZERO })
                .into(),
            None => space().into(),
        };
        // The actions' column is always reserved; the bar itself floats over it (a stack sized
        // by the row alone), so hovering never changes the row's layout or measured height.
        let line = row![container(main).width(Fill), self.explode_badge(m), bot, space().width(ACTIONS_W)].align_y(Alignment::Start);
        let found = self.selected.as_ref().is_some_and(|conv| self.message_search_selected(conv, m.id));
        let bgc = if found { p.search_selected } else if hovered { p.blue_grey } else { Color::TRANSPARENT };
        mouse_area(container(stack![line, actions]).width(Fill).style(style::bg(bgc)))
            .on_enter(Msg::Hover(m.id))
            .on_exit(Msg::Unhover(m.id))
            .into()
    }

    /// The countdown of a live exploding message (`exploding-meta.tsx`): a round black badge,
    /// red in the last minute.
    fn explode_badge<'a>(&self, m: &ChatMessage) -> El<'a> {
        let p = self.pal();
        let Some(at) = m.explode.filter(|_| m.live_exploding()) else { return space().width(0).into() };
        let left = at - now_ms();
        let bgc = if left < 60_000 { p.red } else { p.black };
        container(
            container(t(kbcore::ephemeral::format_short(left), 9.0, style::BOLD, p.white))
                .center_x(Length::Shrink)
                .center_y(20)
                .padding([0, 5])
                .style(style::rounded(bgc, 10.0, None)),
        )
        .padding(Padding { top: 8.0, right: 4.0, ..Padding::ZERO })
        .into()
    }

    /// React / reply / edit / delete / mark as unread, shown while the message is hovered: a
    /// bar laid over the row's top right corner (nothing otherwise). It is no taller than the
    /// shortest row (one line of text), so it never needs more room than the row has.
    fn message_actions<'a>(&self, m: &ChatMessage, visible: bool) -> El<'a> {
        let p = self.pal();
        if !visible {
            return space().into();
        }
        let own_text = m.sender == self.me && matches!(m.body, Body::Text(_));
        let mut acts: Vec<(Icon, &str, Msg)> = Vec::new();
        if matches!(m.body, Body::Text(_) | Body::Placeholder(_) | Body::Attachment(_)) && !m.sender.is_empty() {
            if let Some(conv) = self.selected.clone() {
                acts.push((Icon::Reacji, "Add a reaction", Msg::OpenPicker(conv, m.id)));
            }
            acts.push((Icon::Reply, "Reply", Msg::StartReply(m.id)));
        }
        if matches!(m.body, Body::Text(_)) {
            acts.push((Icon::Clipboard, "Copy text", Msg::CopyText(m.id)));
        }
        if !matches!(m.body, Body::Deleted) && !m.sender.is_empty() {
            acts.push((Icon::Link, "Copy link", Msg::CopyLink(m.id)));
        }
        if own_text {
            acts.push((Icon::Edit, "Edit", Msg::StartEdit(m.id)));
        }
        if m.sender == self.me && !matches!(m.body, Body::Deleted | Body::Exploded { .. }) {
            acts.push((Icon::Trash, "Delete", Msg::AskDelete(m.id)));
        }
        // "Mark as unread" (official message menu): from this message on.
        if m.body != Body::Deleted {
            acts.push((Icon::Envelope, "Mark as unread", Msg::MarkUnread(m.id)));
        }
        if acts.is_empty() {
            return space().into();
        }
        let buttons = acts.into_iter().map(|(ic, label, msg)| {
            let b = button(container(icon(ic, 13.0, p.black_50)).center(ACTION_PX))
                .padding(0)
                .on_press(msg)
                .style(style::plain(Some(p.black_05)));
            tip(p, b.into(), label.into())
        });
        container(container(row(buttons).spacing(2)).padding(1).style(style::rounded(p.white, 4.0, Some(p.black_10))))
            .width(Fill)
            .align_x(Alignment::End)
            .padding(Padding { right: 12.0, ..Padding::ZERO })
            .into()
    }

    /// Reaction pills: click to add or remove ours (ours are highlighted). As the official
    /// desktop client's (react-button.tsx): 26 px high, an 18 px emoji and the count.
    fn reactions<'a>(&self, id: MsgId, rs: &'a [(String, Vec<String>)]) -> El<'a> {
        let Some(conv) = &self.selected else { return space().into() };
        let p = self.pal();
        let context = self.conversation_context(conv);
        let pill = |content: El<'a>, mine: bool| {
            let (bgc, border) = if mine { (p.blue_lighter2, p.blue) } else { (p.white, p.black_10) };
            container(content).center_y(26).padding([0, 6]).style(style::rounded(bgc, 4.0, Some(border)))
        };
        let pills = rs.iter().map(|(emoji, users)| {
            let mine = users.contains(&self.me);
            let label = row![
                t(emoji_glyph(emoji), 18.0, style::EMOJI, p.black).line_height(1.0),
                t(users.len().to_string(), 12.0, style::BOLD, if mine { p.blue_dark } else { p.black_50 }),
            ]
            .spacing(4)
            .align_y(Alignment::Center);
            let b = button(pill(label.into(), mine))
                .padding(0)
                .on_press(Msg::React(conv.clone(), id, emoji.clone()))
                .style(style::plain(None));
            search::sender_menu::identified(
                tip(p, b.into(), format!("{} by {}", emoji, users.join(", "))),
                format!("reaction:{context:?}:{id}:{emoji}"),
            )
        });
        let add = button(pill(icon(Icon::Reacji, 16.0, p.black_50), false).center_x(37))
            .padding(0)
            .on_press(Msg::OpenPicker(conv.clone(), id))
            .style(style::plain(None));
        let add = search::sender_menu::identified(add.into(), format!("add-reaction:{context:?}:{id}"));
        row(pills).push(add).spacing(4).wrap().into()
    }

    /// The lifetime picker (`set-explode-popup`), or why exploding messages are unavailable.
    /// Under a retention policy that forces a lifetime, only that one ("(Chat policy)") and
    /// shorter ones are offered, and never "Never explode".
    fn explode_menu<'a>(&self, current: Option<u64>, forced: Option<u64>) -> El<'a> {
        let p = self.pal();
        let mut c = Column::new().spacing(0);
        c = c.push(container(t("Explode message after:", 11.0, style::SEMIBOLD, p.black_50)).padding([6, 12]));
        if self.device.as_ref().is_some_and(|d| d.paper_only) {
            let why = if forced.is_some() {
                kbcore::client::EXPLODING_PAPER_ONLY_FORCED
            } else {
                kbcore::client::EXPLODING_PAPER_ONLY
            };
            c = c.push(container(t(why, 12.0, style::REGULAR, p.black)).padding([4, 12]).width(300));
        } else {
            let item = |label: String, value: Option<u64>, msg: Msg| -> El<'a> {
                let selected = current == value;
                let mut r = row![t(label, 13.0, if selected { style::SEMIBOLD } else { style::REGULAR }, p.black)].spacing(6);
                if selected {
                    r = r.push(t("✓", 13.0, style::BOLD, p.blue));
                }
                button(container(r).padding([4, 12]).width(Fill))
                    .padding(0)
                    .width(Fill)
                    .on_press(msg)
                    .style(style::plain(Some(p.blue_lighter2)))
                    .into()
            };
            for l in EXPLODE_LIFETIMES.into_iter().filter(|l| forced.is_none_or(|f| *l < f)) {
                c = c.push(item(lifetime_label(l), Some(l), Msg::SetExplode(Some(l))));
            }
            c = c.push(match forced {
                Some(f) => item(format!("{} (Chat policy)", kbcore::chat::retention::title(f)), Some(f), Msg::ExplodePolicy),
                None => item("Never explode (turn off)".into(), None, Msg::SetExplode(None)),
            });
        }
        container(c.width(240)).padding([4, 0]).style(style::rounded(p.white, 4.0, Some(p.black_10))).into()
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
        let exploding = self.composer_lifetime(id);
        let forced = conv.and_then(ConvSummary::forced_lifetime);
        let editing = matches!(self.compose.get(id), Some(Compose::Edit(_)));
        let paper_only = self.device.as_ref().is_some_and(|d| d.paper_only);
        let hint = if forced.is_some() && paper_only && !editing {
            "Messages here must explode: not possible in paper-key-only mode".to_string()
        } else if exploding.is_some() && !editing {
            "Write an exploding message".to_string()
        } else {
            hint
        };
        // Anyone can read a public conversation: say so where the message is written.
        let hint = if conv.is_some_and(|c| c.public) { format!("{hint} (public: anyone can read it)") } else { hint };
        let Some(content) = self.drafts.get(id) else { return space().into() };
        let compose = self.compose.get(id).copied();
        let empty = content.text().trim().is_empty();
        let suggestions = self.suggestions(id);
        let mentioning = self.mention_token(id).is_some();
        let key_origin = self.composer_context(id);
        let keys = composer_keys(content.is_empty(), compose.is_some(), !suggestions.is_empty(), mentioning);
        let editor = text_editor(content)
            .id(COMPOSER_ID)
            .placeholder(hint)
            .key_binding(move |press| crate::app::word_deletion_key(&press).map(|back| text_editor::Binding::Custom(Msg::DeleteWord(back))).or_else(|| keys(press)).map(|binding| match binding {
                text_editor::Binding::Custom(message @ (Msg::Send | Msg::Suggest(SuggestMsg::Enter(_)))) =>
                    text_editor::Binding::Custom(key_origin.wrap(message)),
                other => other,
            }))
            .font(style::REGULAR)
            .size(14)
            .padding(Padding { top: 6.0, bottom: 4.0, left: 6.0, right: 6.0 })
            .max_height(160)
            .style(style::editor(p));
        // Text input after Enter or completion may belong to the replacement draft
        // in the same event batch. Only submissions retain the rendered intent.
        let editor = if !self.has_modal() { editor.on_action(Msg::Edit) } else { editor };
        let mut col = Column::new();
        let bar = |label: El<'a>| -> El<'a> {
            container(
                row![
                    container(label).width(Fill).clip(true),
                    button(icon(Icon::Close, 12.0, p.black_50)).on_press(self.composer_context(id).wrap(Msg::DiscardCompose)).style(style::plain(None)),
                ]
                .align_y(Alignment::Center),
            )
            .padding([4, 8])
            .style(style::rounded(p.blue_grey, 4.0, None))
            .into()
        };
        match compose {
            Some(Compose::Edit(_)) => col = col.push(bar(t("Editing message — × to cancel", 12.0, style::SEMIBOLD, p.blue_dark).into())),
            Some(Compose::Reply(r)) => {
                col = col.push(bar(column![
                    t("Replying to", 11.0, style::SEMIBOLD, p.black_50),
                    self.reply_quote(&self.quote_of(id, r)),
                ].spacing(2).into()));
            }
            None => {}
        }
        // Always (same-typed) children, so the editor keeps its widget state (and its focus).
        col = col.push(Column::new().push(self.explode_menu.then(|| self.explode_menu(exploding, forced))));
        col = col.push(Column::new().push((!suggestions.is_empty()).then(|| self.suggestions_view(id, suggestions))));
        col = col.push(Column::new().push(self.mention_status(id).map(|(message, retry)| {
            let mut line = row![t(message, 12.0, style::REGULAR, p.black_50).width(Fill), t("Esc to close", 11.0, style::REGULAR, p.black_35)].spacing(8).align_y(Alignment::Center);
            if retry { line = line.push(self.small_btn("Retry", Btn::Secondary, Some(Msg::Suggest(SuggestMsg::RetryMentions)))); }
            container(line).padding([6, 8]).style(style::rounded(p.white, 4.0, Some(p.black_10)))
        })));
        let border = if editing {
            p.blue
        } else if exploding.is_some() && !editing {
            p.black
        } else {
            p.black_20
        };
        // The timer button (`ExplodingButton`): the icon, or the chosen lifetime on black.
        let timer: El<'a> = match exploding.filter(|_| !editing) {
            Some(l) => container(t(kbcore::ephemeral::format_short(l as i64 * 1000), 10.0, style::BOLD, p.white))
                .center_x(32)
                .center_y(28)
                .style(style::rounded(p.black, 3.0, None))
                .into(),
            None => container(icon(Icon::Timer, 16.0, if self.explode_menu { p.black } else { p.black_35 }))
                .center_x(32)
                .center_y(28)
                .into(),
        };
        let timer = button(timer).padding(0).on_press(Msg::ExplodeMenu(!self.explode_menu)).style(style::plain(None));
        let schedule = button(icon(Icon::Clock, 16.0, p.black_50)).padding([6, 8])
            .on_press_maybe((!empty && !editing).then(|| self.schedule_message(ScheduledMsg::Compose)))
            .style(style::plain(Some(p.black_05)));
        let schedule = tip(p, schedule.into(), "Schedule message".into());
        let boxed = container(row![self.attach_button(), timer, editor, schedule].spacing(2).align_y(Alignment::Center))
            .padding(2)
            .style(style::rounded(p.white, 4.0, Some(border)));
        // A queued first-page focus must not target another navigation or a modal's underlay.
        let boxed = if self.has_modal() { boxed } else { boxed.id(self.composer_scope(id)) };
        let typers: Vec<String> = self.typing.get(id).map(|v| v.iter().map(|(u, _)| u.clone()).collect()).unwrap_or_default();
        let hints: El<'a> = if typers.is_empty() {
            let modifier = if cfg!(target_os = "macos") { "Cmd" } else { "Ctrl" };
            t(format!("*bold* {modifier}+B  _italic_ {modifier}+I  ~strike~ {modifier}+S  `code`  >quote  Shift+Enter newline"), 11.0, style::REGULAR, p.black_35).into()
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

fn markdown_font(style: markdown::Style) -> iced::Font {
    match (style.bold, style.italic) {
        (true,true) => style::BOLD_ITALIC,
        (true,false) => style::BOLD,
        (false,true) => style::ITALIC,
        (false,false) => style::REGULAR,
    }
}

fn inline_link_message(target: String) -> Msg {
    match target.strip_prefix('@') {
        Some(username) => Msg::People(PeopleMsg::OpenProfile(username.to_ascii_lowercase())),
        None => Msg::OpenUrl(target),
    }
}

/// A non-text inline of a message (code, link, mention, channel, emoji, line break).
fn inline_span(p: Pal, me: &str, big: bool, color: Color, i: &Inline, mention_color: Color) -> Span<'static, String> {
    match i {
        Inline::Text(t, st) => span(t.clone())
            .font(markdown_font(*st))
            .color(color).strikethrough(st.strike).size(if big { 32.0 } else { 14.0 }),
        Inline::Code(c) => span(c.clone())
            .font(style::MONO)
            .size(13.0)
            .color(color)
            .background(p.black_05)
            .border(iced::Border { radius: 2.0.into(), width: 1.0, color: p.black_10 })
            .padding([0, 3]),
        Inline::Link(u, st) => span(u.clone())
            .font(markdown_font(*st))
            .strikethrough(st.strike)
            .color(p.blue_dark)
            .underline(true)
            .link(u.clone()),
        Inline::Mention(n) => {
            let channel_wide = ["here", "channel", "everyone"].iter().any(|name| n.eq_ignore_ascii_case(name));
            let you = n.eq_ignore_ascii_case(me) || channel_wide;
            let mention = span(format!("@{n}"))
                .font(style::SEMIBOLD)
                .color(if you { p.black } else { mention_color })
                .background(if you { p.yellow_alt } else { p.blue_lighter2 })
                .border(iced::Border { radius: 2.0.into(), ..Default::default() })
                .padding([0, 2]);
            if !channel_wide && kbcore::signup::check_username(n).is_ok() {
                mention.link(format!("@{n}"))
            } else {
                mention
            }
        }
        Inline::Channel(c) => span(format!("#{c}")).font(style::SEMIBOLD).color(p.blue_dark),
        Inline::Emoji(e) => span(e.clone()).font(style::EMOJI).size(if big { 32.0 } else { 15.0 }),
        Inline::LineBreak => span("\n"),
    }
}

/// The look of selected message text and its "Copy" menu.
fn selection_look(p: Pal) -> crate::selectable::Look {
    crate::selectable::Look {
        selection: Color { a: 0.3, ..p.blue },
        menu_bg: p.white,
        menu_hover: p.blue_grey,
        menu_border: p.black_10,
        menu_text: p.black,
    }
}

/// A small tooltip with contrasting text in either theme.
fn tip<'a>(p: Pal, content: El<'a>, label: String) -> El<'a> {
    tooltip(content, container(t(label, 12.0, style::REGULAR, p.white)).padding([4, 8]).style(style::rounded(p.black, 4.0, None)), tooltip::Position::Top)
        .into()
}

// ---------- teams and channels ----------

/// Member rows sort by role as the official list (owners first).
fn role_label(r: &str) -> String {
    match r {
        "restricted_bot" => "Restricted bot".into(),
        "implicit_admin" => "Parent team admin".into(),
        r => {
            let mut c = r.chars();
            c.next().map_or(String::new(), |f| f.to_uppercase().chain(c).collect())
        }
    }
}

impl App {
    fn small_btn<'a>(&self, label: &'a str, kind: Btn, msg: Option<Msg>) -> El<'a> {
        let p = self.pal();
        let fg = match kind {
            Btn::Secondary => p.blue_dark,
            _ => Color::WHITE,
        };
        button(t(label, 13.0, style::SEMIBOLD, fg)).padding([5, 14]).on_press_maybe(msg).style(style::btn(p, kind)).into()
    }

    /// The panel on the right of a conversation: members, channels and settings.
    fn info_panel<'a>(&'a self, info: &'a Info) -> El<'a> {
        let p = self.pal();
        let tab = |label: &'static str, which: InfoTab| -> El<'a> {
            let on = info.tab == which;
            let bar = container(space()).width(Fill).height(2).style(style::bg(if on { p.blue } else { Color::TRANSPARENT }));
            button(column![t(label, 14.0, style::SEMIBOLD, if on { p.black } else { p.black_50 }), bar].spacing(6).align_x(Alignment::Center))
                .padding([8, 4])
                .width(Fill)
                .on_press(Msg::Team(TeamMsg::Tab(which)))
                .style(style::plain(None))
                .into()
        };
        let mut tabs = row![tab("Members", InfoTab::Members)];
        if info.team.is_some() {
            tabs = tabs.push(tab("Team", InfoTab::Team)).push(tab("Channels", InfoTab::Channels));
        }
        tabs = tabs.push(tab("Settings", InfoTab::Settings)).push(
            button(icon(Icon::Close, 12.0, p.black_50)).padding([8, 8]).on_press(Msg::Team(TeamMsg::ToggleInfo)).style(style::plain(None)),
        );
        let conv = self.conv(&info.conv);
        let heading: El<'a> = match (&info.team, conv) {
            (Some(team), _) => {
                let mut name = column![t(team, 16.0, style::BOLD, p.black)].spacing(2).width(Fill);
                if let Some(channel) = conv.and_then(|c| c.channel.as_deref()) {
                    name = name.push(t(format!("#{channel}"), 13.0, style::SEMIBOLD, p.black_50));
                }
                row![self.avatar(team, 32.0, true), name].spacing(10).align_y(Alignment::Center).into()
            }
            (None, Some(c)) => t(display_name(c), 16.0, style::BOLD, p.black).into(),
            (None, None) => space().into(),
        };
        let mut col = column![container(heading).padding([12, 16]), tabs.align_y(Alignment::Center), hline(p.black_10)];
        if let Some(e) = &info.error {
            col = col.push(container(t(e, 12.0, style::SEMIBOLD, p.red_dark)).padding([8, 16]));
        }
        // Keep this row in the layout while idle so saving does not move the controls.
        let saving: El<'a> = if info.busy { t("Saving…", 12.0, style::REGULAR, p.black_50).into() } else { space().into() };
        col = col.push(container(saving).padding([0, 16]).height(32).align_y(Alignment::Center));
        let body = match info.tab {
            InfoTab::Members => self.members_tab(info, conv),
            InfoTab::Team => self.team_members_tab(info),
            InfoTab::Channels => self.channels_tab(info),
            InfoTab::Settings => self.settings_tab(info, conv),
        };
        col = col.push(thin_scroll(scrollable(container(body).padding([12, 16])).height(Fill), p));
        container(col).width(INFO_WIDTH).height(Fill).style(style::bg(p.white)).into()
    }

    /// Read-only membership of this conversation. Team administration lives in its own
    /// explicitly team-wide tab, so removing a teammate cannot look like leaving a channel.
    fn members_tab<'a>(&'a self, info: &'a Info, conv: Option<&'a ConvSummary>) -> El<'a> {
        let p = self.pal();
        let heading = conv.and_then(|c| c.channel.as_deref()).map(|channel| format!("Members of #{channel}"))
            .unwrap_or_else(|| "Conversation members".into());
        let mut col = Column::new().spacing(10).push(t(heading, 15.0, style::SEMIBOLD, p.black));
        let row = |username: &'a str, role: Option<&'a str>| -> El<'a> {
            let who = to_profile(row![self.avatar(username, 32.0, false), t(username, 14.0, style::SEMIBOLD, p.black)]
                .spacing(10).align_y(Alignment::Center), username);
            let mut line = row![container(who).width(Fill)].spacing(8).align_y(Alignment::Center);
            if let Some(role) = role { line = line.push(t(role_label(role), 12.0, style::REGULAR, p.black_50)); }
            line.into()
        };
        if info.team.is_none() {
            for username in conv.map_or(&[][..], |c| c.participants.as_slice()) {
                col = col.push(row(username, None));
            }
            return col.into();
        }
        col = col.push(t("Members of this channel. Roles shown are team-wide.", 12.0, style::REGULAR, p.black_50));
        col = col.push(self.small_btn(if info.members_loading { "Refreshing…" } else { "Refresh members" }, Btn::Secondary,
            (!info.members_loading).then_some(Msg::Team(TeamMsg::ReloadMembers))));
        match &info.channel_members {
            None => col = col.push(t("Loading channel members…", 13.0, style::REGULAR, p.black_50)),
            Some(Err(error)) => col = col.push(t(format!("Couldn't load the channel members: {error}"), 13.0, style::REGULAR, p.red_dark)),
            Some(Ok(members)) => {
                col = col.push(t(format!("{} channel members", members.len()), 12.0, style::REGULAR, p.black_50));
                for member in members { col = col.push(row(&member.username, Some(&member.role))); }
            }
        }
        col.into()
    }

    fn team_members_tab<'a>(&'a self, info: &'a Info) -> El<'a> {
        let p = self.pal();
        let small = |s: String| t(s, 13.0, style::REGULAR, p.black_50);
        // Clicking a member's avatar or name opens their profile, as in the official client;
        // the role controls on the right keep their own clicks.
        let member = |name: &'a str, role: El<'a>| -> El<'a> {
            let who = to_profile(
                row![self.avatar(name, 32.0, false), t(name, 14.0, style::SEMIBOLD, p.black)]
                    .spacing(10)
                    .align_y(Alignment::Center),
                name,
            );
            row![container(who).width(Fill), role]
                .spacing(10)
                .align_y(Alignment::Center)
                .into()
        };
        let scope = Column::new().spacing(10)
            .push(t(format!("Team {}", info.team.as_deref().unwrap_or_default()), 15.0, style::SEMIBOLD, p.black))
            .push(small("Membership, roles and description here apply to the entire team.".into()));
        let ti = match &info.team_info {
            None => return scope.push(small("Loading team members…".into())).into(),
            Some(Err(e)) => return scope.push(t(format!("Couldn't load the team: {e}"), 13.0, style::SEMIBOLD, p.red_dark)).into(),
            Some(Ok(ti)) => ti,
        };
        let admin = ti.can_admin();
        let idle = !info.busy;
        let mut col = scope;
        if let Some(w) = &ti.warning {
            col = col.push(
                container(t(w.clone(), 13.0, style::SEMIBOLD, Color::WHITE))
                    .padding(10)
                    .width(Fill)
                    .style(style::rounded(p.red_dark, 6.0, None)),
            );
        }
        if ti.pending_change {
            col = col.push(
                container(
                    column![
                        t(
                            "Your last membership change is not confirmed by the server yet. Sending to this team is paused until it is. If it stays stuck, retry it (rebuilt with fresh keys).",
                            13.0,
                            style::REGULAR,
                            p.brown_75,
                        ),
                        self.small_btn("Retry change", Btn::Secondary, idle.then_some(Msg::Team(TeamMsg::Retry))),
                    ]
                    .spacing(8),
                )
                .padding(10)
                .width(Fill)
                .style(style::rounded(p.yellow, 6.0, None)),
            );
        }
        if ti.failed_change {
            col = col.push(
                container(
                    column![
                        t(
                            "Your last membership change did not apply: another change to the team landed first. Sending to this team is paused. Check the members and redo the change, or dismiss.",
                            13.0,
                            style::REGULAR,
                            p.brown_75,
                        ),
                        self.small_btn("Dismiss", Btn::Secondary, idle.then_some(Msg::Team(TeamMsg::Dismiss))),
                    ]
                    .spacing(8),
                )
                .padding(10)
                .width(Fill)
                .style(style::rounded(p.yellow, 6.0, None)),
            );
        }
        // The team description, editable by admins.
        match &info.desc_edit {
            Some(d) => {
                col = col.push(
                    text_input("Team description", d)
                        .on_input_maybe(idle.then_some(|s| Msg::Team(TeamMsg::EditDesc(Some(s)))))
                        .on_submit(Msg::Team(TeamMsg::SaveDesc))
                        .size(13)
                        .padding([6, 8])
                        .style(style::input(p)),
                );
                col = col.push(
                    row![
                        self.small_btn("Save", Btn::Primary, idle.then_some(Msg::Team(TeamMsg::SaveDesc))),
                        self.small_btn("Cancel", Btn::Secondary, Some(Msg::Team(TeamMsg::EditDesc(None)))),
                    ]
                    .spacing(8),
                );
            }
            None => {
                let desc = if ti.description.is_empty() { "No description.".to_string() } else { ti.description.clone() };
                let mut r = row![t(desc, 13.0, style::REGULAR, p.black).width(Fill)].spacing(8);
                if admin {
                    r = r.push(
                        button(icon(Icon::Edit, 12.0, p.black_50))
                            .padding(4)
                            .on_press(Msg::Team(TeamMsg::EditDesc(Some(ti.description.clone()))))
                            .style(style::plain(Some(p.black_05))),
                    );
                }
                col = col.push(r);
            }
        }
        let you = if ti.implicit_admin && !matches!(ti.my_role.as_str(), "owner" | "admin") {
            "an admin of a parent team".to_string()
        } else {
            ti.my_role.clone()
        };
        col = col.push(small(format!("{} members · you are {you}", ti.members.len())));
        // Only owners make or change owners (as the team player enforces); subteams have none.
        let owner = ti.my_role == "owner";
        let roles: Vec<String> = ROLES
            .iter()
            .filter(|r| (owner && !ti.is_subteam()) || **r != "owner")
            .map(|r| r.to_string())
            .collect();
        if admin {
            col = col.push(
                row![
                    text_input("Add a member", &info.add_user)
                        .id(ADD_MEMBER_ID)
                        .on_input(|s| Msg::Team(TeamMsg::AddUser(s)))
                        .on_submit(Msg::Team(TeamMsg::AddMember))
                        .size(13)
                        .padding([6, 8])
                        .style(style::input(p)),
                    pick_list(roles.clone(), Some(info.add_role.clone()), |r| Msg::Team(TeamMsg::AddRole(r))).text_size(13).padding([5, 6]),
                    self.small_btn(
                        "Add",
                        Btn::Primary,
                        (idle && !info.add_user.trim().is_empty()).then_some(Msg::Team(TeamMsg::AddMember)),
                    ),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            );
        }
        col = col.push(hline(p.black_10));
        for m in &ti.members {
            let editable = admin && (owner || m.role != "owner") && ROLES.contains(&m.role.as_str());
            let role: El<'a> = if editable && m.username != self.me {
                let u = m.clone();
                let r2 = m.clone();
                row![
                    pick_list(roles.clone(), Some(m.role.clone()), move |r| Msg::Team(TeamMsg::SetRole(u.clone(), r)))
                        .text_size(12)
                        .padding([3, 6]),
                    button(icon(Icon::Trash, 13.0, p.black_50))
                        .padding(4)
                        .on_press_maybe(idle.then_some(Msg::Team(TeamMsg::Ask(Some(Confirm::Remove(r2))))))
                        .style(style::plain(Some(p.black_05))),
                ]
                .spacing(4)
                .align_y(Alignment::Center)
                .into()
            } else {
                t(role_label(&m.role), 12.0, style::SEMIBOLD, p.black_50).into()
            };
            // A refreshed roster can insert or reorder members while a role menu is open.
            col = col.push(search::sender_menu::identified(
                member(&m.username, role),
                format!("team-member:{}:{}:{}", self.me, ti.name, m.username),
            ));
            if info.confirm.as_ref() == Some(&Confirm::Remove(m.clone())) {
                col = col.push(self.confirm_box(
                    format!("Remove {} from {}? The team key is rotated so they can't read new messages.", m.username, ti.name),
                    "Remove",
                ));
            }
        }
        if !ti.subteams.is_empty() {
            col = col.push(hline(p.black_10));
            col = col.push(small("Subteams".into()));
            for s in &ti.subteams {
                col = col.push(t(s.clone(), 14.0, style::SEMIBOLD, p.black));
            }
        }
        col.into()
    }

    fn confirm_box<'a>(&self, question: String, action: &'a str) -> El<'a> {
        let p = self.pal();
        container(
            column![
                t(question, 13.0, style::REGULAR, p.black),
                row![
                    self.small_btn(action, Btn::Danger, Some(Msg::Team(TeamMsg::Confirmed))),
                    self.small_btn("Cancel", Btn::Secondary, Some(Msg::Team(TeamMsg::Ask(None)))),
                ]
                .spacing(8),
            ]
            .spacing(8),
        )
        .padding(10)
        .width(Fill)
        .style(style::rounded(p.blue_grey, 6.0, Some(p.black_10)))
        .into()
    }

    fn channels_tab<'a>(&'a self, info: &'a Info) -> El<'a> {
        let p = self.pal();
        let Some(team) = &info.team else { return space().into() };
        let idle = !info.busy;
        let mut col = Column::new().spacing(10).push(self.small_btn(
            "Create channel…",
            Btn::Secondary,
            Some(Msg::Team(TeamMsg::Dialog(Some(DialogKind::Channel(team.clone()))))),
        ));
        let chans = match &info.channels {
            None => return col.push(t("Loading channels…", 13.0, style::REGULAR, p.black_50)).into(),
            Some(Err(e)) => return col.push(t(format!("Couldn't load the channels: {e}"), 13.0, style::SEMIBOLD, p.red_dark)).into(),
            Some(Ok(c)) => c,
        };
        // The channel list can predate a leave. Inbox presence alone does not imply
        // membership (preview and reset channels are also listed).
        let listed = self.inbox.data.as_ref().map(|inbox| inbox.iter().filter(|c| !c.left)
            .map(|c| &c.id).collect::<std::collections::HashSet<_>>());
        for ch in chans {
            let joined = ch.joined && listed.as_ref().is_none_or(|ids| ids.contains(&ch.conv));
            let selected = self.selected.as_ref() == Some(&ch.conv);
            let mut who = column![t(format!("#{}", ch.name), 14.0, style::SEMIBOLD, if selected { p.blue_dark } else { p.black })];
            if !ch.headline.is_empty() {
                who = who.push(t(truncate(&ch.headline, 80), 12.0, style::REGULAR, p.black_50));
            }
            let name: El<'a> = if joined {
                button(who).padding(0).width(Fill).on_press(Msg::Team(TeamMsg::Open(ch.conv.clone()))).style(style::plain(None)).into()
            } else {
                container(who).width(Fill).into()
            };
            let action: El<'a> = if !joined {
                self.small_btn("Join", Btn::Primary, idle.then(|| Msg::Team(TeamMsg::Join(ch.conv.clone()))))
            } else if ch.name != "general" {
                self.small_btn(
                    "Leave",
                    Btn::Secondary,
                    idle.then(|| Msg::Team(TeamMsg::Ask(Some(Confirm::LeaveChannel(ch.conv.clone()))))),
                )
            } else {
                t("Joined", 12.0, style::SEMIBOLD, p.black_50).into()
            };
            col = col.push(search::sender_menu::identified(
                row![name, action].spacing(8).align_y(Alignment::Center).into(),
                format!("channel-browser:{}:{:?}:{}:{joined}", self.me, self.panel_context(info), ch.conv.0),
            ));
            if joined && info.confirm.as_ref() == Some(&Confirm::LeaveChannel(ch.conv.clone())) {
                col = col.push(self.confirm_box(format!("Leave #{}?", ch.name), "Leave"));
            }
        }
        col.into()
    }

    fn settings_tab<'a>(&'a self, info: &'a Info, conv: Option<&'a ConvSummary>) -> El<'a> {
        let p = self.pal();
        let Some(c) = conv else {
            return t("Pick a conversation.", 13.0, style::REGULAR, p.black_50).into();
        };
        let idle = !info.busy;
        let small = |s: &'static str| t(s, 12.0, style::REGULAR, p.black_50);
        let mut col = Column::new().spacing(10);
        if let Some(channel) = c.channel.as_deref().filter(|_| c.is_team) {
            col = col.push(t(format!("Settings for #{channel}"), 15.0, style::SEMIBOLD, p.black))
                .push(small("Notifications below apply to this channel only."));
        } else {
            col = col.push(t("Conversation settings", 15.0, style::SEMIBOLD, p.black));
        }
        col = col.push(
            checkbox(c.muted)
                .label("Mute all notifications")
                .on_toggle_maybe(idle.then_some(|on| Msg::Team(TeamMsg::Mute(on))))
                .size(16)
                .text_size(14),
        );
        if !c.muted && crate::teams::notification_settings_available(c) {
            let modes = [
                ("On any activity", NotificationMode::AnyActivity),
                ("Only when @mentioned", NotificationMode::Mentions),
                ("Never", NotificationMode::Never),
            ];
            for (heading, selected, mobile) in [
                ("Desktop notifications", c.notifications.desktop, false),
                ("Mobile notifications", c.notifications.mobile, true),
            ] {
                col = col.push(t(heading, 14.0, style::SEMIBOLD, p.black));
                for (label, mode) in modes {
                    col = col.push(
                        radio(label, mode, Some(selected), move |mode| {
                            if !idle { Msg::Ignore }
                            else if mobile { Msg::Team(TeamMsg::NotifyMobile(mode)) }
                            else { Msg::Team(TeamMsg::NotifyDesktop(mode)) }
                        })
                        .size(16)
                        .text_size(13),
                    );
                }
            }
            if c.notifications.desktop == NotificationMode::Mentions || c.notifications.mobile == NotificationMode::Mentions {
                col = col.push(
                    checkbox(!c.notifications.channel_wide)
                        .label("Ignore @here and @channel mentions")
                        .on_toggle_maybe(idle.then_some(|ignore| Msg::Team(TeamMsg::IgnoreChannelMentions(ignore))))
                        .size(16)
                        .text_size(13),
                );
            }
            col = col.push(small("These settings sync with your other Keybase devices."));
            col = col.push(hline(p.black_10));
        }
        col = col.push(
            self.small_btn(
                if c.hidden { "Unhide this conversation" } else { "Hide this conversation" },
                Btn::Secondary,
                idle.then_some(Msg::Team(TeamMsg::Hide(!c.hidden))),
            ),
        );
        col = col.push(small("Hidden conversations come back when there is new activity."));
        // The retention policy, read-only (changing it is done in the official app).
        let retention = c.retention.notice(c.kind()).unwrap_or_else(|| "Messages are kept until they are deleted.".into());
        col = col
            .push(hline(p.black_10))
            .push(t("Message deletion", 14.0, style::SEMIBOLD, p.black))
            .push(t(retention, 13.0, style::REGULAR, p.black));
        if info.team.is_some() {
            col = col.push(hline(p.black_10)).push(t("Channel description", 14.0, style::SEMIBOLD, p.black));
            match &info.headline_edit {
                Some(h) => {
                    col = col
                        .push(
                            text_input("What is this channel about?", h)
                                .on_input_maybe(idle.then_some(|s| Msg::Team(TeamMsg::EditHeadline(Some(s)))))
                                .on_submit(Msg::Team(TeamMsg::SaveHeadline))
                                .size(13)
                                .padding([6, 8])
                                .style(style::input(p)),
                        )
                        .push(
                            row![
                                self.small_btn("Save", Btn::Primary, idle.then_some(Msg::Team(TeamMsg::SaveHeadline))),
                                self.small_btn("Cancel", Btn::Secondary, Some(Msg::Team(TeamMsg::EditHeadline(None)))),
                            ]
                            .spacing(8),
                        );
                }
                None => {
                    let h = c.headline.clone().unwrap_or_default();
                    col = col.push(
                        row![
                            t(if h.is_empty() { "No description.".to_string() } else { h.clone() }, 13.0, style::REGULAR, p.black)
                                .width(Fill),
                            button(icon(Icon::Edit, 12.0, p.black_50))
                                .padding(4)
                                .on_press(Msg::Team(TeamMsg::EditHeadline(Some(h))))
                                .style(style::plain(Some(p.black_05))),
                        ]
                        .spacing(8),
                    );
                }
            }
            col = col.push(hline(p.black_10));
            if c.channel.as_deref() != Some("general") {
                col = col.push(self.small_btn(
                    "Leave channel",
                    Btn::Danger,
                    idle.then(|| Msg::Team(TeamMsg::Ask(Some(Confirm::LeaveChannel(c.id.clone()))))),
                ));
                if info.confirm.as_ref() == Some(&Confirm::LeaveChannel(c.id.clone())) {
                    col = col.push(self.confirm_box(format!("Leave #{}?", c.channel.as_deref().unwrap_or("")), "Leave"));
                }
            }
            col = col.push(self.small_btn("Leave team", Btn::Danger, idle.then_some(Msg::Team(TeamMsg::Ask(Some(Confirm::LeaveTeam))))));
            if info.confirm == Some(Confirm::LeaveTeam) {
                col = col.push(self.confirm_box(
                    format!("Leave {}? You lose access to all of its channels until someone adds you back.", c.name),
                    "Leave team",
                ));
            }
        }
        col.into()
    }

    /// "Create a team" / "Create a channel" (teams/new-team, chat/create-channel).
    fn dialog_view<'a>(&'a self, d: &'a TeamDialog) -> El<'a> {
        let p = self.pal();
        let (title, placeholder, hint) = match &d.kind {
            DialogKind::Team => (
                "Create a team".to_string(),
                "Name your team",
                "2 to 16 letters, digits or underscores. The name is public and can't be changed.",
            ),
            DialogKind::Channel(team) => (
                format!("Create a channel in {team}"),
                "Channel name",
                "Letters, digits, dashes and underscores (up to 20).",
            ),
        };
        let field = |ph: &str, v: &str, id: Option<&'static str>, on: fn(String) -> TeamMsg| {
            let mut i = text_input(ph, v)
                .on_input_maybe((!d.busy).then_some(move |s| Msg::Team(on(s))))
                .on_submit(Msg::Team(TeamMsg::DialogSubmit))
                .size(14)
                .padding([8, 10])
                .style(style::input(p));
            if let Some(id) = id {
                i = i.id(id);
            }
            i
        };
        let mut col = column![
            t(title, 20.0, style::BOLD, p.black),
            field(placeholder, &d.name, Some(DIALOG_NAME_ID), TeamMsg::DialogName),
            t(hint, 12.0, style::REGULAR, p.black_50),
        ]
        .spacing(12)
        .width(420);
        if matches!(d.kind, DialogKind::Channel(_)) {
            col = col.push(field("Description (optional)", &d.description, None, TeamMsg::DialogDesc));
        }
        if let Some(e) = &d.error {
            col = col.push(t(e, 13.0, style::SEMIBOLD, p.red_dark));
        }
        let label = if d.busy { "Creating…" } else { "Create" };
        col.push(
            row![
                space::horizontal(),
                button(t("Cancel", 14.0, style::SEMIBOLD, p.blue_dark))
                    .padding([8, 20])
                    .on_press_maybe((!d.busy).then_some(Msg::Team(TeamMsg::Dialog(None))))
                    .style(style::btn(p, Btn::Secondary)),
                button(t(label, 14.0, style::SEMIBOLD, Color::WHITE))
                    .padding([8, 24])
                    .on_press_maybe((!d.busy && !d.name.trim().is_empty()).then_some(Msg::Team(TeamMsg::DialogSubmit)))
                    .style(style::btn(p, Btn::Primary)),
            ]
            .spacing(8),
        )
        .into()
    }
}

/// The official reset-user notice (`chat/conversation/messages/reset-user.tsx`) in place of the
/// composer. Letting them back in (re-adding their new keys) is not done here.
fn reset_banner<'a>(p: Pal, who: &'a str) -> El<'a> {
    let w = |s: &'a str| t(s, 13.0, style::SEMIBOLD, Color::WHITE);
    container(
        column![
            row![
                t(who, 13.0, style::BOLD, Color::WHITE),
                w(" lost all their devices and this account has new keys."),
            ]
            .wrap(),
            w("If you want to let them into this chat and folder's history, you should either:"),
            w("1. Be satisfied with their new proofs, or"),
            w("2. Know them outside Keybase and have gotten a thumbs up from them."),
            w("Don't let them in until one of the above is true."),
            t("Letting them back in is not supported in this app yet: use the official client.", 12.0, style::REGULAR, Color::WHITE),
        ]
        .spacing(6)
        .align_x(Alignment::Center),
    )
    .padding(16)
    .width(Fill)
    .center_x(Fill)
    .style(style::rounded(p.red, 0.0, None))
    .into()
}

/// The official notice of a conversation closed because `who` reset
/// (`system-old-profile-reset-notice`), in place of the composer.
fn finalized_notice<'a>(p: Pal, who: &'a str, newer: Option<ConvId>) -> El<'a> {
    let mut col = column![
        t(format!("{who} reset their profile"), 13.0, style::SEMIBOLD, Color::WHITE),
        t("Their encryption keys were replaced with new ones.", 12.0, style::REGULAR, Color::WHITE),
    ]
    .spacing(4)
    .align_x(Alignment::Center);
    if let Some(n) = newer {
        col = col.push(button(t("Jump to new conversation", 12.0, style::BOLD, Color::WHITE)).padding(0).on_press(Msg::Select(n)).style(style::plain(None)));
    }
    container(col).padding(12).width(Fill).center_x(Fill).style(style::rounded(p.blue, 0.0, None)).into()
}

#[cfg(test)]
mod time_tests {
    /// The strftime patterns render like chrono's did.
    #[test]
    fn date_patterns() {
        let d = jiff::Timestamp::from_millisecond(1_700_000_000_000)
            .unwrap()
            .to_zoned(jiff::tz::TimeZone::UTC);
        let f = |p: &str| d.strftime(p).to_string();
        assert_eq!(f("%-I:%M %p"), "10:13 PM");
        assert_eq!(f("%a"), "Tue");
        assert_eq!(f("%A"), "Tuesday");
        assert_eq!(f("%b %-d"), "Nov 14");
        assert_eq!(f("%A, %B %-d"), "Tuesday, November 14");
        assert_eq!(f("%B %-d, %Y"), "November 14, 2023");
        let earlier = jiff::Timestamp::from_millisecond(1_699_000_000_000)
            .unwrap()
            .to_zoned(jiff::tz::TimeZone::UTC);
        assert_eq!(super::days_ago(&earlier, &d), 11);
        assert!(super::now_ms() > 1_700_000_000_000);
    }
}

#[cfg(test)]
mod modal_tests {
    use super::*;
    use iced::advanced::widget::Tree;

    /// The widget tree's shape: every node's tag, depth first.
    fn shape(t: &Tree, out: &mut Vec<(usize, iced::advanced::widget::tree::Tag)>, depth: usize) {
        out.push((depth, t.tag));
        t.children.iter().for_each(|c| shape(c, out, depth + 1));
    }

    fn page_shape(a: &App) -> Vec<(usize, iced::advanced::widget::tree::Tag)> {
        let el = a.view();
        let tree = Tree::new(el.as_widget());
        let mut out = Vec::new();
        // view(): stack![body, toast]; body: container(main_view); main_view: stack![page, layer].
        let main = &tree.children[0].children[0];
        assert_eq!(main.children.len(), 2, "the page and the layer above it");
        shape(&main.children[0], &mut out, 0);
        out
    }

    /// Opening and closing a dialog keeps the page's place and shape in the widget tree, so
    /// its widget state (the thread's scroll offset, a selection) survives.
    #[test]
    fn dialogs_keep_the_page_tree() {
        let (mut a, _) = App::new(crate::backend::Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        a.screen = Screen::Main;
        let plain = page_shape(&a);
        assert!(!a.has_modal());
        a.selected = Some(ConvId("c".into()));
        drop(a.update(Msg::AskDelete(1)));
        a.selected = None;
        assert_eq!(page_shape(&a), plain);
        // The page's text cannot be copied behind it.
        assert!(a.has_modal());
        a.confirm_delete = None;
        a.about = true;
        assert_eq!(page_shape(&a), plain);
        assert!(a.has_modal());
    }

    /// Adding the client notice must not make credential fields and actions unreachable.
    /// Exercise actual CPU-renderer layout with a viewport shorter than each form.
    #[test]
    fn credential_cards_scroll_below_the_client_notice() {
        use iced::advanced::layout::{Layout, Limits};
        use iced::advanced::widget::{Id, Operation, operation};
        use iced::{Rectangle, Size, Vector};

        // State and layout trees are not parallel: Container adds a layout node while
        // forwarding its child's state. Widget operations supply the actual bounds.
        struct Inspect {
            end: bool,
            action_label: &'static str,
            action: Option<Rectangle>,
            notice: Option<Rectangle>,
            scrolls: Vec<(Rectangle, Rectangle, Vector)>,
        }
        impl Operation for Inspect {
            fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) {
                visit(self);
            }

            fn scrollable(&mut self, _: Option<&Id>, bounds: Rectangle, content: Rectangle, translation: Vector, state: &mut dyn operation::Scrollable) {
                self.scrolls.push((bounds, content, translation));
                if self.end {
                    state.snap_to(operation::scrollable::RelativeOffset { x: None, y: Some(1.) });
                }
            }

            fn text(&mut self, _: Option<&Id>, bounds: Rectangle, value: &str) {
                if value == self.action_label {
                    self.action = Some(bounds);
                }
                if value == crate::CLIENT_NOTICE {
                    self.notice = Some(bounds);
                }
            }
        }

        let (mut app, _) = App::new(crate::backend::Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        let mut device = Form::login();
        device.device = true;
        {
            let mut fonts = iced::advanced::graphics::text::font_system().write().unwrap();
            for bytes in style::FONTS {
                fonts.load_font(std::borrow::Cow::Borrowed(bytes));
            }
        }
        let renderer = iced::Renderer::new(style::REGULAR, 14.0.into());
        let viewport = Size::new(360., 300.);
        for (name, action_label, screen) in [
            ("setup", "Continue", Screen::Setup(Form::default())),
            ("unlock", "Unlock", Screen::Unlock(Form::default())),
            ("paper login", "Log in", Screen::Login(Form::login())),
            ("device login", "Continue", Screen::Login(device)),
        ] {
            app.screen = screen;
            let mut element = app.view();
            let mut tree = Tree::new(element.as_widget());
            let node = element.as_widget_mut().layout(&mut tree, &renderer, &Limits::new(Size::ZERO, viewport));
            assert_eq!(node.size(), viewport);
            let mut inspect = Inspect { end: true, action_label, action: None, notice: None, scrolls: Vec::new() };
            element.as_widget_mut().operate(&mut tree, Layout::new(&node), &renderer, &mut inspect);
            let notice = inspect.notice.expect("the independent-client notice is present");
            assert!(inspect.scrolls.iter().any(|(visible, content, _)| {
                visible.height > 0. && visible.y >= notice.y + notice.height
                    && visible.height < viewport.height && content.height > visible.height
            }), "{name}: a short credential page must provide scrolling below the notice; sizes: {:?}", inspect.scrolls);

            // Scrolling to the end must actually expose the submit label within the viewport.
            inspect.end = false;
            inspect.scrolls.clear();
            element.as_widget_mut().operate(&mut tree, Layout::new(&node), &renderer, &mut inspect);
            let action = inspect.action.expect("the submit action is present");
            assert!(inspect.scrolls.iter().any(|(visible, _, translation)| {
                action.y - translation.y >= visible.y
                    && action.y + action.height - translation.y <= visible.y + visible.height
            }), "{name}: scrolling must expose the submit action");
        }
    }
}
