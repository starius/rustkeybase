//! Profile panel, Devices and Settings, after the official client (shared/profile/user,
//! shared/tracker, shared/devices, shared/settings).

use iced::widget::{
    Column, Row, button, checkbox, column, container, mouse_area, radio, row, scrollable, space,
};
use iced::{Alignment, Color, Fill, Length, Padding};

use super::{El, hline, local, t, thin_scroll, vline};
use crate::app::*;
use crate::backend::*;
use crate::style::{self, Btn, Icon, Pal, icon};

/// What to do if a computer is lost (shown near Sign out).
pub const LOST_COMPUTER: &str = "If you lose a computer, revoke just that device from another device, or from a new computer you sign in to with your paper key. The paper key was never stored on the lost computer, so it stays valid: keep it offline. Anyone who has it can add devices and read everything, which is why this app never keeps it.";

/// The same where the vault holds the paper key (paper-key-only mode, an unfinished login).
pub const PAPER_ON_THIS_COMPUTER: &str = "Your paper key is stored on this computer (encrypted in this app's vault). If this computer is lost or stolen, make a new paper key from another device or a new computer, then revoke this paper key and this device. Keep the paper key itself offline.";

/// A vault in paper-key-only mode (made by an older version or kbcli; the app no longer offers
/// it): how to get a device of its own.
pub const PAPER_ONLY_NOTE: &str = "This app acts as your paper key: this computer has no device of its own, and the paper key is kept in this app's vault. Log out (Settings) and log in again to sign this computer in as a device; the paper key is then no longer kept.";

/// Selection kind of the paths in Settings (messages use 0 and 1).
const SEL_SETTINGS: u8 = 10;

/// `1.5 MiB`-style size (binary units, as the cache's size is set).
pub(super) fn human_bytes(b: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if b < 1024 {
        return format!("{b} bytes");
    }
    let mut v = b as f64 / 1024.0;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    format!("{v:.1} {}", UNITS[u])
}

/// A size cap: `512 MiB`, `1 GiB` (whole units when it is one).
pub(super) fn cap_label(b: u64) -> String {
    match b {
        b if b >= 1 << 30 && b % (1 << 30) == 0 => format!("{} GiB", b >> 30),
        b if b >= 1 << 20 && b % (1 << 20) == 0 => format!("{} MiB", b >> 20),
        b => human_bytes(b),
    }
}

/// The service's icon in the official proof list.
fn service_icon(service: &str) -> Icon {
    match service {
        "twitter" => Icon::IdTwitter,
        "github" => Icon::IdGithub,
        "reddit" => Icon::IdReddit,
        "hackernews" => Icon::IdHackernews,
        "facebook" => Icon::IdFacebook,
        s if s.contains("mastodon") => Icon::IdMastodon,
        "dns" | "http" | "https" | "web" => Icon::IdWebsite,
        _ => Icon::Person,
    }
}

fn crypto_icon(kind: &str) -> Icon {
    match kind {
        "stellar" => Icon::IdStellar,
        k if k.starts_with("zcash") => Icon::IdZcash,
        _ => Icon::IdBitcoin,
    }
}

fn date(ts: Timestamp) -> String {
    local(ts).strftime("%b %-d, %Y").to_string()
}

/// A clickable username/avatar (opens the profile).
pub fn to_profile<'a>(content: impl Into<El<'a>>, username: &str) -> El<'a> {
    mouse_area(content)
        .on_press(Msg::People(PeopleMsg::OpenProfile(username.to_string())))
        .interaction(iced::mouse::Interaction::Pointer)
        .into()
}

impl App {
    // ---------- profile ----------

    fn proof_row<'a>(&self, r: &'a ProofRow) -> El<'a> {
        let p = self.pal();
        // Status icon colors as the official tracker: green, red when it fails or breaks the
        // follow, grey when unchecked.
        let (status, color) = match &r.status {
            _ if r.breaks => (Icon::ProofBroken, p.red),
            ProofStatus::Ok => (
                Icon::ProofGood,
                if r.note.as_deref() == Some("new") {
                    p.blue
                } else {
                    p.green_dark
                },
            ),
            ProofStatus::Failed(_) => (Icon::ProofBroken, p.red),
            ProofStatus::Unchecked(_) => (Icon::ProofPending, p.black_35),
        };
        let mut name = row![
            t(
                r.value.clone(),
                14.0,
                style::SEMIBOLD,
                if matches!(r.status, ProofStatus::Failed(_)) {
                    p.black_50
                } else {
                    p.black
                }
            ),
            t(format!("@{}", r.service), 14.0, style::REGULAR, p.black_50),
        ]
        .spacing(2);
        if let Some(n) = &r.note {
            name = name.push(space().width(6)).push(t(
                n.clone(),
                12.0,
                style::SEMIBOLD,
                if r.breaks { p.red_dark } else { p.blue_dark },
            ));
        }
        let mut col = column![name];
        match &r.status {
            ProofStatus::Failed(e) => {
                col = col.push(t(e.clone(), 12.0, style::REGULAR, p.red_dark))
            }
            ProofStatus::Unchecked(e) => {
                col = col.push(t(e.clone(), 12.0, style::REGULAR, p.black_50))
            }
            ProofStatus::Ok => {}
        }
        let main: El<'a> = if r.url.starts_with("https://") || r.url.starts_with("http://") {
            button(col)
                .padding(0)
                .on_press(Msg::OpenUrl(r.url.clone()))
                .style(style::plain(None))
                .into()
        } else {
            col.into()
        };
        row![
            icon(service_icon(&r.service), 16.0, p.black_50),
            container(main).width(Fill),
            icon(status, 16.0, color)
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .into()
    }

    pub(super) fn profile_view<'a>(&'a self, pp: &'a ProfilePanel) -> El<'a> {
        if pp.follows.list.is_some() { return self.profile_follow_list_view(pp); }
        let p = self.pal();
        let u = pp.username.as_str();
        let data = self.people.ids.get(u);
        let is_me = u == self.me;
        let mut header = column![
            to_profile(self.avatar(u, 96.0, false), u),
            button(t(u, 20.0, style::BOLD, p.blue_dark))
                .padding(0)
                .style(style::plain(None))
                .on_press(Msg::CopyValue(format!("@{u}"))),
        ]
        .spacing(6)
        .align_x(Alignment::Center)
        .width(Fill);
        if let Some(d) = data {
            if !d.full_name.is_empty() {
                header = header.push(t(d.full_name.clone(), 14.0, style::SEMIBOLD, p.black));
            }
            if !d.bio.is_empty() {
                header = header.push(
                    t(d.bio.clone(), 13.0, style::REGULAR, p.black_50).align_x(Alignment::Center),
                );
            }
            if !d.location.is_empty() {
                header = header.push(t(d.location.clone(), 12.0, style::REGULAR, p.black_50));
            }
            if d.following {
                let since = d
                    .following_since
                    .map(|t| format!(" since {}", date(t)))
                    .unwrap_or_default();
                header = header.push(t(
                    format!("You follow {u}{since}"),
                    12.0,
                    style::SEMIBOLD,
                    p.green_dark,
                ));
            }
        }

        header = header.push(self.profile_follow_counts_view(pp));
        let mut body = Column::new().spacing(10);
        if let Some(d) = data.filter(|d| d.broken()) {
            let mut warn = column![t(
                format!("Some of {u}'s proofs have changed since you last followed them."),
                13.0,
                style::SEMIBOLD,
                Color::WHITE
            )]
            .spacing(2);
            for prob in &d.problems {
                warn = warn.push(t(format!("• {prob}"), 12.0, style::REGULAR, Color::WHITE));
            }
            body = body.push(
                container(warn)
                    .padding([8, 12])
                    .width(Fill)
                    .style(style::rounded(p.red, 4.0, None)),
            );
        }
        match (data, &pp.error) {
            (_, Some(e)) if !pp.loading => {
                body = body.push(
                    row![
                        icon(Icon::Exclamation, 14.0, p.red_dark),
                        t(
                            format!("Couldn't verify {u}: {e}"),
                            13.0,
                            style::SEMIBOLD,
                            p.red_dark
                        )
                        .width(Fill),
                        button(t("Retry", 13.0, style::SEMIBOLD, p.blue_dark))
                            .on_press(Msg::People(PeopleMsg::ReloadProfile))
                            .style(style::btn(p, Btn::Secondary)),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                );
            }
            _ => {}
        }
        if pp.loading {
            body = body.push(t("Checking proofs…", 12.0, style::REGULAR, p.black_50));
        }
        if let Some(d) = data {
            for r in &d.proofs {
                body = body.push(self.proof_row(r));
            }
            for fp in &d.pgp {
                body = body.push(
                    row![
                        icon(Icon::IdPgp, 16.0, p.black_50),
                        t(fp.clone(), 13.0, style::MONO, p.black).width(Fill),
                        t("PGP key", 12.0, style::REGULAR, p.black_50)
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                );
            }
            for (kind, addr) in &d.crypto {
                body = body.push(
                    row![
                        icon(crypto_icon(kind), 16.0, p.black_50),
                        t(addr.clone(), 12.0, style::MONO, p.black).width(Fill),
                        t(kind.clone(), 12.0, style::REGULAR, p.black_50)
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                );
            }
            if d.proofs.is_empty() && d.pgp.is_empty() && d.crypto.is_empty() && !pp.loading {
                body = body.push(t(
                    format!("{u} hasn't proven any identities yet."),
                    13.0,
                    style::REGULAR,
                    p.black_50,
                ));
            }
            if !d.devices.is_empty() {
                body = body.push(hline(p.black_10));
                body = body.push(t("Devices", 13.0, style::BOLD, p.black_50));
                for (name, typ) in &d.devices {
                    body = body.push(
                        row![
                            icon(Icon::IdDevices, 16.0, p.black_50),
                            t(name.clone(), 13.0, style::SEMIBOLD, p.black).width(Fill),
                            t(typ.clone(), 12.0, style::REGULAR, p.black_50)
                        ]
                        .spacing(10)
                        .align_y(Alignment::Center),
                    );
                }
            }
        }

        let action_btn = |label: &'a str, kind: Btn, msg: Option<Msg>| -> El<'a> {
            let fg = if matches!(kind, Btn::Secondary) {
                p.blue_dark
            } else {
                Color::WHITE
            };
            button(t(label, 14.0, style::SEMIBOLD, fg))
                .padding([8, 20])
                .on_press_maybe(msg)
                .style(style::btn(p, kind))
                .into()
        };
        let busy = pp.busy;
        let following = data.is_some_and(|d| d.following);
        let mut actions = row![].spacing(8).align_y(Alignment::Center);
        match pp.confirm {
            Some(follow) => {
                let q = if follow {
                    format!(
                        "Follow {u}? This signs a statement of their proofs, as they are now, into your sigchain (public)."
                    )
                } else {
                    format!(
                        "Unfollow {u}? This signs an unfollow statement into your sigchain (public)."
                    )
                };
                actions = actions
                    .push(t(q, 13.0, style::SEMIBOLD, p.black).width(Fill))
                    .push(action_btn(
                        "Cancel",
                        Btn::Secondary,
                        Some(Msg::People(PeopleMsg::AskFollow(None))),
                    ))
                    .push(action_btn(
                        if follow {
                            "Yes, follow"
                        } else {
                            "Yes, unfollow"
                        },
                        if follow { Btn::Primary } else { Btn::Danger },
                        Some(Msg::People(PeopleMsg::ConfirmFollow)),
                    ));
            }
            None => {
                actions = actions.push(space::horizontal());
                if !self.people.profile_history.is_empty() {
                    actions = actions.push(action_btn("Back", Btn::Secondary,
                        (!busy).then(|| self.profile_back_message(pp))));
                }
                if !is_me {
                    actions = actions.push(action_btn(
                        "Chat",
                        Btn::Secondary,
                        (!busy).then(|| Msg::People(PeopleMsg::ChatWith(u.to_string()))),
                    ));
                    let ready = data.is_some() && !pp.loading && !busy;
                    let label = if busy {
                        "…"
                    } else if following {
                        "Unfollow"
                    } else {
                        "Follow"
                    };
                    actions = actions.push(action_btn(
                        label,
                        if following {
                            Btn::Secondary
                        } else {
                            Btn::Primary
                        },
                        ready.then_some(Msg::People(PeopleMsg::AskFollow(Some(!following)))),
                    ));
                }
                actions = actions.push(action_btn(
                    "Close",
                    Btn::Secondary,
                    (!busy).then_some(Msg::People(PeopleMsg::CloseProfile)),
                ));
            }
        }
        let mut col = column![
            header,
            thin_scroll(scrollable(body), p).height(Length::Shrink)
        ]
        .spacing(16)
        .width(480);
        if let Some(e) = &pp.action_error {
            col = col.push(t(e.clone(), 13.0, style::SEMIBOLD, p.red_dark));
        }
        col.push(actions).into()
    }

    // ---------- devices ----------

    fn device_row<'a>(&self, d: &'a DeviceRow) -> El<'a> {
        let p = self.pal();
        let fg = if d.active { p.black } else { p.black_35 };
        let name = row![t(d.name.clone(), 14.0, style::SEMIBOLD, fg)]
            .spacing(6)
            .align_y(Alignment::Center);
        let typ = match d.typ.as_str() {
            "backup" => "Paper key",
            "mobile" => "Phone",
            _ => "Computer",
        };
        let mut detail = format!("{typ} · added {}", date(d.added));
        match (d.revoked, d.last_used) {
            (Some(r), _) => detail.push_str(&format!(" · revoked {}", date(r))),
            (None, Some(l)) => detail.push_str(&format!(" · last used {}", date(l))),
            _ => {}
        }
        let mut info = column![name, t(detail, 12.0, style::REGULAR, p.black_50)].spacing(2);
        if d.active && d.unconfirmed {
            info = info.push(t(
                "Saving this paper key was never confirmed. If you don't have the phrase, revoke it.",
                12.0, style::SEMIBOLD, p.red_dark,
            ));
        }
        if d.revocation_pending {
            info = info.push(t("Revocation not confirmed", 12.0, style::SEMIBOLD, p.orange));
        }
        // No key-storage secret on an account without a password (its login could not fetch
        // it, or an older version never did): nothing here can give it (see Add a device).
        let label = match self.people.devices.readiness {
            Some(AddReadiness::NeedSecret { random_password: true, fetch_failed: true, .. }) => Some(
                "This device couldn't fetch its key-protection secret at sign-in, so it can't add devices. Use another device, or log out and sign in again.",
            ),
            Some(AddReadiness::NeedSecret { random_password: true, .. }) => Some(
                "Signed in by an older version: this device can't add devices. Use another device, or log out and sign in again.",
            ),
            _ => None,
        };
        if d.active && d.current && let Some(label) = label {
            info = info.push(t(label, 12.0, style::SEMIBOLD, p.orange));
        }
        let mut r = row![icon(Icon::IdDevices, 20.0, fg), info.width(Fill)]
        .spacing(12)
        .align_y(Alignment::Center)
        .padding([10, 16]);
        if d.active && d.current {
            // Revoking ourselves would lock us out: log out and revoke it from another device.
            r = r.push(
                container(t("This device", 11.0, style::BOLD, Color::WHITE))
                    .padding([2, 8])
                    .style(style::rounded(p.blue, 3.0, None)),
            );
        } else if d.active {
            r = r.push(
                button(t(if d.revocation_pending { "Retry revocation…" } else { "Revoke…" }, 13.0, style::SEMIBOLD, p.red_dark))
                    .padding([6, 12])
                    .on_press_maybe(
                        (!self.people.devices.busy && (d.revocation_pending
                            || !self.people.devices.list.iter().flatten().any(|r| r.revocation_pending)))
                            .then(|| Msg::People(PeopleMsg::AskRevoke(Some(d.id.clone())))),
                    )
                    .style(style::btn(p, Btn::Secondary)),
            );
        }
        super::search::sender_menu::identified(r.into(), format!("device:{}", d.id))
    }

    /// The account-level notice: no password (calm), and no password and no paper key
    /// (warning: losing these devices loses the account).
    fn password_notice(&self) -> Option<El<'_>> {
        let p = self.pal();
        let dv = &self.people.devices;
        if dv.random_pw != Some(true) {
            return None;
        }
        let paper = dv.has_paper_key()?;
        let can_make = self.device.as_ref().is_some_and(|d| !d.paper_only);
        let body = if paper {
            column![
                t("Your account has no password", 14.0, style::SEMIBOLD, p.black),
                t(
                    "It was created with a random password nobody knows. New devices sign in only with a paper key or from one of your devices, and a lost device can't be recovered with a password. Keep your paper key safe.",
                    13.0,
                    style::REGULAR,
                    p.black_50,
                ),
            ]
            .spacing(4)
        } else {
            let mut c = column![
                t("No password and no confirmed paper key", 14.0, style::BOLD, p.red_dark),
                t(
                    "You need a device or a paper key to sign in. If you lose all your devices without saving a paper key, you lose the account. Create a paper key and write it down.",
                    13.0,
                    style::REGULAR,
                    p.black,
                ),
            ]
            .spacing(6);
            if can_make {
                c = c.push(
                    button(t("Create a paper key", 13.0, style::SEMIBOLD, Color::WHITE))
                        .padding([6, 12])
                        .on_press(Msg::Add(AddMsg::OpenPaper))
                        .style(style::btn(p, Btn::Primary)),
                );
            }
            c
        };
        let style = if paper {
            style::rounded(p.blue_grey, 6.0, Some(p.black_10))
        } else {
            style::rounded(p.yellow_alt, 6.0, Some(p.orange))
        };
        Some(
            container(container(body).padding([10, 14]).width(Fill).style(style))
                .padding([10, 16])
                .into(),
        )
    }

    pub(super) fn devices_page(&self) -> El<'_> {
        let p = self.pal();
        let dv = &self.people.devices;
        let mut head = row![t("Devices", 20.0, style::BOLD, p.black).width(Fill)]
            .align_y(Alignment::Center)
            .spacing(8)
            .padding([16, 16]);
        if self.device.as_ref().is_some_and(|d| !d.paper_only) {
            head = head.push(
                button(t("Add a device", 13.0, style::SEMIBOLD, Color::WHITE))
                    .padding([6, 12])
                    .on_press(Msg::Add(AddMsg::Open))
                    .style(style::btn(p, Btn::Primary)),
            );
        }
        head = head.push(
            button(
                row![
                    icon(Icon::Refresh, 12.0, p.blue_dark),
                    t("Refresh", 13.0, style::SEMIBOLD, p.blue_dark)
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            )
            .padding([6, 12])
            .on_press_maybe((!dv.loading).then_some(Msg::People(PeopleMsg::ReloadDevices)))
            .style(style::btn(p, Btn::Secondary)),
        );
        let mut col = Column::new();
        if self.device.as_ref().is_some_and(|d| d.paper_only) {
            col = col.push(container(t(PAPER_ONLY_NOTE, 13.0, style::SEMIBOLD, p.orange)).padding([10, 16]));
        }
        if let Some(n) = self.password_notice() {
            col = col.push(n);
        }
        if let Some(d) = &dv.added {
            col = col.push(
                container(t(
                    format!("Added \u{201c}{}\u{201d} ({}). Your sigchain shows it; it can now use your account.", d.name, crate::app::add_kind(&d.typ)),
                    13.0,
                    style::SEMIBOLD,
                    Color::WHITE,
                ))
                .padding([6, 16])
                .width(Fill)
                .style(style::bg(p.green_dark)),
            );
        }
        if let Some(n) = &dv.revoked {
            col = col.push(
                container(t(format!("Revocation of \u{201c}{n}\u{201d} is confirmed."), 13.0, style::SEMIBOLD, Color::WHITE))
                    .padding([6, 16])
                    .width(Fill)
                    .style(style::bg(p.green_dark)),
            );
        }
        if let Some(e) = &dv.error {
            col = col.push(
                container(t(
                    format!("Couldn't load your devices: {e}"),
                    13.0,
                    style::SEMIBOLD,
                    p.red_dark,
                ))
                .padding([6, 16]),
            );
        }
        if dv.confirm.is_none() && let Some(e) = &dv.revoke_error {
            col = col.push(container(t(e.clone(), 13.0, style::SEMIBOLD, p.red_dark)).padding([6, 16]));
        }
        if dv.list.iter().flatten().any(|d| d.revocation_pending) {
            col = col.push(container(t(
                "A device revocation is not confirmed. Retry the marked device to finish it. Signing out remains blocked until its outcome is known.",
                13.0, style::SEMIBOLD, p.orange,
            )).padding([6, 16]));
        }
        match &dv.list {
            Some(list) => {
                let (active, revoked): (Vec<&DeviceRow>, Vec<&DeviceRow>) =
                    list.iter().partition(|d| d.active);
                for d in active {
                    col = col.push(self.device_row(d)).push(hline(p.black_05));
                }
                if !revoked.is_empty() {
                    col = col.push(
                        container(t("Revoked devices", 12.0, style::SEMIBOLD, p.black_50)).padding(
                            Padding {
                                top: 16.0,
                                bottom: 4.0,
                                left: 16.0,
                                right: 16.0,
                            },
                        ),
                    );
                    for d in revoked {
                        col = col.push(self.device_row(d)).push(hline(p.black_05));
                    }
                }
            }
            None if dv.loading => {
                col = col.push(
                    container(t("Loading devices…", 13.0, style::REGULAR, p.black_50)).padding(16),
                )
            }
            None => {}
        }
        if dv.list.is_some() {
            col = col.push(
                container(t(
                    "This device can't revoke itself (that would lock you out). To retire this computer, log out in Settings, then revoke it from another device.",
                    12.0,
                    style::REGULAR,
                    p.black_50,
                ))
                .padding([12, 16]),
            );
        }
        column![
            head,
            hline(p.black_10),
            thin_scroll(scrollable(col).height(Fill), p)
        ]
        .width(Fill)
        .height(Fill)
        .into()
    }

    pub(super) fn revoke_view<'a>(&'a self, d: &'a DeviceRow) -> El<'a> {
        let p = self.pal();
        let dv = &self.people.devices;
        // The official dialog: "Are you sure you want to revoke {device}?" (never this device).
        let title = if d.revocation_pending {
            format!("Retry revoking \u{201c}{}\u{201d}?", d.name)
        } else {
            format!("Are you sure you want to revoke \u{201c}{}\u{201d}?", d.name)
        };
        let mut col = column![t(title, 18.0, style::BOLD, p.black)].spacing(12);
        let explain = if d.typ == "backup" {
            "The paper key will stop working: it can no longer sign in or provision devices."
        } else {
            "The device's keys stop working and your per-user key is rotated, so it cannot read anything new. Messages it already sent stay readable for everyone, marked as sent from a revoked device."
        };
        col = col.push(t(explain, 14.0, style::REGULAR, p.black_50));
        if let Some(e) = &dv.revoke_error {
            col = col.push(t(e.clone(), 13.0, style::SEMIBOLD, p.red_dark));
        }
        col.push(
            row![
                space::horizontal(),
                button(t("Cancel", 14.0, style::SEMIBOLD, p.blue_dark))
                    .padding([8, 24])
                    .on_press_maybe((!dv.busy).then_some(Msg::People(PeopleMsg::AskRevoke(None))))
                    .style(style::btn(p, Btn::Secondary)),
                button(t(
                    if dv.busy {
                        "Revoking…"
                    } else if d.revocation_pending {
                        "Retry revocation"
                    } else {
                        "Yes, delete it"
                    },
                    14.0,
                    style::SEMIBOLD,
                    Color::WHITE
                ))
                .padding([8, 24])
                .on_press_maybe((!dv.busy).then_some(Msg::People(PeopleMsg::ConfirmRevoke)))
                .style(style::btn(p, Btn::Danger)),
            ]
            .spacing(8),
        )
        .into()
    }

    // ---------- settings ----------

    fn settings_account<'a>(&'a self, p: Pal) -> Column<'a, Msg> {
        let small = |s: String| t(s, 13.0, style::REGULAR, p.black_50);
        let mut col = column![
            t("Your account", 17.0, style::BOLD, p.black),
            row![
                to_profile(self.avatar(&self.me, 32.0, false), &self.me),
                t(&self.me, 15.0, style::SEMIBOLD, p.black)
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        ]
        .spacing(12);
        match &self.device {
            Some(d) if d.paper_only => {
                col = col.push(t(PAPER_ONLY_NOTE, 13.0, style::SEMIBOLD, p.orange));
            }
            Some(d) => {
                col = col.push(small(format!(
                    "This computer is the device \u{201c}{}\u{201d} of {}.",
                    d.name, self.me
                )))
            }
            None => {}
        }
        col = col.push(self.full_name_settings(p));
        col
    }

    /// Sign out, after checking that it leaves a way back into the account (see
    /// [`LogoutSafety`]): the user selects an active device they still have access to or
    /// a paper key saved outside this app. The backend rechecks that exact ID before deleting.
    fn settings_sign_out<'a>(&'a self, p: Pal) -> Column<'a, Msg> {
        let small = |s: &'a str| t(s, 13.0, style::REGULAR, p.black_50);
        // Paper-key-only mode keeps the paper key in this vault: the usual advice is wrong then.
        let lost = if self.device.as_ref().is_some_and(|d| d.paper_only || d.pending) { PAPER_ON_THIS_COMPUTER } else { LOST_COMPUTER };
        let mut c = column![
            t("Sign out", 17.0, style::BOLD, p.black),
            small("Signing out deletes this app's vault, including device keys, saved drafts, unconfirmed sends and scheduled messages. The device is not revoked: it stays on your account until you revoke it from another device (Devices)."),
            small(lost),
        ]
        .spacing(12);
        let busy = self.logout_busy;
        let btn = |label: &'a str, kind: Btn, fg: Color, on: Option<Msg>| -> El<'a> {
            button(t(label, 14.0, style::SEMIBOLD, fg)).padding([8, 16]).on_press_maybe(on).style(style::btn(p, kind)).into()
        };
        let cancel = btn("Cancel", Btn::Secondary, p.blue_dark, (!busy).then_some(Msg::AskLogout(false)));
        if !self.confirm_logout {
            return c.push(btn("Sign out\u{2026}", Btn::Secondary, p.red_dark, Some(Msg::AskLogout(true))));
        }
        if let Some(e) = &self.logout_error {
            c = c.push(t(e.clone(), 13.0, style::SEMIBOLD, p.red_dark));
        }
        let allowed = crate::app::logout_allowed(self.logout_check.as_ref(), self.logout_recovery.as_deref());
        let yes = btn(
            if busy { "Signing out\u{2026}" } else { "Yes, sign out" },
            Btn::Danger,
            Color::WHITE,
            (allowed && !busy).then_some(Msg::Logout),
        );
        let blocked = |col: Column<'a, Msg>| -> Column<'a, Msg> {
            let mut r = row![].spacing(8);
            if self.device.as_ref().is_some_and(|d| !d.paper_only) {
                r = r.push(btn("Create a paper key", Btn::Primary, Color::WHITE, Some(Msg::Add(AddMsg::OpenPaper))));
            }
            col.push(r.push(btn("Cancel", Btn::Secondary, p.blue_dark, Some(Msg::AskLogout(false)))))
        };
        match &self.logout_check {
            None => c = c.push(column![small("Checking your devices and paper keys\u{2026}"), cancel].spacing(10)),
            Some(Err(e)) => {
                c = c.push(
                    column![
                        t(format!("Couldn't check your devices, so signing out is not offered: {}", e.0), 13.0, style::SEMIBOLD, p.red_dark),
                        row![btn("Try again", Btn::Secondary, p.blue_dark, Some(Msg::AskLogout(true))), cancel].spacing(8),
                    ]
                    .spacing(10),
                )
            }
            Some(Ok(LogoutSafety::Confirm { methods })) => {
                let selected = methods.iter().position(|method| self.logout_recovery.as_deref() == Some(method.id.as_str()));
                let mut options = column![small("Choose one recovery method you have checked and can still use. An active device may already have signed out; an active paper key may never have been saved.")].spacing(10);
                for (index, method) in methods.iter().enumerate() {
                    let label = if method.paper_key {
                        format!("I have the paper key “{}” saved outside this app.", method.name)
                    } else {
                        format!("I can still sign in using “{}”.", method.name)
                    };
                    let id = method.id.clone();
                    options = options.push(radio(label, index, selected, move |_| {
                        if busy { Msg::Ignore } else { Msg::LogoutRecovery(id.clone()) }
                    }).size(16).text_size(14));
                }
                c = c.push(options).push(row![yes, cancel].spacing(8));
            }
            Some(Ok(LogoutSafety::Blocked)) => {
                let col = column![
                    t("You can't sign out yet", 14.0, style::BOLD, p.red_dark),
                    t(kbcore::client::LOGOUT_BLOCKED, 13.0, style::REGULAR, p.black),
                ]
                .spacing(8);
                c = c.push(blocked(col));
            }
        }
        c
    }

    /// App-wide local encryption settings, shared by every account.
    fn settings_security(&self, p: Pal) -> Column<'_, Msg> {
        column![
            t("App security", 17.0, style::BOLD, p.black),
            t("One app password unlocks all your accounts on this computer. Each account keeps its own encrypted vault and message cache. This is separate from your Keybase account password.", 13.0, style::REGULAR, p.black_50),
            button(t("Change app password…", 14.0, style::SEMIBOLD, Color::WHITE))
                .padding([8, 16])
                .on_press(Msg::GlobalPassword)
                .style(style::btn(p, Btn::Primary)),
            hline(p.black_10),
            t("Locking the app locks every account and stops their notifications and scheduled deliveries until you unlock it again.", 13.0, style::REGULAR, p.black_50),
            button(t("Lock app", 14.0, style::SEMIBOLD, p.blue_dark))
                .padding([8, 16])
                .on_press(Msg::Lock)
                .style(style::btn(p, Btn::Secondary)),
        ]
        .spacing(12)
    }

    /// A path as inline code: monospace on a light box, wrapped (never shortened), selectable;
    /// a click on it or on the copy icon copies all of it.
    fn path_box(&self, p: Pal, id: u64, path: &std::path::Path) -> El<'_> {
        use iced::widget::text::Span;
        let v = path.display().to_string();
        let key = crate::selectable::SelKey { kind: SEL_SETTINGS, id, block: 0 };
        let text = crate::selectable::selectable(
            vec![Span::new(v.clone())],
            super::selection_look(p),
            key,
            self.text_selection,
            Msg::SelectText,
        )
        .suspended(self.has_modal())
        .font(style::MONO)
        .size(13)
        .color(p.black)
        .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
        .on_click(Msg::CopyValue(v.clone()))
        .on_copy(Msg::Copied)
        .width(Fill);
        let copy = super::tip(
            p,
            button(icon(Icon::Clipboard, 14.0, p.black_50))
                .padding(2)
                .on_press(Msg::CopyValue(v))
                .style(style::plain(None))
                .into(),
            "Copy".into(),
        );
        container(row![text, copy].spacing(8).align_y(Alignment::Center))
            .padding([6, 8])
            .width(Fill)
            .style(style::rounded(p.black_05, 4.0, Some(p.black_10)))
            .into()
    }

    /// The cache size presets (the current size selected; one that is not a preset is added).
    fn cache_cap_control(&self, p: Pal, c: &CacheStatus, idle: bool) -> El<'_> {
        let mut caps: Vec<u64> = CAP_PRESETS.to_vec();
        if !caps.contains(&c.cap) {
            caps.push(c.cap);
            caps.sort_unstable();
        }
        let mut r = Row::new().spacing(6);
        for cap in caps {
            let sel = cap == c.cap;
            let fg = if sel { Color::WHITE } else { p.blue_dark };
            // The selected one stays pressable (a no-op), so it does not look disabled.
            r = r.push(
                button(t(cap_label(cap), 13.0, style::SEMIBOLD, fg))
                    .padding([5, 12])
                    .on_press_maybe(idle.then_some(Msg::Cache(CacheMsg::SetCap(cap))))
                    .style(style::btn(p, if sel { Btn::Primary } else { Btn::Secondary })),
            );
        }
        r.wrap().vertical_spacing(6).into()
    }

    /// Asking before a smaller size (with the usage last seen: older history may be removed).
    fn cache_cap_confirm_view(&self, p: Pal, c: &CacheStatus, cap: u64) -> El<'_> {
        let msg = format!(
            "Lower the cache to {}? It held {} when last checked: older history may be removed from the cache (it is downloaded and verified again when you scroll back to it or search it).",
            cap_label(cap),
            human_bytes(c.bytes)
        );
        container(
            column![
                t(msg, 13.0, style::REGULAR, p.black),
                row![
                    button(t(format!("Lower to {}", cap_label(cap)), 14.0, style::SEMIBOLD, Color::WHITE))
                        .padding([6, 14])
                        .on_press(Msg::Cache(CacheMsg::ConfirmCap(true)))
                        .style(style::btn(p, Btn::Danger)),
                    button(t("Cancel", 14.0, style::SEMIBOLD, p.blue_dark))
                        .padding([6, 14])
                        .on_press(Msg::Cache(CacheMsg::ConfirmCap(false)))
                        .style(style::btn(p, Btn::Secondary)),
                ]
                .spacing(8),
            ]
            .spacing(10),
        )
        .padding(12)
        .width(Fill)
        .style(style::rounded(p.black_05, 8.0, Some(p.black_10)))
        .into()
    }

    fn settings_storage(&self, p: Pal) -> Column<'_, Msg> {
        let small = |s: String| t(s, 13.0, style::REGULAR, p.black_50);
        let heading = |s: &'static str| t(s, 15.0, style::SEMIBOLD, p.black);
        let idle = self.cache_controls_enabled();
        let on = self.cache.as_ref().is_some_and(|c| c.enabled);
        // While the paths are not known yet: say so, or why not (and offer to ask again).
        let pending = || -> El<'_> {
            match &self.cache_error {
                Some(e) if self.cache.is_none() && !self.cache_busy => row![
                    t(format!("Couldn't look this up: {e}"), 13.0, style::REGULAR, p.red_dark).width(Fill),
                    button(t("Try again", 13.0, style::SEMIBOLD, p.blue_dark))
                        .padding([4, 12])
                        .on_press(Msg::People(PeopleMsg::Section(Section::Storage)))
                        .style(style::btn(p, Btn::Secondary)),
                ]
                .spacing(8)
                .align_y(Alignment::Center)
                .into(),
                _ => small("Looking it up\u{2026}".into()).into(),
            }
        };
        /// A sentence and what it introduces.
        fn tight<'a>(a: El<'a>, b: El<'a>) -> El<'a> {
            column![a, b].spacing(6).into()
        }
        let mut col = column![
            t("This computer", 17.0, style::BOLD, p.black),
            small("This account's keys, private settings, unsent work and scheduled messages are kept in its encrypted vault. Disabling the received-message cache does not delete your drafts or unconfirmed sends. Its message cache is encrypted too. Your app password unlocks all accounts; App security changes that shared password.".into()),
            hline(p.black_10),
            heading("Vault"),
            tight(
                t("This account's encrypted vault is stored at:", 13.0, style::REGULAR, p.black_50).into(),
                match &self.cache {
                    Some(c) => self.path_box(p, 0, &c.vault),
                    None => pending(),
                },
            ),
        ]
        .spacing(12);
        col = col.push(hline(p.black_10));
        col = col
            .push(heading("Profile pictures"))
            .push(
                checkbox(self.avatars.checked())
                    .label("Show profile pictures")
                    .on_toggle_maybe((self.avatars.shown.is_some() && self.avatars.saving.is_none()).then_some(Msg::SetAvatars))
                    .size(16)
                    .text_size(14),
            )
            .push(small("The pictures of the people and teams on screen are looked up on Keybase's server and downloaded from its image store on Amazon S3, as the official app does; both see which pictures this computer asks for. Pictures are kept in memory only. Off: no picture is requested, and letters are shown instead.".into()))
            .push(hline(p.black_10));
        col = col.push(heading("Message cache")).push(
            checkbox(on)
                .label("Keep an encrypted copy of messages on this computer")
                .on_toggle_maybe(idle.then_some(Msg::SetCache))
                .size(16)
                .text_size(14),
        );
        col = col.push(small("Conversations you have read open at once and search their history without downloading and verifying it again. Messages are compressed and encrypted with a key kept in your password-protected vault; exploding messages are never stored. Someone with access to this computer's disk cannot read them, but can see how much is stored and when it changed. Turning this off deletes the copy.".into()));
        match &self.cache {
            None => {}
            Some(c) if !c.enabled => col = col.push(small("Off: no messages are stored on this computer.".into())),
            Some(c) => {
                col = col.push(small(format!(
                    "{} of {} used by {} message{} of {} conversation{}.",
                    human_bytes(c.bytes),
                    cap_label(c.cap),
                    c.messages,
                    if c.messages == 1 { "" } else { "s" },
                    c.conversations,
                    if c.conversations == 1 { "" } else { "s" }
                )));
                if c.full {
                    col = col.push(t(
                        "Full: older history is no longer kept here, so searching or scrolling back into it downloads and verifies it again.",
                        13.0,
                        style::SEMIBOLD,
                        self.warn_fg(p),
                    ));
                }
                col = col.push(tight(heading("Cache size").into(), self.cache_cap_control(p, c, idle)));
                if let Some(cap) = self.cache_cap_confirm {
                    col = col.push(self.cache_cap_confirm_view(p, c, cap));
                }
                col = col.push(small("1 GiB by default. When the cache reaches this size, the oldest history of the least used conversations goes first; the newest messages of every conversation stay.".into()));
                col = col.push(tight(
                    t("Messages are cached, encrypted, in:", 13.0, style::REGULAR, p.black_50).into(),
                    self.path_box(p, 1, &c.dir),
                ));
                col = col.push(
                    button(t("Clear cache", 14.0, style::SEMIBOLD, p.blue_dark))
                        .padding([8, 16])
                        .on_press_maybe(idle.then_some(Msg::ClearCache))
                        .style(style::btn(p, Btn::Secondary)),
                );
            }
        }
        // A failed change (a failed lookup shows by the vault's place above).
        if let (Some(e), Some(_)) = (&self.cache_error, &self.cache) {
            col = col.push(t(e, 13.0, style::REGULAR, p.red_dark));
        }
        col
    }

    pub(super) fn settings_page(&self) -> El<'_> {
        let p = self.pal();
        let sec = self.people.section;
        let item = |label: &'static str, s: Section| -> El<'_> {
            let selected = sec == s;
            let fg = if s == Section::SignOut {
                p.red_dark
            } else if selected {
                p.black
            } else {
                p.black_50
            };
            button(
                t(
                    label,
                    14.0,
                    if selected {
                        style::BOLD
                    } else {
                        style::SEMIBOLD
                    },
                    fg,
                )
                .width(Fill),
            )
            .padding([8, 16])
            .width(Fill)
            .on_press(Msg::People(PeopleMsg::Section(s)))
            .style(move |th, st| {
                let mut b = style::plain(Some(p.blue_grey_dark))(th, st);
                if selected {
                    b.background = Some(p.blue_grey_dark.into());
                }
                b
            })
            .into()
        };
        let nav = container(
            column![
                item("Your account", Section::Account),
                item("Notifications", Section::Notifications),
                item("Display", Section::Display),
                item("App security", Section::Security),
                item("This computer", Section::Storage),
                space::vertical(),
                item("Sign out", Section::SignOut),
            ]
            .padding(Padding {
                top: 16.0,
                bottom: 16.0,
                left: 0.0,
                right: 0.0,
            }),
        )
        .width(220)
        .height(Fill)
        .style(style::bg(p.blue_grey));
        let small = |s: &'static str| t(s, 13.0, style::REGULAR, p.black_50);
        let content: Column<'_, Msg> = match sec {
            Section::Account => self.settings_account(p),
            Section::Notifications => {
                let opt = |label: &'static str, l: NotifyLevel| -> El<'_> {
                    let enabled = !self.notify_busy;
                    radio(label, l, self.notify, move |level| if enabled { Msg::SetNotify(level) } else { Msg::Ignore })
                        .size(16)
                        .text_size(14)
                        .font(style::REGULAR)
                        .style(move |theme, status| {
                            let mut appearance = iced::widget::radio::default(theme, status);
                            if !enabled {
                                appearance.background = Color::TRANSPARENT.into();
                                appearance.dot_color = p.black_35;
                                appearance.border_color = p.black_35;
                                appearance.text_color = Some(p.black_50);
                            }
                            appearance
                        })
                        .into()
                };
                let missing = self.notifications_unavailable().then(|| {
                    t("Your desktop has no notification service: notifications are shown in the app's own popups.", 13.0, style::REGULAR, p.black_50)
                });
                column![
                    t("Notifications", 17.0, style::BOLD, p.black),
                    small("Desktop notifications are shown (and may be kept) by your desktop, outside this app's encrypted storage; the app's own popups are not. Nothing is notified while the app is locked."),
                    opt("Show sender and message text", NotifyLevel::Full),
                    opt("Show only the sender", NotifyLevel::SenderOnly),
                    opt("No notifications", NotifyLevel::Off),
                ]
                .push(self.scheduled_overdue_setting())
                .push(missing)
                .spacing(12)
            }
            Section::Display => column![
                t("Display", 17.0, style::BOLD, p.black),
                radio("Light", false, Some(self.dark), |d| if d {
                    Msg::Ignore
                } else {
                    Msg::ToggleTheme
                })
                .size(16)
                .text_size(14),
                radio("Dark", true, Some(self.dark), |d| if d {
                    Msg::ToggleTheme
                } else {
                    Msg::Ignore
                })
                .size(16)
                .text_size(14),
            ]
            .spacing(12),
            Section::Security => self.settings_security(p),
            Section::Storage => self.settings_storage(p),
            Section::SignOut => self.settings_sign_out(p),
        };
        row![
            nav,
            vline(p.black_10),
            thin_scroll(scrollable(container(content.max_width(560)).padding(24)).id(SETTINGS_ID), p)
                .height(Fill)
                .width(Fill)
        ]
        .height(Fill)
        .into()
    }

    /// Warnings for members of the open conversation whose identity broke since we followed
    /// them (the official "broken tracker" banner); clicking opens the profile.
    pub(super) fn identity_banners(&self, conv: &ConvSummary) -> El<'_> {
        let p = self.pal();
        let mut col = Column::new();
        for prof in self.people.broken_in(conv, &self.me) {
            let msg = format!(
                "Some of {}'s proofs have changed since you last followed them.",
                prof.username
            );
            col = col.push(to_profile(
                container(
                    row![
                        icon(Icon::Exclamation, 12.0, Color::WHITE),
                        t(msg, 13.0, style::SEMIBOLD, Color::WHITE).width(Fill),
                        t("View profile", 12.0, style::BOLD, Color::WHITE),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                )
                .padding([6, 16])
                .width(Fill)
                .style(style::bg(p.red)),
                &prof.username,
            ));
        }
        col.into()
    }
}
