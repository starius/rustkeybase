//! A secret phrase on screen (a paper key, a device-linking phrase): selectable, with "Copy" under
//! it and what became of the copy (the clipboard is cleared later, see `app::secret_clip`).

use iced::widget::text::Span;
use iced::widget::{button, column, container, row};
use iced::{Alignment, Fill};

use super::{El, t};
use crate::app::*;
use crate::style::{self, Btn, Icon, icon};

/// The secret phrase's selectable text (only one is shown at a time).
const SEL_SECRET: u8 = 20;

/// Which secret it is: how it looks and what the hint says.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    /// A paper key: large, in the official blue box.
    PaperKey,
    /// A device-linking (kex2) phrase.
    LinkPhrase,
}

impl App {
    /// `phrase`, selectable, in its box; "Copy" under it, and the copy's hint.
    pub(super) fn secret_phrase<'a>(&self, phrase: &'a str, kind: SecretKind) -> El<'a> {
        let p = self.pal();
        let paper = kind == SecretKind::PaperKey;
        let key = crate::selectable::SelKey { kind: SEL_SECRET, id: 0, block: 0 };
        // Not suspended in the "Add a device" dialog: the phrase is in the dialog itself.
        let text = crate::selectable::selectable(vec![Span::new(phrase)], super::selection_look(p), key, self.text_selection, Msg::SelectText)
            .font(style::MONO)
            .size(if paper { 20 } else { 16 })
            .color(if paper { p.blue_dark } else { p.black })
            // Closing: no more copies (they would outlive the clearing).
            .suspended(self.secret_clip.closing)
            .on_copy_text(|copied| Msg::SecretClip(SecretClipMsg::SelectionCopied(Fingerprint::of(copied))));
        let boxed = if paper {
            container(text).center_x(Fill).padding(18).style(style::rounded(p.white, 4.0, Some(p.blue_dark)))
        } else {
            container(text).center_x(Fill).padding([12, 16]).style(style::rounded(p.blue_grey, 8.0, Some(p.black_10)))
        };
        let copy = button(
            row![icon(Icon::Clipboard, 14.0, p.blue_dark), t("Copy", 14.0, style::SEMIBOLD, p.blue_dark)]
                .spacing(6)
                .align_y(Alignment::Center),
        )
        .padding([6, 16])
        .on_press_maybe((!self.secret_clip.closing).then_some(Msg::SecretClip(SecretClipMsg::Copy)))
        .style(style::btn(p, Btn::Secondary));
        let mut col = column![boxed, copy].spacing(8).align_x(Alignment::Center).width(Fill);
        let hint = match (self.secret_clip.state(), paper) {
            (Some(ClipState::Copied), true) => Some(
                "Copied. The clipboard is cleared in 60 seconds. Paste it somewhere safe, for example a password manager, or write it down.",
            ),
            (Some(ClipState::Copied), false) => {
                Some("Copied. The clipboard is cleared in 60 seconds, or as soon as this exchange ends.")
            }
            (Some(ClipState::Expired), true) => Some("The paper key is no longer on the clipboard."),
            (Some(ClipState::Expired), false) => Some("The secret phrase is no longer on the clipboard."),
            _ => None,
        };
        if let Some(h) = hint {
            col = col.push(t(h, 12.0, style::REGULAR, p.black_50).align_x(Alignment::Center).width(Fill));
        }
        col.into()
    }
}
