//! Attachment views, after the official client (messages/attachment/{file,image2}.tsx and
//! attachment-get-titles.tsx).

use iced::widget::{
    Column, button, column, container, image, progress_bar, row, space, text_input,
};
use iced::{Alignment, Color, ContentFit, Fill, Length};

use super::{El, t};
use crate::app::*;
use crate::backend::*;
use crate::style::{self, Btn, Icon, icon};

/// Inline image previews fit in this box (the official client uses up to 320 px).
pub(crate) const MAX_PREVIEW: f32 = 320.0;

/// "1.5 MB" like the official client's humanize-style sizes.
pub fn human_size(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1000.0 && u < UNITS.len() - 1 {
        v /= 1000.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// Fit `(w, h)` into the preview box, never upscaling.
pub(crate) fn fit(w: u32, h: u32) -> (f32, f32) {
    let (w, h) = (w.max(1) as f32, h.max(1) as f32);
    let s = (MAX_PREVIEW / w).min(MAX_PREVIEW / h).min(1.0);
    (w * s, h * s)
}

impl App {
    fn link<'a>(&self, label: &'a str, msg: Msg) -> El<'a> {
        let p = self.pal();
        button(t(label, 12.0, style::SEMIBOLD, p.blue_dark))
            .padding(0)
            .on_press(msg)
            .style(style::plain(None))
            .into()
    }

    /// An attachment message's body: the preview (images), caption and file, and the
    /// download state.
    pub(super) fn attachment_view<'a>(
        &'a self,
        conv: &'a ConvId,
        id: MsgId,
        a: &'a Attachment,
    ) -> El<'a> {
        let p = self.pal();
        let key = (conv.clone(), id);
        let mut col = Column::new().spacing(4);
        let caption = if a.title.is_empty() {
            None
        } else {
            Some(a.title.as_str())
        };
        if let Some(c) = caption {
            col = col.push(t(c, 14.0, style::REGULAR, p.black));
        }
        let preview = match self.files.previews.get(&key) {
            Some(Preview::Ready(h, w, hh)) => {
                let (w, h2) = fit(*w, *hh);
                let img: El<'a> = image(h.clone())
                    .width(w)
                    .height(h2)
                    .content_fit(ContentFit::Contain)
                    .into();
                Some(img)
            }
            Some(Preview::Loading) | None if a.ready && a.preview.is_some() => {
                let (w, h) = a
                    .preview
                    .flatten()
                    .or(a.dims)
                    .map_or((MAX_PREVIEW, MAX_PREVIEW * 0.6), |(w, h)| fit(w, h));
                Some(
                    container(t("Loading preview…", 12.0, style::REGULAR, p.black_35))
                        .center_x(w)
                        .center_y(h)
                        .style(style::rounded(p.black_05, 4.0, None))
                        .into(),
                )
            }
            _ => None,
        };
        let file_row: El<'a> = row![
            icon(Icon::File, 28.0, p.black_35),
            column![
                t(
                    a.filename.as_str(),
                    13.0,
                    style::SEMIBOLD,
                    if preview.is_some() {
                        p.black_50
                    } else {
                        p.black
                    }
                ),
                t(
                    if a.ready {
                        human_size(a.size)
                    } else {
                        "Waiting for the upload to finish…".into()
                    },
                    11.0,
                    style::REGULAR,
                    p.black_35
                ),
            ]
            .spacing(1),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .into();
        match preview {
            Some(img) => {
                col = col.push(img);
                col = col.push(
                    row![
                        t(a.filename.as_str(), 11.0, style::REGULAR, p.black_50),
                        t(human_size(a.size), 11.0, style::REGULAR, p.black_35)
                    ]
                    .spacing(6),
                );
            }
            None => col = col.push(file_row),
        }
        if !a.ready {
            return col.into();
        }
        let status: El<'a> = match self.files.downloads.get(&key) {
            Some(Download::Running { request, done, total, .. }) => {
                let frac = if *total == 0 {
                    0.0
                } else {
                    *done as f32 / *total as f32
                };
                row![
                    container(progress_bar(0.0..=1.0, frac).girth(4)).width(160),
                    t(
                        format!("Downloading {}%", (frac * 100.0) as u32),
                        11.0,
                        style::SEMIBOLD,
                        p.blue_dark
                    ),
                    self.link(
                        "Cancel",
                        Msg::Attach(AttachMsg::CancelDownload(conv.clone(), id, *request))
                    ),
                ]
                .spacing(8)
                .align_y(Alignment::Center)
                .into()
            }
            Some(Download::Saved(path)) => row![
                icon(Icon::Download, 12.0, p.green_dark),
                t(
                    format!(
                        "Saved as {}",
                        path.file_name()
                            .map(|f| f.to_string_lossy())
                            .unwrap_or_default()
                    ),
                    11.0,
                    style::SEMIBOLD,
                    p.green_dark
                ),
                self.link(
                    "Show in folder",
                    Msg::Attach(AttachMsg::ShowInFolder(path.clone()))
                ),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
            .wrap()
            .into(),
            Some(Download::Failed { request, error, .. }) => row![
                t(
                    format!("Download failed: {error}"),
                    11.0,
                    style::SEMIBOLD,
                    p.red_dark
                ),
                self.link("Retry", Msg::Attach(AttachMsg::RetryDownload(conv.clone(), id, *request))),
                self.link(
                    "Dismiss",
                    Msg::Attach(AttachMsg::DismissDownload(conv.clone(), id, *request))
                ),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
            .wrap()
            .into(),
            None => row![
                button(
                    row![
                        icon(Icon::Download, 12.0, p.blue_dark),
                        t("Download", 12.0, style::SEMIBOLD, p.blue_dark)
                    ]
                    .spacing(4)
                    .align_y(Alignment::Center)
                )
                .padding(0)
                .on_press(Msg::Attach(AttachMsg::Download(id)))
                .style(style::plain(None)),
                self.link("Save as…", Msg::Attach(AttachMsg::SaveAs(id))),
            ]
            .spacing(12)
            .align_y(Alignment::Center)
            .into(),
        };
        col.push(status).into()
    }

    /// Our uploads into `conv` (in flight or failed), below the thread like the outbox.
    pub(super) fn uploads_view<'a>(&'a self, conv: &'a ConvId) -> Option<El<'a>> {
        let p = self.pal();
        let ups = self.files.uploads.get(conv).filter(|v| !v.is_empty())?;
        let mut col = Column::new().spacing(6);
        for u in ups {
            let frac = if u.total == 0 {
                0.0
            } else {
                u.done as f32 / u.total as f32
            };
            let name = if u.title.is_empty() {
                u.filename()
            } else {
                format!("{} ({})", u.title, u.filename())
            };
            let line: El<'a> = match &u.error {
                None => row![
                    icon(Icon::Attachment, 14.0, p.black_35),
                    column![
                        t(name, 13.0, style::SEMIBOLD, p.black_50),
                        row![
                            container(progress_bar(0.0..=1.0, frac).girth(4)).width(200),
                            t(
                                format!("Encrypting and uploading {}%", (frac * 100.0) as u32),
                                11.0,
                                style::REGULAR,
                                p.black_50
                            ),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    ]
                    .spacing(2),
                    self.link(
                        "Cancel",
                        Msg::Attach(AttachMsg::CancelUpload(conv.clone(), u.id))
                    ),
                ]
                .spacing(8)
                .align_y(Alignment::Center)
                .into(),
                Some(e) => row![
                    icon(Icon::Attachment, 14.0, p.black_35),
                    column![
                        t(name, 13.0, style::SEMIBOLD, p.black_50),
                        t(
                            format!("Upload unconfirmed: {e}"),
                            12.0,
                            style::SEMIBOLD,
                            p.red_dark
                        ),
                    ]
                    .spacing(2),
                    self.link(
                        "Retry",
                        Msg::Attach(AttachMsg::RetryUpload(conv.clone(), u.id))
                    ),
                    self.link(
                        "Discard",
                        Msg::Attach(AttachMsg::CancelUpload(conv.clone(), u.id))
                    ),
                ]
                .spacing(8)
                .align_y(Alignment::Center)
                .into(),
            };
            col = col.push(line);
        }
        Some(container(col).padding([4, 56]).into())
    }

    /// The composer's attach (paperclip) button.
    pub(super) fn attach_button<'a>(&self) -> El<'a> {
        let p = self.pal();
        button(container(icon(Icon::Attachment, 16.0, p.black_50)).center(28))
            .padding(0)
            .on_press(Msg::Attach(AttachMsg::Open))
            .style(style::plain(Some(p.black_05)))
            .into()
    }

    /// The attach dialog (official: attachment-get-titles): file, preview, caption.
    pub(super) fn attach_dialog<'a>(&'a self, d: &'a Dialog) -> El<'a> {
        let p = self.pal();
        let mut col = column![t("Send attachment", 18.0, style::BOLD, p.black)]
            .spacing(12)
            .width(460);
        if self.conversation_summary(&d.conv).is_some_and(|c| c.public) {
            col = col.push(t("This conversation is public: anyone can read what is sent here.", 13.0, style::SEMIBOLD, p.red));
        }
        if self.conversation_summary(&d.conv).and_then(ConvSummary::forced_lifetime).is_some() {
            col = col.push(t(
                "Messages in this conversation must explode (its retention policy), and sending exploding attachments is not supported yet: files cannot be sent here.",
                13.0,
                style::REGULAR,
                p.red,
            ));
        } else if self.explode.contains_key(&d.conv) {
            col = col.push(t(
                "Attachments are not sent as exploding messages yet: this one will not explode.",
                13.0,
                style::REGULAR,
                p.red,
            ));
        }
        match d.files.get(d.index) {
            Some((path, caption)) => {
                let name = path
                    .file_name()
                    .map(|f| f.to_string_lossy().into_owned())
                    .unwrap_or_default();
                // Decoded on the bounded pool (never by the renderer from the raw file).
                let preview: El<'a> = match d.previews.get(path) {
                    Some(Some(h)) => image(h.clone())
                        .width(Fill)
                        .height(240)
                        .content_fit(ContentFit::Contain)
                        .into(),
                    Some(None) => {
                        container(t("Loading preview…", 12.0, style::REGULAR, p.black_35))
                            .center_x(Fill)
                            .height(120)
                            .into()
                    }
                    None => container(icon(Icon::File, 48.0, p.black_20))
                        .center_x(Fill)
                        .height(120)
                        .into(),
                };
                col = col.push(
                    container(preview)
                        .width(Fill)
                        .style(style::rounded(p.black_05, 4.0, None)),
                );
                col = col.push(
                    column![
                        t("Filename", 12.0, style::SEMIBOLD, p.black_50),
                        t(
                            format!("{name} ({} of {})", d.index + 1, d.files.len()),
                            12.0,
                            style::REGULAR,
                            p.black
                        ),
                    ]
                    .spacing(2)
                    .align_x(Alignment::Center)
                    .width(Fill),
                );
                col = col.push(
                    text_input("Add a caption...", caption)
                        .id(CAPTION_ID)
                        .on_input(move |s| d.message(AttachMsg::Caption(s)))
                        .on_submit(d.message(AttachMsg::Next))
                        .size(14)
                        .font(style::REGULAR)
                        .padding([8, 8])
                        .style(style::input(p)),
                );
            }
            None => {
                col = col.push(t(
                    "Choose a file with Browse…, drop files onto the window, or type a path.",
                    13.0,
                    style::REGULAR,
                    p.black_50,
                ));
                col = col.push(
                    row![
                        text_input("/path/to/file", &d.path)
                            .id(CAPTION_ID)
                            .on_input(move |s| d.message(AttachMsg::Path(s)))
                            .on_submit(d.message(AttachMsg::AddPath))
                            .size(14)
                            .font(style::REGULAR)
                            .padding([8, 8])
                            .style(style::input(p)),
                        button(t("Browse…", 14.0, style::SEMIBOLD, p.blue_dark))
                            .padding([8, 16])
                            .on_press(d.message(AttachMsg::Browse))
                            .style(style::btn(p, Btn::Secondary)),
                    ]
                    .spacing(8),
                );
            }
        }
        if let Some(e) = &d.error {
            col = col.push(t(e.as_str(), 12.0, style::SEMIBOLD, p.red_dark));
            if d.files.get(d.index).is_some() {
                col = col.push(button(t("Choose file again…", 14.0, style::SEMIBOLD, p.blue_dark))
                    .padding([8, 16]).on_press(d.message(AttachMsg::Reselect))
                    .style(style::btn(p, Btn::Secondary)));
            }
        }
        let last = d.index + 1 >= d.files.len();
        let mut buttons = row![
            space::horizontal(),
            button(t("Cancel", 14.0, style::SEMIBOLD, p.blue_dark))
                .padding([8, 24])
                .on_press(d.message(AttachMsg::Cancel))
                .style(style::btn(p, Btn::Secondary)),
        ]
        .spacing(8);
        let primary = if d.files.is_empty() {
            "Add"
        } else if last {
            "Send"
        } else {
            "Next"
        };
        buttons = buttons.push(
            button(t(primary, 14.0, style::SEMIBOLD, Color::WHITE))
                .padding([8, 24])
                .on_press(d.message(AttachMsg::Next))
                .style(style::btn(p, Btn::Primary)),
        );
        if d.files.len() > 1 && !last {
            buttons = buttons.push(
                button(t("Send all", 14.0, style::SEMIBOLD, Color::WHITE))
                    .padding([8, 24])
                    .on_press(d.message(AttachMsg::SendAll))
                    .style(style::btn(p, Btn::Primary)),
            );
        }
        col.push(buttons)
            .push(space().height(Length::Fixed(0.0)))
            .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_fit() {
        assert_eq!(human_size(17), "17 B");
        assert_eq!(human_size(241_888), "241.9 KB");
        assert_eq!(human_size(12_000_000), "12.0 MB");
        assert_eq!(fit(640, 400), (320.0, 200.0));
        assert_eq!(fit(100, 50), (100.0, 50.0));
    }
}
