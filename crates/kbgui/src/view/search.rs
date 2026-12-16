//! The thread search bar and its results (official chat/conversation/search.tsx), and the
//! composer's command suggestions (official chat/conversation/input-area/suggestors/commands).

use iced::widget::text::Wrapping;
use iced::widget::{Column, button, column, container, row, scrollable, text_input};
use iced::{Alignment, Fill, Padding};

use super::{El, clock, day_label, hline, t, thin_scroll, truncate};
use crate::app::*;
use crate::backend::*;
use crate::style::{self, Btn, Icon, icon};

/// At most this many result rows are visible at once (the list scrolls).
const RESULTS_HEIGHT: f32 = 180.0;
const SUGGESTIONS_HEIGHT: f32 = 260.0;

impl App {
    pub(super) fn search_bar<'a>(&'a self, s: &'a Search, thread: Option<&'a Thread>) -> El<'a> {
        let p = self.pal();
        let input = text_input("Search...", &s.input)
            .id(SEARCH_ID)
            .on_input(|v| Msg::Search(SearchMsg::Input(v)))
            .on_submit(Msg::Search(SearchMsg::Submit))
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
            .style(style::input(p));
        let n = s.hits.len();
        let count = match (&s.status, s.selected) {
            (SearchStatus::Idle, _) => String::new(),
            (_, Some(i)) => format!("{} of {n}", i + 1),
            (SearchStatus::Running, None) => String::new(),
            (_, None) if n == 0 => "No results".into(),
            (_, None) => format!("{n} results"),
        };
        let arrow = |ic: Icon, older: bool| -> El<'a> {
            button(icon(ic, 12.0, if n > 0 { p.black_50 } else { p.black_20 }))
                .padding([4, 6])
                .on_press_maybe((n > 0).then_some(Msg::Search(SearchMsg::Step(older))))
                .style(style::plain(Some(p.black_05)))
                .into()
        };
        let running = s.status == SearchStatus::Running;
        // The same text again: go on where the search stopped.
        let same = s.input.trim() == s.submitted() && s.query.is_some();
        let (label, msg, kind) = if running {
            ("Cancel", Msg::Search(SearchMsg::Stop), Btn::Secondary)
        } else if same && s.can_continue() {
            ("Continue", Msg::Search(SearchMsg::Continue), Btn::Primary)
        } else {
            ("Search", Msg::Search(SearchMsg::Submit), Btn::Primary)
        };
        let bar = row![
            container(input).width(Fill),
            t(count, 12.0, style::SEMIBOLD, p.black_50),
            arrow(Icon::ArrowUp, true),
            arrow(Icon::ArrowDown, false),
            self.small_btn(label, kind, Some(msg)),
            button(icon(Icon::Close, 12.0, p.black_50))
                .padding([4, 6])
                .on_press(Msg::Search(SearchMsg::Close))
                .style(style::plain(Some(p.black_05))),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        // Progress of the walk back through history.
        let back_to = s
            .oldest
            .map(|ts| format!(", back to {}", day_label(ts)))
            .unwrap_or_default();
        let status: Option<El<'a>> = match &s.status {
            SearchStatus::Idle => None,
            SearchStatus::Running => Some(
                t(
                    format!("Searching… {n} found in {} messages{back_to}", s.scanned),
                    12.0,
                    style::REGULAR,
                    p.black_50,
                )
                .into(),
            ),
            SearchStatus::Done => Some(
                t(
                    format!("Searched {} messages{back_to}.", s.scanned),
                    12.0,
                    style::REGULAR,
                    p.black_35,
                )
                .into(),
            ),
            SearchStatus::Limit => Some(
                t(
                    format!("{n} results in {} messages{back_to}. Continue to search further back.", s.scanned),
                    12.0,
                    style::REGULAR,
                    p.black_35,
                )
                .into(),
            ),
            SearchStatus::Stopped => Some(
                t(
                    format!("Stopped after {} messages{back_to}. Continue to search further back.", s.scanned),
                    12.0,
                    style::REGULAR,
                    p.black_35,
                )
                .into(),
            ),
            SearchStatus::Failed(e) => Some(
                t(
                    format!("Couldn't search further back: {e}"),
                    12.0,
                    style::SEMIBOLD,
                    p.red_dark,
                )
                .into(),
            ),
        };

        let mut col = column![bar].push(status).spacing(4).padding([6, 16]);
        if n > 0 {
            col = col.push(self.search_results(s, thread));
        }
        column![
            container(col).width(Fill).style(style::bg(p.blue_grey)),
            hline(p.black_10)
        ]
        .into()
    }

    /// One row per hit, newest first: avatar, author, the text (matches highlighted) and time.
    fn search_results<'a>(&'a self, s: &'a Search, thread: Option<&'a Thread>) -> El<'a> {
        let p = self.pal();
        // The thread's own state of a hit, when it holds it (it follows edits and deletes).
        let held = |id: MsgId| -> Option<&'a ChatMessage> {
            let d = thread?.msgs.data.as_ref()?;
            d.binary_search_by_key(&id, |m| m.id).ok().map(|k| &d[k])
        };
        let today = jiff::Zoned::now().date();
        let rows = s.hits.iter().enumerate().filter_map(|(i, hit)| {
            let m = held(hit.id).unwrap_or(hit);
            if !search_matches(s.query.as_ref()?, m) {
                return None;
            }
            let summary = match &m.body {
                Body::Text(x) => x.replace('\n', " "),
                Body::Attachment(a) if a.title.is_empty() => a.filename.clone(),
                Body::Attachment(a) => a.title.clone(),
                _ => String::new(),
            };
            let when = if super::local(m.ts).date() == today {
                clock(m.ts)
            } else {
                day_label(m.ts)
            };
            let selected = s.selected == Some(i);
            let body = self.markdown(
                &truncate(&summary, 200),
                false,
                p.black,
                false,
                s.highlight(m.id),
                (2, m.id),
            );
            // A warned message keeps its warning here too (icon, and the warning as tooltip).
            let mut author = row![t(&m.sender, 12.0, style::BOLD, p.black)]
                .spacing(4)
                .align_y(Alignment::Center);
            if let Verification::Warning(w) = &m.verification {
                author = author.push(super::tip(
                    p,
                    icon(Icon::Exclamation, 11.0, p.brown_75),
                    w.clone(),
                ));
                author = author.push(
                    t(truncate(w, 80), 11.0, style::SEMIBOLD, p.brown_75)
                        .wrapping(Wrapping::None),
                );
            }
            let line = row![
                self.avatar(&m.sender, 24.0, false),
                column![author, container(body).clip(true).max_height(40)].width(Fill),
                t(when, 11.0, style::REGULAR, p.black_35).wrapping(Wrapping::None),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
            .padding([4, 8]);
            Some(
                button(line)
                    .padding(0)
                    .width(Fill)
                    .on_press(Msg::Search(SearchMsg::Select(i)))
                    .style(style::choice(
                        selected.then_some(p.blue_lighter2),
                        p.black_05,
                    ))
                    .into(),
            )
        });
        let list: El<'a> = Column::with_children(rows).into();
        container(thin_scroll(scrollable(list).id(RESULTS_ID).width(Fill), p))
            .max_height(RESULTS_HEIGHT)
            .style(style::rounded(p.white, 4.0, Some(p.black_10)))
            .into()
    }

    /// The list above the composer while typing `/…` or `!…`.
    pub(super) fn suggestions_view<'a>(&'a self, conv: &ConvId, list: Vec<Suggestion>) -> El<'a> {
        let p = self.pal();
        let sel = self.suggest_sel.min(list.len().saturating_sub(1));
        let alias = |bot: &str| {
            self.bot_cmds
                .get(conv)
                .and_then(|b| b.aliases.get(bot))
                .cloned()
        };
        let rows = list.into_iter().enumerate().map(|(i, s)| -> El<'a> {
            let (lead, title, desc): (El<'a>, String, El<'a>) = match s {
                Suggestion::Builtin(b) => (
                    container(icon(Icon::Chat, 14.0, p.black_50))
                        .center(24)
                        .into(),
                    format!("/{} {}", b.name, b.usage),
                    t(b.description, 12.0, style::REGULAR, p.black_50).into(),
                ),
                Suggestion::Bot(c) => {
                    let who = alias(&c.bot)
                        .map_or(format!("@{}", c.bot), |a| format!("{a} (@{})", c.bot));
                    let desc = if c.listening {
                        format!("{} · {who}", c.description)
                    } else {
                        "Bot disabled from listening".into()
                    };
                    let color = if c.listening { p.black_50 } else { p.red };
                    (
                        self.avatar(&c.bot, 24.0, false),
                        format!("!{} {}", c.name, c.usage),
                        t(desc, 12.0, style::REGULAR, color).into(),
                    )
                }
            };
            let line = row![
                lead,
                column![
                    t(title.trim_end().to_string(), 13.0, style::SEMIBOLD, p.black),
                    desc
                ]
                .width(Fill)
            ]
            .spacing(8)
            .align_y(Alignment::Center)
            .padding([4, 8]);
            button(line)
                .padding(0)
                .width(Fill)
                .on_press(Msg::Suggest(SuggestMsg::Pick(Some(i))))
                .style(style::choice(
                    (i == sel).then_some(p.blue_lighter2),
                    p.black_05,
                ))
                .into()
        });
        let hint = t(
            "↑↓ to select · Tab or Enter to insert · Esc to close",
            11.0,
            style::REGULAR,
            p.black_35,
        );
        container(
            column![
                container(thin_scroll(
                    scrollable(Column::with_children(rows)).width(Fill),
                    p
                ))
                .max_height(SUGGESTIONS_HEIGHT),
                container(hint).padding(Padding {
                    left: 8.0,
                    top: 2.0,
                    bottom: 4.0,
                    right: 8.0
                }),
            ],
        )
        .width(Fill)
        .style(style::rounded(p.white, 4.0, Some(p.black_10)))
        .into()
    }
}
