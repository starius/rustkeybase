//! The thread search bar and its results (official chat/conversation/search.tsx), and the
//! composer's command suggestions (official chat/conversation/input-area/suggestors/commands).

use iced::widget::text::Wrapping;
use iced::widget::{Column, button, checkbox, column, container, pick_list, row, scrollable, span, text_input};
use iced::{Alignment, Fill, Padding};

use super::{El, clock, day_label, display_name, hline, inbox_time, t, thin_scroll, truncate};
use crate::app::*;
use crate::backend::*;
use crate::style::{self, Btn, Icon, icon};
use crate::selectable::{SelKey, selectable};
use super::highlight::paint_matches;

/// At most this many result rows are visible at once (the list scrolls).
const RESULTS_HEIGHT: f32 = 180.0;
const SUGGESTIONS_HEIGHT: f32 = 260.0;

impl App {
    /// Only locally known names are offered; typing another name never starts a lookup.
    fn search_senders(&self, conv: Option<&ConvId>, selected: &str) -> Vec<String> {
        let mut users = std::collections::BTreeSet::new();
        users.insert(self.me.clone());
        for conversation in self.inbox.data.iter().flatten().filter(|c| conv.is_none_or(|id| &c.id == id)) {
            users.extend(conversation.participants.iter().cloned());
        }
        for (id, thread) in &self.threads {
            if conv.is_none_or(|conv| conv == id) {
                users.extend(thread.msgs.data.iter().flatten().map(|message| message.sender.clone()));
            }
        }
        if let Some(search) = self.search.as_ref().filter(|s| conv.is_none_or(|id| &s.conv == id)) {
            users.extend(search.hits.iter().map(|message| message.sender.clone()));
        }
        if conv.is_none() {
            users.extend(self.people.ids.keys().cloned());
            if let Some(search) = &self.all {
                users.extend(search.groups.iter().flat_map(|group| group.hits.iter().map(|hit| hit.sender.clone())));
            }
        }
        users.into_iter().filter(|u| !u.is_empty() && !selected.split(|c: char| c == ',' || c.is_whitespace())
            .map(|s| s.trim_start_matches('@'))
            .any(|s| s.eq_ignore_ascii_case(u)
                || (s.eq_ignore_ascii_case("me") && u == &self.me))).collect()
    }

    fn message_search_options<'a>(&'a self, from: &'a str, conv: Option<&ConvId>) -> El<'a> {
        let p = self.pal();
        let local = conv.is_some();
        let from_input = text_input("alice, bob", from)
            .on_input(move |value| if local { Msg::Search(SearchMsg::From(value)) } else { Msg::All(AllMsg::From(value)) })
            .on_submit(if local { Msg::Search(SearchMsg::Submit) } else { Msg::All(AllMsg::Start) })
            .font(style::REGULAR).size(12).padding([5, 6]).style(style::input(p));
        let add = pick_list(self.search_senders(conv, from), None::<String>, move |user| {
            if local { Msg::Search(SearchMsg::AddFrom(user)) } else { Msg::All(AllMsg::AddFrom(user)) }
        }).placeholder("Add…").text_size(12).padding([5, 6]).width(118.0);
        let regex = checkbox(if local { self.ui.search_regex } else { self.ui.all_search_regex }).label("Regular expressions")
            .on_toggle(move |on| if local { Msg::SearchRegex(on) } else { Msg::AllRegex(on) }).size(14).text_size(12);
        let options = column![
            regex,
            row![t("From:", 12.0, style::SEMIBOLD, p.black_50), from_input, add]
                .spacing(6).align_y(Alignment::Center),
        ].spacing(5);
        let generation = self.search_options_generation();
        let options: El<'a> = options.into();
        options.map(move |message| Msg::SearchOptions(generation, Box::new(message)))
    }

    pub(super) fn all_search_options(&self) -> El<'_> {
        let p = self.pal();
        if !self.all_options_visible() {
            let generation = self.search_options_generation();
            return container(button(t("Message filters", 12.0, style::REGULAR, p.blue_dark))
                .padding([2, 4]).on_press(Msg::SearchOptions(generation, Box::new(Msg::All(AllMsg::Start))))
                .style(style::plain(Some(p.black_05))))
                .padding(Padding { left: 8.0, right: 8.0, top: 0.0, bottom: 4.0 }).into();
        }
        container(self.message_search_options(&self.all_from, None)).padding([4, 12]).into()
    }

    pub(super) fn search_bar<'a>(&'a self, s: &'a Search, thread: Option<&'a Thread>) -> El<'a> {
        let p = self.pal();
        let input = text_input(if self.ui.search_regex { "Pattern…" } else { "Search…" }, &s.input)
            .id(SEARCH_ID)
            .on_input(|v| Msg::Search(SearchMsg::Input(v)))
            .on_submit(Msg::Search(SearchMsg::Submit))
            .size(14)
            .font(style::REGULAR)
            .padding([5, 8])
            .style(style::input(p));
        let input = row![icon(Icon::Search, 14.0, p.black_50), input]
            .spacing(6)
            .align_y(Alignment::Center);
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
        let same = s.is_current_input(self.ui.search_regex);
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

        let error = s.validation_error.as_ref().map(|message| t(message, 12.0, style::REGULAR, p.red_dark));
        let mut col = column![bar, self.message_search_options(&s.from, Some(&s.conv))]
            .push(error).push(status).spacing(4).padding([6, 16]);
        if n > 0 {
            col = col.push(self.search_results(s, thread));
        }
        let bar: El<'a> = column![
            container(col).width(Fill).style(style::bg(p.blue_grey)),
            hline(p.black_10)
        ]
        .into();
        let context = s.context();
        bar.map(move |message| Msg::InSearch(context, Box::new(message)))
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
                Body::Text(x) => x.clone(),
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
            let excerpt = s.query.as_ref()?.excerpt(&summary, 200);
            let spans = paint_matches(&excerpt.text, &excerpt.ranges,
                |piece, _| span(piece.to_string()).color(p.black), p.search_match);
            let open = Msg::Search(SearchMsg::Select(i));
            let body: El<'a> = selectable(spans, super::selection_look(p),
                SelKey { kind: 2, id: m.id, block: 0 }, self.text_selection, Msg::SelectText)
                .suspended(self.has_modal()).size(14).font(style::REGULAR).width(Fill)
                .on_click(open).on_copy(Msg::Copied).into();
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

    /// The inbox search's "Messages": a button to search them (Enter does too), then the
    /// search's progress and its hits grouped per conversation.
    pub(super) fn all_section(&self) -> El<'_> {
        let content = self.all_section_content();
        let Some(context) = self.all.as_ref().map(AllSearch::context) else { return content };
        content.map(move |message| match message {
            Msg::All(message) => Msg::All(AllMsg::ForSearch(context, Box::new(message))),
            other => other,
        })
    }

    fn all_section_content(&self) -> El<'_> {
        let p = self.pal();
        let text = if self.ui.all_search_regex { self.filter.as_str() } else { self.filter.trim() };
        let head = container(
            row![t("Messages", 12.0, style::SEMIBOLD, p.black_50), container(hline(p.black_10)).width(Fill)]
                .spacing(8)
                .align_y(Alignment::Center),
        )
        .padding([12, 12]);
        let mut col = column![head];
        if let Some(error) = &self.all_error {
            col = col.push(container(t(error, 12.0, style::REGULAR, p.red_dark)).padding([4, 12]));
        }
        let Some(a) = self.all.as_ref().filter(|a| self.all_input_current(a)) else {
            let label = if text.is_empty() { "Search messages from selected users".to_string() }
                else { format!("Search messages for “{}”", truncate(text, 40)) };
            let b = button(
                row![
                    icon(Icon::Search, 13.0, p.blue_dark),
                    t(label, 13.0, style::SEMIBOLD, p.blue_dark).width(Fill),
                    t("Enter", 11.0, style::REGULAR, p.black_35),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding([8, 12])
            .width(Fill)
            .on_press(Msg::All(AllMsg::Start))
            .style(style::plain(Some(p.blue_grey_dark)));
            return col.push(b).into();
        };
        let (done, all) = a.progress();
        let hits = a.hits();
        let back_to = a.oldest.map(|ts| format!(", back to {}", day_label(ts))).unwrap_or_default();
        let status = match &a.status {
            AllStatus::Running(AllPhase::Cached) if all == 0 => "Searching…".to_string(),
            AllStatus::Running(AllPhase::Cached) => format!("Searching cached messages… {done} of {all} conversations"),
            AllStatus::Running(AllPhase::Online) => format!("Searching history online… {done} of {all} conversations{back_to}"),
            AllStatus::Done if a.plan.convs.iter().any(|c| c.failed) => {
                let failed = a.plan.convs.iter().filter(|c| c.failed).count();
                format!("Searched {} of {all} conversations, {} messages; {failed} failed.", all - failed, a.scanned)
            }
            AllStatus::Done => format!("Searched {all} conversations, {} messages.", a.scanned),
            AllStatus::Limit => format!("Showing the first {hits} results. Continue to search further."),
            AllStatus::Stopped => format!("Stopped after {} messages{back_to}.", a.scanned),
            AllStatus::Failed(e) => format!("Couldn't search: {e}"),
        };
        let color = if matches!(a.status, AllStatus::Failed(_)) { p.red_dark } else { p.black_50 };
        let mut line = row![t(status, 12.0, style::REGULAR, color).width(Fill)].spacing(6).align_y(Alignment::Center);
        if a.running() {
            line = line.push(self.small_btn("Stop", Btn::Secondary, Some(Msg::All(AllMsg::Stop))));
        } else if a.can_continue() {
            // Done, with conversations that failed: they are tried again.
            let label = if a.status == AllStatus::Done { "Retry" } else { "Continue" };
            line = line.push(self.small_btn(label, Btn::Primary, Some(Msg::All(AllMsg::Continue))));
        }
        col = col.push(container(line).padding([0, 12]));
        if hits == 0 && !a.running() && !matches!(a.status, AllStatus::Failed(_)) {
            col = col.push(container(t("No messages found.", 13.0, style::REGULAR, p.black_50)).padding([8, 12]));
        }
        for g in &a.groups {
            let name = self.conv(&g.conv).map_or_else(|| "(conversation not in the inbox)".to_string(), display_name);
            let (team, pic) = match self.conv(&g.conv) {
                Some(c) => self.row_avatar(c),
                None => (false, ""),
            };
            let count = match g.hits.len() {
                0 => String::new(),
                1 => "1 result".into(),
                n if a.capped(&g.conv) => format!("{n}+ results"),
                n => format!("{n} results"),
            };
            col = col.push(
                container(
                    row![
                        self.avatar(pic, 24.0, team),
                        container(t(name, 13.0, style::BOLD, p.black).wrapping(Wrapping::None)).width(Fill).clip(true),
                        t(count, 11.0, style::REGULAR, p.black_35),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding(Padding { top: 10.0, bottom: 2.0, left: 12.0, right: 12.0 }),
            );
            if let Some(e) = &g.failed {
                col = col.push(
                    container(t(format!("Couldn't search this conversation: {}", truncate(e, 80)), 12.0, style::REGULAR, p.red_dark))
                        .padding([2, 44]),
                );
            }
            for h in &g.hits {
                let selected = a.selected.as_ref().is_some_and(|(conv, id)| conv == &g.conv && *id == h.id);
                col = col.push(self.all_hit(&g.conv, h, selected,
                    SelKey { kind: 3, id: a.context(), block: h.selection_key }));
            }
            if a.capped(&g.conv) {
                col = col.push(
                    button(t("More in this conversation…", 12.0, style::SEMIBOLD, p.blue_dark))
                        .padding(Padding { top: 2.0, bottom: 4.0, left: 44.0, right: 12.0 })
                        .on_press(Msg::All(AllMsg::More(g.conv.clone())))
                        .style(style::plain(None)),
                );
            }
        }
        col.push(space_v(12.0)).into()
    }

    /// One hit: sender and time, then its excerpt with the matches highlighted.
    fn all_hit<'a>(&'a self, conv: &ConvId, h: &'a AllHit, selected: bool, key: SelKey) -> El<'a> {
        let p = self.pal();
        let spans = paint_matches(&h.snippet, &h.ranges,
            |piece, hit| span(piece.to_string())
                .color(if hit { p.black } else { p.black_50 })
                .font(if hit { style::BOLD } else { style::REGULAR }), p.search_match);
        let open = Msg::All(AllMsg::Open(conv.clone(), h.id));
        let mut who = row![t(&h.sender, 12.0, style::SEMIBOLD, p.black)].spacing(4).align_y(Alignment::Center);
        if let Some(w) = &h.warning {
            who = who.push(super::tip(p, icon(Icon::Exclamation, 11.0, p.brown_75), w.clone()));
        }
        let top = row![who.width(Fill), t(inbox_time(h.ts), 11.0, style::REGULAR, p.black_35)].align_y(Alignment::Center);
        // The same selectable text painter as the conversation handles wrapped backgrounds.
        let preview = selectable(spans, super::selection_look(p), key, self.text_selection, Msg::SelectText)
            .suspended(self.has_modal()).size(13).font(style::REGULAR).width(Fill)
            .on_click(open.clone()).on_copy(Msg::Copied);
        let body = column![top, container(preview).max_height(36).clip(true)].spacing(1);
        button(body)
            .padding(Padding { top: 4.0, bottom: 4.0, left: 44.0, right: 12.0 })
            .width(Fill)
            .on_press(open)
            .style(style::choice(selected.then_some(p.search_selected), p.blue_grey_dark))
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

fn space_v<'a>(h: f32) -> El<'a> {
    iced::widget::space().height(h).into()
}
