//! Per-chat and per-account schedule management share the same groups and cards.
use super::*;
use crate::app::scheduled::{SCHEDULE_EDITOR, ScheduleEditor, ScheduledMsg, grouped};
use crate::scheduled::{OverduePolicy, ScheduledMessage, ScheduledStatus};
use iced::widget::column;

impl App {
    pub(super) fn scheduled_page(&self) -> El<'_> {
        let p = self.pal();
        let selected = self.schedules.chat.as_ref();
        let mut heading = row![t("Scheduled messages", 21.0, style::BOLD, p.black).width(Fill)]
            .align_y(Alignment::Center)
            .spacing(10);
        if selected.is_some() {
            heading = heading.push(self.small_btn(
                "All chats",
                Btn::Secondary,
                Some(self.schedule_message(ScheduledMsg::Open(None))),
            ));
        }
        heading = heading.push(self.small_btn(
            "Refresh",
            Btn::Secondary,
            (!self.schedules.busy).then(|| self.schedule_message(ScheduledMsg::Refresh)),
        ));
        let mut content = column![
            heading,
            t(
                "Messages send while this account is unlocked and the app is running.",
                13.0,
                style::REGULAR,
                p.black_50
            ),
        ]
        .spacing(14)
        .padding(24)
        .width(Fill);
        if let Some(error) = &self.schedules.error {
            content = content.push(t(error, 13.0, style::REGULAR, p.red_dark));
        }
        if !self.schedules.loaded {
            return content
                .push(t(
                    if self.schedules.busy {
                        "Loading scheduled messages…"
                    } else {
                        "Scheduled messages could not be loaded. Refresh to try again."
                    },
                    14.0,
                    style::REGULAR,
                    p.black_50,
                ))
                .into();
        }
        if selected.is_none() {
            let receipts = self.unavailable_scheduled_receipts();
            if !receipts.is_empty() {
                let count = receipts.len();
                content = content.push(container(row![
                    column![
                        t(format!("{count} scheduled message{} sent to unavailable chats", if count == 1 { "" } else { "s" }),
                            14.0, style::SEMIBOLD, p.black),
                        t("These chats are no longer in your inbox. Mark these deliveries as read to clear their unread counts.",
                            12.0, style::REGULAR, p.black_50),
                    ].spacing(4).width(Fill),
                    self.small_btn("Mark read", Btn::Secondary,
                        Some(self.schedule_message(ScheduledMsg::ReadUnavailable(receipts)))),
                ].spacing(12).align_y(Alignment::Center))
                    .padding(12).width(Fill).style(style::rounded(p.black_05, 6.0, None)));
            }
        }
        let all: Vec<_> = self
            .schedules
            .messages
            .iter()
            .filter(|m| selected.is_none_or(|conv| conv.0 == m.conv))
            .collect();
        let overdue = |m: &&ScheduledMessage| m.overdue && m.status == ScheduledStatus::Review;
        let missed: Vec<_> = all.iter().copied().filter(overdue).collect();
        if !missed.is_empty() {
            let mut section = column![
                t("Overdue messages", 18.0, style::BOLD, self.warn_fg(p)),
                t("These times passed while the app was closed or this account was locked. Review them before sending.", 13.0, style::REGULAR, self.warn_fg(p)),
            ].spacing(12);
            section = section.push(self.scheduled_groups(missed.into_iter()));
            content = content.push(
                container(section)
                    .padding(16)
                    .width(Fill)
                    .style(style::rounded(self.warn_bg(p), 8.0, None)),
            );
        }
        let ordinary: Vec<_> = all.iter().copied().filter(|m| !overdue(m)).collect();
        if !ordinary.is_empty() {
            content = content.push(t(
                "Upcoming and other scheduled messages",
                18.0,
                style::BOLD,
                p.black,
            ));
            content = content.push(self.scheduled_groups(ordinary.into_iter()));
        }
        if all.is_empty() {
            content = content.push(t(
                "No scheduled messages.",
                15.0,
                style::REGULAR,
                p.black_50,
            ));
        }
        scrollable(content).height(Fill).into()
    }

    fn scheduled_groups<'a>(
        &'a self,
        messages: impl Iterator<Item = &'a ScheduledMessage>,
    ) -> El<'a> {
        let p = self.pal();
        let mut groups: Vec<_> = grouped(messages).into_iter().collect();
        groups.sort_by_key(|(id, _)| {
            self.conv(&ConvId(id.clone()))
                .map(|c| display_name(c).to_lowercase())
                .unwrap_or_default()
        });
        let mut content = Column::new().spacing(18).width(Fill);
        for (conv, messages) in groups {
            let conv = ConvId(conv);
            let identity = format!("scheduled-group:{:?}", self.conversation_context(&conv));
            let label = self
                .conv(&conv)
                .map(display_name)
                .unwrap_or_else(|| "Conversation".into());
            let title = row![
                t(label, 16.0, style::BOLD, p.black).width(Fill),
                self.small_btn("Open chat", Btn::Secondary, self.scheduled_chat_available(&conv)
                    .then(|| self.schedule_message(ScheduledMsg::OpenChat(conv)))),
            ]
            .spacing(8)
            .align_y(Alignment::Center);
            let mut group = column![title].spacing(8).width(Fill);
            for message in messages {
                group = group.push(self.scheduled_card(message));
            }
            content = content.push(super::search::sender_menu::identified(group.into(), identity));
        }
        content.into()
    }

    fn scheduled_card<'a>(&'a self, message: &'a ScheduledMessage) -> El<'a> {
        let p = self.pal();
        let idle = !self.schedules.busy;
        let id = message.id;
        let revision = message.revision;
        let held = message.overdue && message.status == ScheduledStatus::Review;
        let status = match message.status {
            ScheduledStatus::Pending => "Scheduled",
            ScheduledStatus::Review if held => "Held for review",
            ScheduledStatus::Review => "Needs review",
            ScheduledStatus::Sending => "Sending…",
            ScheduledStatus::Uncertain => "Delivery uncertain — check the chat before retrying",
            ScheduledStatus::RetryPending => "Waiting to check or retry the original delivery",
            ScheduledStatus::Expired => "Local copy expired — delivery may already have completed",
        };
        let at = local(message.send_at_ms)
            .strftime("%Y-%m-%d %H:%M %Z")
            .to_string();
        let mut card = column![t(
            format!("{at} · {status}"),
            13.0,
            style::SEMIBOLD,
            if held { self.warn_fg(p) } else { p.black_50 }
        ),]
        .spacing(10)
        .width(Fill);
        if message.status != ScheduledStatus::Expired {
            card = card.push(t(
                truncate(message.draft.text.expose(), 500),
                14.0,
                style::REGULAR,
                p.black,
            ));
        }
        if message.draft.reply_to.is_some() {
            card = card.push(t(
                "Reply to an earlier message",
                12.0,
                style::REGULAR,
                p.black_50,
            ));
        }
        if let Some(lifetime) = message.draft.lifetime {
            card = card.push(t(
                format!(
                    "Explodes {} after sending",
                    kbcore::ephemeral::format_short(lifetime as i64 * 1000)
                ),
                12.0,
                style::REGULAR,
                p.black_50,
            ));
        }
        if let Some(error) = &message.error {
            card = card.push(t(error, 13.0, style::REGULAR, p.red_dark));
        }
        let mut actions = row![].spacing(8).align_y(Alignment::Center);
        if message.status.editable() {
            actions = actions.push(self.small_btn(
                "Edit",
                Btn::Secondary,
                idle.then(|| self.schedule_message(ScheduledMsg::Edit(id, revision))),
            ));
            actions = actions.push(self.small_btn(
                "Reschedule",
                Btn::Secondary,
                idle.then(|| self.schedule_message(ScheduledMsg::Edit(id, revision))),
            ));
            actions = actions.push(self.small_btn(
                "Cancel",
                Btn::Danger,
                idle.then(|| self.schedule_message(ScheduledMsg::Cancel(id, revision))),
            ));
            if held || message.status == ScheduledStatus::Review {
                actions = actions.push(self.small_btn(
                    "Send now",
                    Btn::Primary,
                    idle.then(|| self.schedule_message(ScheduledMsg::SendNow(id, revision))),
                ));
            }
        } else if message.status == ScheduledStatus::Uncertain {
            actions = actions.push(self.small_btn("Copy full text", Btn::Secondary,
                Some(self.schedule_message(ScheduledMsg::CopyText(id, revision)))));
            actions = actions.push(self.small_btn(
                "Check or retry delivery",
                Btn::Primary,
                idle.then(|| self.schedule_message(ScheduledMsg::Retry(id, revision))),
            ));
            actions = actions.push(self.small_btn(
                "Remove local copy…",
                Btn::Secondary,
                idle.then(|| self.schedule_message(ScheduledMsg::Forget(id, revision))),
            ));
        } else if message.status == ScheduledStatus::Expired {
            actions = actions.push(self.small_btn(
                "Remove",
                Btn::Secondary,
                idle.then(|| self.schedule_message(ScheduledMsg::Cancel(id, revision))),
            ));
        }
        card = card.push(actions);
        let card = container(card)
            .padding(14)
            .width(Fill)
            .style(style::rounded(
                p.white,
                6.0,
                Some(if held { self.warn_fg(p) } else { p.black_10 }),
            ))
            .into();
        // A background delivery or reschedule can replace a pressed card at this position.
        super::search::sender_menu::identified(card, format!("scheduled-card:{id:?}:{revision}"))
    }

    pub(super) fn scheduled_editor<'a>(&'a self, editor: &'a ScheduleEditor) -> El<'a> {
        let p = self.pal();
        let token = editor.token;
        let idle = !self.schedules.saving;
        let can_save = !self.schedules.busy && !editor.conflict;
        let message = |m| self.schedule_message(m);
        let conv = self
            .conv(&editor.conv)
            .map(display_name)
            .unwrap_or_else(|| "Conversation".into());
        let body = text_editor(&editor.body)
            .id(SCHEDULE_EDITOR)
            .key_binding(move |press| match crate::app::word_deletion_key(&press) {
                Some(back) => Some(text_editor::Binding::Custom(self.schedule_message(ScheduledMsg::DeleteWord(token, back)))),
                None => text_editor::Binding::from_key_press(press),
            })
            .size(14)
            .font(style::REGULAR)
            .height(160)
            .max_height(240)
            .style(style::editor(p));
        let body = if idle {
            body.on_action(move |a| self.schedule_message(ScheduledMsg::Body(token, a)))
        } else {
            body
        };
        let date = text_input("YYYY-MM-DD", &editor.date)
            .size(14)
            .width(160)
            .style(style::input(p));
        let date = if idle {
            date.on_input(move |value| self.schedule_message(ScheduledMsg::Date(token, value)))
        } else {
            date
        };
        let time = text_input("HH:MM", &editor.time)
            .size(14)
            .width(110)
            .style(style::input(p));
        let time = if idle {
            time.on_input(move |value| self.schedule_message(ScheduledMsg::Time(token, value)))
        } else {
            time
        };
        let mut content = column![
            t(
                if editor.target.is_some() {
                    "Edit scheduled message"
                } else {
                    "Schedule message"
                },
                20.0,
                style::BOLD,
                p.black
            ),
            t(conv, 14.0, style::SEMIBOLD, p.black_50),
            body,
            row![date, time].spacing(12),
            t(
                format!(
                    "Local time · {}",
                    jiff::tz::TimeZone::system()
                        .iana_name()
                        .unwrap_or("system time zone")
                ),
                12.0,
                style::REGULAR,
                p.black_50
            ),
        ]
        .spacing(14)
        .width(520);
        if editor.reply_to.is_some() {
            content = content.push(row![
                t("Reply to an earlier message", 12.0, style::REGULAR, p.black_50).width(Fill),
                self.small_btn("Remove reply", Btn::Secondary, idle.then(|| message(ScheduledMsg::RemoveReply(token)))),
            ].spacing(8).align_y(Alignment::Center));
        }
        if let Some(error) = editor.error.as_ref().or(self.schedules.error.as_ref()) {
            content = content.push(t(error, 13.0, style::REGULAR, p.red_dark));
        }
        if editor.conflict {
            content = content.push(self.small_btn("Copy full text", Btn::Secondary,
                Some(message(ScheduledMsg::CopyEditor(token)))));
        }
        content
            .push(
                row![
                    self.small_btn(
                        "Cancel",
                        Btn::Secondary,
                        idle.then(|| message(ScheduledMsg::Close(token)))
                    ),
                    space::horizontal(),
                    self.small_btn(
                        if idle { "Save schedule" } else { "Saving…" },
                        Btn::Primary,
                        can_save.then(|| message(ScheduledMsg::Save(token)))
                    ),
                ]
                .spacing(10),
            )
            .into()
    }

    pub(super) fn scheduled_discard(
        &self,
        id: crate::scheduled::ScheduledId,
        revision: u64,
    ) -> El<'_> {
        let p = self.pal();
        column![
            t("Remove this local copy?", 20.0, style::BOLD, p.black),
            t("Delivery is uncertain: this message may already be on Keybase. Removing its local copy stops retries here and does not remove a message that was already delivered. Check the chat if you need to confirm delivery.", 14.0, style::REGULAR, p.black),
            row![
                self.small_btn("Keep", Btn::Secondary, Some(self.schedule_message(ScheduledMsg::Keep(id, revision)))),
                space::horizontal(),
                self.small_btn("Remove local copy", Btn::Danger, (!self.schedules.busy).then(|| self.schedule_message(ScheduledMsg::ForgetConfirmed(id, revision)))),
            ].spacing(10),
        ].spacing(16).width(500).into()
    }

    pub(super) fn scheduled_overdue_setting(&self) -> El<'_> {
        let p = self.pal();
        let enabled = self.schedules.policy == Some(OverduePolicy::SendAutomatically);
        let idle = self.schedules.policy.is_some() && !self.schedules.busy;
        column![
            t("Scheduled messages", 15.0, style::SEMIBOLD, p.black),
            checkbox(enabled).label("Automatically send messages missed while the app was closed or this account was locked")
                .on_toggle_maybe(idle.then_some(|on| self.schedule_message(ScheduledMsg::Policy(on)))).size(16).text_size(14),
            t("By default, missed messages are held for review and shown when you unlock this account. Enabling this also releases messages currently held for a missed time.", 13.0, style::REGULAR, p.black_50),
        ].spacing(10).into()
    }
}
