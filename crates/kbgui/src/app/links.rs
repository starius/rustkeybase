//! Links to messages, as the official client's "Copy a link to this message"
//! (`linkFromConvAndMessage`: `keybase://chat/<conversation>/<message id>`), and opening them:
//! `<conversation>` is `team#channel` for team conversations (small teams included) and the
//! comma-separated participants (ourselves included) otherwise.

use iced::Task;

use super::{App, Data, Msg, Res};
use crate::backend::{ConvId, ConvSummary, MsgId};

const PREFIX: &str = "keybase://chat/";

#[derive(Clone, Copy)]
pub(super) enum Landing {
    Message(MsgId),
    Recent,
}

/// The link to message `id` of `c`.
pub fn message_link(c: &ConvSummary, id: MsgId) -> Option<String> {
    if c.left || c.public || c.error.is_some() || c.finalized_by.is_some() || c.superseded_by.is_some() { return None; }
    let conv = if c.is_team {
        format!("{}#{}", c.name, c.channel.as_deref().filter(|channel| !channel.is_empty())?)
    } else {
        c.participants.join(",")
    };
    Some(format!("{PREFIX}{conv}/{id}"))
}

/// The conversation a chat link names.
#[derive(Debug, PartialEq, Eq)]
pub enum Target {
    Team { team: String, channel: String },
    /// Participants, sorted.
    People(Vec<String>),
}

/// Parse `keybase://chat/<conversation>[/<message id>]` (as the official `handleAppLink`).
pub fn parse_chat_link(url: &str) -> Option<(Target, Option<MsgId>)> {
    let rest = url.strip_prefix(PREFIX)?;
    let mut parts = rest.trim_end_matches('/').split('/');
    let conv = parts.next().filter(|s| !s.is_empty())?;
    let id = match parts.next() {
        Some(s) => Some(s.parse::<MsgId>().ok().filter(|&n| n > 0)?),
        None => None,
    };
    if parts.next().is_some() {
        return None;
    }
    let target = match conv.split_once('#') {
        Some((team, channel)) if !team.is_empty() && !channel.is_empty() && !channel.contains('#') => {
            Target::Team { team: team.to_ascii_lowercase(), channel: channel.to_ascii_lowercase() }
        }
        Some(_) => return None,
        None => {
            let mut people: Vec<String> = conv.split(',').map(str::to_ascii_lowercase).collect();
            if people.iter().any(String::is_empty) {
                return None;
            }
            people.sort();
            people.dedup();
            Target::People(people)
        }
    };
    Some((target, id))
}

/// A pending canonical lookup, scoped by the app session and explicit navigation.
pub(super) struct Request {
    pub(super) id: u64,
    action: Action,
}

enum Action {
    Open { message: Option<MsgId>, participants: Vec<String> },
    Copy { conv: ConvId, message: MsgId, clipboard: u64 },
}

fn usable(c: &ConvSummary) -> bool {
    !c.left && !c.public && c.error.is_none() && c.finalized_by.is_none() && c.superseded_by.is_none()
}

fn team_matches(c: &ConvSummary, team: &str, channel: &str) -> bool {
    usable(c) && c.is_team && c.name.eq_ignore_ascii_case(team)
        && c.channel.as_deref().is_some_and(|actual| actual.eq_ignore_ascii_case(channel))
}

impl App {
    /// Open a `keybase://chat/…` link: the conversation, and the message if it names one.
    pub(super) fn open_chat_link(&mut self, url: &str) -> Task<Msg> {
        let Some((target, id)) = parse_chat_link(url) else { return self.show_toast("Unsupported link") };
        self.link_request = None;
        match target {
            Target::People(people) => {
                // Conversation shortcuts add us implicitly. Message IDs only have meaning
                // within the original chat, so never expand its participant list.
                if id.is_some() && !people.iter().any(|u| u.eq_ignore_ascii_case(&self.me)) {
                    return self.show_toast("Not in your conversations");
                }
                self.resolve_link(people.clone(), Action::Open { message: id, participants: people })
            }
            Target::Team { team, channel } => {
                let mut found = self.inbox.data.iter().flatten().filter(|c| team_matches(c, &team, &channel));
                let Some(conv) = found.next().map(|c| c.id.clone()) else { return self.show_toast("Not in your conversations") };
                if found.next().is_some() { return self.show_toast("Ambiguous conversation link") }
                self.land_link(conv, id)
            }
        }
    }

    fn resolve_link(&mut self, people: Vec<String>, action: Action) -> Task<Msg> {
        let request = self.req();
        self.link_request = Some(Request { id: request, action });
        self.spawn(self.backend.find_conversation(people), move |result| Data::LinkResolved(request, result))
    }

    pub(super) fn link_resolved(&mut self, id: u64, result: Res<Option<ConvSummary>>) -> Task<Msg> {
        if !self.foreground || !self.link_request.as_ref().is_some_and(|r| r.id == id) { return Task::none() }
        let request = self.link_request.take().unwrap();
        let summary = match result {
            Ok(Some(summary)) if usable(&summary) && !summary.is_team => summary,
            Ok(_) => return self.show_toast("Canonical conversation not found"),
            Err(_) => return self.show_toast("Cannot resolve conversation"),
        };
        match request.action {
            Action::Open { message, participants } => {
                if message.is_some() {
                    let mut actual: Vec<_> = summary.participants.iter().map(|u| u.to_ascii_lowercase()).collect();
                    actual.sort_unstable();
                    if actual != participants { return self.show_toast("Conversation participants do not match") }
                }
                let conv = summary.id.clone();
                self.apply_summary(summary);
                self.land_link(conv, message)
            }
            Action::Copy { conv, message, clipboard } => {
                if self.selected.as_ref() != Some(&conv) || clipboard != super::clipboard_generation() { return Task::none() }
                if summary.id != conv { return self.show_toast("This conversation cannot be represented by a message link") }
                let Some(link) = message_link(&summary, message) else { return self.show_toast("Conversation metadata unavailable") };
                super::note_clipboard_write();
                Task::batch([iced::clipboard::write(link), self.show_toast("Link copied")])
            }
        }
    }

    fn land_link(&mut self, conv: ConvId, message: Option<MsgId>) -> Task<Msg> {
        self.pending_jump = message.map(|id| (conv.clone(), Landing::Message(id)));
        let select = self.update(Msg::Select(conv));
        Task::batch([select, self.try_pending_jump()])
    }

    /// Whether explicit navigation in `conv` supersedes the usual bottom or unread landing.
    pub(super) fn link_jump_to(&self, conv: &ConvId) -> bool {
        self.pending_jump.as_ref().is_some_and(|(c, _)| c == conv)
    }

    /// Apply the latest navigation once the thread has loaded.
    pub(super) fn try_pending_jump(&mut self) -> Task<Msg> {
        let Some((conv, landing)) = self.pending_jump.clone() else { return Task::none() };
        if self.selected.as_ref() != Some(&conv) {
            self.pending_jump = None;
            return Task::none();
        }
        let ready = self.threads.get(&conv).is_some_and(|t| !t.msgs.loading() && t.msgs.data.is_some());
        if !ready {
            return Task::none();
        }
        self.pending_jump = None;
        match landing {
            Landing::Message(id) => self.jump_to(conv, id, None),
            Landing::Recent => super::to_bottom(&conv),
        }
    }

    /// "Copy link" of message `id` of the open conversation.
    pub(super) fn copy_link(&mut self, id: MsgId) -> Task<Msg> {
        self.link_request = None;
        let Some(c) = self.selected.as_ref().and_then(|s| self.conv(s)) else { return Task::none() };
        let Some(link) = message_link(c, id) else { return self.show_toast("Conversation metadata unavailable") };
        if !c.is_team {
            return self.resolve_link(c.participants.clone(), Action::Copy {
                conv: c.id.clone(), message: id, clipboard: super::clipboard_generation(),
            });
        }
        if self.inbox.data.iter().flatten().filter(|candidate| team_matches(candidate, &c.name, c.channel.as_deref().unwrap())).count() != 1 {
            return self.show_toast("Ambiguous conversation link");
        }
        super::note_clipboard_write();
        Task::batch([iced::clipboard::write(link), self.show_toast("Link copied")])
    }

    /// "Copy text": the message's text as sent (its markdown source).
    pub(super) fn copy_text(&mut self, conv: ConvId, id: MsgId) -> Task<Msg> {
        let Some(crate::backend::Body::Text(text)) = self.msg(&conv, id).map(|m| m.body.clone()) else { return Task::none() };
        super::secret_clip::note_clipboard_write();
        Task::batch([iced::clipboard::write(text), self.show_toast("Copied")])
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::backend::{ChatNotifications, NotificationMode};

    pub(crate) fn conv(name: &str, team: bool, channel: Option<&str>, people: &[&str]) -> ConvSummary {
        ConvSummary {
            id: ConvId(name.into()),
            name: name.into(),
            snippet: String::new(),
            snippet_warning: None,
            unread: false,
            unread_count: 0,
            unread_total: Some(0),
            muted: false,
            notifications: ChatNotifications { desktop: NotificationMode::AnyActivity, mobile: NotificationMode::AnyActivity, channel_wide: true },
            hidden: false,
            left: false,
            read_upto: 0,
            max_id: 0,
            last_ts: 0,
            is_team: team,
            channel: channel.map(Into::into),
            headline: None,
            participants: people.iter().map(|s| s.to_string()).collect(),
            reset: Vec::new(),
            public: false,
            finalized_by: None,
            superseded_by: None,
            supersedes: None,
            error: None,
            retention: Default::default(),
        }
    }

    #[test]
    fn links_round_trip() {
        let team = conv("rkbt249306", true, Some("random"), &[]);
        assert_eq!(message_link(&team, 42).as_deref(), Some("keybase://chat/rkbt249306#random/42"));
        let small = conv("smallteam", true, None, &[]);
        assert!(message_link(&small, 7).is_none());
        assert!(!team_matches(&small, "smallteam", "general"));
        let dm = conv("rkbb249306", false, None, &["rkba249306", "rkbb249306"]);
        let l = message_link(&dm, 5).unwrap();
        assert_eq!(l, "keybase://chat/rkba249306,rkbb249306/5");
        let (t, id) = parse_chat_link(&l).unwrap();
        assert_eq!(id, Some(5));
        assert_eq!(t, Target::People(vec!["rkba249306".into(), "rkbb249306".into()]));
        let (t, id) = parse_chat_link("keybase://chat/rkbt249306#random/42").unwrap();
        assert_eq!(id, Some(42));
        assert_eq!(t, Target::Team { team: "rkbt249306".into(), channel: "random".into() });
        // Without ourselves, without a message.
        let (t, id) = parse_chat_link("keybase://chat/RKBB249306").unwrap();
        assert!(id.is_none());
        assert_eq!(t, Target::People(vec!["rkbb249306".into()]));
    }

    /// A link into a loaded conversation selects it without snapping to the bottom, and jumps.
    #[test]
    fn link_navigation_jumps_without_the_bottom_snap() {
        use crate::app::{Account, Handle, Thread};
        let (mut a, _) = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        let _ = a.enter_main(Account { username: "me".into() });
        let dm = conv("bob", false, None, &["me", "bob"]);
        let id = dm.id.clone();
        a.inbox.data = Some(vec![dm.clone()]);
        let mut t = Thread::default();
        let msg = |id| crate::backend::ChatMessage {
            id,
            sender: "bob".into(),
            sender_device: String::new(),
            outbox_id: None,
            ts: id as i64 * 1000,
            body: crate::backend::Body::Text("x".into()),
            edited: false,
            verification: crate::backend::Verification::Verified,
            reactions: vec![],
            reply_to: None,
            explode: None,
            sender_is_bot: false,
            bot: None,
        };
        t.msgs.data = Some((1..=9).map(msg).collect());
        a.threads.insert(id.clone(), t);
        a.pending_jump = Some((id.clone(), Landing::Message(5)));
        assert!(a.link_jump_to(&id) && !a.link_jump_to(&ConvId("other".into())));
        a.pending_jump = None;
        let _ = a.open_chat_link("keybase://chat/bob,me/5");
        let request = a.link_request.as_ref().unwrap().id;
        drop(a.link_resolved(request, Ok(Some(dm))));
        assert_eq!(a.selected.as_ref(), Some(&id));
        assert!(a.pending_jump.is_none(), "the jump ran");
        assert!(a.threads[&id].jump.is_some(), "and was not undone by the selection");
    }

    #[tokio::test]
    async fn copied_message_links_require_the_original_participants() {
        use crate::app::{Account, Handle};
        let dm = conv("dm", false, None, &["alice", "bob"]);
        let link = message_link(&dm, 42).unwrap();
        let group = conv("group", false, None, &["alice", "bob", "carol"]);
        let (mut a, _) = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        drop(a.enter_main(Account { username: "carol".into() }));
        a.inbox.data = Some(vec![group.clone()]);
        drop(a.open_chat_link(&link));
        assert!(a.link_request.is_none(), "must not add Carol to a copied DM link");
        assert!(a.selected.is_none());

        drop(a.open_chat_link("keybase://chat/carol,bob/42"));
        let request = a.link_request.as_ref().unwrap().id;
        drop(a.link_resolved(request, Ok(Some(group.clone()))));
        assert!(a.selected.is_none(), "an extra participant changes the message ID's meaning");

        // A conversation-only link can still omit the current account.
        drop(a.open_chat_link("keybase://chat/alice,bob"));
        let request = a.link_request.as_ref().unwrap().id;
        drop(a.link_resolved(request, Ok(Some(group.clone()))));
        assert_eq!(a.selected.as_ref(), Some(&group.id));
    }

    #[tokio::test]
    async fn participant_links_resolve_canonically_and_cannot_copy_a_conflicted_chat() {
        use crate::app::{Account, Handle};
        let (mut a, _) = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        drop(a.enter_main(Account { username: "me".into() }));
        let mut conflict = conv("conflict", false, None, &["me", "bob"]);
        conflict.name = "bob (conflicted copy 2026-01-01 #1)".into();
        let canonical = conv("canonical", false, None, &["me", "bob"]);
        a.inbox.data = Some(vec![conflict.clone(), canonical.clone()]);
        drop(a.open_chat_link("keybase://chat/bob,me/5"));
        assert!(a.selected.is_none(), "participant equality must not select the first copy");
        let request = a.link_request.as_ref().unwrap().id;
        drop(a.link_resolved(request, Ok(Some(canonical.clone()))));
        assert_eq!(a.selected.as_ref(), Some(&canonical.id));
        drop(a.update(Msg::Select(conflict.id.clone())));
        drop(a.copy_link(5));
        let request = a.link_request.as_ref().unwrap().id;
        drop(a.link_resolved(request, Ok(Some(canonical))));
        assert!(a.toast.as_ref().is_some_and(|(text, _)| text.contains("cannot be represented")));
        assert_eq!(a.selected.as_ref(), Some(&conflict.id));
    }

    #[tokio::test]
    async fn channel_links_require_real_unambiguous_metadata_and_late_lookups_are_ignored() {
        use crate::app::{Account, Handle};
        let (mut a, _) = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        drop(a.enter_main(Account { username: "me".into() }));
        let missing = conv("team", true, None, &[]);
        a.inbox.data = Some(vec![missing]);
        drop(a.open_chat_link("keybase://chat/team#general/5"));
        assert!(a.selected.is_none());
        let mut general = conv("team", true, Some("general"), &[]);
        general.id = ConvId("general".into());
        a.inbox.data = Some(vec![general.clone(), general.clone()]);
        drop(a.open_chat_link("keybase://chat/team#general/5"));
        assert!(a.selected.is_none(), "ambiguous channels are not guessed");
        a.inbox.data = Some(vec![general.clone()]);
        drop(a.open_chat_link("keybase://chat/team#general/5"));
        assert_eq!(a.selected.as_ref(), Some(&general.id));
        let canonical = conv("canonical", false, None, &["me", "bob"]);
        drop(a.open_chat_link("keybase://chat/me,bob/5"));
        let request = a.link_request.as_ref().unwrap().id;
        drop(a.update(Msg::Select(general.id.clone())));
        drop(a.link_resolved(request, Ok(Some(canonical.clone()))));
        assert_eq!(a.selected.as_ref(), Some(&general.id), "navigation supersedes an old link");
        drop(a.open_chat_link("keybase://chat/me,bob/5"));
        let request = a.link_request.as_ref().unwrap().id;
        drop(a.set_foreground(false, false));
        drop(a.set_foreground(true, true));
        drop(a.link_resolved(request, Ok(Some(canonical))));
        assert_eq!(a.selected.as_ref(), Some(&general.id), "switching accounts retires the lookup");
        drop(a.open_chat_link("keybase://chat/me,bob/5"));
        let request = a.link_request.as_ref().unwrap().id;
        drop(a.on_people(super::super::PeopleMsg::SetTab(super::super::Tab::Settings)));
        drop(a.link_resolved(request, Ok(Some(conv("canonical", false, None, &["me", "bob"])))));
        assert_eq!(a.people.tab, super::super::Tab::Settings);
        assert_eq!(a.selected.as_ref(), Some(&general.id), "tab navigation retires the lookup");
    }

    #[test]
    fn bad_links() {
        for l in [
            "keybase://chat/",
            "keybase://chat/a#b#c/1",
            "keybase://chat/a,,b/1",
            "keybase://chat/a/x",
            "keybase://chat/a/0",
            "keybase://chat/a/1/2",
            "keybase://chat/#c/1",
            "keybase://profile/a",
        ] {
            assert!(parse_chat_link(l).is_none(), "{l}");
        }
    }
}
