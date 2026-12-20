//! Links to messages, as the official client's "Copy a link to this message"
//! (`linkFromConvAndMessage`: `keybase://chat/<conversation>/<message id>`), and opening them:
//! `<conversation>` is `team#channel` for team conversations (small teams included) and the
//! comma-separated participants (ourselves included) otherwise.

use iced::Task;

use super::{App, Msg};
use crate::backend::{ConvId, ConvSummary, MsgId};

const PREFIX: &str = "keybase://chat/";

#[derive(Clone, Copy)]
pub(super) enum Landing {
    Message(MsgId),
    Recent,
}

/// The link to message `id` of `c`.
pub fn message_link(c: &ConvSummary, id: MsgId) -> String {
    let conv = if c.is_team {
        format!("{}#{}", c.name, c.channel.as_deref().unwrap_or("general"))
    } else {
        c.participants.join(",")
    };
    format!("{PREFIX}{conv}/{id}")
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

/// Whether `c` is the conversation `t` names (`me`: our username, which a link may leave out).
fn matches(c: &ConvSummary, t: &Target, me: &str) -> bool {
    match t {
        Target::Team { team, channel } => {
            c.is_team
                && c.name.eq_ignore_ascii_case(team)
                && c.channel.as_deref().unwrap_or("general").eq_ignore_ascii_case(channel)
        }
        Target::People(people) => {
            if c.is_team || c.public {
                return false;
            }
            let mut ours: Vec<String> = c.participants.iter().map(|p| p.to_ascii_lowercase()).collect();
            ours.sort();
            ours.dedup();
            let mut theirs = people.clone();
            if !theirs.iter().any(|p| p == me) {
                theirs.push(me.to_string());
                theirs.sort();
            }
            ours == theirs
        }
    }
}

impl App {
    /// Open a `keybase://chat/…` link: the conversation, and the message if it names one.
    pub(super) fn open_chat_link(&mut self, url: &str) -> Task<Msg> {
        let Some((target, id)) = parse_chat_link(url) else { return self.show_toast("Unsupported link") };
        let me = self.me.to_ascii_lowercase();
        let found = self
            .inbox
            .data
            .iter()
            .flatten()
            .filter(|c| !c.left)
            .find(|c| matches(c, &target, &me))
            .map(|c| c.id.clone());
        let Some(conv) = found else { return self.show_toast("Not in your conversations") };
        self.pending_jump = id.map(|id| (conv.clone(), Landing::Message(id)));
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
        let Some(c) = self.selected.as_ref().and_then(|s| self.conv(s)) else { return Task::none() };
        let link = message_link(c, id);
        super::secret_clip::note_clipboard_write();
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
        assert_eq!(message_link(&team, 42), "keybase://chat/rkbt249306#random/42");
        let small = conv("smallteam", true, None, &[]);
        assert_eq!(message_link(&small, 7), "keybase://chat/smallteam#general/7");
        let dm = conv("rkbb249306", false, None, &["rkba249306", "rkbb249306"]);
        let l = message_link(&dm, 5);
        assert_eq!(l, "keybase://chat/rkba249306,rkbb249306/5");
        let (t, id) = parse_chat_link(&l).unwrap();
        assert_eq!(id, Some(5));
        assert!(matches(&dm, &t, "rkba249306"));
        let (t, id) = parse_chat_link("keybase://chat/rkbt249306#random/42").unwrap();
        assert_eq!(id, Some(42));
        assert!(matches(&team, &t, "me") && !matches(&small, &t, "me"));
        // Without ourselves, without a message.
        let (t, id) = parse_chat_link("keybase://chat/RKBB249306").unwrap();
        assert!(id.is_none() && matches(&dm, &t, "rkba249306"));
    }

    /// A link into a loaded conversation selects it without snapping to the bottom, and jumps.
    #[test]
    fn link_navigation_jumps_without_the_bottom_snap() {
        use crate::app::{Account, Handle, Thread};
        let (mut a, _) = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        let _ = a.enter_main(Account { username: "me".into() });
        let dm = conv("bob", false, None, &["me", "bob"]);
        let id = dm.id.clone();
        a.inbox.data = Some(vec![dm]);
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
        assert_eq!(a.selected.as_ref(), Some(&id));
        assert!(a.pending_jump.is_none(), "the jump ran");
        assert!(a.threads[&id].jump.is_some(), "and was not undone by the selection");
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
