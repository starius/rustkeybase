//! Complete a username at the editor cursor, using only this conversation's members.
//! Channel membership is fetched lazily once per opening, never per keystroke.

use super::*;
use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::Arc;

mod names;
pub(super) use names::NameState;

pub fn mention_list_id(conv: &ConvId) -> iced::widget::Id {
    format!("mention-suggestions:{}", conv.0).into()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MentionToken {
    range: Range<usize>,
    cursor: usize,
    text: String,
}

impl MentionToken {
    fn prefix(&self) -> &str {
        &self.text[1..self.cursor - self.range.start]
    }
}

#[derive(Debug)]
pub(super) enum Members {
    Loading(u64),
    Ready(Vec<String>),
    Failed,
}

fn name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn token(text: &str, cursor: usize) -> Option<MentionToken> {
    if cursor > text.len() || !text.is_char_boundary(cursor) { return None; }
    let bytes = text.as_bytes();
    let mut name = cursor;
    while name > 0 && name_byte(bytes[name - 1]) { name -= 1; }
    let start = name.checked_sub(1)?;
    if bytes[start] != b'@' { return None; }
    // Avoid completing email addresses, URLs, escaped @ signs, and @@ words.
    if text[..start].chars().next_back().is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '@' | '/' | '\\' | '.')) {
        return None;
    }
    let mut end = cursor;
    while end < bytes.len() && name_byte(bytes[end]) { end += 1; }
    if end - name > 16 { return None; }
    Some(MentionToken { range: start..end, cursor, text: text[start..end].to_string() })
}

fn offset(text: &str, position: text_editor::Position) -> Option<usize> {
    let start = if position.line == 0 { 0 } else { text.match_indices('\n').nth(position.line - 1)?.0 + 1 };
    let end = text[start..].find('\n').map_or(text.len(), |n| start + n);
    let at = start.checked_add(position.column)?;
    (at <= end && text.is_char_boundary(at)).then_some(at)
}

fn position(text: &str, at: usize) -> text_editor::Position {
    let before = &text[..at];
    text_editor::Position {
        line: before.bytes().filter(|b| *b == b'\n').count(),
        column: before.rsplit_once('\n').map_or(at, |(_, tail)| tail.len()),
    }
}

impl App {
    pub(super) fn draft_mention_token(&self, conv: &ConvId) -> Option<MentionToken> {
        let content = self.drafts.get(conv)?;
        let cursor = content.cursor();
        if cursor.selection.is_some() { return None; }
        let text = content.text();
        token(&text, offset(&text, cursor.position)?)
    }

    pub(crate) fn mention_token(&self, conv: &ConvId) -> Option<MentionToken> {
        if !matches!(self.screen, Screen::Main) || self.people.tab != Tab::Chat
            || self.has_modal() || self.secret_clip.closing || self.suspended || self.session.is_none()
            || self.selected.as_ref() != Some(conv)
            || self.suggest_closed.as_ref() == Some(conv)
        { return None; }
        let summary = self.conv(conv)?;
        if summary.error.is_some() || !summary.reset.is_empty() || summary.finalized_by.is_some() || summary.left {
            return None;
        }
        self.draft_mention_token(conv)
    }

    fn channel_mention_names(&self, conv: &ConvId) -> Option<Vec<String>> {
        if let Some(Ok(members)) = self.info.as_ref().filter(|i| &i.conv == conv).and_then(|i| i.channel_members.as_ref()) {
            return Some(members.iter().map(|m| m.username.clone()).collect());
        }
        match self.mention_members.get(conv) {
            Some(Members::Ready(names)) => Some(names.clone()),
            _ => None,
        }
    }

    pub(super) fn mention_suggestions(&self, conv: &ConvId, token: &MentionToken) -> Vec<Suggestion> {
        let Some(summary) = self.conv(conv) else { return vec![]; };
        let names = if summary.is_team {
            self.channel_mention_names(conv).unwrap_or_default()
        } else { summary.participants.clone() };
        let prefix = token.prefix().to_ascii_lowercase();
        names.into_iter().map(|name| name.to_ascii_lowercase())
            .filter(|name| kbcore::signup::check_username(name).is_ok() && name.starts_with(&prefix))
            .collect::<BTreeSet<_>>().into_iter().map(Suggestion::Mention).collect()
    }

    pub(crate) fn mention_status(&self, conv: &ConvId) -> Option<(&'static str, bool)> {
        self.mention_token(conv)?;
        let summary = self.conv(conv)?;
        if summary.is_team && self.channel_mention_names(conv).is_none() {
            return Some(match self.mention_members.get(conv) {
                Some(Members::Failed) => ("Couldn't load chat members.", true),
                _ => ("Loading chat members…", false),
            });
        }
        self.suggestions(conv).is_empty().then_some(("No matching chat members", false))
    }

    /// Cache only channel members, and share the already-open Members panel's result.
    pub(super) fn load_mention_members(&mut self, conv: &ConvId) -> Task<Msg> {
        if self.mention_token(conv).is_none() || !self.conv(conv).is_some_and(|c| c.is_team)
            || self.mention_members.contains_key(conv)
        { return Task::none(); }
        if let Some(info) = self.info.as_ref().filter(|i| &i.conv == conv)
            && let Some(Ok(members)) = &info.channel_members
        {
            self.mention_members.insert(conv.clone(), Members::Ready(members.iter().map(|m| m.username.clone()).collect()));
            return Task::none();
        }
        let request = self.req();
        self.mention_members.insert(conv.clone(), Members::Loading(request));
        let conv = conv.clone();
        self.spawn(self.backend.channel_members(conv.clone()), move |r| Data::MentionMembers(conv, request, r))
    }

    pub(super) fn mention_members_ready(&mut self, conv: ConvId, request: u64, result: Res<Vec<TeamMember>>) {
        if !matches!(self.mention_members.get(&conv), Some(Members::Loading(current)) if *current == request) { return; }
        let members = match result {
            Ok(members) => Members::Ready(members.into_iter().map(|m| m.username).collect()),
            Err(_) => Members::Failed,
        };
        self.mention_members.insert(conv, members);
    }

    pub(super) fn complete_mention(&mut self, conv: &ConvId, expected: MentionToken, username: String) -> Task<Msg> {
        if self.mention_token(conv).as_ref() != Some(&expected)
            || !self.mention_suggestions(conv, &expected).contains(&Suggestion::Mention(username.clone()))
        { return Task::none(); }
        let Some(content) = self.drafts.get_mut(conv) else { return Task::none(); };
        let text = content.text();
        let mut replacement = format!("@{username}");
        // Preserve existing whitespace and punctuation after a token in the middle.
        if expected.range.end == text.len() { replacement.push(' '); }
        let mut next = text.clone();
        next.replace_range(expected.range.clone(), &replacement);
        // One undo step.
        self.undo.entry(conv.clone()).or_default().edit(content, super::undo::Kind::Other, |content| {
            content.move_to(text_editor::Cursor {
                position: position(&text, expected.range.end),
                selection: Some(position(&text, expected.range.start)),
            });
            content.perform(text_editor::Action::Edit(text_editor::Edit::Paste(Arc::new(replacement.clone()))));
            content.move_to(text_editor::Cursor {
                position: position(&next, expected.range.start + replacement.len()), selection: None,
            });
        });
        self.suggest_sel = 0;
        self.suggest_closed = Some(conv.clone());
        self.filter_active = false;
        let typing = if matches!(self.compose.get(conv), Some(Compose::Edit(_))) { Task::none() }
            else { self.typing_update(conv, true) };
        Task::batch([typing, operation::focus(COMPOSER_ID)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn fixture(team: bool, text: &str) -> (App, ConvId) {
        let (mut app, initial) = App::new(Handle(Arc::new(crate::mock::MockBackend::new())));
        drop(initial);
        drop(app.enter_main(Account { username: "me".into() }));
        let conv = ConvId("mentions-chat".into());
        let mut summary = super::super::tests::summary(&conv);
        summary.is_team = team;
        summary.channel = team.then(|| "general".into());
        summary.participants = vec!["me".into(), "bob".into(), "ALICE".into(), "alice".into(), "not valid!".into()];
        app.inbox.data = Some(vec![summary]);
        app.selected = Some(conv.clone());
        app.set_draft(&conv, text);
        (app, conv)
    }

    fn members(names: &[&str]) -> Vec<TeamMember> {
        names.iter().map(|name| TeamMember { username: (*name).into(), role: "writer".into(), ..Default::default() }).collect()
    }

    fn names(app: &App, conv: &ConvId) -> Vec<String> {
        app.suggestions(conv).into_iter().map(|s| s.insert()).collect()
    }

    #[test]
    fn tokens_follow_the_cursor_and_keep_utf8_boundaries() {
        for (text, cursor, range, prefix) in [
            ("@", 1, 0..1, ""),
            ("hi @Al", 6, 3..6, "Al"),
            ("é\n(@alice), tail", 7, 4..10, "al"),
            ("@alice", 3, 0..6, "al"),
        ] {
            let mention = token(text, cursor).unwrap();
            assert_eq!(mention.range, range, "{text}");
            assert_eq!(mention.prefix(), prefix, "{text}");
        }
        for text in ["mail@example", "https://test/@alice", "\\@alice", "@@alice", "@alice ", "@seventeen_chars_1"] {
            assert!(token(text, text.len()).is_none(), "{text}");
        }
        assert!(token("é@alice", 1).is_none());
        assert!(token("@alice", 100).is_none());
    }

    #[test]
    fn group_suggestions_use_only_this_chats_valid_normalized_members() {
        let (mut app, conv) = fixture(false, "hi @");
        assert_eq!(names(&app, &conv), ["@alice ", "@bob ", "@me "]);
        app.set_draft(&conv, "hi @AL");
        assert_eq!(names(&app, &conv), ["@alice "]);
        app.set_draft(&conv, "hi @zz");
        assert_eq!(app.mention_status(&conv), Some(("No matching chat members", false)));
        // A selected range is replaced by normal editing, never by an implicit mention.
        app.drafts.get_mut(&conv).unwrap().move_to(text_editor::Cursor {
            position: text_editor::Position { line: 0, column: 6 },
            selection: Some(text_editor::Position { line: 0, column: 3 }),
        });
        assert!(app.mention_token(&conv).is_none());
    }

    #[test]
    fn choosing_a_member_replaces_only_the_token_and_keeps_reply_and_other_drafts() {
        let (mut app, conv) = fixture(false, "é\nHello @alce, welcome @me");
        let original = app.drafts[&conv].text();
        let cursor = original.find("alce").unwrap() + 2;
        app.drafts.get_mut(&conv).unwrap().move_to(text_editor::Cursor { position: position(&original, cursor), selection: None });
        let other = ConvId("other-chat".into());
        app.set_draft(&other, "unrelated draft");
        app.compose.insert(conv.clone(), Compose::Reply(42));
        let token = app.mention_token(&conv).unwrap();
        drop(app.on_suggest(SuggestMsg::MentionPick(token, "alice".into())));
        assert_eq!(app.drafts[&conv].text(), "é\nHello @alice, welcome @me");
        assert_eq!(app.drafts[&conv].cursor().position, text_editor::Position { line: 1, column: 12 });
        assert!(app.drafts[&conv].cursor().selection.is_none());
        assert_eq!(app.compose[&conv], Compose::Reply(42));
        assert_eq!(app.drafts[&other].text(), "unrelated draft");
        assert!(app.outboxes.is_empty(), "completion must never send a message");
        assert!(app.suggestions(&conv).is_empty(), "choosing closes the list, including mid-draft tokens");
    }

    #[test]
    fn completion_adds_one_space_at_the_end_and_works_while_editing() {
        let (mut app, conv) = fixture(false, "Hello @bo");
        app.compose.insert(conv.clone(), Compose::Edit(42));
        drop(app.on_suggest(SuggestMsg::Pick(None)));
        assert_eq!(app.drafts[&conv].text(), "Hello @bob ");
        assert_eq!(app.compose[&conv], Compose::Edit(42));
        assert!(app.outboxes.is_empty());
    }

    #[test]
    fn stale_mouse_choices_cannot_edit_another_token_or_hidden_composer() {
        let (mut app, conv) = fixture(false, "Hello @bo");
        let token = app.mention_token(&conv).unwrap();
        let pick = SuggestMsg::MentionPick(token.clone(), "bob".into());
        app.set_draft(&conv, "Hello @al");
        drop(app.on_suggest(pick.clone()));
        assert_eq!(app.drafts[&conv].text(), "Hello @al");
        app.set_draft(&conv, "Hello @bo");
        for block in 0..6 {
            match block {
                0 => app.about = true,
                1 => app.suspended = true,
                2 => app.people.tab = Tab::Devices,
                3 => app.selected = Some(ConvId("different-chat".into())),
                4 => app.inbox.data.as_mut().unwrap()[0].reset.push("alice".into()),
                _ => app.inbox.data.as_mut().unwrap()[0].finalized_by = Some("alice".into()),
            }
            drop(app.on_suggest(pick.clone()));
            assert_eq!(app.drafts[&conv].text(), "Hello @bo", "block {block}");
            app.about = false; app.suspended = false; app.people.tab = Tab::Chat; app.selected = Some(conv.clone());
            app.inbox.data.as_mut().unwrap()[0].reset.clear();
            app.inbox.data.as_mut().unwrap()[0].finalized_by = None;
        }
        drop(app.complete_mention(&conv, token, "outsider".into()));
        assert_eq!(app.drafts[&conv].text(), "Hello @bo");
        assert!(app.outboxes.is_empty());
    }

    #[test]
    fn a_rendered_mention_choice_keeps_its_original_conversation() {
        let (mut app, conv) = fixture(false, "Hello @bo");
        let token = app.mention_token(&conv).unwrap();
        let old = app.conversation_context(&conv).wrap(Msg::Suggest(SuggestMsg::MentionPick(token, "bob".into())));
        let other = ConvId("other-chat".into());
        let mut summary = app.conv(&conv).unwrap().clone();
        summary.id = other.clone();
        app.inbox.data.as_mut().unwrap().push(summary);
        app.selected = Some(other.clone());
        app.set_draft(&other, "Hello @bo");
        drop(app.update(old));
        assert_eq!(app.drafts[&conv].text(), "Hello @bo");
        assert_eq!(app.drafts[&other].text(), "Hello @bo");
        assert!(app.outboxes.is_empty());
    }

    #[test]
    fn channel_member_loads_are_single_flight_and_retry_only_when_requested() {
        let (mut app, conv) = fixture(true, "@");
        drop(app.load_mention_members(&conv));
        let Some(Members::Loading(first)) = app.mention_members.get(&conv) else { panic!("a lazy load starts") };
        let first = *first;
        for _ in 0..4 { drop(app.load_mention_members(&conv)); }
        assert!(matches!(app.mention_members[&conv], Members::Loading(request) if request == first));
        app.mention_members_ready(conv.clone(), first + 1, Ok(members(&["outsider"])));
        assert!(app.suggestions(&conv).is_empty());
        assert_eq!(app.mention_status(&conv), Some(("Loading chat members…", false)));
        app.mention_members_ready(conv.clone(), first, Err(BackendError("offline".into())));
        assert_eq!(app.mention_status(&conv), Some(("Couldn't load chat members.", true)));
        drop(app.load_mention_members(&conv));
        assert!(matches!(app.mention_members[&conv], Members::Failed));
        drop(app.on_suggest(SuggestMsg::RetryMentions));
        let Some(Members::Loading(second)) = app.mention_members.get(&conv) else { panic!("explicit retry") };
        let second = *second;
        assert!(second > first);
        app.mention_members_ready(conv.clone(), first, Ok(members(&["outsider"])));
        app.mention_members_ready(conv.clone(), second, Ok(members(&["carol", "bob", "CAROL"])));
        assert_eq!(names(&app, &conv), ["@bob ", "@carol "]);
        drop(app.load_mention_members(&conv));
        assert!(matches!(app.mention_members[&conv], Members::Ready(_)));
        // A retired session's result cannot repopulate the list after locking.
        let generation = app.session.as_ref().unwrap().generation;
        app.end_session();
        drop(app.update(Msg::Data(generation, Box::new(Data::MentionMembers(conv, second, Ok(members(&["outsider"])))))));
        assert!(app.mention_members.is_empty());
    }

    #[test]
    fn a_channel_members_panel_closed_mid_load_cannot_strand_mention_completion() {
        let (mut app, conv) = fixture(true, "@");
        drop(app.open_info(conv.clone(), crate::teams::InfoTab::Members));
        assert!(app.info.as_ref().unwrap().members_loading);
        drop(app.load_mention_members(&conv));
        let Some(Members::Loading(request)) = app.mention_members.get(&conv) else { panic!("mention list has its own request lifetime") };
        let request = *request;
        app.info = None;
        app.mention_members_ready(conv.clone(), request, Ok(members(&["carol"])));
        assert_eq!(names(&app, &conv), ["@carol "]);
    }

    #[test]
    fn channel_suggestions_reuse_the_channel_members_panel_not_whole_team() {
        let (mut app, conv) = fixture(true, "@");
        drop(app.open_info(conv.clone(), crate::teams::InfoTab::Members));
        let info = app.info.as_mut().unwrap();
        info.channel_members = Some(Ok(members(&["carol"])));
        info.team_info = Some(Ok(TeamInfo { members: members(&["outsider", "carol"]), ..Default::default() }));
        drop(app.load_mention_members(&conv));
        assert_eq!(names(&app, &conv), ["@carol "]);
        assert!(matches!(app.mention_members[&conv], Members::Ready(_)));
    }

    #[test]
    fn escape_dismisses_mentions_before_cancelling_a_reply_and_late_enter_never_sends() {
        let (mut app, conv) = fixture(false, "@");
        app.compose.insert(conv.clone(), Compose::Reply(42));
        drop(app.update(Msg::CancelCompose));
        assert!(app.suggestions(&conv).is_empty());
        assert_eq!(app.compose.get(&conv), Some(&Compose::Reply(42)));
        // The key binding rendered before Escape inserts, with no send fallback.
        use iced::keyboard::{Modifiers, key};
        let press = text_editor::KeyPress {
            key: Key::Named(Named::Enter), modified_key: Key::Named(Named::Enter),
            physical_key: key::Physical::Code(key::Code::Enter), modifiers: Modifiers::default(),
            text: None, status: text_editor::Status::Focused { is_hovered: false },
        };
        let Some(text_editor::Binding::Custom(message)) = composer_keys(false, true, true, true)(press) else { panic!("mention binding") };
        assert!(matches!(message, Msg::Suggest(SuggestMsg::Pick(None))));
        drop(app.update(message));
        assert!(app.outboxes.is_empty());
        assert_eq!(app.drafts[&conv].text(), "@");
        drop(app.update(Msg::CancelCompose));
        assert!(!app.compose.contains_key(&conv));
    }
}
