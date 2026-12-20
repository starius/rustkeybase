//! Composer commands: suggestions after `/` (the official client's built-in commands) and `!`
//! (commands advertised by the conversation's bots), and running the built-ins that are pure
//! client actions (`chat/commands` in Go).
//!
//! A bot command is an ordinary text message; the backend keys it for a restricted bot when the
//! team's bot settings ask for it. Unknown `/words` are sent as text, as the official client
//! does.

use iced::widget::{operation, text_editor};

use super::*;
use crate::teams::InfoTab;

/// A built-in command (`chat/commands/*.go`: name, usage, description).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Builtin {
    pub name: &'static str,
    pub usage: &'static str,
    pub description: &'static str,
}

const fn b(name: &'static str, usage: &'static str, description: &'static str) -> Builtin {
    Builtin {
        name,
        usage,
        description,
    }
}

/// Sorted by name, as the official list.
const BUILTINS: &[Builtin] = &[
    b("headline", "<description>", "Set the team channel topic"),
    b(
        "hide",
        "[conversation]",
        "Hides [conversation] or the current one",
    ),
    b("join", "[#channel]", "Join a team channel"),
    b("leave", "", "Leave the current team channel"),
    b("me", "<message>", "Displays action text"),
    b(
        "msg",
        "<conversation> <message>",
        "Send a message to a conversation",
    ),
    b("mute", "", "Mute the current conversation"),
    b("shrug", "", "Appends ¯\\_(ツ)_/¯ to your message"),
    b("unhide", "<conversation>", "Unhide <conversation>"),
];

/// Go's aliases: `/dm` is `/msg`, `/topic` is `/headline`, `/shh` is `/mute`.
fn canonical(name: &str) -> &str {
    match name {
        "dm" => "msg",
        "topic" => "headline",
        "shh" => "mute",
        n => n,
    }
}

/// A composer suggestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Suggestion {
    Builtin(Builtin),
    Bot(BotCommand),
    Mention(String),
}

impl Suggestion {
    /// What picking it puts into the composer.
    pub fn insert(&self) -> String {
        match self {
            Suggestion::Builtin(b) => format!("/{} ", b.name),
            Suggestion::Bot(c) => format!("!{} ", c.name),
            Suggestion::Mention(username) => format!("@{username} "),
        }
    }
}

/// The built-ins available in a conversation (Go's `makeBuiltins`): `/join` and `/leave` only in
/// team channels (`/leave` not in #general), `/headline` only in team channels.
fn builtins_for(c: Option<&ConvSummary>) -> impl Iterator<Item = Builtin> + '_ {
    let team = c.is_some_and(|c| c.is_team);
    let general = c.is_some_and(|c| c.channel.as_deref() == Some("general"));
    BUILTINS.iter().copied().filter(move |b| match b.name {
        "join" | "headline" => team,
        "leave" => team && !general,
        _ => true,
    })
}

/// A pending recipient lookup; the editor remains intact until it can enter an outbox.
#[derive(Debug)]
pub struct PendingMessageRoute {
    request: u64,
    out: OutboxId,
    lifetime: Option<u64>,
    draft: Secret,
    compose: Option<Compose>,
    _run: iced::task::Handle,
}

impl Drop for PendingMessageRoute {
    fn drop(&mut self) {
        self._run.abort();
    }
}

/// The verified destination and body of /msg or /dm, before any message is posted.
#[derive(Debug, Clone)]
pub struct ResolvedMessage {
    conv: ConvSummary,
    body: Secret,
}

impl App {
    /// /msg resolves the recipient before clearing its source or starting a normal send.
    pub(crate) fn message_command(&mut self, source: &ConvId, text: &str, compose: Option<Compose>) -> Option<Task<Msg>> {
        let rest = text.strip_prefix('/')?;
        let (name, arg) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        if canonical(name) != "msg" { return None; }
        if self.message_routes.contains_key(source) { return Some(Task::none()); }
        let Some((to, body)) = arg.trim().split_once(char::is_whitespace).filter(|(_, b)| !b.trim().is_empty()) else {
            return Some(self.command_error("Usage: /msg <conversation> <message>"));
        };
        let target = Target::parse(to);
        let found = match &target {
            Target::Users(_) => None,
            Target::Team(..) | Target::Bare(_) => match self.find_conv(&target) {
                Ok(id) => id,
                Err(e) => return Some(self.command_error(&e)),
            },
        };
        if matches!(target, Target::Bare(_)) && found.as_ref().and_then(|id| self.conv(id)).is_some_and(|c| c.is_team) {
            return Some(self.command_error(&target.ambiguous()));
        }
        if self.session.is_none() || self.secret_clip.closing { return Some(Task::none()); }
        let existing = found.as_ref().and_then(|id| self.conv(id)).cloned();
        let body = Secret::new(body.trim().to_string());
        let backend = self.backend.clone();
        let request = self.req();
        let out = OutboxId::random();
        let lifetime = self.composer_lifetime(source);
        let fut = async move {
            let conv = match (target, existing) {
                (Target::Team(..), Some(conv)) => conv,
                (Target::Team(t, ch), None) => return Err(BackendError(format!("No conversation {t}#{ch}"))),
                (Target::Users(people), _) => backend.new_conversation(people).await?,
                (Target::Bare(name), _) => backend.new_conversation(vec![name]).await?,
            };
            if conv.error.is_some() || conv.left {
                return Err(BackendError("The destination conversation could not be verified or is no longer joined.".into()));
            }
            Ok(ResolvedMessage { conv, body })
        };
        let origin = source.clone();
        let (task, handle) = self.spawn(fut, move |r| Data::MessageRoute(origin, request, r)).abortable();
        self.message_routes.insert(source.clone(), PendingMessageRoute {
            request, out, lifetime, draft: Secret::new(text.to_string()), compose, _run: handle.abort_on_drop(),
        });
        Some(task)
    }

    /// The cancel button of this exact lookup (and the composer's read-only state).
    pub(crate) fn resolving_message(&self, source: &ConvId) -> Option<Msg> {
        Some(Msg::CancelMessageRoute(source.clone(), self.message_routes.get(source)?.request))
    }

    /// Starting another composer action cancels a recipient lookup before changing its draft.
    pub(crate) fn cancel_composer_route(&mut self, source: &ConvId) {
        self.message_routes.remove(source);
    }

    pub(crate) fn cancel_message_route(&mut self, source: &ConvId, request: u64) {
        if self.message_routes.get(source).is_some_and(|p| p.request == request) {
            self.message_routes.remove(source);
        }
    }

    pub(crate) fn message_route_ready(&mut self, source: ConvId, request: u64, result: Res<ResolvedMessage>) -> Task<Msg> {
        if self.message_routes.get(&source).is_none_or(|p| p.request != request) { return Task::none(); }
        let pending = self.message_routes.remove(&source).expect("checked above");
        if self.secret_clip.closing { return Task::none(); }
        match result {
            Err(e) => self.command_error(&format!("Couldn't send the message: {e}")),
            Ok(mut resolved) => {
                // An earlier failed edit may have reopened its editor while the lookup ran;
                // clear only this submitted command, never an unrelated draft or edit.
                let source_unchanged = self.drafts.get(&source).is_some_and(|d| d.text().trim() == pending.draft.as_str())
                    && self.compose.get(&source).copied() == pending.compose;
                if source_unchanged {
                    self.drafts.insert(source.clone(), text_editor::Content::new());
                    self.compose.remove(&source);
                }
                if let Some((text, compose)) = self.stash.get_mut(&source)
                    && text.trim() == pending.draft.as_str() && *compose == pending.compose
                {
                    text.zeroize();
                    *compose = None;
                }
                let target = resolved.conv.id.clone();
                self.apply_summary(resolved.conv);
                let select = if source_unchanged && self.selected.as_ref() == Some(&source) && self.people.tab == Tab::Chat {
                    self.update(Msg::Select(target.clone()))
                } else { Task::none() };
                let send = self.send_text_with_id(target, pending.out, std::mem::take(&mut *resolved.body), None, pending.lifetime);
                Task::batch([select, send])
            }
        }
    }

    /// The active @mention token, otherwise built-in `/` or bot `!` commands.
    pub fn suggestions(&self, conv: &ConvId) -> Vec<Suggestion> {
        if let Some(token) = self.mention_token(conv) {
            return self.mention_suggestions(conv, &token);
        }
        if self.suggest_closed.as_ref() == Some(conv)
            || self
                .compose
                .get(conv)
                .is_some_and(|c| matches!(c, Compose::Edit(_)))
        {
            return vec![];
        }
        let Some(text) = self.drafts.get(conv).map(|d| d.text()) else {
            return vec![];
        };
        let text = text.trim_end_matches('\n');
        let Some(prefix) = text.chars().next().filter(|c| *c == '/' || *c == '!') else {
            return vec![];
        };
        let filter = text[1..].to_lowercase();
        if filter.chars().any(char::is_whitespace) {
            return vec![];
        }
        if prefix == '/' {
            builtins_for(self.conv(conv))
                .filter(|b| b.name.contains(&filter))
                .map(Suggestion::Builtin)
                .collect()
        } else {
            let cmds = self.bot_cmds.get(conv).map_or(&[][..], |b| &b.commands[..]);
            cmds.iter()
                .filter(|c| c.name.to_lowercase().contains(&filter))
                .cloned()
                .map(Suggestion::Bot)
                .collect()
        }
    }

    /// Load the bot commands of `conv` (once per session; refreshed on resync).
    pub(crate) fn load_bot_commands(&mut self, conv: &ConvId) -> Task<Msg> {
        if self.bot_cmds_req.contains(conv) {
            return Task::none();
        }
        self.bot_cmds_req.insert(conv.clone());
        let id = conv.clone();
        self.spawn(self.backend.bot_commands(conv.clone()), move |r| {
            Data::BotCommands(id, r)
        })
    }

    pub(crate) fn on_suggest(&mut self, m: SuggestMsg) -> Task<Msg> {
        let Some(conv) = self.selected.clone() else {
            return Task::none();
        };
        let n = self.suggestions(&conv).len();
        match m {
            SuggestMsg::Move(down) if n > 0 => {
                self.suggest_sel = if down {
                    (self.suggest_sel + 1) % n
                } else {
                    (self.suggest_sel + n - 1) % n
                };
                let snap = operation::snap_to(mention_list_id(&conv), scrollable::RelativeOffset {
                    x: 0.0, y: self.suggest_sel as f32 / n.saturating_sub(1).max(1) as f32,
                });
                let names = if self.mention_token(&conv).is_some() { self.mention_names_selection(n) } else { Task::none() };
                return Task::batch([snap, names]);
            }
            SuggestMsg::Move(_) => {}
            SuggestMsg::Scrolled(offset) => return self.mention_names_scrolled(offset),
            SuggestMsg::Pick(i) | SuggestMsg::Enter(i) => {
                let enter = matches!(m, SuggestMsg::Enter(_));
                let Some(s) = self
                    .suggestions(&conv)
                    .into_iter()
                    .nth(i.unwrap_or(self.suggest_sel.min(n.saturating_sub(1))))
                else {
                    // The list closed (Esc) before this Enter's key binding was rebuilt.
                    return if enter { self.update(Msg::Send) } else { Task::none() };
                };
                if let Suggestion::Mention(username) = s {
                    let Some(token) = self.mention_token(&conv) else { return Task::none(); };
                    return self.complete_mention(&conv, token, username);
                }
                self.set_draft(&conv, &s.insert());
                self.suggest_sel = 0;
                return operation::focus(COMPOSER_ID);
            }
            SuggestMsg::MentionPick(token, username) => return self.complete_mention(&conv, token, username),
            SuggestMsg::RetryMentions => {
                if self.mention_token(&conv).is_some() && matches!(self.mention_members.get(&conv), Some(mentions::Members::Failed)) {
                    self.mention_members.remove(&conv);
                    return self.load_mention_members(&conv);
                }
            }
            SuggestMsg::Close => self.suggest_closed = Some(conv),
        }
        Task::none()
    }

    /// Run `text` if it is a built-in command of this conversation. Returns `None` if it is not
    /// one (then it is sent as text), else the task and, for `/me` and `/shrug`, the text to
    /// send instead.
    pub(crate) fn slash_command(
        &mut self,
        conv: &ConvId,
        text: &str,
    ) -> Option<(Task<Msg>, Option<String>)> {
        let rest = text.strip_prefix('/')?;
        let (name, arg) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        let name = canonical(name);
        let arg = arg.trim();
        let c = self.conv(conv).cloned();
        builtins_for(c.as_ref()).find(|b| b.name == name)?;
        let done = |app: &Self, fut: BoxFuture<CommandDone>| app.spawn(fut, Data::Command);
        let backend = self.backend.clone();
        Some(match name {
            "me" if arg.is_empty() => (Task::none(), None),
            "me" => (Task::none(), Some(format!("_{arg}_"))),
            "shrug" => (
                Task::none(),
                Some(if arg.is_empty() {
                    "¯\\_(ツ)_/¯".into()
                } else {
                    format!("{arg} ¯\\_(ツ)_/¯")
                }),
            ),
            "mute" => {
                let on = !c.is_some_and(|c| c.muted);
                let fut = backend.set_muted(conv.clone(), on);
                (
                    done(
                        self,
                        Box::pin(async move { fut.await.map(CommandDone::Conv) }),
                    ),
                    None,
                )
            }
            "hide" | "unhide" => {
                let hide = name == "hide";
                let id = match arg {
                    "" if hide => Some(conv.clone()),
                    "" => return Some((self.command_error("Usage: /unhide <conversation>"), None)),
                    a => match self.find_conv(&Target::parse(a)) {
                        Ok(id) => id,
                        Err(e) => return Some((self.command_error(&e), None)),
                    },
                };
                let Some(id) = id else {
                    return Some((self.command_error(&format!("No conversation {arg}")), None));
                };
                let fut = backend.set_hidden(id, hide);
                (
                    done(
                        self,
                        Box::pin(async move { fut.await.map(CommandDone::Conv) }),
                    ),
                    None,
                )
            }
            "headline" => {
                let fut = backend.set_headline(conv.clone(), arg.to_string());
                (
                    done(
                        self,
                        Box::pin(async move { fut.await.map(CommandDone::Conv) }),
                    ),
                    None,
                )
            }
            "leave" => {
                let (fut, id) = (backend.leave_channel(conv.clone()), conv.clone());
                (
                    done(
                        self,
                        Box::pin(async move { fut.await.map(|()| CommandDone::Left(id)) }),
                    ),
                    None,
                )
            }
            "join" if arg.is_empty() => (self.open_info(conv.clone(), InfoTab::Channels), None),
            "join" => {
                let team = c.map(|c| c.name).unwrap_or_default();
                let want = arg.trim_start_matches('#').to_lowercase();
                let fut = async move {
                    let chans = backend.channels(team.clone()).await?;
                    let ch = chans
                        .into_iter()
                        .find(|ch| ch.name.to_lowercase() == want)
                        .ok_or_else(|| BackendError(format!("{team} has no channel #{want}")))?;
                    backend.join_channel(ch.conv).await.map(CommandDone::Open)
                };
                (done(self, Box::pin(fut)), None)
            }
            "msg" => (self.message_command(conv, text, self.compose.get(conv).copied()).unwrap_or_else(Task::none), None),
            _ => return None,
        })
    }

    /// The existing conversation `target` names, among verified (not failed) conversations we
    /// are in. `Err` if the name is ambiguous.
    fn find_conv(&self, target: &Target) -> Result<Option<ConvId>, String> {
        let convs = self.inbox.data.as_deref().unwrap_or_default();
        let team_match = |c: &ConvSummary, team: &str, channel: &str| {
            c.is_team
                && c.name.to_lowercase() == team
                && c.channel.as_deref().unwrap_or("general").to_lowercase() == channel
        };
        let users_match = |c: &ConvSummary, people: &[String]| {
            if c.is_team {
                return false;
            }
            let mut others: Vec<String> =
                c.participants.iter().filter(|p| **p != self.me).map(|p| p.to_lowercase()).collect();
            if others.is_empty() {
                others.push(self.me.to_lowercase());
            }
            others.sort();
            others.dedup();
            others == people
        };
        let hits: Vec<&ConvSummary> = convs
            .iter()
            .filter(|c| !c.left && c.error.is_none())
            .filter(|c| match target {
                Target::Team(t, ch) => team_match(c, t, ch),
                Target::Users(people) => users_match(c, people),
                Target::Bare(n) => team_match(c, n, "general") || users_match(c, std::slice::from_ref(n)),
            })
            .collect();
        match hits.as_slice() {
            [] => Ok(None),
            [c] => Ok(Some(c.id.clone())),
            _ => Err(target.ambiguous()),
        }
    }

    fn command_error(&mut self, e: &str) -> Task<Msg> {
        self.banner = Some(e.to_string());
        Task::none()
    }

    pub(crate) fn on_command_done(&mut self, r: Res<CommandDone>) -> Task<Msg> {
        match r {
            Ok(CommandDone::Conv(s)) => self.apply_metadata_summary(s),
            Ok(CommandDone::Open(s)) => {
                let id = s.id.clone();
                self.apply_summary(s);
                return self.update(Msg::Select(id));
            }
            Ok(CommandDone::Left(id)) => self.remove_inbox_chat(&id),
            Err(e) => self.banner = Some(format!("Command failed: {e}")),
        }
        Task::none()
    }
}

/// A conversation named in a command.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    /// `team#channel`.
    Team(String, String),
    /// `@alice` or `alice,bob`: people (sorted, deduplicated).
    Users(Vec<String>),
    /// `name`: a person or a team.
    Bare(String),
}

impl Target {
    fn parse(s: &str) -> Target {
        let s = s.trim().to_lowercase();
        if let Some((t, c)) = s.split_once('#') {
            return Target::Team(t.to_string(), c.to_string());
        }
        if s.starts_with('@') || s.contains(',') {
            let mut people: Vec<String> =
                s.split(',').map(|u| u.trim().trim_start_matches('@').to_string()).filter(|u| !u.is_empty()).collect();
            people.sort();
            people.dedup();
            return Target::Users(people);
        }
        Target::Bare(s)
    }

    fn ambiguous(&self) -> String {
        match self {
            Target::Bare(n) => format!("{n} is ambiguous: use @{n} for the person or {n}#general for the team"),
            _ => "That name matches more than one conversation".into(),
        }
    }
}

/// What a finished built-in command changed.
#[derive(Debug, Clone)]
pub enum CommandDone {
    /// A conversation's new state (muted, hidden, headline).
    Conv(ConvSummary),
    /// Joined: open it.
    Open(ConvSummary),
    Left(ConvId),
}

#[derive(Debug, Clone)]
pub enum SuggestMsg {
    /// Down (`true`) or up in the list.
    Move(bool),
    Scrolled(f32),
    /// Insert the selected (or the given) suggestion.
    Pick(Option<usize>),
    /// A mouse choice retains the token and username actually shown in that row.
    MentionPick(MentionToken, String),
    RetryMentions,
    /// Enter: like `Pick(None)`, but sends the text if the list is gone.
    Enter(Option<usize>),
    /// Esc: hide the list until the text changes.
    Close,
}

/// Text editor bindings while the suggestion list is open: Up/Down move, Tab/Enter pick, Esc
/// closes.
pub fn suggest_binding(kp: &text_editor::KeyPress, mentioning: bool) -> Option<text_editor::Binding<Msg>> {
    use text_editor::Binding::Custom;
    match kp.key {
        Key::Named(Named::ArrowUp) => Some(Custom(Msg::Suggest(SuggestMsg::Move(false)))),
        Key::Named(Named::ArrowDown) => Some(Custom(Msg::Suggest(SuggestMsg::Move(true)))),
        Key::Named(Named::Tab) => Some(Custom(Msg::Suggest(SuggestMsg::Pick(None)))),
        Key::Named(Named::Enter) if !kp.modifiers.shift() => {
            // Completing a mention never falls through to sending after a late dismissal.
            Some(Custom(Msg::Suggest(if mentioning { SuggestMsg::Pick(None) } else { SuggestMsg::Enter(None) })))
        }
        Key::Named(Named::Escape) => Some(Custom(Msg::Ignore)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> App {
        let (mut a, _) = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        a.me = "me".into();
        let conv =
            |id: &str, name: &str, team: bool, channel: Option<&str>, parts: &[&str]| ConvSummary {
                id: ConvId(id.into()),
                name: name.into(),
                snippet: String::new(),
                snippet_warning: None,
                unread: false,
                unread_count: 0,
                unread_total: Some(0),
                muted: false,
                notifications: Default::default(),
                hidden: false,
                left: false,
                read_upto: 0,
                max_id: 0,
                last_ts: 0,
                is_team: team,
                channel: channel.map(Into::into),
                headline: None,
                participants: parts.iter().map(|s| s.to_string()).collect(),
                reset: vec![],
                public: false,
                finalized_by: None,
                superseded_by: None,
                supersedes: None,
                retention: Default::default(),
                error: None,
            };
        a.inbox.data = Some(vec![
            conv("g", "acme", true, Some("general"), &[]),
            conv("r", "acme", true, Some("random"), &[]),
            conv("d", "bob", false, None, &["me", "bob"]),
            conv("grp", "bob,carol", false, None, &["me", "carol", "bob"]),
        ]);
        a
    }

    #[test]
    fn an_exploding_retention_policy_sets_the_composer_timer() {
        use kbcore::chat::retention::{Policy, Retention};
        let mut a = app();
        let r = ConvId("r".into());
        a.selected = Some(r.clone());
        assert_eq!(a.composer_lifetime(&r), None);
        // The team's policy (the channel inherits): its lifetime by default.
        a.inbox.data.as_mut().unwrap()[1].retention = Retention { conv: Some(Policy::Inherit), team: Some(Policy::Ephemeral(3600)) };
        assert_eq!(a.composer_lifetime(&r), Some(3600));
        // A shorter timer is kept; a longer one means the policy's, but stays the user's
        // choice (it applies again if the policy is relaxed).
        let _ = a.update(Msg::SetExplode(Some(300)));
        assert_eq!(a.composer_lifetime(&r), Some(300));
        let _ = a.update(Msg::SetExplode(Some(86_400)));
        assert_eq!(a.composer_lifetime(&r), Some(3600));
        assert_eq!(a.explode.get(&r), Some(&86_400));
        // "(Chat policy)" drops our own timer.
        let _ = a.update(Msg::SetExplode(Some(30)));
        let _ = a.update(Msg::ExplodePolicy);
        assert_eq!(a.composer_lifetime(&r), Some(3600));
        assert!(!a.explode.contains_key(&r));
        // Turning the timer off is not possible either.
        let _ = a.update(Msg::SetExplode(None));
        assert_eq!(a.composer_lifetime(&r), Some(3600));
        // A policy relaxed while a timer is chosen: the choice applies as it was.
        let _ = a.update(Msg::SetExplode(Some(86_400)));
        a.inbox.data.as_mut().unwrap()[1].retention = Retention::default();
        assert_eq!(a.composer_lifetime(&r), Some(86_400));
        a.inbox.data.as_mut().unwrap()[1].retention = Retention { conv: Some(Policy::Inherit), team: Some(Policy::Ephemeral(3600)) };
        // A timer chosen before the policy is clamped to it.
        let g = ConvId("g".into());
        a.explode.insert(g.clone(), 86_400);
        a.inbox.data.as_mut().unwrap()[0].retention = Retention { conv: Some(Policy::Ephemeral(300)), team: None };
        assert_eq!(a.composer_lifetime(&g), Some(300));
    }

    fn type_in(a: &mut App, conv: &str, text: &str) {
        let id = ConvId(conv.into());
        a.selected = Some(id.clone());
        a.set_draft(&id, text);
        a.suggest_closed = None;
    }

    fn scrolling_commands(bots: bool) -> (App, ConvId) {
        let mut a = app();
        drop(a.enter_main(Account { username: "me".into() }));
        let conv = ConvId("r".into());
        a.selected = Some(conv.clone());
        let mut thread = Thread::default();
        thread.msgs.data = Some(Vec::new());
        a.threads.insert(conv.clone(), thread);
        a.set_draft(&conv, if bots { "!" } else { "/" });
        if bots {
            a.bot_cmds.insert(conv.clone(), BotCommands {
                commands: (0..40).map(|i| BotCommand {
                    bot: "helperbot".into(), name: format!("command{i:03}"),
                    description: "A bot command".into(), usage: String::new(), help: None, listening: true,
                }).collect(), ..Default::default()
            });
        }
        (a, conv)
    }

    async fn command_popup(a: &App, conv: &ConvId, cache: iced_runtime::user_interface::Cache,
        renderer: &mut iced::Renderer, task: Task<Msg>, prefix: &str,
    ) -> (iced_runtime::user_interface::Cache, bool, f32) {
        use iced::advanced::widget::{Id, Operation, operation::{Outcome, scrollable::Scrollable}};
        use iced::{Rectangle, Size, Vector};
        struct Probe<'a> { id: Id, prefix: &'a str, viewport: Option<Rectangle>, text: Option<Rectangle>, offset: f32 }
        impl Operation for Probe<'_> {
            fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) { visit(self); }
            fn scrollable(&mut self, id: Option<&Id>, bounds: Rectangle, _: Rectangle, translation: Vector, _: &mut dyn Scrollable) {
                if id == Some(&self.id) { self.viewport = Some(bounds); self.offset = translation.y; }
            }
            fn text(&mut self, _: Option<&Id>, bounds: Rectangle, text: &str) {
                if text.starts_with(self.prefix) { self.text = Some(bounds); }
            }
        }
        let mut ui = iced_runtime::user_interface::UserInterface::build(a.view(),
            Size::new(1100.0, 720.0), cache, renderer);
        if let Some(mut actions) = iced_runtime::task::into_stream(task) {
            tokio::time::timeout(Duration::from_secs(3), async {
                while let Some(action) = actions.next().await {
                    if let iced_runtime::Action::Widget(mut operation) = action {
                        loop {
                            ui.operate(renderer, operation.as_mut());
                            match operation.finish() { Outcome::Chain(next) => operation = next, _ => break }
                        }
                    }
                }
            }).await.expect("finite suggestion operations");
        }
        let mut probe = Probe { id: mention_list_id(conv), prefix, viewport: None, text: None, offset: 0.0 };
        ui.operate(renderer, &mut probe);
        let viewport = probe.viewport.expect("suggestion scrollable");
        let text = probe.text.expect("suggestion title");
        let visible = text.y - probe.offset >= viewport.y - 0.5
            && text.y + text.height - probe.offset <= viewport.y + viewport.height + 0.5;
        (ui.into_cache(), visible, probe.offset)
    }

    #[tokio::test]
    async fn command_suggestion_arrows_keep_the_selected_choice_visible() {
        use iced_runtime::user_interface::Cache;
        for bots in [false, true] {
            let (mut a, conv) = scrolling_commands(bots);
            let mut renderer = iced::Renderer::new(crate::style::REGULAR, 14.0.into());
            let (cache, visible, _) = command_popup(&a, &conv, Cache::new(), &mut renderer, Task::none(),
                if bots { "!command000" } else { "/headline" }).await;
            assert!(visible, "the first choice starts in view");
            let task = a.on_suggest(SuggestMsg::Move(false));
            let (cache, visible, offset) = command_popup(&a, &conv, cache, &mut renderer, task,
                if bots { "!command039" } else { "/unhide" }).await;
            assert!(visible && offset > 0.0, "Up must reveal the final command instead of selecting it offscreen");
            let task = a.on_suggest(SuggestMsg::Move(true));
            let (_, visible, offset) = command_popup(&a, &conv, cache, &mut renderer, task,
                if bots { "!command000" } else { "/headline" }).await;
            assert!(visible && offset.abs() < 0.5, "wrapping Down restores the first command");
        }
    }

    #[tokio::test]
    async fn editing_a_bot_filter_resets_the_selected_command_into_view() {
        use iced_runtime::user_interface::Cache;
        let (mut a, conv) = scrolling_commands(true);
        a.suggest_sel = 39;
        let mut renderer = iced::Renderer::new(crate::style::REGULAR, 14.0.into());
        let (cache, visible, offset) = command_popup(&a, &conv, Cache::new(), &mut renderer,
            operation::snap_to(mention_list_id(&conv), scrollable::RelativeOffset::END), "!command039").await;
        assert!(visible && offset > 0.0);
        let task = a.update_inner(Msg::Edit(text_editor::Action::Edit(text_editor::Edit::Insert('a'))));
        assert_eq!(a.suggest_sel, 0);
        assert_eq!(a.suggestions(&conv).len(), 40);
        let (_, visible, offset) = command_popup(&a, &conv, cache, &mut renderer, task, "!command000").await;
        assert!(visible && offset.abs() < 0.5, "the newly selected first result must be visible after editing the filter");
    }

    #[test]
    fn suggestions_follow_the_prefix() {
        let mut a = app();
        drop(a.enter_main(Account { username: "me".into() }));
        type_in(&mut a, "r", "/");
        let names: Vec<String> = a
            .suggestions(&ConvId("r".into()))
            .iter()
            .map(Suggestion::insert)
            .collect();
        assert!(names.contains(&"/leave ".into()) && names.contains(&"/join ".into()));
        type_in(&mut a, "g", "/le");
        assert!(
            a.suggestions(&ConvId("g".into())).is_empty(),
            "no /leave in #general"
        );
        type_in(&mut a, "d", "/h");
        let names: Vec<String> = a
            .suggestions(&ConvId("d".into()))
            .iter()
            .map(Suggestion::insert)
            .collect();
        assert_eq!(names, ["/hide ", "/shrug ", "/unhide "]);
        type_in(&mut a, "d", "/me hi");
        assert!(a.suggestions(&ConvId("d".into())).is_empty());
        let cmd = |name: &str| BotCommand {
            bot: "b".into(),
            name: name.into(),
            description: String::new(),
            usage: String::new(),
            help: None,
            listening: true,
        };
        a.bot_cmds.insert(
            ConvId("r".into()),
            BotCommands {
                commands: vec![cmd("ping"), cmd("echo")],
                aliases: Default::default(),
            },
        );
        type_in(&mut a, "r", "!P");
        assert_eq!(
            a.suggestions(&ConvId("r".into())),
            vec![Suggestion::Bot(cmd("ping"))]
        );
        let _ = a.on_suggest(SuggestMsg::Pick(None));
        assert_eq!(
            a.drafts[&ConvId("r".into())].text().trim_end_matches('\n'),
            "!ping "
        );
        type_in(&mut a, "r", "!");
        let _ = a.on_suggest(SuggestMsg::Close);
        assert!(a.suggestions(&ConvId("r".into())).is_empty());
        // An Enter that still went to the (just closed) list sends the text.
        let _ = a.on_suggest(SuggestMsg::Enter(None));
        assert!(a.drafts[&ConvId("r".into())].text().trim().is_empty());
        assert_eq!(a.outboxes[&ConvId("r".into())].last().map(|o| o.text.as_str()), Some("!"));
    }

    #[test]
    fn builtins_run_or_fall_through() {
        let mut a = app();
        let d = ConvId("d".into());
        assert_eq!(
            a.slash_command(&d, "/me waves").map(|r| r.1),
            Some(Some("_waves_".into()))
        );
        assert_eq!(
            a.slash_command(&d, "/shrug ok").map(|r| r.1),
            Some(Some("ok ¯\\_(ツ)_/¯".into()))
        );
        assert_eq!(
            a.slash_command(&d, "/shrug").map(|r| r.1),
            Some(Some("¯\\_(ツ)_/¯".into()))
        );
        // Unknown commands, and team-only ones elsewhere, are sent as text.
        assert!(a.slash_command(&d, "/nope x").is_none());
        assert!(a.slash_command(&d, "/leave").is_none());
        assert!(a.slash_command(&d, "not a command").is_none());
        assert!(a.slash_command(&d, "/mute").is_some());
        let find = |a: &App, s: &str| a.find_conv(&Target::parse(s));
        assert_eq!(find(&a, "acme#random"), Ok(Some(ConvId("r".into()))));
        assert_eq!(find(&a, "acme"), Ok(Some(ConvId("g".into()))));
        assert_eq!(find(&a, "@bob"), Ok(Some(ConvId("d".into()))));
        assert_eq!(find(&a, "carol,@bob"), Ok(Some(ConvId("grp".into()))));
        assert_eq!(find(&a, "zed"), Ok(None));
        // `@name` never selects a team; a failed conversation is never a target.
        assert_eq!(find(&a, "@acme"), Ok(None));
        a.inbox.data.as_mut().unwrap()[2].error = Some("unverified".into());
        assert_eq!(find(&a, "@bob"), Ok(None));
        a.inbox.data.as_mut().unwrap()[2].error = None;
        // A bare name that is both a team and a person is ambiguous.
        a.inbox.data.as_mut().unwrap()[2].participants = vec!["me".into(), "acme".into()];
        assert!(find(&a, "acme").is_err());
        assert_eq!(find(&a, "@acme"), Ok(Some(ConvId("d".into()))));
        a.banner = None;
        let _ = a.slash_command(&d, "/msg acme hi");
        assert!(a.banner.as_deref().is_some_and(|b| b.contains("ambiguous")));
        let _ = a.slash_command(&d, "/msg");
        assert!(a.banner.as_deref().is_some_and(|b| b.starts_with("Usage")));
    }

    fn route_app(command: &str) -> (App, std::sync::Arc<crate::mock::MockBackend>, ConvId, ConvId) {
        let mut a = app();
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
        a.backend = Handle(backend.clone());
        drop(a.enter_main(Account { username: "me".into() }));
        type_in(&mut a, "g", command);
        (a, backend, ConvId("g".into()), ConvId("d".into()))
    }

    fn resolved(a: &App, target: &ConvId, body: &str) -> ResolvedMessage {
        ResolvedMessage { conv: a.conv(target).unwrap().clone(), body: Secret::new(body.into()) }
    }

    #[test]
    fn msg_resolution_failure_keeps_the_exact_draft_and_a_single_pending_intent() {
        let command = "/msg @bob secret message";
        let (mut a, backend, source, _) = route_app(command);
        drop(a.update(Msg::Send));
        let pending = &a.message_routes[&source];
        let (request, out) = (pending.request, pending.out);
        drop(a.update(Msg::Send));
        assert_eq!(a.message_routes.len(), 1);
        assert_eq!((a.message_routes[&source].request, a.message_routes[&source].out), (request, out));
        assert_eq!(a.drafts[&source].text().trim(), command);
        drop(a.on_data(Data::MessageRoute(source.clone(), request, Err(BackendError("recipient unavailable".into())))));
        assert!(a.message_routes.is_empty());
        assert_eq!(a.drafts[&source].text().trim(), command);
        assert!(a.outboxes.is_empty() && backend.send_requests().is_empty());
        assert!(a.banner.as_deref().is_some_and(|s| s.contains("recipient unavailable")));
    }

    #[test]
    fn cancelled_or_replaced_msg_lookup_cannot_send_or_clear_another_draft() {
        let (mut a, backend, source, target) = route_app("/msg @bob first");
        drop(a.update(Msg::Send));
        let old = &a.message_routes[&source];
        let (old_request, old_handle) = (old.request, old._run.clone());
        drop(a.update(Msg::CancelMessageRoute(source.clone(), old_request)));
        assert!(old_handle.is_aborted());
        assert_eq!(a.drafts[&source].text().trim(), "/msg @bob first");
        a.set_draft(&source, "/dm @bob second");
        drop(a.update(Msg::Send));
        let current = a.message_routes[&source].request;
        drop(a.update(Msg::CancelMessageRoute(source.clone(), old_request)));
        let result = resolved(&a, &target, "first");
        assert_eq!(a.on_data(Data::MessageRoute(source.clone(), old_request, Ok(result))).units(), 0);
        assert_eq!(a.message_routes[&source].request, current);
        assert_eq!(a.drafts[&source].text().trim(), "/dm @bob second");
        assert!(backend.send_requests().is_empty());
        drop(a.update(Msg::CancelCompose));
        assert!(a.message_routes.is_empty());
        assert_eq!(a.drafts[&source].text().trim(), "/dm @bob second");
    }

    #[test]
    fn dm_uses_normal_outbox_retry_identity_and_the_shortest_visible_timer() {
        let (mut a, backend, source, target) = route_app("/dm @bob private message");
        a.compose.insert(source.clone(), Compose::Reply(7));
        a.explode.insert(source.clone(), 60);
        a.explode.insert(target.clone(), 30);
        drop(a.update(Msg::Send));
        let pending = &a.message_routes[&source];
        let (request, out) = (pending.request, pending.out);
        let result = resolved(&a, &target, "private message");
        drop(a.on_data(Data::MessageRoute(source.clone(), request, Ok(result))));
        assert_eq!(a.selected.as_ref(), Some(&target));
        assert!(a.drafts[&source].text().trim().is_empty());
        assert!(!a.compose.contains_key(&source));
        let queued = &a.outboxes[&target][0];
        assert_eq!((queued.id, queued.text.as_str(), queued.reply_to, queued.explode), (out, "private message", None, Some(30)));
        let calls = backend.send_requests();
        assert_eq!(calls.len(), 1);
        assert_eq!((calls[0].conv.clone(), calls[0].out, calls[0].lifetime, calls[0].reply_to), (target.clone(), out, Some(30), None));
        drop(a.on_data(Data::Sent(target.clone(), out, Err(BackendError("response lost".into())))));
        assert!(a.outboxes[&target][0].error.is_some());
        drop(a.update(Msg::Resend(target.clone(), out)));
        let calls = backend.send_requests();
        assert_eq!(calls.len(), 2);
        assert_eq!((calls[1].conv.clone(), calls[1].out, calls[1].text.as_str(), calls[1].lifetime), (target, out, "private message", Some(30)));
    }

    #[test]
    fn resolved_msg_does_not_navigate_away_from_a_new_conversation_or_edit() {
        let (mut a, backend, source, target) = route_app("/msg @bob private message");
        drop(a.update(Msg::Send));
        let request = a.message_routes[&source].request;
        let result = resolved(&a, &target, "private message");
        drop(a.update(Msg::Select(ConvId("r".into()))));
        a.set_draft(&ConvId("r".into()), "new unrelated draft");
        drop(a.on_data(Data::MessageRoute(source.clone(), request, Ok(result))));
        assert_eq!(a.selected, Some(ConvId("r".into())));
        assert_eq!(a.drafts[&ConvId("r".into())].text().trim(), "new unrelated draft");
        assert!(a.drafts[&source].text().trim().is_empty());
        assert_eq!(backend.send_requests()[0].conv, target);
        // A failed earlier edit may reopen while a lookup is running. It stays intact,
        // while the already submitted command is removed from the editor's saved draft.
        let (mut a, _, source, target) = route_app("/msg @bob another message");
        drop(a.update(Msg::Send));
        let request = a.message_routes[&source].request;
        a.enter_edit(&source, 3, "retry this earlier edit");
        let result = resolved(&a, &target, "another message");
        drop(a.on_data(Data::MessageRoute(source.clone(), request, Ok(result))));
        assert_eq!(a.selected.as_ref(), Some(&source));
        assert_eq!(a.drafts[&source].text().trim(), "retry this earlier edit");
        assert_eq!(a.compose.get(&source), Some(&Compose::Edit(3)));
        assert!(a.stash[&source].0.is_empty());
    }

    #[test]
    fn late_msg_resolution_after_lock_or_quit_never_starts_a_send() {
        let (mut a, backend, source, target) = route_app("/msg @bob private message");
        drop(a.update(Msg::Send));
        let request = a.message_routes[&source].request;
        let result = resolved(&a, &target, "private message");
        let handle = a.message_routes[&source]._run.clone();
        let generation = a.session.as_ref().unwrap().generation;
        a.end_session();
        assert!(handle.is_aborted());
        drop(a.enter_main(Account { username: "another_account".into() }));
        drop(a.update(Msg::Data(generation, Box::new(Data::MessageRoute(source, request, Ok(result))))));
        assert!(backend.send_requests().is_empty() && a.outboxes.is_empty());
        let (mut a, backend, source, target) = route_app("/msg @bob private message");
        drop(a.update(Msg::Send));
        let request = a.message_routes[&source].request;
        let result = resolved(&a, &target, "private message");
        a.secret_clip.closing = true;
        drop(a.on_data(Data::MessageRoute(source, request, Ok(result))));
        assert!(backend.send_requests().is_empty() && a.outboxes.is_empty());
        assert!(a.message_routes.is_empty());
    }


    #[test]
    fn nested_selection_revocation_cannot_repopulate_the_outbox() {
        let (mut a, backend, source, target) = route_app("/msg @bob private message");
        drop(a.update(Msg::Send));
        let request = a.message_routes[&source].request;
        let result = resolved(&a, &target, "private message");
        // Model the verified marker arriving after the outer update's initial
        // check. Resolving /msg performs a real nested update to select its target,
        // which observes the marker and clears the session before queueing resumes.
        backend.revoke_for_test(7);
        drop(a.on_data(Data::MessageRoute(source, request, Ok(result))));
        assert!(matches!(&a.screen, Screen::Revoked(p) if p.token == 7));
        assert!(a.session.is_none());
        assert!(a.outboxes.is_empty(), "the resumed caller cannot retain new plaintext after terminal cleanup");
        assert!(a.message_routes.is_empty() && a.drafts.is_empty());
        assert!(backend.send_requests().is_empty(), "the resumed caller cannot enter the send backend");
    }

    #[test]
    fn changing_the_composer_intent_cancels_the_old_lookup_before_a_late_result() {
        let (mut a, backend, source, target) = route_app("/msg @bob private message");
        drop(a.update(Msg::Send));
        let request = a.message_routes[&source].request;
        let result = resolved(&a, &target, "private message");
        drop(a.update(Msg::StartReply(3)));
        assert!(a.message_routes.is_empty());
        assert_eq!(a.compose.get(&source), Some(&Compose::Reply(3)));
        assert_eq!(a.drafts[&source].text().trim(), "/msg @bob private message");
        assert_eq!(a.on_data(Data::MessageRoute(source, request, Ok(result))).units(), 0);
        assert!(backend.send_requests().is_empty() && a.outboxes.is_empty());
    }

}
