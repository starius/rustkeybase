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
}

impl Suggestion {
    /// What picking it puts into the composer.
    pub fn insert(&self) -> String {
        match self {
            Suggestion::Builtin(b) => format!("/{} ", b.name),
            Suggestion::Bot(c) => format!("!{} ", c.name),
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

impl App {
    /// Suggestions for the composer of `conv`: its text starts with `/` or `!` and the cursor is
    /// still in the command name.
    pub fn suggestions(&self, conv: &ConvId) -> Vec<Suggestion> {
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
            }
            SuggestMsg::Move(_) => {}
            SuggestMsg::Pick(i) | SuggestMsg::Enter(i) => {
                let enter = matches!(m, SuggestMsg::Enter(_));
                let Some(s) = self
                    .suggestions(&conv)
                    .into_iter()
                    .nth(i.unwrap_or(self.suggest_sel))
                else {
                    // The list closed (Esc) before this Enter's key binding was rebuilt.
                    return if enter { self.update(Msg::Send) } else { Task::none() };
                };
                self.set_draft(&conv, &s.insert());
                self.suggest_sel = 0;
                return operation::focus(COMPOSER_ID);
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
            "msg" => {
                let Some((to, body)) = arg
                    .split_once(char::is_whitespace)
                    .filter(|(_, b)| !b.trim().is_empty())
                else {
                    return Some((
                        self.command_error("Usage: /msg <conversation> <message>"),
                        None,
                    ));
                };
                let body = body.trim().to_string();
                // People are always resolved by the verified open-or-create path (never by an
                // inbox name, which a same-named team could match); team channels only among our
                // verified conversations; a bare name that is also a team must be disambiguated.
                let target = Target::parse(to);
                let found = match &target {
                    Target::Users(_) => None,
                    Target::Team(..) | Target::Bare(_) => match self.find_conv(&target) {
                        Ok(id) => id,
                        Err(e) => return Some((self.command_error(&e), None)),
                    },
                };
                let bare_team = matches!(target, Target::Bare(_))
                    && found.as_ref().and_then(|id| self.conv(id)).is_some_and(|c| c.is_team);
                if bare_team {
                    return Some((self.command_error(&target.ambiguous()), None));
                }
                let fut = async move {
                    let id = match (target, found) {
                        (Target::Team(..), Some(id)) => id,
                        (Target::Team(t, ch), None) => {
                            return Err(BackendError(format!("No conversation {t}#{ch}")));
                        }
                        (Target::Users(people), _) => backend.new_conversation(people).await?.id,
                        (Target::Bare(n), _) => backend.new_conversation(vec![n]).await?.id,
                    };
                    backend.send(id, OutboxId::random(), body, None).await?;
                    Ok(CommandDone::Sent)
                };
                (done(self, Box::pin(fut)), None)
            }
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
            Ok(CommandDone::Conv(s)) => self.apply_summary(s),
            Ok(CommandDone::Open(s)) => {
                let id = s.id.clone();
                self.apply_summary(s);
                return self.update(Msg::Select(id));
            }
            Ok(CommandDone::Left(id)) => {
                self.inbox.remove(|c| c.id == id);
                if self.selected.as_ref() == Some(&id) {
                    self.selected = None;
                    self.search = None;
                }
            }
            Ok(CommandDone::Sent) => {}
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
    /// `/msg` delivered (its conversation updates through the event stream).
    Sent,
}

#[derive(Debug, Clone)]
pub enum SuggestMsg {
    /// Down (`true`) or up in the list.
    Move(bool),
    /// Insert the selected (or the given) suggestion.
    Pick(Option<usize>),
    /// Enter: like `Pick(None)`, but sends the text if the list is gone.
    Enter(Option<usize>),
    /// Esc: hide the list until the text changes.
    Close,
}

/// Text editor bindings while the suggestion list is open: Up/Down move, Tab/Enter pick, Esc
/// closes.
pub fn suggest_binding(kp: &text_editor::KeyPress) -> Option<text_editor::Binding<Msg>> {
    use text_editor::Binding::Custom;
    match kp.key {
        Key::Named(Named::ArrowUp) => Some(Custom(Msg::Suggest(SuggestMsg::Move(false)))),
        Key::Named(Named::ArrowDown) => Some(Custom(Msg::Suggest(SuggestMsg::Move(true)))),
        Key::Named(Named::Tab) => Some(Custom(Msg::Suggest(SuggestMsg::Pick(None)))),
        Key::Named(Named::Enter) if !kp.modifiers.shift() => {
            Some(Custom(Msg::Suggest(SuggestMsg::Enter(None))))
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
                muted: false,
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

    #[test]
    fn suggestions_follow_the_prefix() {
        let mut a = app();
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
}
