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
        let target = |app: &Self, name: &str| app.find_conv(name);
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
                    a => target(self, a),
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
                let (found, body) = (target(self, to), body.trim().to_string());
                let users: Vec<String> = to
                    .trim_start_matches('@')
                    .split(',')
                    .map(|u| u.trim().trim_start_matches('@').to_string())
                    .collect();
                let team_conv = to.contains('#');
                let fut = async move {
                    let id = match found {
                        Some(id) => id,
                        None if team_conv => {
                            return Err(BackendError(format!(
                                "No conversation {to}",
                                to = users.join(",")
                            )));
                        }
                        None => backend.new_conversation(users).await?.id,
                    };
                    backend.send(id, OutboxId::random(), body, None).await?;
                    Ok(CommandDone::Sent)
                };
                (done(self, Box::pin(fut)), None)
            }
            _ => return None,
        })
    }

    /// A conversation of the inbox by name: `team#channel`, a team (its #general), or the
    /// other participants of a 1:1 or group chat (`alice` or `alice,bob`).
    fn find_conv(&self, name: &str) -> Option<ConvId> {
        let name = name.trim().trim_start_matches('@').to_lowercase();
        let convs = self.inbox.data.as_deref()?;
        let (team, channel) = name
            .split_once('#')
            .map_or((name.as_str(), None), |(t, c)| (t, Some(c)));
        let mut people: Vec<String> = name
            .split(',')
            .map(|u| u.trim().trim_start_matches('@').to_string())
            .collect();
        people.sort();
        convs
            .iter()
            .filter(|c| !c.left)
            .find(|c| {
                if c.is_team {
                    c.name.to_lowercase() == team
                        && c.channel.as_deref().unwrap_or("general").to_lowercase()
                            == channel.unwrap_or("general")
                } else {
                    let mut others: Vec<String> = c
                        .participants
                        .iter()
                        .filter(|p| **p != self.me)
                        .map(|p| p.to_lowercase())
                        .collect();
                    if others.is_empty() {
                        others.push(self.me.to_lowercase());
                    }
                    others.sort();
                    channel.is_none() && others == people
                }
            })
            .map(|c| c.id.clone())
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
                unread: false,
                unread_count: 0,
                muted: false,
                hidden: false,
                left: false,
                read_upto: 0,
                last_ts: 0,
                is_team: team,
                channel: channel.map(Into::into),
                headline: None,
                participants: parts.iter().map(|s| s.to_string()).collect(),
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
        assert_eq!(a.find_conv("acme#random"), Some(ConvId("r".into())));
        assert_eq!(a.find_conv("acme"), Some(ConvId("g".into())));
        assert_eq!(a.find_conv("@bob"), Some(ConvId("d".into())));
        assert_eq!(a.find_conv("carol,bob"), Some(ConvId("grp".into())));
        assert_eq!(a.find_conv("zed"), None);
        let _ = a.slash_command(&d, "/msg");
        assert!(a.banner.as_deref().is_some_and(|b| b.starts_with("Usage")));
    }
}
