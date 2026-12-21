//! Harmless composer commands: local text transforms and current-chat mute controls.
//! Bot commands remain ordinary messages. Removed routing and shared-state commands
//! are rejected explicitly; unknown slash-prefixed prose remains literal text.

use iced::widget::{operation, text_editor};

use super::*;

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

/// Only harmless current-chat commands are available in the composer.
const BUILTINS: &[Builtin] = &[
    b("me", "<message>", "Displays action text"),
    b("mute", "", "Mute the current conversation"),
    b("shrug", "", "Appends ¯\\_(ツ)_/¯ to your message"),
    b("unmute", "", "Unmute the current conversation"),
];

fn canonical(name: &str) -> &str {
    match name { "shh" => "mute", n => n }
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

impl App {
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
            BUILTINS.iter().copied()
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

    /// Local text transforms and explicit notification changes for this chat only.
    pub(crate) fn slash_command(&mut self, conv: &ConvId, text: &str) -> Option<(Task<Msg>, Option<String>)> {
        let rest = text.strip_prefix('/')?;
        let (name, arg) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        let name = canonical(name);
        let arg = arg.trim();
        Some(match name {
            "me" if arg.is_empty() => (Task::none(), None),
            "me" => (Task::none(), Some(format!("_{arg}_"))),
            "shrug" => (Task::none(), Some(if arg.is_empty() { "¯\\_(ツ)_/¯".into() } else { format!("{arg} ¯\\_(ツ)_/¯") })),
            "mute" | "unmute" => {
                let request = self.backend.set_muted(conv.clone(), name == "mute");
                (self.spawn(request, Data::Command), None)
            },
            _ => return None,
        })
    }

    pub(crate) fn on_command_done(&mut self, r: Res<ConvSummary>) -> Task<Msg> {
        match r {
            Ok(summary) => self.apply_metadata_summary(summary),
            Err(e) => self.banner = Some(format!("Command failed: {e}")),
        }
        Task::none()
    }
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
                if bots { "!command000" } else { "/me" }).await;
            assert!(visible, "the first choice starts in view");
            let task = a.on_suggest(SuggestMsg::Move(false));
            let (cache, visible, offset) = command_popup(&a, &conv, cache, &mut renderer, task,
                if bots { "!command039" } else { "/unmute" }).await;
            assert!(visible && (!bots || offset > 0.0), "Up keeps the final command visible");
            let task = a.on_suggest(SuggestMsg::Move(true));
            let (_, visible, offset) = command_popup(&a, &conv, cache, &mut renderer, task,
                if bots { "!command000" } else { "/me" }).await;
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
        assert_eq!(names, ["/me ", "/mute ", "/shrug ", "/unmute "]);
        type_in(&mut a, "g", "/le");
        assert!(
            a.suggestions(&ConvId("g".into())).is_empty(),
            "removed commands are not suggested"
        );
        type_in(&mut a, "d", "/h");
        let names: Vec<String> = a
            .suggestions(&ConvId("d".into()))
            .iter()
            .map(Suggestion::insert)
            .collect();
        assert_eq!(names, ["/shrug "]);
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
    fn removed_commands_preserve_drafts_and_do_not_route_or_broadcast() {
        for command in ["/msg @bob private text", "/dm @bob private text", "/join #private", "/leave", "/headline secret", "/topic secret", "/hide @bob", "/unhide @bob"] {
            let mut app = app();
            let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
            app.backend = Handle(backend.clone());
            drop(app.enter_main(Account { username: "me".into() }));
            type_in(&mut app, "g", command);
            let original = app.drafts[&ConvId("g".into())].text();
            drop(app.update(Msg::Send));
            assert_eq!(app.drafts[&ConvId("g".into())].text(), original, "{command}");
            assert!(app.banner.as_deref().is_some_and(|error| error.contains("disabled")), "{command}");
            assert!(app.outboxes.is_empty() && backend.send_requests().is_empty(), "{command}");
            assert_eq!(app.selected, Some(ConvId("g".into())));
            let conv = ConvId("g".into());
            let out = OutboxId([7; 16]);
            app.outboxes.insert(conv.clone(), vec![Outgoing::new(out, command.into(), None, None, 1)]);
            drop(app.update(Msg::Resend(conv.clone(), out)));
            assert!(backend.send_requests().is_empty(), "a previously queued command must not be broadcast");
            assert!(app.outboxes[&conv][0].error.as_deref().is_some_and(|e| e.contains("disabled")));
        }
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
        assert!(a.slash_command(&d, "/nope x").is_none());
        assert!(a.slash_command(&d, "not a command").is_none());
        assert!(a.slash_command(&d, "/mute").is_some());
        assert!(a.slash_command(&d, "/unmute").is_some());
        assert!(a.slash_command(&d, "/shh").is_some());
    }

}
