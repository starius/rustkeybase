//! Request-local removals: a stale inbox snapshot must not undo a newer leave.
//! Pending pushes are merged after this filter, so a later rejoin still wins.

use super::*;
use std::collections::HashSet;

const MAX_STALE_CONVERSATIONS: usize = 128;
const STALE_RETRIES: u8 = 3;
const STALE_COOLDOWN: Duration = Duration::from_secs(300);

/// A lost push for an unknown chat still needs an inbox row. One shared request
/// reconciles a burst; repeated failures have a finite budget and cooldown.
#[derive(Default)]
pub(super) struct Stale {
    unknown: HashSet<ConvId>,
    request: Option<u64>,
    attempts: u8,
    last_attempt: Option<Instant>,
}

#[derive(Debug, Default)]
pub(super) struct Removals {
    conversations: HashSet<ConvId>,
    teams: HashSet<String>,
}

impl Removals {
    pub(super) fn clear(&mut self) {
        self.conversations.clear();
        self.teams.clear();
    }

    pub(super) fn filter(&self, summaries: &mut Vec<ConvSummary>) {
        summaries.retain(|summary| !summary.left && !self.conversations.contains(&summary.id)
            && !(summary.is_team && summary.channel.is_some() && self.teams.contains(&summary.name)));
    }
}

/// Field-only updates received after an inbox request began. Never snapshot the shown
/// summary here: its read marker/counts may include an optimistic local read intent.
#[derive(Default)]
pub(super) struct Badges {
    desktop: HashMap<ConvId, u32>,
    total: HashMap<ConvId, Option<u32>>,
}

impl Badges {
    pub(super) fn clear(&mut self) {
        self.desktop.clear();
        self.total.clear();
    }

    pub(super) fn remove(&mut self, id: &ConvId) {
        self.desktop.remove(id);
        self.total.remove(id);
    }

    pub(super) fn desktop_count(&self, id: &ConvId) -> Option<u32> {
        self.desktop.get(id).copied()
    }

    pub(super) fn apply(&self, summaries: &mut [ConvSummary]) {
        for summary in summaries {
            if let Some(count) = self.desktop.get(&summary.id) { summary.unread_count = *count; }
            if let Some(total) = self.total.get(&summary.id) { summary.unread_total = *total; }
        }
    }
}

impl App {
    pub(super) fn note_stale_conversation(&mut self, id: &ConvId) {
        if self.conv(id).is_some() || self.inbox.pending.iter().any(|summary| summary.id == *id) { return; }
        if self.stale_inbox.attempts >= STALE_RETRIES {
            if self.stale_inbox.last_attempt.is_none_or(|at| at.elapsed() < STALE_COOLDOWN) { return; }
            self.stale_inbox.attempts = 0;
        }
        if self.stale_inbox.unknown.len() < MAX_STALE_CONVERSATIONS {
            self.stale_inbox.unknown.insert(id.clone());
        }
    }

    pub(super) fn reconcile_stale_inbox(&mut self) -> Task<Msg> {
        if self.stale_inbox.unknown.is_empty() { return Task::none(); }
        let known: HashSet<_> = self.inbox.data.iter().flatten().chain(&self.inbox.pending)
            .map(|summary| &summary.id).collect();
        self.stale_inbox.unknown.retain(|id| !known.contains(&id));
        if self.stale_inbox.unknown.is_empty() {
            self.stale_inbox.request = None;
            self.stale_inbox.attempts = 0;
            return Task::none();
        }
        if self.inbox.loading() { return Task::none(); }
        if self.stale_inbox.attempts >= STALE_RETRIES {
            self.stale_inbox.unknown.clear();
            return Task::none();
        }
        if self.stale_inbox.request.is_some() || self.startup_retry.stopped
            || !self.startup_retry.initialized && self.startup_retry.request.is_some()
            || self.session.is_none() || !matches!(self.screen, Screen::Main)
            || self.suspended || self.logout_busy || self.secret_clip.closing {
            return Task::none();
        }
        let request = self.req();
        self.stale_inbox.request = Some(request);
        let delay = Duration::from_secs([5, 15, 45][self.stale_inbox.attempts as usize]);
        self.spawn(async move { tokio::time::sleep(delay).await }, move |_| Data::StaleInboxRetry(request))
    }

    pub(super) fn stale_inbox_retry(&mut self, request: u64) -> Task<Msg> {
        if self.stale_inbox.request != Some(request) { return Task::none(); }
        self.stale_inbox.request = None;
        if self.stale_inbox.unknown.is_empty() || self.inbox.loading() || self.startup_retry.stopped
            || !self.startup_retry.initialized && self.startup_retry.request.is_some()
            || self.session.is_none() || !matches!(self.screen, Screen::Main)
            || self.suspended || self.logout_busy || self.secret_clip.closing {
            return Task::none();
        }
        self.stale_inbox.attempts += 1;
        self.stale_inbox.last_attempt = Some(Instant::now());
        self.load_inbox()
    }

    /// Metadata can update known membership, including a join waiting for the initial
    /// inbox load. A removed row is absent from both displayed and pending summaries.
    pub(crate) fn apply_metadata_summary(&mut self, summary: ConvSummary) {
        if self.inbox.data.iter().flatten().chain(&self.inbox.pending).any(|known| known.id == summary.id) {
            self.apply_summary(summary);
        }
    }

    pub(crate) fn record_inbox_summary(&mut self, id: &ConvId) {
        self.inbox_badges.remove(id);
    }

    pub(super) fn record_inbox_count(&mut self, id: &ConvId, count: u32) {
        if self.inbox.loading() { self.inbox_badges.desktop.insert(id.clone(), count); }
    }

    pub(super) fn record_inbox_total(&mut self, id: &ConvId, total: Option<u32>) {
        if self.inbox.loading() { self.inbox_badges.total.insert(id.clone(), total); }
    }

    pub(crate) fn remove_inbox_chat(&mut self, conversation: &ConvId) {
        if self.inbox.loading() { self.inbox_removals.conversations.insert(conversation.clone()); }
        self.inbox.remove(|summary| summary.id == *conversation);
        self.close_left_chats(|id| id == conversation);
    }

    pub(crate) fn remove_inbox_team(&mut self, team: &str) {
        if self.inbox.loading() { self.inbox_removals.teams.insert(team.to_string()); }
        let belongs = |summary: &ConvSummary| summary.is_team && summary.channel.is_some() && summary.name == team;
        let removed: HashSet<_> = self.inbox.data.iter().flatten().chain(&self.inbox.pending)
            .filter(|s| belongs(s)).map(|s| s.id.clone()).collect();
        self.inbox.remove(belongs);
        if !removed.is_empty() { self.close_left_chats(|id| removed.contains(id)); }
    }

    /// Leaving invalidates open controls and notification actions for the affected chats.
    pub(super) fn close_left_chats(&mut self, gone: impl Fn(&ConvId) -> bool) {
        self.dismiss_chat_notifications(&gone);
        self.files.drafts.retain(|conv, _| !gone(conv));
        if self.selected.as_ref().is_some_and(&gone) {
            self.selected = None;
            self.hovered = None;
        }
        self.search.take_if(|search| gone(&search.conv));
        self.info.take_if(|info| gone(&info.conv));
        self.confirm_delete.take_if(|confirm| gone(&confirm.origin.conv));
        self.picker.take_if(|picker| gone(&picker.conv));
        self.kept_unread.take_if(|(conv, _)| gone(conv));
        self.pending_jump.take_if(|(conv, _)| gone(conv));
        // A new schedule still belongs to the departed chat's composer. Existing
        // queue records remain editable/cancelable, and accepted saves finish normally.
        if !self.schedules.saving {
            self.schedules.editor.take_if(|editor| editor.target.is_none() && gone(&editor.conv));
        }
        if self.files.dialog.as_ref().is_some_and(|dialog| gone(&dialog.conv))
            || self.files.picking.as_ref().is_some_and(|picking| gone(&picking.conv)) {
            self.close_attachment_dialogs();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::teams::InfoTab;

    fn summary(id: &str, team: &str) -> ConvSummary {
        let mut summary = super::super::tests::summary(&ConvId(id.into()));
        summary.is_team = true;
        summary.name = team.into();
        summary.channel = Some(id.into());
        summary
    }

    fn app() -> App {
        let mut app = super::super::tests::app();
        drop(app.enter_main(Account { username: "me".into() }));
        app.inbox.data = Some(vec![summary("one", "team"), summary("other", "another")]);
        app
    }

    fn load(app: &mut App) -> u64 {
        drop(app.load_inbox());
        app.inbox.in_flight.unwrap()
    }

    #[test]
    fn unknown_stale_pushes_coalesce_and_recover_without_a_further_push() {
        let mut app = app();
        let initial = app.inbox.in_flight.unwrap();
        drop(app.on_data(Data::Inbox(initial, Ok(vec![summary("one", "team")]))));
        let unknown = ConvId("new-dm".into());
        drop(app.update(Msg::Data(app.generation, Box::new(Data::Event(Event::ThreadStale(unknown.clone()))))));
        let retry = app.stale_inbox.request.unwrap();
        for _ in 0..10 {
            drop(app.update(Msg::Data(app.generation, Box::new(Data::Event(Event::ThreadStale(unknown.clone()))))));
            assert_eq!(app.stale_inbox.request, Some(retry));
        }
        drop(app.stale_inbox_retry(retry));
        let refresh = app.inbox.in_flight.unwrap();
        let mut recovered = summary("new-dm", "alice,me");
        recovered.is_team = false;
        recovered.unread = true;
        recovered.unread_count = 1;
        recovered.unread_total = Some(1);
        drop(app.on_data(Data::Inbox(refresh, Ok(vec![recovered]))));
        drop(app.reconcile_stale_inbox());
        assert_eq!(app.conv(&unknown).unwrap().unread_count, 1);
        assert!(app.stale_inbox.unknown.is_empty());
        assert!(app.stale_inbox.request.is_none());
    }

    #[test]
    fn a_message_from_an_unknown_chat_schedules_its_inbox_retry() {
        // Its summary was dropped (fetched before a reconnect) and the refetch failed.
        let mut app = app();
        let unknown = ConvId("first-dm".into());
        let known = ConvId("known".into());
        app.inbox.data = Some(vec![crate::app::tests::summary(&known)]);
        for id in [&unknown, &known] {
            let message = crate::app::tests::text(1, "alice");
            drop(app.on_event(crate::backend::Event::NewMessage(id.clone(), message)));
        }
        assert_eq!(app.stale_inbox.unknown.iter().collect::<Vec<_>>(), vec![&unknown]);
    }

    #[test]
    fn stale_reconciliation_waits_for_inflight_inbox_and_stops_after_three_attempts() {
        let mut app = app();
        let unknown = ConvId("new-dm".into());
        app.note_stale_conversation(&unknown);
        assert_eq!(app.reconcile_stale_inbox().units(), 0);
        let initial = app.inbox.in_flight.unwrap();
        drop(app.on_data(Data::Inbox(initial, Ok(vec![]))));
        for _ in 0..STALE_RETRIES {
            drop(app.reconcile_stale_inbox());
            let retry = app.stale_inbox.request.unwrap();
            drop(app.stale_inbox_retry(retry));
            let refresh = app.inbox.in_flight.unwrap();
            drop(app.on_data(Data::Inbox(refresh, Err(BackendError("synthetic offline".into())))));
        }
        drop(app.reconcile_stale_inbox());
        app.note_stale_conversation(&unknown);
        assert_eq!(app.reconcile_stale_inbox().units(), 0, "repeated pushes respect the cooldown");
        app.stale_inbox.last_attempt = Some(Instant::now() - STALE_COOLDOWN);
        app.note_stale_conversation(&unknown);
        drop(app.reconcile_stale_inbox());
        let retry = app.stale_inbox.request.unwrap();
        app.startup_retry.stopped = true;
        assert_eq!(app.stale_inbox_retry(retry).units(), 0, "terminal inbox errors stop retries");
        app.startup_retry.stopped = false;
        drop(app.reconcile_stale_inbox());
        let retired = app.stale_inbox.request.unwrap();
        app.end_session();
        assert_eq!(app.stale_inbox_retry(retired).units(), 0, "retired sessions cannot refresh");
    }

    #[test]
    fn a_third_attempt_success_retires_the_budget_and_allows_a_later_unknown_chat() {
        let mut app = app();
        let initial = app.inbox.in_flight.unwrap();
        drop(app.on_data(Data::Inbox(initial, Ok(vec![]))));
        app.note_stale_conversation(&ConvId("third-try".into()));
        drop(app.reconcile_stale_inbox());
        for attempt in 1..=STALE_RETRIES {
            let retry = app.stale_inbox.request.unwrap();
            drop(app.update(Msg::Data(app.generation, Box::new(Data::StaleInboxRetry(retry)))));
            assert!(!app.stale_inbox.unknown.is_empty(), "the request retains its targets while in flight");
            let request = app.inbox.in_flight.unwrap();
            let result = if attempt == STALE_RETRIES { Ok(vec![summary("third-try", "team")]) }
                else { Err(BackendError("synthetic offline".into())) };
            drop(app.update(Msg::Data(app.generation, Box::new(Data::Inbox(request, result)))));
        }
        assert_eq!(app.stale_inbox.attempts, 0);
        app.note_stale_conversation(&ConvId("later-chat".into()));
        assert!(app.reconcile_stale_inbox().units() > 0);
    }

    #[test]
    fn local_leaves_retire_chat_controls_and_notification_actions_but_keep_the_channel_browser() {
        use crate::teams::Confirm;
        for action in ["channel", "team"] {
            let mut app = app();
            let conv = ConvId("one".into());
            app.selected = Some(conv.clone());
            drop(app.open_info(conv.clone(), InfoTab::Settings));
            drop(app.search_update(SearchMsg::Toggle));
            drop(app.update(Msg::AskDelete(5)));
            drop(app.on_attach(AttachMsg::Open));
            drop(app.popup(conv.clone(), "target".into(), "message".into()));
            drop(app.popup(ConvId("other".into()), "other".into(), "message".into()));
            let windows = app.popup_windows();
            drop(app.on_popup(PopupMsg::Hover(windows[0], true)));
            let before = app.notifier.generation();

            let confirm = if action == "team" { Confirm::LeaveTeam } else { Confirm::LeaveChannel(conv.clone()) };
            drop(app.team_update(TeamMsg::Ask(Some(confirm))));
            drop(app.team_update(TeamMsg::Confirmed));
            let operation = app.info.as_ref().unwrap().operation();
            drop(app.team_data(if action == "team" {
                TeamData::LeftTeam(operation, "team".into(), Ok(()))
            } else {
                TeamData::LeftChannel(operation, conv.clone(), Ok(()))
            }));

            assert!(app.conv(&conv).is_none());
            assert!(app.selected.is_none() && app.search.is_none() && app.confirm_delete.is_none());
            assert!(app.files.dialog.is_none() && app.files.picking.is_none());
            assert_eq!(app.info.as_ref().map(|i| i.tab), (action == "channel").then_some(InfoTab::Channels));
            assert!(app.notifier.generation() > before);
            assert_eq!(app.popup_windows(), [windows[1]]);
            assert!(app.popups_closing.contains(&windows[0]));
            assert_eq!(app.on_popup(PopupMsg::Open(windows[0])).units(), 0);
            assert!(app.selected.is_none());
        }
    }

    #[test]
    fn late_metadata_results_and_events_cannot_restore_a_removed_conversation() {
        use crate::teams::{TeamData, TeamMsg};
        for removal in 0..3 {
            for result in 0..4 {
                let mut app = app();
                let conv = ConvId("one".into());
                app.selected = Some(conv.clone());
                drop(app.open_info(conv.clone(), InfoTab::Settings));
                drop(app.team_update(TeamMsg::Mute(true)));
                let operation = app.info.as_ref().unwrap().operation();
                let mut earlier = app.conv(&conv).unwrap().clone();
                earlier.muted = true;
                match removal {
                    0 => { let mut left = earlier.clone(); left.left = true; app.apply_summary(left); }
                    1 => app.remove_inbox_chat(&conv),
                    _ => {
                        let request = load(&mut app);
                        drop(app.on_data(Data::Inbox(request, Ok(vec![summary("other", "another")]))));
                    }
                }
                assert!(app.conv(&conv).is_none() && app.selected.is_none());
                drop(match result {
                    0 => app.team_data(TeamData::Conv(operation, Ok(earlier))),
                    1 => app.team_data(TeamData::Notifications(operation, Ok(earlier))),
                    2 => app.on_command_done(Ok(earlier)),
                    _ => app.on_event(Event::ConvMetadataUpdated(earlier)),
                });
                assert!(app.conv(&conv).is_none(), "metadata is not evidence that we rejoined");
                assert!(app.selected.is_none() && app.info.is_none());
            }
        }
    }

    #[test]
    fn metadata_updates_an_accepted_pending_membership_but_cannot_restore_a_removed_one() {
        for removed in [false, true] {
            let mut app = app();
            app.inbox.data = None;
            let request = load(&mut app);
            let original = summary("joined", "team");
            app.apply_summary(original.clone());
            let mut updated = original.clone();
            updated.muted = true;
            app.apply_metadata_summary(updated.clone());
            assert!(app.inbox.pending.iter().any(|summary| summary.id == original.id && summary.muted));
            if removed {
                app.remove_inbox_chat(&original.id);
                app.apply_metadata_summary(updated);
                assert!(app.inbox.pending.is_empty());
            }
            drop(app.on_data(Data::Inbox(request, Ok(vec![original.clone()]))));
            if removed { assert!(app.conv(&original.id).is_none()); }
            else { assert!(app.conv(&original.id).unwrap().muted); }
        }
    }

    #[test]
    fn explicit_joins_and_membership_pushes_can_restore_an_absent_conversation() {
        use crate::teams::{TeamData, TeamMsg};
        let mut app = app();
        let conv = ConvId("one".into());
        let joined = app.conv(&conv).unwrap().clone();
        app.remove_inbox_chat(&conv);
        drop(app.open_info(ConvId("other".into()), InfoTab::Channels));
        drop(app.team_update(TeamMsg::Join(conv.clone())));
        let operation = app.info.as_ref().unwrap().operation();
        drop(app.team_data(TeamData::Joined(operation, conv.clone(), Ok(joined.clone()))));
        assert!(app.conv(&conv).is_some());
        app.remove_inbox_chat(&conv);
        drop(app.on_event(Event::ConvUpdated(joined)));
        assert!(app.conv(&conv).is_some());
    }

    #[test]
    fn pushed_leave_closes_the_chat_and_rejects_its_pending_controls() {
        let mut app = app();
        let conv = ConvId("one".into());
        app.selected = Some(conv.clone());
        app.set_draft(&conv, "unfinished draft");
        let origin = app.conversation_context(&conv);
        drop(app.open_info(conv.clone(), InfoTab::Settings));
        let panel = app.panel_context(app.info.as_ref().unwrap());
        drop(app.search_update(SearchMsg::Toggle));
        drop(app.open_reacji(conv.clone(), 5));
        let picker = app.picker.clone().unwrap();
        drop(app.update(origin.wrap(Msg::AskDelete(5))));
        let confirmation = app.confirm_delete.as_ref().unwrap().request;
        drop(app.on_attach(AttachMsg::Open));
        let file = app.files.picking.clone().unwrap();
        app.hovered = Some(5);
        app.kept_unread = Some((conv.clone(), 5));
        app.pending_jump = Some((conv.clone(), links::Landing::Message(5)));

        let mut left = app.conv(&conv).unwrap().clone();
        left.left = true;
        drop(app.on_event(Event::ConvUpdated(left)));

        assert!(app.conv(&conv).is_none());
        assert!(app.selected.is_none() && app.search.is_none() && app.info.is_none());
        assert!(app.confirm_delete.is_none() && app.picker.is_none());
        assert!(app.files.dialog.is_none() && app.files.picking.is_none());
        assert!(app.hovered.is_none() && app.kept_unread.is_none() && app.pending_jump.is_none());
        assert_eq!(app.drafts[&conv].text().trim_end(), "unfinished draft");
        for message in [origin.wrap(Msg::Send), origin.wrap(Msg::AskDelete(5)),
            panel.wrap(Msg::Team(TeamMsg::Mute(true))), Msg::ConfirmDelete(confirmation)] {
            assert_eq!(app.update(message).units(), 0);
        }
        assert_eq!(app.on_reacji(picker, ReacjiMsg::Pick(0)).units(), 0);
        assert_eq!(app.on_attach(AttachMsg::Picked(file, vec!["stale.txt".into()])).units(), 0);
        assert!(app.outboxes.is_empty() && app.files.uploads.is_empty());
    }

    #[test]
    fn an_unrelated_pushed_leave_preserves_the_open_chat_and_attachment_dialog() {
        let mut app = app();
        let conv = ConvId("one".into());
        app.selected = Some(conv.clone());
        drop(app.open_info(conv.clone(), InfoTab::Settings));
        drop(app.search_update(SearchMsg::Toggle));
        drop(app.open_reacji(conv.clone(), 5));
        let picker = app.picker.clone();
        drop(app.update(Msg::AskDelete(5)));
        let confirmation = app.confirm_delete.as_ref().unwrap().request;
        drop(app.on_attach(AttachMsg::Open));
        let file = app.files.picking.clone();

        let mut left = app.conv(&ConvId("other".into())).unwrap().clone();
        left.left = true;
        app.apply_summary(left);

        assert_eq!(app.selected.as_ref(), Some(&conv));
        assert_eq!(app.info.as_ref().unwrap().conv, conv);
        assert_eq!(app.search.as_ref().unwrap().conv, conv);
        assert_eq!(app.picker, picker);
        assert_eq!(app.confirm_delete.as_ref().unwrap().request, confirmation);
        assert_eq!(app.files.picking, file);
        assert_eq!(app.files.dialog.as_ref().unwrap().conv, conv);
    }

    #[test]
    fn muted_and_hidden_memberships_keep_drafts_across_a_full_resync() {
        for hidden in [false, true] {
            let mut app = app();
            app.new_chat = None;
            let conv = ConvId("one".into());
            let mut chat = summary("one", "alice,me");
            chat.is_team = false;
            chat.channel = None;
            chat.participants = vec!["alice".into(), "me".into()];
            chat.muted = !hidden;
            chat.hidden = hidden;
            let initial = app.inbox.in_flight.unwrap();
            drop(app.on_data(Data::Inbox(initial, Ok(vec![chat.clone()]))));
            drop(app.update(Msg::Select(conv.clone())));
            app.set_draft(&conv, "unfinished message in a retained membership");
            let path = std::env::temp_dir().join(format!("rk-inbox-draft-{}.txt", getrandom::u64().unwrap()));
            std::fs::write(&path, "public synthetic attachment").unwrap();
            drop(app.on_attach(AttachMsg::Dropped(path.clone())));
            drop(app.on_attach(AttachMsg::Caption("unfinished attachment caption".into())));

            // The core RPC regression models the default status filter; its retained
            // muted/hidden summaries must not look like a departure to the GUI.
            drop(app.on_event(Event::Resync));
            let request = app.inbox.in_flight.unwrap();
            drop(app.on_data(Data::Inbox(request, Ok(vec![chat.clone()]))));
            assert_eq!(app.selected.as_ref(), Some(&conv));
            assert_eq!(app.drafts[&conv].text().trim_end(), "unfinished message in a retained membership");
            assert_eq!(app.files.dialog.as_ref().unwrap().files,
                vec![(path.clone(), "unfinished attachment caption".into())]);
            assert!(app.files.uploads.is_empty());
            let (visible, teams) = app.inbox_groups(app.inbox.data.as_ref().unwrap());
            assert!(teams.is_empty());
            assert_eq!(visible.iter().any(|c| c.id == conv), !hidden);
            app.filter = "alice".into();
            assert_eq!(app.inbox_groups(app.inbox.data.as_ref().unwrap()).0.len(), 1);
            if hidden {
                // The service restores hidden conversations to unfiled on activity.
                chat.hidden = false;
                drop(app.on_event(Event::ConvUpdated(chat)));
                app.filter.clear();
                assert_eq!(app.inbox_groups(app.inbox.data.as_ref().unwrap()).0.len(), 1);
            }
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn a_full_inbox_closes_previously_known_missing_chats_after_newer_pushes_merge() {
        for scenario in ["omitted", "left", "rejoined", "unknown"] {
            let mut app = app();
            let conv = ConvId(if scenario == "unknown" { "unlisted" } else { "one" }.into());
            app.selected = Some(conv.clone());
            drop(app.open_info(conv.clone(), InfoTab::Settings));
            drop(app.search_update(SearchMsg::Toggle));
            drop(app.popup(conv.clone(), "target".into(), "message".into()));
            let window = app.popup_windows()[0];
            let request = load(&mut app);
            let mut snapshot = vec![summary("other", "another")];
            if matches!(scenario, "left" | "rejoined") {
                let mut left = summary("one", "team");
                left.left = true;
                snapshot.push(left);
            }
            if scenario == "rejoined" { app.apply_summary(summary("one", "team")); }
            drop(app.on_data(Data::Inbox(request, Ok(snapshot))));

            let keep = matches!(scenario, "rejoined" | "unknown");
            assert_eq!(app.conv(&conv).is_some(), scenario == "rejoined", "{scenario}");
            assert_eq!(app.selected.as_ref(), keep.then_some(&conv), "{scenario}");
            assert_eq!(app.info.is_some(), keep, "{scenario}");
            assert_eq!(app.search.is_some(), keep, "{scenario}");
            assert_eq!(app.popup_of(window).is_some(), keep, "{scenario}");
        }
    }

    #[test]
    fn stale_or_failed_inbox_loads_leave_current_controls_and_popups_alone() {
        let mut app = app();
        let conv = ConvId("one".into());
        app.selected = Some(conv.clone());
        drop(app.open_info(conv.clone(), InfoTab::Settings));
        drop(app.popup(conv.clone(), "target".into(), "message".into()));
        let window = app.popup_windows()[0];
        let stale = load(&mut app);
        let current = load(&mut app);
        drop(app.on_data(Data::Inbox(stale, Ok(vec![]))));
        drop(app.on_data(Data::Inbox(current, Err(BackendError("offline".into())))));
        assert_eq!(app.selected.as_ref(), Some(&conv));
        assert!(app.info.is_some() && app.popup_of(window).is_some());
        assert!(app.conv(&conv).is_some());
    }

    #[test]
    fn stale_snapshot_cannot_resurrect_a_left_channel_and_newer_rejoin_wins() {
        for rejoin in [false, true] {
            let mut app = app();
            let old = app.conv(&ConvId("one".into())).unwrap().clone();
            let request = load(&mut app);
            // A push before leaving is removed from the pending merge too.
            app.apply_summary(old.clone());
            app.remove_inbox_chat(&old.id);
            if rejoin {
                let mut joined = old.clone();
                joined.headline = Some("newer rejoin".into());
                app.apply_summary(joined);
            }
            drop(app.on_data(Data::Inbox(request, Ok(vec![old.clone()]))));
            let shown = app.conv(&old.id);
            if rejoin { assert_eq!(shown.unwrap().headline.as_deref(), Some("newer rejoin")); }
            else { assert!(shown.is_none()); }
            assert!(app.inbox_removals.conversations.is_empty());
        }
    }

    #[test]
    fn leaving_a_team_also_removes_snapshot_channels_not_previously_visible() {
        let mut app = app();
        let old = app.inbox.data.clone().unwrap();
        let request = load(&mut app);
        app.remove_inbox_team("team");
        let mut snapshot = old;
        snapshot.push(summary("unseen", "team"));
        let mut rejoined = summary("rejoined", "team");
        rejoined.headline = Some("a later join".into());
        app.apply_summary(rejoined);
        drop(app.on_data(Data::Inbox(request, Ok(snapshot))));
        assert!(app.conv(&ConvId("one".into())).is_none());
        assert!(app.conv(&ConvId("unseen".into())).is_none());
        assert!(app.conv(&ConvId("other".into())).is_some());
        assert_eq!(app.conv(&ConvId("rejoined".into())).unwrap().headline.as_deref(), Some("a later join"));
    }

    #[test]
    fn stale_completions_do_not_clear_newer_removals_and_new_reads_are_independent() {
        let mut app = app();
        let first = load(&mut app);
        app.remove_inbox_chat(&ConvId("one".into()));
        let second = load(&mut app);
        app.remove_inbox_chat(&ConvId("other".into()));
        drop(app.on_data(Data::Inbox(first, Ok(vec![]))));
        drop(app.on_data(Data::Inbox(second, Ok(vec![summary("one", "team"), summary("other", "another")]))));
        assert!(app.conv(&ConvId("one".into())).is_some());
        assert!(app.conv(&ConvId("other".into())).is_none());
        let third = load(&mut app);
        app.remove_inbox_chat(&ConvId("one".into()));
        drop(app.on_data(Data::Inbox(third, Err(BackendError("offline".into())))));
        assert!(app.inbox_removals.conversations.is_empty() && app.inbox_removals.teams.is_empty());
        assert!(app.conv(&ConvId("one".into())).is_none());
        app.inbox_removals.teams.insert("team".into());
        app.end_session();
        assert!(app.inbox_removals.conversations.is_empty() && app.inbox_removals.teams.is_empty());
    }
}

#[cfg(test)]
mod badge_tests;
