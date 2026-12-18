//! Request-local removals: a stale inbox snapshot must not undo a newer leave.
//! Pending pushes are merged after this filter, so a later rejoin still wins.

use super::*;
use std::collections::HashSet;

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
        summaries.retain(|summary| !self.conversations.contains(&summary.id)
            && !(summary.is_team && summary.channel.is_some() && self.teams.contains(&summary.name)));
    }
}

impl App {
    pub(crate) fn remove_inbox_chat(&mut self, conversation: &ConvId) {
        if self.inbox.loading() { self.inbox_removals.conversations.insert(conversation.clone()); }
        self.inbox.remove(|summary| summary.id == *conversation);
    }

    pub(crate) fn remove_inbox_team(&mut self, team: &str) {
        if self.inbox.loading() { self.inbox_removals.teams.insert(team.to_string()); }
        self.inbox.remove(|summary| summary.is_team && summary.channel.is_some() && summary.name == team);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
