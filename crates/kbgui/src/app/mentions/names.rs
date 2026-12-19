//! Best-effort public display names for the visible mention choices. Username selection
//! never depends on these self-reported fields and never changes identity verification.

use super::*;

const ROW_HEIGHT: f32 = 32.0;
const VIEW_HEIGHT: f32 = 260.0;
const WINDOW_ROWS: usize = 14;

#[derive(Debug, Default)]
pub(crate) struct NameState {
    cache: HashMap<String, Option<String>>,
    pending: Option<(u64, Vec<String>)>,
    scroll: f32,
}

fn clean(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ").chars()
        .filter(|c| !c.is_control()).take(256).collect()
}

impl App {
    pub(crate) fn mention_real_name(&self, username: &str) -> Option<String> {
        let value = if username == self.me && self.people.full_name.current.is_some() {
            self.people.full_name.current.as_deref()
        } else if let Some(profile) = self.people.ids.get(username) {
            Some(profile.full_name.as_str())
        } else {
            self.mention_names.cache.get(username).and_then(|name| name.as_deref())
        }?;
        let value = clean(value);
        (!value.is_empty()).then_some(value)
    }

    pub(crate) fn reset_mention_names(&mut self, clear: bool) {
        if clear { self.mention_names = NameState::default(); }
        else { self.mention_names.scroll = 0.0; }
    }

    /// Two rows before the current viewport and enough rows for the viewport plus a
    /// margin. Fetching one page cannot reveal a whole large team's membership.
    pub(crate) fn mention_visible_names(&self, conv: &ConvId) -> Vec<String> {
        if self.mention_token(conv).is_none() { return Vec::new(); }
        let suggestions = self.suggestions(conv);
        let max = (suggestions.len() as f32 * ROW_HEIGHT - VIEW_HEIGHT).max(0.0);
        let scroll = self.mention_names.scroll.min(max).max(0.0);
        let first = ((scroll / ROW_HEIGHT) as usize).saturating_sub(2);
        suggestions.into_iter().skip(first).take(WINDOW_ROWS).filter_map(|suggestion| {
            if let Suggestion::Mention(name) = suggestion { Some(name) } else { None }
        }).collect()
    }

    pub(crate) fn load_mention_names(&mut self) -> Task<Msg> {
        if !self.foreground || self.mention_names.pending.is_some() { return Task::none(); }
        let Some(conv) = self.selected.as_ref() else { return Task::none(); };
        let names: Vec<_> = self.mention_visible_names(conv).into_iter().filter(|name| {
            !self.people.ids.contains_key(name) && !(name == &self.me && self.people.full_name.current.is_some())
                && !self.mention_names.cache.contains_key(name)
        }).collect();
        if names.is_empty() { return Task::none(); }
        let request = self.req();
        self.mention_names.pending = Some((request, names.clone()));
        self.spawn(self.backend.user_display_names(names), move |result| Data::MentionNames(request, result))
    }

    pub(crate) fn mention_names_ready(&mut self, request: u64, result: Res<Vec<UserHit>>) {
        let Some((current, names)) = &self.mention_names.pending else { return; };
        if *current != request { return; }
        let names = names.clone();
        self.mention_names.pending = None;
        // Missing/unset names and a failed lookup are optional display information.
        // Remember the attempt so typing does not retry the same failed request each key.
        for name in &names { self.mention_names.cache.insert(name.clone(), None); }
        for person in result.into_iter().flatten() {
            let username = person.username.to_ascii_lowercase();
            if names.contains(&username) {
                let name = person.full_name.map(|name| clean(&name)).filter(|name| !name.is_empty());
                self.mention_names.cache.insert(username, name);
            }
        }
    }

    pub(crate) fn mention_names_scrolled(&mut self, offset: f32) -> Task<Msg> {
        let Some(conv) = self.selected.as_ref() else { return Task::none(); };
        if self.mention_token(conv).is_none() { return Task::none(); }
        self.mention_names.scroll = if offset.is_finite() { offset.max(0.0) } else { 0.0 };
        Task::batch([self.load_mention_names(), self.want_avatars()])
    }

    pub(crate) fn mention_names_selection(&mut self, count: usize) -> Task<Msg> {
        let fraction = self.suggest_sel as f32 / count.saturating_sub(1).max(1) as f32;
        self.mention_names.scroll = (count as f32 * ROW_HEIGHT - VIEW_HEIGHT).max(0.0) * fraction;
        Task::batch([self.load_mention_names(), self.want_avatars()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (App, ConvId) { super::super::tests::fixture(false, "@") }

    fn pending(app: &App) -> (u64, Vec<String>) { app.mention_names.pending.clone().unwrap() }

    fn large(app: &mut App) {
        app.inbox.data.as_mut().unwrap()[0].participants = (0..100).map(|i| format!("user{i:03}")).collect();
    }

    #[test]
    fn cached_profile_names_and_the_latest_own_name_need_no_extra_lookup() {
        let (mut app, _) = fixture();
        app.people.ids.insert("alice".into(), Profile { username: "alice".into(), full_name: "Alice\n Liddell".into(), ..Default::default() });
        app.people.ids.insert("bob".into(), Profile { username: "bob".into(), ..Default::default() });
        app.people.ids.insert("me".into(), Profile { username: "me".into(), full_name: "Old name".into(), ..Default::default() });
        app.people.full_name.current = Some("My new name".into());
        app.mention_names.cache.insert("alice".into(), Some("Stale name".into()));
        assert_eq!(app.load_mention_names().units(), 0);
        assert_eq!(app.mention_real_name("alice").as_deref(), Some("Alice Liddell"));
        assert_eq!(app.mention_real_name("me").as_deref(), Some("My new name"));
        assert!(app.mention_real_name("bob").is_none());
    }

    #[test]
    fn metadata_requests_are_visible_single_flight_and_cannot_cross_the_account_session() {
        let (mut app, conv) = fixture();
        large(&mut app);
        app.avatars.shown = Some(false); // Names work independently of picture downloads.
        assert_eq!(app.load_mention_names().units(), 1);
        let (first, names) = pending(&app);
        assert_eq!(names.len(), WINDOW_ROWS);
        assert_eq!(names[0], "user000");
        assert_eq!(app.load_mention_names().units(), 0);
        app.mention_names_ready(first + 1, Ok(vec![UserHit { username: names[0].clone(), full_name: Some("Wrong request".into()) }]));
        assert_eq!(pending(&app).0, first);
        app.mention_names_ready(first, Ok(vec![
            UserHit { username: names[0].clone(), full_name: Some("First Person".into()) },
            UserHit { username: "outsider".into(), full_name: Some("Must not be used".into()) },
        ]));
        assert_eq!(app.mention_real_name(&names[0]).as_deref(), Some("First Person"));
        assert!(!app.mention_names.cache.contains_key("outsider"));
        assert_eq!(app.load_mention_names().units(), 0);
        app.set_draft(&conv, "@user09");
        assert_eq!(app.load_mention_names().units(), 1);
        let (second, names) = pending(&app);
        assert!(second > first && names.iter().all(|name| name.starts_with("user09")));
        let generation = app.session.as_ref().unwrap().generation;
        app.end_session();
        drop(app.update(Msg::Data(generation, Box::new(Data::MentionNames(second, Ok(vec![UserHit { username: names[0].clone(), full_name: Some("Old session".into()) }]))))));
        assert!(app.mention_names.cache.is_empty() && app.mention_names.pending.is_none());
    }

    #[test]
    fn mouse_and_keyboard_scrolling_load_only_the_new_visible_member_names() {
        let (mut app, conv) = fixture();
        large(&mut app);
        drop(app.load_mention_names());
        app.mention_names_ready(pending(&app).0, Ok(Vec::new()));
        assert_eq!(app.mention_names_scrolled(50.0 * ROW_HEIGHT).units(), 1);
        let (request, names) = pending(&app);
        assert_eq!(names.len(), WINDOW_ROWS);
        assert_eq!(names[0], "user048");
        app.mention_names_ready(request, Ok(Vec::new()));
        app.suggest_sel = 99;
        assert_eq!(app.mention_names_selection(100).units(), 1);
        let (_, names) = pending(&app);
        assert!(names.contains(&"user099".to_string()));
        assert!(!app.mention_visible_names(&conv).contains(&"user000".to_string()));
    }

    #[test]
    fn optional_metadata_failures_do_not_retry_per_key_or_prevent_username_insertion() {
        let (mut app, conv) = fixture();
        drop(app.load_mention_names());
        let (request, _) = pending(&app);
        app.mention_names_ready(request, Err(BackendError("offline".into())));
        for _ in 0..3 { assert_eq!(app.load_mention_names().units(), 0); }
        app.set_draft(&conv, "@bo");
        drop(app.on_suggest(SuggestMsg::Pick(None)));
        assert_eq!(app.drafts[&conv].text(), "@bob ");
        assert!(app.outboxes.is_empty());
        app.reset_mention_names(true);
        app.set_draft(&conv, "@");
        app.suggest_closed = None; // New typing reopens the menu after insertion.
        app.foreground = false;
        assert_eq!(app.load_mention_names().units(), 0);
        app.foreground = true;
        assert_eq!(app.load_mention_names().units(), 1);
        assert!(pending(&app).0 > request);
    }
}
