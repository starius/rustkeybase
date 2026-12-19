//! Account-local rendering cache of our own verified follow statements.
use super::*;
use std::collections::HashSet;

const REFRESH_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
pub(super) struct Following {
    names: HashSet<String>,
    request: Option<u64>,
    refreshed: Option<Instant>,
}

impl App {
    /// Ordinary canonical usernames require only a hash lookup, with no allocation or I/O.
    pub(crate) fn follows_user(&self, username: &str) -> bool {
        if username.bytes().any(|byte| byte.is_ascii_uppercase()) {
            self.people.following.names.contains(&username.to_ascii_lowercase())
        } else {
            self.people.following.names.contains(username)
        }
    }

    pub(super) fn load_following(&mut self, force: bool) -> Task<Msg> {
        if !self.is_signed_in() || self.suspended || self.secret_clip.closing {
            return Task::none();
        }
        let state = &self.people.following;
        if !force && (state.request.is_some() || state.refreshed.is_some_and(|at| at.elapsed() < REFRESH_INTERVAL)) {
            return Task::none();
        }
        let request = self.req();
        self.people.following.request = Some(request);
        self.spawn(self.backend.following_usernames(), move |result| Data::People(PeopleData::Following(request, result)))
    }

    pub(super) fn following_ready(&mut self, request: u64, result: Res<Vec<String>>) {
        let state = &mut self.people.following;
        if state.request != Some(request) { return; }
        state.request = None;
        if let Ok(names) = result {
            state.names = names.into_iter().filter(|name| kbcore::signup::check_username(name).is_ok())
                .map(|name| name.to_ascii_lowercase()).collect();
            state.refreshed = Some(Instant::now());
        }
    }

    /// Apply a successful local mutation before an old roster can repaint its username.
    pub(super) fn following_changed(&mut self, username: &str, following: bool) -> Task<Msg> {
        let username = username.to_ascii_lowercase();
        if following { self.people.following.names.insert(username); }
        else { self.people.following.names.remove(&username); }
        self.people.following.request = None;
        self.load_following(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(username: &str) -> (App, std::sync::Arc<crate::mock::MockBackend>) {
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new_account());
        let (mut app, initial) = App::new(Handle(backend.clone()));
        drop(initial);
        drop(app.enter_main(Account { username: username.into() }));
        (app, backend)
    }

    fn ready(app: &mut App, names: &[&str]) {
        let request = app.people.following.request.unwrap();
        app.following_ready(request, Ok(names.iter().map(|name| name.to_string()).collect()));
    }

    #[test]
    fn roster_loads_are_single_flight_debounced_and_never_part_of_rendering() {
        let (mut app, backend) = app("me");
        assert_eq!(backend.following_requests(), 1, "one initial session snapshot");
        assert_eq!(app.load_following(false).units(), 0);
        ready(&mut app, &["Alice", "bob", "not a username"]);
        assert!(app.follows_user("alice") && app.follows_user("ALICE"));
        assert!(!app.follows_user("not a username"));
        for dark in [false, true] {
            app.dark = dark;
            let p = app.pal();
            assert_eq!(app.chat_username_color("alice"), p.followed_username);
            assert_eq!(app.chat_username_color("carol"), p.blue_dark);
            assert_eq!(app.chat_username_color("me"), p.black);
            for _ in 0..10 { drop(app.view()); }
            assert_eq!(app.load_following(false).units(), 0, "reconnects share the recent cache");
        }
        assert_eq!(backend.following_requests(), 1);
        app.people.following.refreshed = None;
        drop(app.update(Msg::Resync));
        assert_eq!(backend.following_requests(), 2);
        assert_eq!(app.load_following(false).units(), 0);
        let request = app.people.following.request.unwrap();
        app.following_ready(request, Err(BackendError("temporarily offline".into())));
        assert!(app.follows_user("alice"), "an unsuccessful refresh keeps known state");
        drop(app.load_following(false));
        assert_eq!(backend.following_requests(), 3, "a failed refresh can be retried");
    }

    #[test]
    fn successful_local_changes_apply_immediately_and_reject_older_rosters() {
        let (mut app, _) = app("me");
        let old = app.people.following.request.unwrap();
        drop(app.on_people_data(PeopleData::Followed("alice".into(), Ok(Profile {
            username: "alice".into(), following: true, ..Default::default()
        }))));
        let followed = app.people.following.request.unwrap();
        assert_ne!(followed, old);
        assert!(app.follows_user("alice"));
        app.following_ready(old, Ok(Vec::new()));
        assert!(app.follows_user("alice"));
        ready(&mut app, &["alice", "bob"]);
        drop(app.on_people_data(PeopleData::Followed("alice".into(), Ok(Profile {
            username: "alice".into(), following: false, ..Default::default()
        }))));
        assert!(!app.follows_user("alice") && app.follows_user("bob"));
        app.following_ready(followed, Ok(vec!["alice".into()]));
        assert!(!app.follows_user("alice") && app.follows_user("bob"));
        drop(app.on_people_data(PeopleData::Followed("bob".into(), Err(BackendError("refused".into())))));
        assert!(app.follows_user("bob"), "a refused mutation never changes the cache");
    }

    #[test]
    fn account_caches_are_independent_and_late_results_cannot_cross_sessions() {
        let (mut first, _) = app("first");
        ready(&mut first, &["alice"]);
        let generation = first.generation;
        drop(first.load_following(true));
        let old = first.people.following.request.unwrap();
        let (mut second, _) = app("second");
        ready(&mut second, &["bob"]);
        assert!(first.follows_user("alice") && !second.follows_user("alice"));
        assert!(!first.follows_user("bob") && second.follows_user("bob"));
        first.end_session();
        assert!(!first.follows_user("alice"));
        drop(first.enter_main(Account { username: "replacement".into() }));
        let current = first.people.following.request;
        drop(first.update(Msg::Data(generation, Box::new(Data::People(PeopleData::Following(old, Ok(vec!["alice".into()])))))));
        assert!(!first.follows_user("alice") && first.people.following.request == current);
        ready(&mut first, &["carol"]);
        assert!(first.follows_user("carol") && !second.follows_user("carol"));
    }

    #[tokio::test]
    async fn mock_roster_matches_the_mock_accounts_follow_mutations() {
        let backend = crate::mock::MockBackend::new_account();
        assert!(backend.following_usernames().await.unwrap().is_empty());
        backend.follow("alice".into(), true).await.unwrap();
        assert_eq!(backend.following_usernames().await.unwrap(), ["alice"]);
        backend.follow("alice".into(), false).await.unwrap();
        assert!(backend.following_usernames().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_error_after_a_committed_follow_reconciles_verified_cache_and_visible_profile() {
        use iced_runtime::Action;
        let (mut app, backend) = app("me");
        ready(&mut app, &[]);
        drop(app.on_people(PeopleMsg::OpenProfile("alice".into())));
        // This read captured the old identity before the follow operation.
        let stale = app.people.profile.as_ref().unwrap().req;
        let original = app.people.following.request;
        app.people.profile.as_mut().unwrap().busy = true;
        backend.follow("alice".into(), true).await.unwrap();
        assert!(!app.follows_user("alice"), "an unconfirmed completion must not optimistically recolor");
        let task = app.on_people_data(PeopleData::Followed("alice".into(),
            Err(BackendError("identity refresh failed after the follow was posted".into()))));
        assert!(app.people.profile.as_ref().unwrap().loading);
        assert_ne!(app.people.following.request, original);
        let mut actions = iced_runtime::task::into_stream(task).unwrap();
        while let Some(action) = actions.next().await {
            if let Action::Output(message) = action { drop(app.update(message)); }
        }
        assert!(app.follows_user("alice"));
        assert!(app.people.ids["alice"].following);
        let panel = app.people.profile.as_ref().unwrap();
        assert!(!panel.busy && !panel.loading);
        assert!(panel.action_error.as_deref().is_some_and(|e| e.contains("identity refresh failed")));
        drop(app.on_people_data(PeopleData::Profile("alice".into(), stale,
            Ok(Profile { username: "alice".into(), following: false, ..Default::default() }))));
        assert!(app.people.ids["alice"].following);
    }

    #[tokio::test]
    async fn a_refused_follow_reconciliation_does_not_guess_success_or_replace_another_profile() {
        use iced_runtime::Action;
        let (mut app, _) = app("me");
        ready(&mut app, &[]);
        drop(app.on_people(PeopleMsg::OpenProfile("carol".into())));
        let request = app.people.profile.as_ref().unwrap().req;
        let task = app.on_people_data(PeopleData::Followed("alice".into(), Err(BackendError("refused".into()))));
        let mut actions = iced_runtime::task::into_stream(task).unwrap();
        while let Some(action) = actions.next().await {
            if let Action::Output(message) = action { drop(app.update(message)); }
        }
        assert!(!app.follows_user("alice"));
        let panel = app.people.profile.as_ref().unwrap();
        assert_eq!((panel.username.as_str(), panel.req), ("carol", request));
        assert!(panel.action_error.is_none());
    }

}
