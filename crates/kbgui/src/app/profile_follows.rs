//! Read-only follower lists belonging to one profile opening and account session.
use super::*;

pub const FOLLOW_PAGE_SIZE: usize = 40;
pub const FOLLOW_LIST_ID: &str = "profile-follow-list";

#[derive(Debug, Clone, Default)]
pub struct FollowPanel {
    pub counts: Option<FollowCounts>,
    pub loading: bool,
    pub error: Option<String>,
    request: u64,
    pub list: Option<FollowList>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn app() -> App {
        let (mut app, initial) =
            App::new(Handle(Arc::new(crate::mock::MockBackend::new_account())));
        drop(initial);
        drop(app.enter_main(Account {
            username: "me".into(),
        }));
        app
    }

    fn open(app: &mut App, username: &str) -> u64 {
        drop(app.on_people(PeopleMsg::OpenProfile(username.into())));
        app.people.profile.as_ref().unwrap().context
    }

    fn list(app: &mut App, context: u64, direction: FollowDirection) -> u64 {
        drop(app.profile_follows_update(ProfileFollowMsg::Open(context, direction)));
        app.people
            .profile
            .as_ref()
            .unwrap()
            .follows
            .list
            .as_ref()
            .unwrap()
            .request
    }

    fn users(count: usize) -> Vec<FollowUser> {
        (0..count)
            .map(|n| FollowUser {
                username: format!("user{n:03}"),
                full_name: format!("Person {n}"),
            })
            .collect()
    }

    #[test]
    fn late_counts_and_lists_cannot_replace_another_opening_or_a_new_direction() {
        let mut app = app();
        let alice = open(&mut app, "alice");
        let counts = app.people.profile.as_ref().unwrap().follows.request;
        let followers = list(&mut app, alice, FollowDirection::Followers);
        let following = list(&mut app, alice, FollowDirection::Following);
        drop(app.profile_follows_data(FollowData::List(
            alice,
            followers,
            FollowDirection::Followers,
            Ok(users(2)),
        )));
        assert!(
            app.people
                .profile
                .as_ref()
                .unwrap()
                .follows
                .list
                .as_ref()
                .unwrap()
                .users
                .is_none()
        );
        drop(app.profile_follows_data(FollowData::List(
            alice,
            following,
            FollowDirection::Following,
            Ok(users(3)),
        )));
        assert_eq!(
            app.people
                .profile
                .as_ref()
                .unwrap()
                .follows
                .list
                .as_ref()
                .unwrap()
                .visible()
                .len(),
            3
        );
        let bob = open(&mut app, "bob");
        assert_ne!(alice, bob);
        drop(app.profile_follows_data(FollowData::Counts(
            alice,
            counts,
            Ok(FollowCounts {
                followers: 7,
                following: 9,
            }),
        )));
        drop(app.profile_follows_data(FollowData::List(
            alice,
            following,
            FollowDirection::Following,
            Ok(users(5)),
        )));
        assert!(
            app.people
                .profile
                .as_ref()
                .unwrap()
                .follows
                .counts
                .is_none()
        );
        assert!(app.people.profile.as_ref().unwrap().follows.list.is_none());
        assert_eq!(
            app.profile_follows_update(ProfileFollowMsg::Open(alice, FollowDirection::Followers))
                .units(),
            0
        );
    }

    #[test]
    fn selecting_a_visible_user_and_escape_return_to_the_same_list_and_page() {
        let mut app = app();
        let alice = open(&mut app, "alice");
        let request = list(&mut app, alice, FollowDirection::Followers);
        drop(app.profile_follows_data(FollowData::List(
            alice,
            request,
            FollowDirection::Followers,
            Ok(users(85)),
        )));
        assert_eq!(
            app.profile_follows_update(ProfileFollowMsg::Page(alice, request, 40))
                .units(),
            1
        );
        assert_eq!(
            app.profile_follows_update(ProfileFollowMsg::Page(alice, request.wrapping_add(1), 0))
                .units(),
            0
        );
        assert_eq!(
            app.profile_follows_update(ProfileFollowMsg::Page(alice, request, usize::MAX))
                .units(),
            0
        );
        assert_eq!(
            app.profile_follows_update(ProfileFollowMsg::Select(alice, request, "user001".into()))
                .units(),
            0
        );
        drop(app.profile_follows_update(ProfileFollowMsg::Select(
            alice,
            request,
            "user041".into(),
        )));
        let child = app.people.profile.as_ref().unwrap().context;
        assert_eq!(app.people.profile.as_ref().unwrap().username, "user041");
        assert_eq!(app.people.profile_history.len(), 1);
        let escape = app.escape_close_message().unwrap();
        assert!(
            matches!(escape,Msg::People(PeopleMsg::Follows(ProfileFollowMsg::Back(context))) if context == child)
        );
        drop(app.update(escape));
        let restored = app.people.profile.as_ref().unwrap();
        assert_eq!(restored.username, "alice");
        assert_eq!(restored.context, alice);
        assert_eq!(restored.follows.list.as_ref().unwrap().offset, 40);
        let escape = app.escape_close_message().unwrap();
        drop(app.update(escape));
        assert!(app.people.profile.as_ref().unwrap().follows.list.is_none());
        let escape = app.escape_close_message().unwrap();
        drop(app.update(escape));
        assert!(app.people.profile.is_none());
        assert!(app.people.profile_history.is_empty());
    }

    #[test]
    fn failed_list_retry_has_a_new_request_and_old_failure_cannot_replace_it() {
        let mut app = app();
        let context = open(&mut app, "alice");
        let old = list(&mut app, context, FollowDirection::Followers);
        drop(app.profile_follows_data(FollowData::List(
            context,
            old,
            FollowDirection::Followers,
            Err(BackendError("old failure".into())),
        )));
        drop(app.profile_follows_update(ProfileFollowMsg::RetryList(context, old)));
        let current = app
            .people
            .profile
            .as_ref()
            .unwrap()
            .follows
            .list
            .as_ref()
            .unwrap()
            .request;
        assert_ne!(old, current);
        drop(app.profile_follows_data(FollowData::List(
            context,
            old,
            FollowDirection::Followers,
            Err(BackendError("late failure".into())),
        )));
        assert!(
            app.people
                .profile
                .as_ref()
                .unwrap()
                .follows
                .list
                .as_ref()
                .unwrap()
                .error
                .is_none()
        );
        drop(app.profile_follows_data(FollowData::List(
            context,
            current,
            FollowDirection::Followers,
            Ok(Vec::new()),
        )));
        assert!(
            app.people
                .profile
                .as_ref()
                .unwrap()
                .follows
                .list
                .as_ref()
                .unwrap()
                .users
                .as_ref()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn locking_discards_follow_history_and_session_scoped_completions() {
        let mut app = app();
        let context = open(&mut app, "alice");
        let request = list(&mut app, context, FollowDirection::Followers);
        let generation = app.session.as_ref().unwrap().generation;
        app.end_session();
        drop(app.enter_main(Account {
            username: "another_account".into(),
        }));
        let current = open(&mut app, "alice");
        assert_ne!(context, current);
        drop(app.update(Msg::Data(
            generation,
            Box::new(Data::People(PeopleData::Follows(FollowData::List(
                context,
                request,
                FollowDirection::Followers,
                Ok(users(4)),
            )))),
        )));
        assert!(app.people.profile.as_ref().unwrap().follows.list.is_none());
        assert!(app.people.profile_history.is_empty());
    }

    #[test]
    fn successful_unfollow_refreshes_the_restored_own_following_list_and_counts() {
        let mut app = app();
        let owner = open(&mut app, "me");
        let old_counts = app.people.profile.as_ref().unwrap().follows.request;
        drop(app.profile_follows_data(FollowData::Counts(
            owner,
            old_counts,
            Ok(FollowCounts {
                followers: 2,
                following: 1,
            }),
        )));
        let old_list = list(&mut app, owner, FollowDirection::Following);
        drop(app.profile_follows_data(FollowData::List(
            owner,
            old_list,
            FollowDirection::Following,
            Ok(vec![FollowUser {
                username: "bob".into(),
                full_name: "Bob Builder".into(),
            }]),
        )));
        drop(app.profile_follows_update(ProfileFollowMsg::Select(owner, old_list, "bob".into())));
        let child = app.people.profile.as_ref().unwrap().context;
        app.people.profile.as_mut().unwrap().busy = true;
        drop(app.on_people_data(PeopleData::Followed(
            "bob".into(),
            Ok(Profile {
                username: "bob".into(),
                following: false,
                ..Default::default()
            }),
        )));
        drop(app.profile_follows_update(ProfileFollowMsg::Back(child)));
        let restored = app.people.profile.as_ref().unwrap();
        let (counts, request) = (
            restored.follows.request,
            restored.follows.list.as_ref().unwrap().request,
        );
        assert_ne!(counts, old_counts);
        assert_ne!(request, old_list);
        assert!(restored.follows.counts.is_none() && restored.follows.loading);
        assert!(restored.follows.list.as_ref().unwrap().users.is_none());
        // The pre-unfollow snapshots can no longer refill the restored panel.
        drop(app.profile_follows_data(FollowData::Counts(
            owner,
            old_counts,
            Ok(FollowCounts {
                followers: 2,
                following: 1,
            }),
        )));
        drop(app.profile_follows_data(FollowData::List(
            owner,
            old_list,
            FollowDirection::Following,
            Ok(vec![FollowUser {
                username: "bob".into(),
                full_name: String::new(),
            }]),
        )));
        assert!(
            app.people
                .profile
                .as_ref()
                .unwrap()
                .follows
                .counts
                .is_none()
        );
        assert!(
            app.people
                .profile
                .as_ref()
                .unwrap()
                .follows
                .list
                .as_ref()
                .unwrap()
                .users
                .is_none()
        );
        drop(app.profile_follows_data(FollowData::Counts(
            owner,
            counts,
            Ok(FollowCounts {
                followers: 2,
                following: 0,
            }),
        )));
        drop(app.profile_follows_data(FollowData::List(
            owner,
            request,
            FollowDirection::Following,
            Ok(Vec::new()),
        )));
        let restored = app.people.profile.as_ref().unwrap();
        assert_eq!(restored.follows.counts.unwrap().following, 0);
        assert!(
            restored
                .follows
                .list
                .as_ref()
                .unwrap()
                .users
                .as_ref()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn refreshed_history_preserves_valid_pages_and_clamps_pages_after_shrinking() {
        for (new_length, expected_offset) in [(84, 80), (79, 40), (40, 0), (0, 0)] {
            let mut app = app();
            let owner = open(&mut app, "me");
            let old = list(&mut app, owner, FollowDirection::Following);
            drop(app.profile_follows_data(FollowData::List(
                owner,
                old,
                FollowDirection::Following,
                Ok(users(85)),
            )));
            drop(app.profile_follows_update(ProfileFollowMsg::Page(owner, old, 80)));
            drop(app.profile_follows_update(ProfileFollowMsg::Select(
                owner,
                old,
                "user084".into(),
            )));
            let child = app.people.profile.as_ref().unwrap().context;
            drop(app.on_people_data(PeopleData::Followed(
                "user084".into(),
                Ok(Profile {
                    username: "user084".into(),
                    ..Default::default()
                }),
            )));
            drop(app.profile_follows_update(ProfileFollowMsg::Back(child)));
            let current = app
                .people
                .profile
                .as_ref()
                .unwrap()
                .follows
                .list
                .as_ref()
                .unwrap();
            assert_ne!(current.request, old);
            assert_eq!(
                current.offset, 80,
                "the prior page is retained while reloading"
            );
            let request = current.request;
            drop(app.profile_follows_data(FollowData::List(
                owner,
                request,
                FollowDirection::Following,
                Ok(users(new_length)),
            )));
            let current = app
                .people
                .profile
                .as_ref()
                .unwrap()
                .follows
                .list
                .as_ref()
                .unwrap();
            assert_eq!(current.offset, expected_offset);
            assert_eq!(
                current.visible().len(),
                new_length
                    .saturating_sub(expected_offset)
                    .min(FOLLOW_PAGE_SIZE)
            );
        }
    }

    #[test]
    fn uncertain_follow_error_refreshes_the_cached_parent_list_without_guessing_success() {
        let mut app = app();
        let owner = open(&mut app, "me");
        let count_request = app.people.profile.as_ref().unwrap().follows.request;
        drop(app.profile_follows_data(FollowData::Counts(
            owner,
            count_request,
            Ok(FollowCounts {
                followers: 2,
                following: 1,
            }),
        )));
        let request = list(&mut app, owner, FollowDirection::Following);
        drop(app.profile_follows_data(FollowData::List(
            owner,
            request,
            FollowDirection::Following,
            Ok(users(1)),
        )));
        drop(app.profile_follows_update(ProfileFollowMsg::Select(
            owner,
            request,
            "user000".into(),
        )));
        let child = app.people.profile.as_ref().unwrap().context;
        drop(app.on_people_data(PeopleData::Followed(
            "user000".into(),
            Err(BackendError("refused".into())),
        )));
        let parent = app.people.profile_history.last().unwrap();
        assert!(parent.follows.counts.is_none() && parent.follows.loading);
        assert!(parent.follows.list.as_ref().unwrap().stale);
        assert_eq!(parent.follows.list.as_ref().unwrap().visible(), users(1));
        drop(app.profile_follows_update(ProfileFollowMsg::Back(child)));
        let restored = app.people.profile.as_ref().unwrap();
        let fresh_counts = restored.follows.request;
        let fresh_list = restored.follows.list.as_ref().unwrap().request;
        assert_ne!(fresh_counts, count_request);
        assert_ne!(fresh_list, request);
        assert!(restored.follows.loading && restored.follows.counts.is_none());
        assert!(restored.follows.list.as_ref().unwrap().users.is_none());
        // A generic error may have happened after the follow was posted. The old
        // snapshots must not be presented as confirmed state on returning here.
        drop(app.profile_follows_data(FollowData::Counts(owner, count_request,
            Ok(FollowCounts { followers: 2, following: 99 }))));
        drop(app.profile_follows_data(FollowData::List(owner, request,
            FollowDirection::Following, Ok(users(99)))));
        let restored = app.people.profile.as_ref().unwrap();
        assert!(restored.follows.counts.is_none());
        assert!(restored.follows.list.as_ref().unwrap().users.is_none());

        // If the server refused the change, fresh reads can confirm the old state.
        drop(app.profile_follows_data(FollowData::Counts(owner, fresh_counts,
            Ok(FollowCounts { followers: 2, following: 1 }))));
        drop(app.profile_follows_data(FollowData::List(owner, fresh_list,
            FollowDirection::Following, Ok(users(1)))));
        let restored = app.people.profile.as_ref().unwrap();
        assert_eq!(restored.follows.counts.unwrap().following, 1);
        assert_eq!(restored.follows.list.as_ref().unwrap().visible(), users(1));
        assert!(!restored.follows.loading);
    }
}

#[derive(Debug, Clone)]
pub struct FollowList {
    pub direction: FollowDirection,
    pub request: u64,
    pub users: Option<Vec<FollowUser>>,
    pub error: Option<String>,
    pub offset: usize,
    /// A follow change may have occurred while this list was in profile history.
    stale: bool,
}

impl FollowList {
    pub fn visible(&self) -> &[FollowUser] {
        let users = self.users.as_deref().unwrap_or_default();
        &users[self.offset.min(users.len())
            ..users
                .len()
                .min(self.offset.saturating_add(FOLLOW_PAGE_SIZE))]
    }
}

#[derive(Debug, Clone)]
pub enum ProfileFollowMsg {
    Open(u64, FollowDirection),
    RetryCounts(u64),
    RetryList(u64, u64),
    Page(u64, u64, usize),
    Select(u64, u64, String),
    Back(u64),
}

#[derive(Debug, Clone)]
pub enum FollowData {
    Counts(u64, u64, Res<FollowCounts>),
    List(u64, u64, FollowDirection, Res<Vec<FollowUser>>),
}

impl App {
    pub(super) fn open_user_profile(&mut self, username: String, remember: bool) -> Task<Msg> {
        if self.session.is_none()
            || username.is_empty()
            || self
                .people
                .profile
                .as_ref()
                .is_some_and(|profile| profile.busy)
        {
            return Task::none();
        }
        if remember {
            if let Some(previous) = self.people.profile.take() {
                if self.people.profile_history.len() == 32 {
                    self.people.profile_history.remove(0);
                }
                self.people.profile_history.push(previous);
            }
        } else {
            self.people.profile_history.clear();
        }
        let context = self.req();
        self.people.profile = Some(ProfilePanel {
            context,
            username,
            ..Default::default()
        });
        Task::batch([self.load_profile(), self.load_follow_counts()])
    }

    pub(super) fn load_follow_counts(&mut self) -> Task<Msg> {
        let request = self.req();
        let Some(profile) = &mut self.people.profile else {
            return Task::none();
        };
        profile.follows.request = request;
        profile.follows.loading = true;
        profile.follows.error = None;
        let (context, username) = (profile.context, profile.username.clone());
        self.spawn(self.backend.follow_counts(username), move |result| {
            Data::People(PeopleData::Follows(FollowData::Counts(
                context, request, result,
            )))
        })
    }

    fn load_follow_list(&mut self, direction: FollowDirection) -> Task<Msg> {
        self.load_follow_list_at(direction, 0)
    }

    fn load_follow_list_at(&mut self, direction: FollowDirection, offset: usize) -> Task<Msg> {
        let request = self.req();
        let Some(profile) = &mut self.people.profile else {
            return Task::none();
        };
        let (context, username) = (profile.context, profile.username.clone());
        profile.follows.list = Some(FollowList {
            request,
            direction,
            users: None,
            error: None,
            offset,
            stale: false,
        });
        self.spawn(
            self.backend.follow_list(username, direction),
            move |result| {
                Data::People(PeopleData::Follows(FollowData::List(
                    context, request, direction, result,
                )))
            },
        )
    }

    /// History may contain our own Following list or the changed person's Followers
    /// list. Refresh on Back instead of presenting their pre-change snapshots again.
    pub(super) fn invalidate_follow_history(&mut self) {
        for profile in &mut self.people.profile_history {
            profile.follows.counts = None;
            profile.follows.loading = true;
            if let Some(list) = &mut profile.follows.list {
                list.stale = true;
            }
        }
    }

    pub(super) fn profile_follows_update(&mut self, message: ProfileFollowMsg) -> Task<Msg> {
        let context = match &message {
            ProfileFollowMsg::Open(context, _)
            | ProfileFollowMsg::RetryCounts(context)
            | ProfileFollowMsg::RetryList(context, _)
            | ProfileFollowMsg::Page(context, _, _)
            | ProfileFollowMsg::Select(context, _, _)
            | ProfileFollowMsg::Back(context) => *context,
        };
        let Some(profile) = self
            .people
            .profile
            .as_mut()
            .filter(|profile| profile.context == context && !profile.busy)
        else {
            return Task::none();
        };
        match message {
            ProfileFollowMsg::Open(_, direction) => return self.load_follow_list(direction),
            ProfileFollowMsg::RetryCounts(_) => return self.load_follow_counts(),
            ProfileFollowMsg::RetryList(_, request) => {
                let Some(list) = profile
                    .follows
                    .list
                    .as_ref()
                    .filter(|list| list.request == request && list.error.is_some())
                else {
                    return Task::none();
                };
                let (direction, offset) = (list.direction, list.offset);
                return self.load_follow_list_at(direction, offset);
            }
            ProfileFollowMsg::Page(_, request, offset) => {
                let Some(list) = profile
                    .follows
                    .list
                    .as_mut()
                    .filter(|list| list.request == request)
                else {
                    return Task::none();
                };
                if list
                    .users
                    .as_ref()
                    .is_some_and(|users| offset < users.len())
                {
                    list.offset = offset / FOLLOW_PAGE_SIZE * FOLLOW_PAGE_SIZE;
                    return Task::batch([
                        self.want_avatars(),
                        operation::snap_to(
                            FOLLOW_LIST_ID,
                            scrollable::RelativeOffset {
                                x: None,
                                y: Some(0.0),
                            },
                        ),
                    ]);
                }
            }
            ProfileFollowMsg::Select(_, request, username) => {
                if profile.follows.list.as_ref().is_some_and(|list| {
                    list.request == request
                        && list.visible().iter().any(|user| user.username == username)
                }) {
                    return self.open_user_profile(username, true);
                }
            }
            ProfileFollowMsg::Back(_) => {
                let mut restored = false;
                if profile.follows.list.take().is_none()
                    && let Some(previous) = self.people.profile_history.pop()
                {
                    self.people.profile = Some(previous);
                    restored = true;
                }
                let mut tasks = Vec::new();
                if restored
                    && self
                        .people
                        .profile
                        .as_ref()
                        .is_some_and(|profile| profile.loading)
                {
                    tasks.push(self.load_profile());
                }
                if restored
                    && self
                        .people
                        .profile
                        .as_ref()
                        .is_some_and(|profile| profile.follows.loading)
                {
                    tasks.push(self.load_follow_counts());
                }
                if restored
                    && let Some((direction, offset)) = self
                        .people
                        .profile
                        .as_ref()
                        .and_then(|profile| profile.follows.list.as_ref())
                        .filter(|list| list.stale)
                        .map(|list| (list.direction, list.offset))
                {
                    tasks.push(self.load_follow_list_at(direction, offset));
                }
                tasks.push(self.want_avatars());
                return Task::batch(tasks);
            }
        }
        Task::none()
    }

    pub(super) fn profile_follows_data(&mut self, data: FollowData) -> Task<Msg> {
        match data {
            FollowData::Counts(context, request, result) => {
                let Some(profile) = self.people.profile.as_mut().filter(|profile| {
                    profile.context == context && profile.follows.request == request
                }) else {
                    return Task::none();
                };
                profile.follows.loading = false;
                match result {
                    Ok(counts) => {
                        profile.follows.counts = Some(counts);
                        profile.follows.error = None;
                    }
                    Err(error) => profile.follows.error = Some(error.0),
                }
            }
            FollowData::List(context, request, direction, result) => {
                let Some(list) = self
                    .people
                    .profile
                    .as_mut()
                    .filter(|profile| profile.context == context)
                    .and_then(|profile| profile.follows.list.as_mut())
                    .filter(|list| list.request == request && list.direction == direction)
                else {
                    return Task::none();
                };
                match result {
                    Ok(users) => {
                        let last_page =
                            users.len().saturating_sub(1) / FOLLOW_PAGE_SIZE * FOLLOW_PAGE_SIZE;
                        list.offset = list.offset.min(last_page);
                        list.users = Some(users);
                        list.error = None;
                    }
                    Err(error) => list.error = Some(error.0),
                }
            }
        }
        Task::none()
    }

    pub(crate) fn profile_back_message(&self, profile: &ProfilePanel) -> Msg {
        if profile.follows.list.is_some() || !self.people.profile_history.is_empty() {
            Msg::People(PeopleMsg::Follows(ProfileFollowMsg::Back(profile.context)))
        } else {
            Msg::People(PeopleMsg::CloseProfile)
        }
    }
}
