//! Inline own-profile editing, bound to the account session and one editor opening.
use super::*;

pub const FULL_NAME_INPUT: &str = "settings-real-name";

#[derive(Debug, Default)]
pub struct FullName {
    pub current: Option<String>,
    pub editor: Option<NameEditor>,
    pub loading: bool,
    pub busy: bool,
    pub error: Option<String>,
    request: u64,
    pending: Option<String>,
    /// Self-profile reads started before the last accepted save cannot restore its old name.
    profile_fence: u64,
}

#[derive(Debug)]
pub struct NameEditor {
    pub token: u64,
    pub value: String,
}

#[derive(Clone, Debug)]
pub enum FullNameMsg {
    Load,
    Edit,
    Input(u64, String),
    Save(u64),
    Cancel(u64),
}

#[derive(Clone, Debug)]
pub enum FullNameData {
    Loaded(u64, Res<String>),
    Saved(u64, Res<()>),
}

impl App {
    pub fn full_name_message(&self, message: FullNameMsg) -> Msg { Msg::FullName(self.generation, message) }

    fn full_name_visible(&self) -> bool {
        self.is_signed_in() && !self.secret_clip.closing && !self.logout_busy && !self.suspended
            && self.foreground && self.people.tab == Tab::Settings && self.people.section == Section::Account
            && !self.has_modal()
    }

    pub(super) fn load_full_name(&mut self) -> Task<Msg> {
        if !self.full_name_visible() || self.people.full_name.loading || self.people.full_name.busy
            || self.people.full_name.editor.is_some() { return Task::none() }
        let request = self.req();
        let state = &mut self.people.full_name;
        state.request = request;
        state.loading = true;
        state.error = None;
        self.spawn(self.backend.own_full_name(), move |r| Data::FullName(FullNameData::Loaded(request, r)))
    }

    pub(super) fn cancel_full_name_edit(&mut self) {
        if !self.people.full_name.busy {
            self.people.full_name.editor = None;
            self.people.full_name.error = None;
        }
    }

    pub(super) fn full_name_update(&mut self, message: FullNameMsg) -> Task<Msg> {
        if !self.full_name_visible() { return Task::none() }
        match message {
            FullNameMsg::Load => return self.load_full_name(),
            FullNameMsg::Edit if !self.people.full_name.loading && !self.people.full_name.busy && self.people.full_name.editor.is_none() => {
                let Some(value) = self.people.full_name.current.clone() else { return self.load_full_name() };
                let token = self.req();
                self.people.full_name.editor = Some(NameEditor { token, value });
                self.people.full_name.error = None;
                return operation::focus(FULL_NAME_INPUT);
            }
            FullNameMsg::Input(token, value) if !self.people.full_name.busy => {
                if let Some(editor) = &mut self.people.full_name.editor && editor.token == token {
                    if value.len() > 4096 {
                        self.people.full_name.error = Some("The real name is too long.".into());
                        return Task::none();
                    }
                    editor.value = value;
                    self.people.full_name.error = None;
                }
            }
            FullNameMsg::Cancel(token) if !self.people.full_name.busy => {
                if self.people.full_name.editor.as_ref().is_some_and(|e| e.token == token) { self.cancel_full_name_edit(); }
            }
            FullNameMsg::Save(token) if !self.people.full_name.busy => {
                let Some(editor) = self.people.full_name.editor.as_ref().filter(|e| e.token == token) else { return Task::none() };
                let value = editor.value.trim().to_owned();
                if let Err(error) = kbcore::client::check_full_name(&value) {
                    self.people.full_name.error = Some(error.to_string());
                    return Task::none();
                }
                if self.people.full_name.current.as_ref() == Some(&value) {
                    self.cancel_full_name_edit();
                    return Task::none();
                }
                let request = self.req();
                let state = &mut self.people.full_name;
                state.request = request;
                state.busy = true;
                state.pending = Some(value.clone());
                state.error = None;
                return self.spawn(self.backend.set_full_name(value), move |r| Data::FullName(FullNameData::Saved(request, r)));
            }
            _ => {},
        }
        Task::none()
    }

    pub(super) fn full_name_data(&mut self, message: FullNameData) -> Task<Msg> {
        match message {
            FullNameData::Loaded(request, result) if self.people.full_name.loading && self.people.full_name.request == request => {
                let state = &mut self.people.full_name;
                state.loading = false;
                match result { Ok(value) => { state.current = Some(value); state.error = None; }, Err(error) => state.error = Some(error.0) }
            }
            FullNameData::Saved(request, result) if self.people.full_name.busy && self.people.full_name.request == request => {
                // Include reads begun while the save itself was in flight. Comparing
                // only with the save's original request would miss those old snapshots.
                let fence = result.is_ok().then(|| self.req());
                let state = &mut self.people.full_name;
                state.busy = false;
                let name = state.pending.take();
                match result {
                    Ok(()) => {
                        state.profile_fence = fence.unwrap();
                        if let Some(name) = name {
                            if let Some(profile) = self.people.ids.get_mut(&self.me) { profile.full_name = name.clone(); }
                            state.current = Some(name);
                        }
                        state.editor = None;
                        state.error = None;
                    }
                    Err(error) => state.error = Some(error.0),
                }
            }
            _ => {}
        }
        Task::none()
    }

    pub(super) fn settle_own_full_name(&self, request: u64, profile: &mut Profile) {
        if profile.username == self.me && request < self.people.full_name.profile_fence
            && let Some(name) = &self.people.full_name.current {
            profile.full_name = name.clone();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(username: &str) -> App {
        let backend = Handle(std::sync::Arc::new(crate::mock::MockBackend::new_account()));
        let (mut app, _) = App::new_embedded(backend, iced::window::Id::unique(), None);
        drop(app.enter_main(Account { username: username.into() }));
        app.people.tab = Tab::Settings;
        app.people.section = Section::Account;
        app.new_chat = None;
        app
    }

    fn loaded(app: &mut App, name: &str) {
        drop(app.load_full_name());
        let request = app.people.full_name.request;
        drop(app.full_name_data(FullNameData::Loaded(request, Ok(name.into()))));
    }

    fn edit(app: &mut App, name: &str) -> u64 {
        drop(app.full_name_update(FullNameMsg::Edit));
        let token = app.people.full_name.editor.as_ref().unwrap().token;
        drop(app.full_name_update(FullNameMsg::Input(token, name.into())));
        token
    }

    #[test]
    fn failed_save_keeps_input_and_only_its_current_retry_can_complete() {
        let mut a = app("first");
        loaded(&mut a, "Old Name");
        a.people.ids.insert("first".into(), Profile { username: "first".into(), full_name: "Old Name".into(), ..Default::default() });
        a.people.ids.insert("another".into(), Profile { username: "another".into(), full_name: "Unchanged".into(), ..Default::default() });
        let token = edit(&mut a, "New Name");
        drop(a.full_name_update(FullNameMsg::Save(token)));
        let old = a.people.full_name.request;
        assert!(a.people.full_name.busy);
        assert_eq!(a.full_name_update(FullNameMsg::Save(token)).units(), 0);
        drop(a.full_name_data(FullNameData::Saved(old, Err(BackendError("synthetic refusal".into())))));
        assert!(!a.people.full_name.busy);
        assert_eq!(a.people.full_name.current.as_deref(), Some("Old Name"));
        assert_eq!(a.people.full_name.editor.as_ref().unwrap().value, "New Name");
        drop(a.full_name_update(FullNameMsg::Save(token)));
        let current = a.people.full_name.request;
        assert_ne!(old, current);
        drop(a.full_name_data(FullNameData::Saved(old, Ok(()))));
        assert!(a.people.full_name.busy);
        drop(a.full_name_data(FullNameData::Saved(current, Ok(()))));
        assert!(!a.people.full_name.busy);
        assert!(a.people.full_name.editor.is_none());
        assert_eq!(a.people.full_name.current.as_deref(), Some("New Name"));
        assert_eq!(a.people.ids["first"].full_name, "New Name");
        assert_eq!(a.people.ids["another"].full_name, "Unchanged");
        assert_eq!(a.full_name_update(FullNameMsg::Save(token)).units(), 0);
    }

    #[test]
    fn escape_and_navigation_retire_the_editor_without_saving() {
        let mut a = app("me");
        loaded(&mut a, "Original");
        let token = edit(&mut a, "Canceled");
        drop(a.update(Msg::CancelCompose));
        assert!(a.people.full_name.editor.is_none());
        assert_eq!(a.people.full_name.current.as_deref(), Some("Original"));
        assert_eq!(a.full_name_update(FullNameMsg::Save(token)).units(), 0);
        let token = edit(&mut a, "Also canceled");
        drop(a.on_people(PeopleMsg::Section(Section::Display)));
        assert!(a.people.full_name.editor.is_none());
        drop(a.on_people(PeopleMsg::Section(Section::Account)));
        let request = a.people.full_name.request;
        drop(a.full_name_data(FullNameData::Loaded(request, Ok("Original".into()))));
        let current = edit(&mut a, "Current input");
        assert_ne!(token, current);
        drop(a.full_name_update(FullNameMsg::Input(token, "stale".into())));
        assert_eq!(a.full_name_update(FullNameMsg::Save(token)).units(), 0);
        assert_eq!(a.people.full_name.editor.as_ref().unwrap().value, "Current input");
    }

    #[test]
    fn completion_from_an_ended_account_session_cannot_change_its_replacement() {
        let mut a = app("first");
        loaded(&mut a, "First Name");
        let token = edit(&mut a, "Old pending save");
        drop(a.full_name_update(FullNameMsg::Save(token)));
        let (generation, request) = (a.generation, a.people.full_name.request);
        a.end_session();
        drop(a.enter_main(Account { username: "second".into() }));
        a.people.tab = Tab::Settings;
        a.people.section = Section::Account;
        loaded(&mut a, "Second Name");
        drop(a.update(Msg::Data(generation, Box::new(Data::FullName(FullNameData::Saved(request, Ok(())))))));
        drop(a.update(Msg::FullName(generation, FullNameMsg::Edit)));
        assert_eq!(a.people.full_name.current.as_deref(), Some("Second Name"));
        assert!(a.people.full_name.editor.is_none());
    }

    #[test]
    fn older_self_profile_reads_cannot_restore_the_pre_save_name() {
        let mut a = app("me");
        loaded(&mut a, "Old Name");
        let token = edit(&mut a, "New Name");
        drop(a.full_name_update(FullNameMsg::Save(token)));
        let save = a.people.full_name.request;
        // This own-profile identify begins while the save is pending and captures an
        // old server snapshot. Closing the profile does not cancel its cache result.
        drop(a.on_people(PeopleMsg::OpenProfile("me".into())));
        let old_profile = a.people.profile.as_ref().unwrap().req;
        assert!(old_profile > save);
        drop(a.on_people(PeopleMsg::CloseProfile));
        drop(a.full_name_data(FullNameData::Saved(save, Ok(()))));
        drop(a.on_people_data(PeopleData::Profile("me".into(), old_profile, Ok(Profile {
            username: "me".into(), full_name: "Old Name".into(), bio: "Fresh biography".into(), following: true,
            ..Default::default()
        }))));
        assert_eq!(a.people.ids["me"].full_name, "New Name");
        assert_eq!(a.people.ids["me"].bio, "Fresh biography");
        assert!(a.people.ids["me"].following);
        // A later explicit read can still observe a real edit made on another client.
        drop(a.on_people(PeopleMsg::OpenProfile("me".into())));
        let fresh = a.people.profile.as_ref().unwrap().req;
        drop(a.on_people_data(PeopleData::Profile("me".into(), fresh, Ok(Profile {
            username: "me".into(), full_name: "Changed elsewhere".into(), ..Default::default()
        }))));
        assert_eq!(a.people.ids["me"].full_name, "Changed elsewhere");
    }

    #[test]
    fn invalid_name_and_revoked_account_cannot_start_a_save() {
        let mut a = app("me");
        loaded(&mut a, "Original");
        let token = edit(&mut a, "two\nlines");
        assert_eq!(a.full_name_update(FullNameMsg::Save(token)).units(), 0);
        assert!(!a.people.full_name.busy && a.people.full_name.error.is_some());
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new_account());
        backend.revoke_for_test(9);
        a.backend = Handle(backend);
        let generation = a.generation;
        drop(a.update(Msg::FullName(generation, FullNameMsg::Save(token))));
        assert!(matches!(a.screen, Screen::Revoked(_)));
        assert!(a.people.full_name.editor.is_none());
    }
}
