//! Profiles (identify, follow), our devices (revoke) and the Settings screen.
//!
//! Identify never blocks chat: opening a conversation starts background identifies of its
//! other members, and a member we follow whose identity broke gets a warning banner there and a
//! mark in the inbox. The profile panel runs a full identify when opened.

use std::collections::{HashMap, HashSet};

use iced::Task;

use super::*;

/// Background identifies run only for conversations this small (others than us).
const IDENTIFY_MEMBERS: usize = 6;

/// The left tab bar's screens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tab {
    #[default]
    Chat,
    Scheduled,
    Devices,
    Settings,
}

/// Settings sections (the official settings list).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Section {
    #[default]
    Account,
    Notifications,
    Display,
    Security,
    Storage,
    SignOut,
}

#[derive(Debug, Default, Clone)]
pub struct ProfilePanel {
    pub context: u64,
    pub follows: FollowPanel,
    pub username: String,
    pub loading: bool,
    pub error: Option<String>,
    /// Asking to follow (true) or unfollow (false).
    pub confirm: Option<bool>,
    pub busy: bool,
    pub action_error: Option<String>,
    pub(super) req: u64,
}

#[derive(Debug, Default)]
pub struct Devices {
    /// The latest refresh, including any refresh after adding or revoking a device.
    refresh: u64,
    /// The Add dialog also checks readiness and can restore the missing secret.
    pub(super) readiness_req: u64,
    pub list: Option<Vec<DeviceRow>>,
    pub loading: bool,
    pub error: Option<String>,
    /// The device asked to be revoked.
    pub confirm: Option<DeviceRow>,
    pub busy: bool,
    pub revoke_error: Option<String>,
    /// The last revocation that went through (device name).
    pub revoked: Option<String>,
    /// "Add a device", while open.
    pub add: Option<super::add_device::AddFlow>,
    /// The last device added from here.
    pub added: Option<NewDevice>,
    /// Whether the account has a random password (no password exists), once known.
    pub random_pw: Option<bool>,
    /// Whether this device can add devices, once known (not in paper-key-only mode).
    pub readiness: Option<AddReadiness>,
}

impl Devices {
    /// An active, usable paper key is on the sigchain (`None` until the list is loaded).
    pub fn has_paper_key(&self) -> Option<bool> {
        self.list.as_ref().map(|l| l.iter().any(|d| d.active && d.typ == "backup"
            && !d.unconfirmed && !d.revocation_pending))
    }
}

#[derive(Debug, Default)]
pub struct People {
    pub tab: Tab,
    pub section: Section,
    pub profile: Option<ProfilePanel>,
    pub profile_history: Vec<ProfilePanel>,
    /// The latest identify of each user (profile or background).
    pub ids: HashMap<String, Profile>,
    /// Only the latest identify of each user may publish to the shared profile cache.
    pending: HashMap<String, u64>,
    /// Users whose entry in `ids` is from a full (profile) identify: a later background result
    /// is merged into it (see [`merge_background`]) rather than replacing it.
    full: HashSet<String>,
    pub devices: Devices,
    pub full_name: FullName,
    pub(super) following: super::following::Following,
}

impl People {
    /// Users of `conv` we follow whose identity broke since.
    pub fn broken_in<'a>(
        &'a self,
        conv: &'a ConvSummary,
        me: &'a str,
    ) -> impl Iterator<Item = &'a Profile> + 'a {
        conv.participants
            .iter()
            .filter(move |u| *u != me && !conv.is_team)
            .filter_map(|u| self.ids.get(u))
            .filter(|p| p.broken())
    }
}

#[derive(Debug, Clone)]
pub enum PeopleMsg {
    Follows(ProfileFollowMsg),
    OpenProfile(String),
    CloseProfile,
    ReloadProfile,
    /// Ask to follow (`Some(true)`), unfollow (`Some(false)`), or cancel.
    AskFollow(Option<bool>),
    ConfirmFollow,
    /// Open (or start) the 1:1 chat with a user.
    ChatWith(String),
    SetTab(Tab),
    Section(Section),
    ReloadDevices,
    /// Ask to revoke a device (by id), or cancel.
    AskRevoke(Option<String>),
    ConfirmRevoke,
}

#[derive(Debug, Clone)]
pub enum PeopleData {
    Follows(FollowData),
    Following(u64, Res<Vec<String>>),
    /// An explicit or background identify, with its per-user request id.
    Profile(String, u64, Res<Profile>),
    BackgroundProfile(String, u64, Res<Profile>),
    Followed(String, Res<Profile>),
    Devices(u64, Res<Vec<DeviceRow>>),
    RandomPw(u64, Res<bool>),
    Readiness(u64, Res<AddReadiness>),
    Revoked(String, Res<()>),
}

impl App {
    /// Background identifies of the other members of a small conversation.
    pub(super) fn identify_members(&mut self, id: &ConvId) -> Task<Msg> {
        let Some(c) = self.conv(id) else {
            return Task::none();
        };
        if c.is_team || c.error.is_some() {
            return Task::none();
        }
        let others: Vec<String> = c
            .participants
            .iter()
            .filter(|u| **u != self.me)
            .cloned()
            .collect();
        if others.len() > IDENTIFY_MEMBERS {
            return Task::none();
        }
        let mut tasks = Vec::new();
        for u in others {
            // A full identify already in flight covers the background check too.
            if self.people.pending.contains_key(&u) {
                continue;
            }
            let req = self.req();
            self.people.pending.insert(u.clone(), req);
            let fut = self.backend.profile(u.clone(), true);
            tasks.push(self.spawn(fut, move |r| Data::People(PeopleData::BackgroundProfile(u, req, r))));
        }
        Task::batch(tasks)
    }

    pub(super) fn load_profile(&mut self) -> Task<Msg> {
        let req = self.req();
        let Some(pp) = &mut self.people.profile else {
            return Task::none();
        };
        pp.loading = true;
        pp.error = None;
        pp.req = req;
        let u = pp.username.clone();
        self.people.pending.insert(u.clone(), req);
        let fut = self.backend.profile(u.clone(), false);
        self.spawn(fut, move |r| Data::People(PeopleData::Profile(u, req, r)))
    }

    fn load_devices(&mut self) -> Task<Msg> {
        let req = self.req();
        self.people.devices.refresh = req;
        self.people.devices.loading = true;
        self.people.devices.error = None;
        let fut = self.backend.devices();
        let mut tasks = vec![self.spawn(fut, move |r| Data::People(PeopleData::Devices(req, r)))];
        let fut = self.backend.has_random_password();
        tasks.push(self.spawn(fut, move |r| Data::People(PeopleData::RandomPw(req, r))));
        if self.device.as_ref().is_some_and(|d| !d.paper_only) {
            self.people.devices.readiness_req = req;
            let fut = self.backend.add_device_readiness();
            tasks.push(self.spawn(fut, move |r| Data::People(PeopleData::Readiness(req, r))));
        }
        Task::batch(tasks)
    }

    pub(super) fn on_people(&mut self, m: PeopleMsg) -> Task<Msg> {
        match m {
            PeopleMsg::Follows(message) => return self.profile_follows_update(message),
            PeopleMsg::OpenProfile(u) => {
                return self.open_user_profile(u, false);
            }
            PeopleMsg::CloseProfile => {
                if self.people.profile.take_if(|p| !p.busy).is_some() {
                    self.people.profile_history.clear();
                }
            }
            PeopleMsg::ReloadProfile => return self.load_profile(),
            PeopleMsg::AskFollow(ask) => {
                if let Some(p) = &mut self.people.profile
                    && !p.busy
                {
                    p.confirm = ask;
                    p.action_error = None;
                }
            }
            PeopleMsg::ConfirmFollow => {
                let Some(p) = &mut self.people.profile else {
                    return Task::none();
                };
                let Some(follow) = p.confirm.take() else {
                    return Task::none();
                };
                if p.busy {
                    return Task::none();
                }
                p.busy = true;
                p.action_error = None;
                let u = p.username.clone();
                let fut = self.backend.follow(u.clone(), follow);
                return self.spawn(fut, move |r| Data::People(PeopleData::Followed(u, r)));
            }
            PeopleMsg::ChatWith(u) => {
                self.people.profile.take_if(|p| !p.busy);
                self.people.tab = Tab::Chat;
                if u == self.me {
                    return Task::none();
                }
                // Resolve the canonical private implicit team as New chat does.
                // Participant equality cannot distinguish conflicted/public copies.
                self.new_chat = Some(NewChat {
                    picked: vec![u.clone()],
                    starting: true,
                    ..Default::default()
                });
                let fut = self.backend.new_conversation(vec![u]);
                return self.spawn(fut, Data::Started);
            }
            PeopleMsg::SetTab(t) => {
                self.link_request = None;
                if t != Tab::Settings { self.cancel_full_name_edit(); }
                self.people.tab = t;
                self.confirm_logout = false;
                if t == Tab::Settings && self.people.section == Section::Account { return self.load_full_name(); }
                if t == Tab::Settings && self.people.section == Section::Storage { return self.load_cache_status(false); }
                if t == Tab::Scheduled {
                    self.schedules.chat = None;
                    return self.load_schedules(None);
                }
                if t == Tab::Devices && !self.people.devices.loading {
                    return self.load_devices();
                }
                if t == Tab::Chat {
                    let scheduled = self.selected.clone().filter(|conv| self.viewing_chat(conv)).map_or_else(Task::none, |conv| self.read_scheduled(&conv));
                    return Task::batch([operation::focus(COMPOSER_ID), self.mark_read(), scheduled]);
                }
            }
            PeopleMsg::Section(s) => {
                if s != Section::Account { self.cancel_full_name_edit(); }
                self.people.section = s;
                self.confirm_logout = false;
                if s == Section::Account { return self.load_full_name(); }
                if s == Section::Storage && !self.cache_busy {
                    return self.load_cache_status(false);
                }
            }
            PeopleMsg::ReloadDevices => return self.load_devices(),
            PeopleMsg::AskRevoke(id) => {
                let d = &mut self.people.devices;
                if d.busy {
                    return Task::none();
                }
                d.revoke_error = None;
                d.confirm = id.and_then(|id| {
                    let pending = d.list.iter().flatten().find(|r| r.revocation_pending);
                    d.list
                        .iter()
                        .flatten()
                        .find(|r| r.id == id && r.active && !r.current
                            && pending.is_none_or(|p| p.id == id))
                        .cloned()
                });
            }
            PeopleMsg::ConfirmRevoke => {
                let d = &mut self.people.devices;
                let Some(dev) = d.confirm.clone() else {
                    return Task::none();
                };
                if d.busy {
                    return Task::none();
                }
                d.busy = true;
                d.revoke_error = None;
                let fut = self.backend.revoke_device(dev.id.clone());
                let name = dev.name;
                return self.spawn(fut, move |r| Data::People(PeopleData::Revoked(name, r)));
            }
        }
        Task::none()
    }

    pub(super) fn on_people_data(&mut self, d: PeopleData) -> Task<Msg> {
        match d {
            PeopleData::Follows(data) => return self.profile_follows_data(data),
            PeopleData::Following(request, result) => self.following_ready(request, result),
            PeopleData::Profile(ref u, req, _) | PeopleData::BackgroundProfile(ref u, req, _)
                if self.people.pending.get(u) != Some(&req) => {}
            PeopleData::BackgroundProfile(u, _, r) => {
                self.people.pending.remove(&u);
                if let Ok(p) = r {
                    if self.people.full.contains(&u) && let Some(old) = self.people.ids.get_mut(&u) {
                        merge_background(old, p);
                    } else {
                        self.people.ids.insert(u, p);
                    }
                }
            }
            PeopleData::Profile(u, req, r) => {
                self.people.pending.remove(&u);
                if let Some(pp) = self.people.profile.as_mut().filter(|p| p.username == u && p.req == req) {
                    pp.loading = false;
                    pp.error = r.as_ref().err().map(|e| e.0.clone());
                }
                if let Ok(mut p) = r {
                    self.settle_own_full_name(req, &mut p);
                    self.people.full.insert(u.clone());
                    self.people.ids.insert(u, p);
                }
            }
            PeopleData::Followed(u, r) => {
                if let Some(pp) = self.people.profile.as_mut().filter(|p| p.username == u) {
                    pp.busy = false;
                    if let Err(e) = &r {
                        pp.action_error = Some(e.0.clone());
                    } else {
                        pp.loading = false;
                        pp.error = None;
                    }
                }
                if let Ok(p) = r {
                    // This snapshot includes the mutation. Older reads must not undo it.
                    self.people.pending.remove(&u);
                    self.invalidate_follow_history();
                    let following = self.following_changed(&u, p.following);
                    self.people.full.insert(u.clone());
                    self.people.ids.insert(u, p);
                    return Task::batch([self.load_follow_counts(), following]);
                }
                // The signed follow change can succeed before a later identity read fails.
                // Keep the error visible, but reconcile from fresh reads rather than
                // assuming that the server left the old follow state unchanged.
                self.people.pending.remove(&u);
                self.invalidate_follow_history();
                let following = self.load_following(true);
                let profile = if self.people.profile.as_ref().is_some_and(|p| p.username == u) {
                    Task::batch([self.load_profile(), self.load_follow_counts()])
                } else { Task::none() };
                return Task::batch([following, profile]);
            }
            PeopleData::Devices(req, _) | PeopleData::RandomPw(req, _) if req != self.people.devices.refresh => {}
            PeopleData::Readiness(req, _) if req != self.people.devices.readiness_req => {}
            PeopleData::Devices(_, r) => {
                let d = &mut self.people.devices;
                d.loading = false;
                match r {
                    Ok(list) => {
                        if let Some(old) = d.confirm.take()
                            && let Some(row) = list.iter().find(|row| row.id == old.id) {
                            let pending = list.iter().find(|row| row.revocation_pending);
                            if row.active && !row.current && pending.is_none_or(|p| p.id == row.id) {
                                d.confirm = Some(row.clone());
                            } else if !row.active {
                                d.revoked = Some(row.name.clone());
                                d.added = None;
                                d.revoke_error = None;
                            }
                        }
                        d.list = Some(list);
                    }
                    Err(e) => d.error = Some(e.0),
                }
            }
            // Unknown on failure: no notice rather than a wrong one.
            PeopleData::RandomPw(_, r) => self.people.devices.random_pw = r.ok(),
            PeopleData::Readiness(_, r) => self.people.devices.readiness = r.ok(),
            PeopleData::Revoked(name, r) => {
                let d = &mut self.people.devices;
                d.busy = false;
                match r {
                    Ok(()) => {
                        d.confirm = None;
                        d.revoked = Some(name);
                        d.added = None;
                        return self.load_devices();
                    }
                    Err(e) => {
                        d.revoke_error = Some(e.0);
                        return self.load_devices();
                    }
                }
            }
        }
        Task::none()
    }
}

/// Merge a newer background identify `bg` into a full one: the follow state, warnings, keys
/// and devices are `bg`'s (newer; a followed user's proofs are all checked in the background
/// too), and proof rows are `bg`'s except those it left unchecked that the full identify did
/// check (self-hosted proofs of users we do not follow).
pub fn merge_background(full: &mut Profile, bg: Profile) {
    let mut old = std::mem::take(&mut full.proofs);
    let proofs = bg
        .proofs
        .into_iter()
        .map(|row| {
            let at = old
                .iter()
                .position(|o| o.service == row.service && o.value == row.value);
            match (&row.status, at) {
                (ProofStatus::Unchecked(_), Some(i))
                    if !matches!(old[i].status, ProofStatus::Unchecked(_)) =>
                {
                    old.swap_remove(i)
                }
                _ => row,
            }
        })
        .collect();
    *full = Profile { proofs, ..bg };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> App {
        App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new()))).0
    }

    fn prof(u: &str, following: bool, problems: &[&str]) -> Profile {
        Profile {
            username: u.into(),
            following,
            problems: problems.iter().map(|p| p.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn profile_chat_resolves_the_canonical_conversation_instead_of_matching_participants() {
        for public in [false, true] {
            let mut a = app();
            drop(a.enter_main(Account { username: "me".into() }));
            let mut copy = super::super::links::tests::conv("bob (conflicted copy)", false, None, &["me", "bob"]);
            copy.id = ConvId("conflicted-or-public".into());
            copy.public = public;
            a.inbox.data = Some(vec![copy]);
            drop(a.on_people(PeopleMsg::ChatWith("bob".into())));
            assert!(a.selected.is_none(), "participant equality cannot authorize choosing a private direct conversation");
            assert!(a.new_chat.as_ref().is_some_and(|n| n.starting && n.picked == ["bob"]));
            let mut canonical = super::super::links::tests::conv("bob", false, None, &["me", "bob"]);
            canonical.id = ConvId("canonical".into());
            drop(a.on_data(Data::Started(Ok(canonical))));
            assert_eq!(a.selected, Some(ConvId("canonical".into())));
            assert!(a.new_chat.is_none());
        }
    }

    #[test]
    fn cache_settings_show_only_the_latest_answer() {
        let mut a = app();
        let _ = a.enter_main(Account { username: "me".into() });
        let st = |enabled| CacheStatus { enabled, ..Default::default() };
        // A status load is overtaken by turning the cache off: its (older) answer is dropped.
        let _ = a.load_cache_status(false);
        let load = a.cache_gen;
        let _ = a.update(Msg::SetCache(false));
        assert!(a.cache_busy);
        let _ = a.on_data(Data::Cache(a.cache_gen, Ok(st(false))));
        let _ = a.on_data(Data::Cache(load, Ok(st(true))));
        assert_eq!(a.cache.as_ref().map(|c| c.enabled), Some(false));
        assert!(!a.cache_busy);
        // A change in flight when the session ends does not leave the controls busy.
        let _ = a.update(Msg::ClearCache);
        assert!(a.cache_busy);
        let g = a.cache_gen;
        a.end_session();
        assert!(!a.cache_busy && a.cache.is_none());
        let _ = a.on_data(Data::Cache(g, Ok(st(true))));
        assert!(a.cache.is_none());
    }

    #[test]
    fn cache_checkbox_follows_the_status() {
        let mut a = app();
        let _ = a.enter_main(Account { username: "me".into() });
        let st = |enabled| CacheStatus { enabled, ..Default::default() };
        // Unknown until the status answers: the checkbox waits for it, and only for it.
        assert!(!a.cache_controls_enabled());
        let _ = a.update(Msg::People(PeopleMsg::Section(Section::Storage)));
        assert!(!a.cache_controls_enabled());
        let _ = a.on_data(Data::Cache(a.cache_gen, Ok(st(true))));
        assert!(a.cache_controls_enabled());
        // Turning it off: disabled while under way, enabled again with the new state.
        let _ = a.update(Msg::SetCache(false));
        assert!(!a.cache_controls_enabled());
        let _ = a.on_data(Data::Cache(a.cache_gen, Ok(st(false))));
        assert!(a.cache_controls_enabled());
        assert_eq!(a.cache.as_ref().map(|c| c.enabled), Some(false));
        // ...and on again.
        let _ = a.update(Msg::SetCache(true));
        let _ = a.on_data(Data::Cache(a.cache_gen, Ok(st(true))));
        assert!(a.cache_controls_enabled());
        assert_eq!(a.cache.as_ref().map(|c| c.enabled), Some(true));
        // A failed change keeps the known state usable, with the error.
        let _ = a.update(Msg::SetCache(false));
        let _ = a.on_data(Data::Cache(a.cache_gen, Err(BackendError("disk full".into()))));
        assert!(a.cache_controls_enabled());
        assert_eq!(a.cache_error.as_deref(), Some("disk full"));
        // In a new session a failed lookup leaves it off; coming back asks again.
        a.end_session();
        let _ = a.enter_main(Account { username: "me".into() });
        let _ = a.update(Msg::People(PeopleMsg::Section(Section::Storage)));
        let _ = a.on_data(Data::Cache(a.cache_gen, Err(BackendError("locked".into()))));
        assert!(!a.cache_controls_enabled() && a.cache_error.is_some());
        let _ = a.update(Msg::People(PeopleMsg::Section(Section::Storage)));
        assert!(a.cache_error.is_none());
        let _ = a.on_data(Data::Cache(a.cache_gen, Ok(st(true))));
        assert!(a.cache_controls_enabled());
    }

    #[test]
    fn background_results_merge_into_a_profile_identify() {
        let mut a = app();
        a.people.profile = Some(ProfilePanel {
            username: "bob".into(),
            ..Default::default()
        });
        drop(a.load_profile());
        let req = a.people.pending["bob"];
        let _ = a.on_people_data(PeopleData::Profile(
            "bob".into(),
            req,
            Ok(prof("bob", true, &["twitter: remote failed"])),
        ));
        assert!(!a.people.profile.as_ref().unwrap().loading);
        // A background result arriving later brings its newer warnings (here: fixed again).
        a.people.pending.insert("bob".into(), req + 1);
        let _ = a.on_people_data(PeopleData::BackgroundProfile(
            "bob".into(),
            req + 1,
            Ok(prof("bob", true, &[])),
        ));
        assert!(!a.people.ids["bob"].broken());
        // ... and a newly broken follow is shown, not discarded.
        a.people.pending.insert("bob".into(), req + 2);
        let _ = a.on_people_data(PeopleData::BackgroundProfile(
            "bob".into(),
            req + 2,
            Ok(prof("bob", true, &["github: remote failed"])),
        ));
        assert!(a.people.ids["bob"].broken());
        // A stale profile request is ignored for the panel state.
        let _ = a.on_people_data(PeopleData::Profile(
            "bob".into(),
            3,
            Err(BackendError("old".into())),
        ));
        assert!(a.people.profile.as_ref().unwrap().error.is_none());
    }

    #[test]
    fn older_identifies_cannot_replace_a_newer_profile_or_follow_change() {
        let mut a = app();
        drop(a.enter_main(Account { username: "me".into() }));
        drop(a.on_people(PeopleMsg::OpenProfile("bob".into())));
        let old = a.people.pending["bob"];
        drop(a.on_people(PeopleMsg::ReloadProfile));
        let current = a.people.pending["bob"];
        assert_ne!(old, current);
        let stale = || Ok(prof("bob", true, &[]));
        drop(a.on_people_data(PeopleData::Profile("bob".into(), old, stale())));
        assert!(a.people.profile.as_ref().unwrap().loading);
        assert!(!a.people.ids.contains_key("bob"));
        drop(a.on_people_data(PeopleData::Profile(
            "bob".into(), current, Ok(prof("bob", true, &["broken proof"])),
        )));
        drop(a.on_people_data(PeopleData::Profile("bob".into(), old, stale())));
        assert!(a.people.ids["bob"].broken());
        assert!(!a.people.profile.as_ref().unwrap().loading);

        let background = a.req();
        a.people.pending.insert("bob".into(), background);
        drop(a.on_people_data(PeopleData::Followed("bob".into(), Ok(prof("bob", false, &[])))));
        drop(a.on_people_data(PeopleData::BackgroundProfile("bob".into(), background, stale())));
        assert!(!a.people.ids["bob"].following);
        assert!(!a.people.pending.contains_key("bob"));
    }

    #[test]
    fn merge_keeps_checked_self_hosted_proofs() {
        let row = |service: &str, status: ProofStatus| ProofRow {
            service: service.into(),
            value: "bob".into(),
            url: String::new(),
            status,
            note: None,
            breaks: false,
        };
        let mut full = prof("bob", false, &[]);
        full.proofs = vec![
            row("https", ProofStatus::Ok),
            row("twitter", ProofStatus::Ok),
        ];
        let mut bg = prof("bob", true, &["twitter bob: remote failed"]);
        bg.proofs = vec![
            row("twitter", ProofStatus::Failed("gone".into())),
            row("https", ProofStatus::Unchecked("not fetched".into())),
            row("github", ProofStatus::Ok),
        ];
        merge_background(&mut full, bg);
        assert!(full.broken());
        let st: Vec<_> = full
            .proofs
            .iter()
            .map(|r| (r.service.as_str(), r.status.clone()))
            .collect();
        assert_eq!(
            st,
            [
                ("twitter", ProofStatus::Failed("gone".into())),
                ("https", ProofStatus::Ok),
                ("github", ProofStatus::Ok)
            ]
        );
    }

    #[test]
    fn broken_follows_flag_small_conversations_only() {
        let mut a = app();
        a.me = "you".into();
        a.people.ids.insert("bob".into(), prof("bob", true, &["x"]));
        a.people
            .ids
            .insert("carol".into(), prof("carol", false, &[]));
        let mut c = ConvSummary {
            id: ConvId("c".into()),
            name: "bob,carol".into(),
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
            is_team: false,
            channel: None,
            headline: None,
            participants: vec!["you".into(), "bob".into(), "carol".into()],
            reset: vec![],
            public: false,
            finalized_by: None,
            superseded_by: None,
            supersedes: None,
            retention: Default::default(),
            error: None,
        };
        assert_eq!(
            a.people
                .broken_in(&c, "you")
                .map(|p| p.username.as_str())
                .collect::<Vec<_>>(),
            ["bob"]
        );
        c.is_team = true;
        assert_eq!(a.people.broken_in(&c, "you").count(), 0);
    }

    fn row(id: &str, active: bool) -> DeviceRow {
        DeviceRow {
            id: id.into(),
            name: id.into(),
            typ: "desktop".into(),
            active,
            unconfirmed: false,
            revocation_pending: false,
            added: 0,
            revoked: None,
            last_used: None,
            current: false,
        }
    }

    #[test]
    fn interrupted_revocation_refreshes_the_dialog_and_remains_retryable() {
        use crate::app::press_test_util::PointerUi;
        use iced::mouse;
        let mut a = app();
        drop(a.enter_main(Account { username: "me".into() }));
        drop(a.on_people(PeopleMsg::SetTab(Tab::Devices)));
        let old = a.people.devices.refresh;
        drop(a.on_people_data(PeopleData::Devices(old, Ok(vec![row("phone", true), row("laptop", true)]))));
        drop(a.on_people(PeopleMsg::AskRevoke(Some("phone".into()))));
        drop(a.on_people(PeopleMsg::ConfirmRevoke));
        assert!(a.people.devices.busy);
        let refresh = a.on_people_data(PeopleData::Revoked("phone".into(), Err(BackendError("connection lost".into()))));
        assert!(refresh.units() > 0);
        assert!(a.people.devices.loading && !a.people.devices.busy);
        let request = a.people.devices.refresh;
        let mut pending = row("phone", true);
        pending.revocation_pending = true;
        drop(a.on_people_data(PeopleData::Devices(request, Ok(vec![pending.clone(), row("laptop", true)]))));
        assert!(a.people.devices.confirm.as_ref().unwrap().revocation_pending);
        assert_eq!(a.people.devices.revoke_error.as_deref(), Some("connection lost"));
        drop(a.on_people_data(PeopleData::Devices(old, Ok(vec![row("phone", false)]))));
        assert!(a.people.devices.confirm.as_ref().unwrap().revocation_pending, "old refresh cannot dismiss the recovery dialog");
        drop(a.on_people(PeopleMsg::AskRevoke(None)));
        drop(a.on_people(PeopleMsg::AskRevoke(Some("laptop".into()))));
        assert!(a.people.devices.confirm.is_none(), "another target is unavailable while recovery is pending");
        let mut ui = PointerUi::new();
        let point = ui.label(&a, "Retry revocation…");
        drop(ui.event(&a, mouse::Event::ButtonPressed(mouse::Button::Left), point));
        let messages = ui.event(&a, mouse::Event::ButtonReleased(mouse::Button::Left), point);
        assert!(messages.into_iter().any(|m| matches!(m,
            Msg::People(PeopleMsg::AskRevoke(Some(id))) if id == "phone")));
        drop(a.on_people(PeopleMsg::AskRevoke(Some("phone".into()))));
        drop(a.on_people(PeopleMsg::ConfirmRevoke));
        drop(a.on_people_data(PeopleData::Revoked("phone".into(), Err(BackendError("reply lost".into())))));
        let request = a.people.devices.refresh;
        drop(a.on_people_data(PeopleData::Devices(request, Ok(vec![row("phone", false), row("laptop", true)]))));
        assert!(a.people.devices.confirm.is_none());
        assert_eq!(a.people.devices.revoked.as_deref(), Some("phone"));
        assert!(a.people.devices.revoke_error.is_none());
    }

    #[test]
    fn pending_paper_revocation_is_not_a_usable_recovery_key() {
        let mut devices = Devices::default();
        let mut paper = row("paper", true);
        paper.typ = "backup".into();
        paper.revocation_pending = true;
        devices.list = Some(vec![paper]);
        assert_eq!(devices.has_paper_key(), Some(false));
    }

    #[test]
    fn fresh_pending_target_cannot_leave_another_devices_confirmation_open() {
        let mut a = app();
        drop(a.enter_main(Account { username: "me".into() }));
        drop(a.on_people(PeopleMsg::SetTab(Tab::Devices)));
        let first = a.people.devices.refresh;
        drop(a.on_people_data(PeopleData::Devices(first, Ok(vec![row("phone", true), row("laptop", true)]))));
        drop(a.on_people(PeopleMsg::ReloadDevices));
        let refresh = a.people.devices.refresh;
        drop(a.on_people(PeopleMsg::AskRevoke(Some("laptop".into()))));
        assert_eq!(a.people.devices.confirm.as_ref().unwrap().id, "laptop");
        let mut pending = row("phone", true);
        pending.revocation_pending = true;
        drop(a.on_people_data(PeopleData::Devices(refresh, Ok(vec![pending, row("laptop", true)]))));
        assert!(a.people.devices.confirm.is_none(), "fresh metadata permits retrying only the pending phone");
    }

    #[test]
    fn refreshing_devices_during_a_revoke_click_cannot_retarget_it() {
        use crate::app::press_test_util::PointerUi;
        use iced::mouse;
        fn targets(messages: Vec<Msg>) -> Vec<String> {
            messages.into_iter().filter_map(|m| match m {
                Msg::People(PeopleMsg::AskRevoke(Some(id))) => Some(id), _ => None,
            }).collect()
        }
        for refreshed in [false, true] {
            let mut a = app();
            drop(a.enter_main(Account { username: "me".into() }));
            drop(a.on_people(PeopleMsg::SetTab(Tab::Devices)));
            let initial = a.people.devices.refresh;
            drop(a.on_people_data(PeopleData::Devices(initial, Ok(vec![row("phone", true), row("laptop", true)]))));
            drop(a.on_people(PeopleMsg::ReloadDevices));
            let refresh = a.people.devices.refresh;
            let mut ui = PointerUi::new();
            let point = ui.label(&a, "Revoke…");
            assert!(targets(ui.event(&a, mouse::Event::ButtonPressed(mouse::Button::Left), point)).is_empty());
            if refreshed {
                drop(a.on_people_data(PeopleData::Devices(refresh, Ok(vec![row("new phone", true), row("phone", true), row("laptop", true)]))));
            }
            let released = targets(ui.event(&a, mouse::Event::ButtonReleased(mouse::Button::Left), point));
            if !refreshed {
                assert_eq!(released, ["phone"], "the control establishes the original button position");
            } else {
                assert!(released.is_empty(), "the old press must not revoke a replacement device: {released:?}");
                let fresh = ui.label(&a, "Revoke…");
                drop(ui.event(&a, mouse::Event::ButtonPressed(mouse::Button::Left), fresh));
                assert_eq!(targets(ui.event(&a, mouse::Event::ButtonReleased(mouse::Button::Left), fresh)), ["new phone"]);
            }
        }
    }

    #[test]
    fn refresh_before_revocation_cannot_restore_an_active_device_or_old_warnings() {
        let mut a = app();
        drop(a.enter_main(Account { username: "me".into() }));
        a.device = Some(DeviceInfo { name: "me".into(), paper_only: false, pending: false });
        drop(a.load_devices());
        let old = a.people.devices.refresh;
        drop(a.on_people_data(PeopleData::Revoked("phone".into(), Ok(()))));
        let new = a.people.devices.refresh;
        assert_ne!(old, new);
        drop(a.on_people_data(PeopleData::Devices(old, Err(BackendError("old error".into())))));
        assert!(a.people.devices.loading && a.people.devices.error.is_none());
        drop(a.on_people_data(PeopleData::Devices(new, Ok(vec![row("phone", false)]))));
        drop(a.on_people_data(PeopleData::RandomPw(new, Ok(false))));
        drop(a.on_people_data(PeopleData::Readiness(new, Ok(AddReadiness::Ready))));
        drop(a.on_people_data(PeopleData::Devices(old, Ok(vec![row("phone", true)]))));
        drop(a.on_people_data(PeopleData::RandomPw(old, Ok(true))));
        drop(a.on_people_data(PeopleData::Readiness(old, Err(BackendError("offline".into())))));
        let d = &a.people.devices;
        assert!(!d.loading && !d.list.as_ref().unwrap()[0].active);
        assert_eq!(d.random_pw, Some(false));
        assert_eq!(d.readiness, Some(AddReadiness::Ready));
    }

    #[test]
    fn readiness_refresh_cannot_undo_a_later_add_check_or_password_success() {
        let mut a = app();
        drop(a.enter_main(Account { username: "me".into() }));
        a.device = Some(DeviceInfo { name: "me".into(), paper_only: false, pending: false });
        drop(a.load_devices());
        let old = a.people.devices.refresh;
        drop(a.add_update(AddMsg::Open));
        let n = a.people.devices.add.as_ref().unwrap().attempt;
        let need = AddReadiness::NeedSecret { changed: true, random_password: false, fetch_failed: false };
        drop(a.add_update(AddMsg::Readiness(n, Ok(need.clone()))));
        drop(a.on_people_data(PeopleData::Readiness(old, Ok(AddReadiness::Ready))));
        assert_eq!(a.people.devices.readiness.as_ref(), Some(&need));
        drop(a.add_update(AddMsg::PwInput("secret".into())));
        drop(a.add_update(AddMsg::PwSubmit));
        drop(a.load_devices());
        let during = a.people.devices.refresh;
        drop(a.add_update(AddMsg::PwDone(n, Ok(()))));
        drop(a.on_people_data(PeopleData::Readiness(during, Ok(need))));
        assert_eq!(a.people.devices.readiness, Some(AddReadiness::Ready));
    }

    #[test]
    fn revoke_needs_an_active_listed_device() {
        let mut a = app();
        let mut me = row("me", true);
        me.current = true;
        a.people.devices.list = Some(vec![row("a", true), row("b", false), me]);
        let _ = a.on_people(PeopleMsg::AskRevoke(Some("b".into())));
        assert!(a.people.devices.confirm.is_none());
        // Never the device we are (no button either; logging out is the way).
        let _ = a.on_people(PeopleMsg::AskRevoke(Some("me".into())));
        assert!(a.people.devices.confirm.is_none());
        let _ = a.on_people(PeopleMsg::AskRevoke(Some("a".into())));
        assert_eq!(
            a.people.devices.confirm.as_ref().map(|d| d.id.as_str()),
            Some("a")
        );
        let _ = a.on_people(PeopleMsg::AskRevoke(None));
        assert!(a.people.devices.confirm.is_none());
    }
}
