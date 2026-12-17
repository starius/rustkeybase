//! Profiles (identify, follow), our devices (revoke) and the Settings screen.
//!
//! Identify never blocks chat: opening a conversation starts background identifies of its
//! other members, and a member we follow whose identity broke gets a warning banner there and a
//! mark in the inbox. The profile panel runs a full identify when opened.

use std::collections::{HashMap, HashSet};

use iced::Task;
use zeroize::Zeroize;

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
    Storage,
    SignOut,
}

#[derive(Debug, Default)]
pub struct ProfilePanel {
    pub username: String,
    pub loading: bool,
    pub error: Option<String>,
    /// Asking to follow (true) or unfollow (false).
    pub confirm: Option<bool>,
    pub busy: bool,
    pub action_error: Option<String>,
    req: u64,
}

#[derive(Debug, Default)]
pub struct Devices {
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
    /// An active paper key is on the sigchain (`None` until the list is loaded).
    pub fn has_paper_key(&self) -> Option<bool> {
        self.list.as_ref().map(|l| l.iter().any(|d| d.active && d.typ == "backup"))
    }
}

/// Change the vault password: current, new, confirm. Wiped on drop.
#[derive(Debug, Default)]
pub struct Password {
    pub current: String,
    pub new: String,
    pub confirm: String,
    pub busy: bool,
    pub error: Option<String>,
    pub done: bool,
}

impl Password {
    fn clear(&mut self) {
        self.current.zeroize();
        self.new.zeroize();
        self.confirm.zeroize();
    }
}

impl Drop for Password {
    fn drop(&mut self) {
        self.clear();
    }
}

#[derive(Debug, Default)]
pub struct People {
    pub tab: Tab,
    pub section: Section,
    pub profile: Option<ProfilePanel>,
    /// The latest identify of each user (profile or background).
    pub ids: HashMap<String, Profile>,
    /// Background identifies in flight.
    pending: HashSet<String>,
    /// Users whose entry in `ids` is from a full (profile) identify: a later background result
    /// is merged into it (see [`merge_background`]) rather than replacing it.
    full: HashSet<String>,
    pub devices: Devices,
    pub password: Password,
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
    PwCurrent(String),
    PwNew(String),
    PwConfirm(String),
    PwSubmit,
}

#[derive(Debug, Clone)]
pub enum PeopleData {
    /// An identify of a user: request id (0 for background) and result.
    Profile(String, u64, Res<Profile>),
    Followed(String, Res<Profile>),
    Devices(Res<Vec<DeviceRow>>),
    RandomPw(Res<bool>),
    Readiness(Res<AddReadiness>),
    Revoked(String, Res<()>),
    Password(Res<()>),
}

fn set(field: &mut String, new: String) {
    field.zeroize();
    *field = new;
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
            if !self.people.pending.insert(u.clone()) {
                continue;
            }
            let fut = self.backend.profile(u.clone(), true);
            tasks.push(self.spawn(fut, move |r| Data::People(PeopleData::Profile(u, 0, r))));
        }
        Task::batch(tasks)
    }

    fn load_profile(&mut self) -> Task<Msg> {
        let req = self.req();
        let Some(pp) = &mut self.people.profile else {
            return Task::none();
        };
        pp.loading = true;
        pp.error = None;
        pp.req = req;
        let u = pp.username.clone();
        let fut = self.backend.profile(u.clone(), false);
        self.spawn(fut, move |r| Data::People(PeopleData::Profile(u, req, r)))
    }

    fn load_devices(&mut self) -> Task<Msg> {
        self.people.devices.loading = true;
        self.people.devices.error = None;
        let fut = self.backend.devices();
        let mut tasks = vec![self.spawn(fut, |r| Data::People(PeopleData::Devices(r)))];
        let fut = self.backend.has_random_password();
        tasks.push(self.spawn(fut, |r| Data::People(PeopleData::RandomPw(r))));
        if self.device.as_ref().is_some_and(|d| !d.paper_only) {
            let fut = self.backend.add_device_readiness();
            tasks.push(self.spawn(fut, |r| Data::People(PeopleData::Readiness(r))));
        }
        Task::batch(tasks)
    }

    pub(super) fn on_people(&mut self, m: PeopleMsg) -> Task<Msg> {
        match m {
            PeopleMsg::OpenProfile(u) => {
                if self.session.is_none() || u.is_empty() {
                    return Task::none();
                }
                self.people.profile = Some(ProfilePanel {
                    username: u,
                    ..Default::default()
                });
                return self.load_profile();
            }
            PeopleMsg::CloseProfile => {
                self.people.profile.take_if(|p| !p.busy);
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
                let existing = self.inbox.data.iter().flatten().find(|c| {
                    !c.is_team
                        && c.participants.len() == 2
                        && c.participants.contains(&u)
                        && c.participants.contains(&self.me)
                });
                if let Some(c) = existing {
                    let id = c.id.clone();
                    return self.update(Msg::Select(id));
                }
                // As "New chat" with this one user picked.
                self.new_chat = Some(NewChat {
                    picked: vec![u.clone()],
                    starting: true,
                    ..Default::default()
                });
                let fut = self.backend.new_conversation(vec![u]);
                return self.spawn(fut, Data::Started);
            }
            PeopleMsg::SetTab(t) => {
                self.people.tab = t;
                self.confirm_logout = false;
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
                self.people.section = s;
                self.confirm_logout = false;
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
                    d.list
                        .iter()
                        .flatten()
                        .find(|r| r.id == id && r.active && !r.current)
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
            PeopleMsg::PwCurrent(s) => {
                set(&mut self.people.password.current, s);
                self.people.password.error = None;
                self.people.password.done = false;
            }
            PeopleMsg::PwNew(s) => {
                set(&mut self.people.password.new, s);
                self.people.password.error = None;
                self.people.password.done = false;
            }
            PeopleMsg::PwConfirm(s) => {
                set(&mut self.people.password.confirm, s);
                self.people.password.error = None;
                self.people.password.done = false;
            }
            PeopleMsg::PwSubmit => {
                let pw = &mut self.people.password;
                if pw.busy {
                    return Task::none();
                }
                if pw.new.chars().count() < MIN_PASSWORD {
                    pw.error = Some(format!(
                        "The new password must be at least {MIN_PASSWORD} characters."
                    ));
                    return Task::none();
                }
                if pw.new != pw.confirm {
                    pw.error = Some("The new passwords don't match.".into());
                    return Task::none();
                }
                pw.busy = true;
                pw.error = None;
                let (cur, new) = (Secret::new(pw.current.clone()), Secret::new(pw.new.clone()));
                let fut = self.backend.change_password(cur, new);
                return self.spawn(fut, |r| Data::People(PeopleData::Password(r)));
            }
        }
        Task::none()
    }

    pub(super) fn on_people_data(&mut self, d: PeopleData) -> Task<Msg> {
        match d {
            PeopleData::Profile(u, req, r) => {
                if req == 0 {
                    self.people.pending.remove(&u);
                }
                let current = self
                    .people
                    .profile
                    .as_mut()
                    .filter(|p| p.username == u && (req == 0 || p.req == req));
                match r {
                    Ok(p) => {
                        if let Some(pp) = current
                            && req != 0
                        {
                            pp.loading = false;
                        }
                        if req != 0 {
                            self.people.full.insert(u.clone());
                        } else if self.people.full.contains(&u)
                            && let Some(old) = self.people.ids.get_mut(&u)
                        {
                            merge_background(old, p);
                            return Task::none();
                        }
                        self.people.ids.insert(u, p);
                    }
                    Err(e) => {
                        if let Some(pp) = current
                            && req != 0
                        {
                            pp.loading = false;
                            pp.error = Some(e.0);
                        }
                    }
                }
            }
            PeopleData::Followed(u, r) => {
                if let Some(pp) = self.people.profile.as_mut().filter(|p| p.username == u) {
                    pp.busy = false;
                    if let Err(e) = &r {
                        pp.action_error = Some(e.0.clone());
                    }
                }
                if let Ok(p) = r {
                    self.people.full.insert(u.clone());
                    self.people.ids.insert(u, p);
                }
            }
            PeopleData::Devices(r) => {
                let d = &mut self.people.devices;
                d.loading = false;
                match r {
                    Ok(list) => d.list = Some(list),
                    Err(e) => d.error = Some(e.0),
                }
            }
            // Unknown on failure: no notice rather than a wrong one.
            PeopleData::RandomPw(r) => self.people.devices.random_pw = r.ok(),
            PeopleData::Readiness(r) => self.people.devices.readiness = r.ok(),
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
                    Err(e) => d.revoke_error = Some(e.0),
                }
            }
            PeopleData::Password(r) => {
                let pw = &mut self.people.password;
                pw.busy = false;
                match r {
                    Ok(()) => {
                        pw.clear();
                        pw.done = true;
                    }
                    Err(e) => pw.error = Some(e.0),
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
            req: 7,
            loading: true,
            ..Default::default()
        });
        let _ = a.on_people_data(PeopleData::Profile(
            "bob".into(),
            7,
            Ok(prof("bob", true, &["twitter: remote failed"])),
        ));
        assert!(!a.people.profile.as_ref().unwrap().loading);
        // A background result arriving later brings its newer warnings (here: fixed again).
        let _ = a.on_people_data(PeopleData::Profile(
            "bob".into(),
            0,
            Ok(prof("bob", true, &[])),
        ));
        assert!(!a.people.ids["bob"].broken());
        // ... and a newly broken follow is shown, not discarded.
        let _ = a.on_people_data(PeopleData::Profile(
            "bob".into(),
            0,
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

    #[test]
    fn revoke_needs_an_active_listed_device() {
        let mut a = app();
        let row = |id: &str, active: bool| DeviceRow {
            id: id.into(),
            name: id.into(),
            typ: "desktop".into(),
            active,
            added: 0,
            revoked: None,
            last_used: None,
            current: false,
        };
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
