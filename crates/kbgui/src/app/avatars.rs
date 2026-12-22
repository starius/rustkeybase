//! Profile pictures of users and teams, in memory only: looked up in batches for the names
//! on screen (the inbox rows in and near view, the thread rows laid out, the first members of
//! the info panel, the bots of the open conversation, the people found and picked in
//! "New chat", the selected From chips and visible sender menu, an open profile), at most
//! [`MAX_IN_FLIGHT`] batches at a time, never
//! blocking anything: the letter avatar shows until a picture arrives, and stays if there is
//! none or it fails. A cache bounded by pixel bytes drops the pictures wanted least recently.
//! With Settings → "Show profile pictures" off, nothing is requested at all; turning it on
//! starts requests only once the setting is saved.

use std::collections::{HashMap, HashSet};

use iced::Task;
use iced::widget::image;

use super::{App, Data, Msg, Res, Tab};
use crate::teams::InfoTab;
use crate::backend::Image;

/// Pixel bytes kept (a 96x96 picture takes 36 KiB: about 680 pictures).
const MAX_BYTES: usize = 24 << 20;
/// Names per request (the backend batches lookups by its own limit too).
const BATCH: usize = 50;
/// Requests in flight at a time (the backend also limits downloads across all of them).
const MAX_IN_FLIGHT: usize = 2;
/// Members of the info panel whose pictures are wanted (its first rows).
const MEMBERS: usize = 60;
/// Height of an inbox row of a 1:1 or group chat, of the "Big teams" heading, of a team row
/// and of a channel row (as `view::inbox_rows` lays them out).
const SMALL_ROW: f32 = 56.0;
const BIG_HEADING: f32 = 40.0;
const TEAM_ROW: f32 = 32.0;
const CHANNEL_ROW: f32 = 24.0;

enum Entry {
    Pending,
    /// No picture, or it failed: the letter avatar.
    Missing,
    Ready { handle: image::Handle, bytes: usize, used: u64 },
}

#[derive(Default)]
pub struct Avatars {
    /// The setting as saved; `None` until loaded (nothing is requested meanwhile).
    pub shown: Option<bool>,
    /// A change of the setting being saved: its number and the value asked for.
    pub saving: Option<(u64, bool)>,
    /// Numbers setting changes: only the latest one's save result counts.
    setting_gen: u64,
    /// Requests in flight.
    in_flight: usize,
    /// By (team?, lowercase name).
    entries: HashMap<(bool, String), Entry>,
    bytes: usize,
    /// Bumped by every pass that wants pictures (recency for eviction).
    clock: u64,
    /// Bumped when the setting changes or the session ends: older answers are dropped.
    generation: u64,
}

impl Avatars {
    /// The picture of user (or team) `name`, if loaded.
    pub fn get(&self, team: bool, name: &str) -> Option<&image::Handle> {
        match self.entries.get(&(team, name.to_ascii_lowercase()))? {
            Entry::Ready { handle, .. } => Some(handle),
            _ => None,
        }
    }

    /// Forget everything (session end, or the setting turned off).
    pub fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
        self.in_flight = 0;
        self.generation += 1;
    }

    /// The checkbox: the value being saved, else the saved one.
    pub fn checked(&self) -> bool {
        self.saving.map(|(_, on)| on).or(self.shown).unwrap_or(false)
    }

    fn store(&mut self, team: bool, name: String, img: Option<Image>) {
        let entry = match img {
            Some(mut i) if i.width > 0 && i.height > 0 && i.rgba.len() == (i.width * i.height * 4) as usize => {
                mask(&mut i, team);
                let bytes = i.rgba.len();
                self.bytes += bytes;
                Entry::Ready { handle: image::Handle::from_rgba(i.width, i.height, i.rgba), bytes, used: self.clock }
            }
            _ => Entry::Missing,
        };
        if let Some(Entry::Ready { bytes, .. }) = self.entries.insert((team, name), entry) {
            self.bytes -= bytes;
        }
        self.evict();
    }

    /// Drop the least recently wanted pictures beyond the budget. The budget always holds:
    /// if even pictures wanted by the latest pass must go, they become letters (not fetched
    /// again this session, so no fetch loop either).
    fn evict(&mut self) {
        while self.bytes > MAX_BYTES {
            let oldest = self
                .entries
                .iter()
                .filter_map(|(k, e)| match e {
                    Entry::Ready { used, .. } => Some((*used, k.clone())),
                    _ => None,
                })
                .min();
            let Some((used, k)) = oldest else { break };
            let keep_letter = used >= self.clock;
            if let Some(Entry::Ready { bytes, .. }) = self.entries.remove(&k) {
                self.bytes -= bytes;
            }
            if keep_letter {
                self.entries.insert(k, Entry::Missing);
            }
        }
    }
}

/// Round the picture's corners in its pixels (the software renderer draws images square): a
/// circle for users, a rounded square (radius a quarter of the side) for teams, antialiased.
fn mask(i: &mut Image, team: bool) {
    let (w, h) = (i.width as f32, i.height as f32);
    let r = if team { w.min(h) / 4.0 } else { w.min(h) / 2.0 };
    for y in 0..i.height {
        for x in 0..i.width {
            let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
            // Distance outside the rounded rectangle's corner circles.
            let cx = px.clamp(r, w - r);
            let cy = py.clamp(r, h - r);
            let d = ((px - cx).powi(2) + (py - cy).powi(2)).sqrt();
            let cover = (r - d + 0.5).clamp(0.0, 1.0);
            if cover < 1.0 {
                let a = &mut i.rgba[((y * i.width + x) * 4 + 3) as usize];
                *a = (*a as f32 * cover).round() as u8;
            }
        }
    }
}

impl App {
    /// A user's (or, `team`, a team's) avatar: the picture if loaded, else the letter.
    pub(crate) fn avatar<'a>(&self, name: &str, size: f32, team: bool) -> crate::view::El<'a> {
        match self.avatars.get(team, name) {
            Some(h) => {
                let radius = if team { size / 4.0 } else { size / 2.0 };
                image(h.clone()).width(size).height(size).border_radius(radius).into()
            }
            None => crate::view::letter_avatar(self.pal(), name, size, team),
        }
    }

    /// The names whose pictures are on screen or about to be: us, the inbox rows in and
    /// within a screen of the view, the thread rows laid out (and their reply quotes), the
    /// info panel's first members (or a chat's participants), the open conversation's bots,
    /// the people found and picked in "New chat", the search sender chips and visible menu
    /// rows, and an open profile.
    fn wanted_avatars(&self) -> HashSet<(bool, String)> {
        let mut out = HashSet::new();
        let mut add = |team: bool, n: &str| {
            if !n.is_empty() {
                out.insert((team, n.to_ascii_lowercase()));
            }
        };
        add(false, &self.me);
        if let Some(convs) = self.inbox.data.as_deref() {
            let (top, h) = self.inbox_view;
            let h = if h > 0.0 { h } else { 1000.0 };
            let (lo, hi) = (top - h, top + 2.0 * h);
            let near = |y: f32, rh: f32| y + rh > lo && y < hi;
            let (small, teams) = self.inbox_groups(convs);
            let mut y = 0.0;
            for c in small {
                if near(y, SMALL_ROW) {
                    let (team, name, second) = self.row_avatar(c);
                    add(team, name);
                    if let Some(name) = second { add(false, name); }
                }
                y += SMALL_ROW;
            }
            if !teams.is_empty() {
                y += BIG_HEADING;
            }
            for (team, chans) in teams {
                if near(y, TEAM_ROW) {
                    add(true, team);
                }
                y += TEAM_ROW + CHANNEL_ROW * chans.len() as f32;
            }
        }
        if let Some(t) = self.selected.as_ref().and_then(|s| self.threads.get(s)) {
            for i in t.render_range() {
                if let Some(m) = t.row_msg(i) {
                    add(false, &m.sender);
                    if let Some((who, _)) = m.reply_to.as_ref().and_then(|r| r.parent.as_ref()) {
                        add(false, who);
                    }
                }
            }
        }
        if self.people.tab == Tab::Chat && let Some(info) = &self.info {
            if let Some(team) = &info.team { add(true, team); }
            match info.tab {
                InfoTab::Members if info.team.is_some() => {
                    if let Some(Ok(members)) = &info.channel_members {
                        members.iter().take(MEMBERS).for_each(|member| add(false, &member.username));
                    }
                }
                InfoTab::Members => {
                    if let Some(c) = self.conv(&info.conv) {
                        c.participants.iter().take(MEMBERS).for_each(|u| add(false, u));
                    }
                }
                InfoTab::Team => {
                    if let Some(Ok(team)) = &info.team_info {
                        team.members.iter().take(MEMBERS).for_each(|member| add(false, &member.username));
                    }
                }
                _ => {}
            }
        }
        // The visible suggestion rows use the same picture preference and letter fallback.
        if let Some(conv) = &self.selected {
            for username in self.mention_visible_names(conv) {
                add(false, &username);
            }
        }
        // The bots whose commands the composer suggests in the open conversation.
        if let Some(b) = self.selected.as_ref().and_then(|s| self.bot_cmds.get(s)) {
            b.commands.iter().for_each(|c| add(false, &c.bot));
        }
        // "New chat" (and new groups): the search results and the people picked.
        if let Some(n) = &self.new_chat {
            n.picked.iter().for_each(|u| add(false, u));
            n.results.iter().flatten().for_each(|h| add(false, &h.username));
        }
        // Search selectors use the same visible window as their virtualized dropdown.
        // Opening a menu must not request every locally known person's picture.
        if let Some(search) = self.search.as_ref().filter(|s| self.selected.as_ref() == Some(&s.conv)) {
            for name in self.search_selected_senders(&search.from) {
                add(false, &name);
            }
            if search.from_open {
                for name in self.search_sender_window(Some(&search.conv), &search.from, search.from_scroll) {
                    add(false, &name);
                }
            }
        }
        if self.all_options_visible() {
            for name in self.search_selected_senders(&self.all_from) {
                add(false, &name);
            }
            if self.all_from_open {
                for name in self.search_sender_window(None, &self.all_from, self.all_from_scroll) {
                    add(false, &name);
                }
            }
        }
        if let Some(p) = &self.people.profile {
            add(false, &p.username);
            if let Some(list) = &p.follows.list {
                list.visible().iter().for_each(|user| add(false, &user.username));
            }
        }
        out
    }

    /// Request the pictures wanted and not known yet, in batches, at most [`MAX_IN_FLIGHT`]
    /// at a time (the rest when one finishes), if pictures are shown.
    pub(super) fn want_avatars(&mut self) -> Task<Msg> {
        if !self.foreground || self.suspended || self.avatars.shown != Some(true) || self.avatars.saving.is_some() || self.session.is_none() {
            return Task::none();
        }
        let wanted = self.wanted_avatars();
        self.avatars.clock += 1;
        let clock = self.avatars.clock;
        let mut new: [Vec<String>; 2] = [Vec::new(), Vec::new()];
        for (team, name) in wanted {
            match self.avatars.entries.get_mut(&(team, name.clone())) {
                Some(Entry::Ready { used, .. }) => *used = clock,
                Some(_) => {}
                None => new[usize::from(team)].push(name),
            }
        }
        let g = self.avatars.generation;
        let mut tasks = Vec::new();
        for (team, mut names) in [(false, std::mem::take(&mut new[0])), (true, std::mem::take(&mut new[1]))] {
            names.sort();
            for chunk in names.chunks(BATCH) {
                if self.avatars.in_flight >= MAX_IN_FLIGHT {
                    break;
                }
                for n in chunk {
                    self.avatars.entries.insert((team, n.clone()), Entry::Pending);
                }
                self.avatars.in_flight += 1;
                let chunk = chunk.to_vec();
                let fut = self.backend.avatars(team, chunk.clone());
                tasks.push(self.spawn(fut, move |r| Data::Avatars(g, team, chunk, r)));
            }
        }
        Task::batch(tasks)
    }

    /// Pictures arrived (or their lookup failed: the letters stay).
    pub(super) fn avatars_loaded(&mut self, g: u64, team: bool, names: Vec<String>, r: Res<Vec<(String, Option<Image>)>>) {
        if g != self.avatars.generation {
            return;
        }
        self.avatars.in_flight = self.avatars.in_flight.saturating_sub(1);
        match r {
            Ok(list) => {
                let mut got: HashMap<String, Option<Image>> =
                    list.into_iter().map(|(n, i)| (n.to_ascii_lowercase(), i)).collect();
                for n in names {
                    let img = got.remove(&n).flatten();
                    self.avatars.store(team, n, img);
                }
            }
            // Logged by the backend (by kind); not retried this session.
            Err(_) => names.into_iter().for_each(|n| self.avatars.store(team, n, None)),
        }
    }

    /// Settings → "Show profile pictures". Off stops at once (no new requests; the backend
    /// cancels those under way). On starts requests only once the setting is saved, so the
    /// backend never answers a request with "turned off" meanwhile.
    pub(super) fn set_avatars_shown(&mut self, on: bool) -> Task<Msg> {
        if self.avatars.saving.is_some() {
            return Task::none();
        }
        self.avatars.setting_gen += 1;
        let n = self.avatars.setting_gen;
        self.avatars.saving = Some((n, on));
        self.avatars.clear();
        if !on {
            self.avatars.shown = Some(false);
        }
        self.spawn(self.backend.set_avatars_shown(on), move |r| Data::AvatarsSaved(n, on, r))
    }

    /// The setting change numbered `n` was saved (or not).
    pub(super) fn avatars_saved(&mut self, n: u64, on: bool, r: Res<()>) -> Task<Msg> {
        if self.avatars.saving.is_none_or(|(k, _)| k != n) {
            return Task::none();
        }
        self.avatars.saving = None;
        match r {
            Ok(()) => {
                self.avatars.shown = Some(on);
                self.want_avatars()
            }
            Err(e) => {
                // What the vault holds now is not known: read it again (nothing is requested
                // meanwhile).
                self.avatars.shown = None;
                self.banner = Some(format!("Couldn't change the profile picture setting: {e}"));
                self.spawn(self.backend.avatars_shown(), Data::AvatarsShown)
            }
        }
    }

    /// The setting, loaded (at the session's start, or again after a failed save).
    pub(super) fn avatars_setting(&mut self, r: Res<bool>) -> Task<Msg> {
        if self.avatars.shown.is_some() || self.avatars.saving.is_some() {
            return Task::none();
        }
        // Unknown (an error): off, nothing requested.
        self.avatars.shown = Some(r.unwrap_or(false));
        self.want_avatars()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{Account, FollowData, Handle, PeopleData, PeopleMsg, ProfileFollowMsg};
    use crate::backend::{ConvId, ConvSummary, FollowDirection, FollowUser};

    fn app() -> App {
        let (mut a, _) = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        let _ = a.enter_main(Account { username: "me".into() });
        a
    }

    #[test]
    fn follow_list_avatars_are_limited_to_the_visible_page_and_respect_the_picture_setting() {
        let mut app = app();
        drop(app.on_people(PeopleMsg::OpenProfile("profile_target".into())));
        let context = app.people.profile.as_ref().unwrap().context;
        drop(app.on_people(PeopleMsg::Follows(ProfileFollowMsg::Open(context,FollowDirection::Followers))));
        let request = app.people.profile.as_ref().unwrap().follows.list.as_ref().unwrap().request;
        let users = (0..100).map(|n|FollowUser { username:format!("person{n:03}"),full_name:String::new() }).collect();
        drop(app.on_people_data(PeopleData::Follows(FollowData::List(context,request,FollowDirection::Followers,Ok(users)))));
        let names = app.wanted_avatars();
        assert!(names.contains(&(false,"person000".into())) && names.contains(&(false,"person039".into())));
        assert!(!names.contains(&(false,"person040".into())));
        app.avatars.shown = Some(false);
        assert_eq!(app.want_avatars().units(),0);
        drop(app.on_people(PeopleMsg::Follows(ProfileFollowMsg::Page(context,request,40))));
        let names = app.wanted_avatars();
        assert!(!names.contains(&(false,"person000".into())));
        assert!(names.contains(&(false,"person040".into())) && names.contains(&(false,"person079".into())));
        assert!(!names.contains(&(false,"person080".into())));
        assert_eq!(pending(&app),0);
    }

    fn mention_app() -> (App, ConvId) {
        let mut a = app();
        let mut c = dm(0);
        c.is_team = true;
        c.name = "mention_team".into();
        c.channel = Some("general".into());
        let id = c.id.clone();
        a.inbox.data = Some(vec![c]);
        a.selected = Some(id.clone());
        a.mention_members.insert(id.clone(), crate::app::mentions::Members::Ready(
            (0..100).map(|i| format!("person{i:03}")).collect()));
        a.set_draft(&id, "@");
        a.avatars.shown = Some(true);
        (a, id)
    }

    fn finish_picture_requests(a: &mut App) {
        let generation = a.avatars.generation;
        for team in [false, true] {
            let mut names: Vec<_> = a.avatars.entries.iter().filter_map(|((t, n), e)|
                (*t == team && matches!(e, Entry::Pending)).then_some(n.clone())).collect();
            names.sort();
            for names in names.chunks(BATCH) {
                a.avatars_loaded(generation, team, names.to_vec(), Ok(Vec::new()));
            }
        }
        assert_eq!(a.avatars.in_flight, 0);
    }

    #[test]
    fn scrolling_or_keyboard_selection_requests_the_visible_mention_pictures_immediately() {
        use crate::app::SuggestMsg;
        for keyboard in [false, true] {
            let (mut a, id) = mention_app();
            drop(a.want_avatars());
            finish_picture_requests(&mut a);
            // Metadata remains pending, so a later name response cannot mask a missing
            // picture request from the scrolling/selection action itself.
            drop(a.load_mention_names());
            let event = if keyboard { SuggestMsg::Move(false) } else { SuggestMsg::Scrolled(75.0 * 32.0) };
            drop(a.update(Msg::Suggest(event)));
            let target = if keyboard { "person099" } else { "person075" };
            assert!(matches!(a.avatars.entries.get(&(false, target.into())), Some(Entry::Pending)),
                "the newly visible member's picture must be requested before optional names finish");
            let visible = a.mention_visible_names(&id);
            assert!(visible.contains(&target.to_string()));
            let wanted = a.wanted_avatars();
            assert!(visible.iter().all(|n| wanted.contains(&(false, n.clone()))));
            assert!(!wanted.contains(&(false, "person020".into())));
            assert!(pending(&a) <= 14, "only the new viewport and its margin are requested");
        }
    }

    #[test]
    fn mention_picture_scrolling_respects_preference_and_account_visibility() {
        use crate::app::SuggestMsg;
        for state in [0, 1, 2] {
            let (mut a, _) = mention_app();
            match state {
                0 => a.avatars.shown = Some(false),
                1 => a.foreground = false,
                _ => a.end_session(),
            }
            drop(a.update(Msg::Suggest(SuggestMsg::Scrolled(75.0 * 32.0))));
            assert_eq!(pending(&a), 0);
            assert_eq!(a.avatars.in_flight, 0);
        }
    }

    fn dm(i: usize) -> ConvSummary {
        let name = format!("u{i}");
        let mut c = crate::app::links::tests::conv(&name, false, None, &["me", &name]);
        c.id = ConvId(format!("c{i}"));
        c.last_ts = 1_000_000 - i as i64;
        c
    }

    fn pending(a: &App) -> usize {
        a.avatars.entries.values().filter(|e| matches!(e, Entry::Pending)).count()
    }

    #[test]
    fn conversation_pictures_use_distinct_other_members_and_preserve_single_and_team_avatars() {
        let a = app();
        let mut conversation = dm(0);
        assert_eq!(a.row_avatar(&conversation), (false, "u0", None));
        conversation.participants = vec!["ME".into(), "alice".into(), "ALICE".into(), "bob".into(), "carol".into()];
        assert_eq!(a.row_avatar(&conversation), (false, "alice", Some("bob")));
        conversation.participants = vec!["me".into()];
        conversation.name = "me".into();
        assert_eq!(a.row_avatar(&conversation), (false, "me", None));
        conversation.is_team = true;
        conversation.name = "the_team".into();
        conversation.participants = vec!["alice".into(), "bob".into()];
        assert_eq!(a.row_avatar(&conversation), (true, "the_team", None));
        // A summary that failed has no participants: the chat name lists the writers.
        conversation.is_team = false;
        conversation.participants.clear();
        for (name, want) in [
            ("me,alice", ("alice", None)),
            ("alice,ME,bob#reader", ("alice", Some("bob"))),
            ("alice,me (conflicted copy 2019-01-01 #1)", ("alice", None)),
        ] {
            conversation.name = name.into();
            assert_eq!(a.row_avatar(&conversation), (false, want.0, want.1), "{name}");
        }
    }

    #[test]
    fn group_avatar_requests_include_both_visible_people_but_no_third_or_distant_member() {
        let mut a = app();
        a.inbox.data = Some((0..5000).map(|i| {
            let mut conversation = dm(i);
            conversation.participants = vec!["me".into(), format!("u{i}a"), format!("u{i}b"), format!("u{i}c")];
            conversation
        }).collect());
        a.inbox_view = (56.0 * 1000.0, 560.0);
        let wanted = a.wanted_avatars();
        for name in ["u1000a", "u1000b"] { assert!(wanted.contains(&(false, name.into()))); }
        for name in ["u1000c", "u0a", "u0b"] { assert!(!wanted.contains(&(false, name.into()))); }
        assert!(wanted.len() <= 1 + 2 * 32, "only the existing near-viewport rows are requested");
        a.avatars.shown = Some(false);
        assert_eq!(a.want_avatars().units(), 0);
        assert_eq!(pending(&a), 0);
        a.avatars.shown = Some(true);
        drop(a.want_avatars());
        assert_eq!(pending(&a), wanted.len());
        assert!(a.avatars.in_flight <= MAX_IN_FLIGHT);
    }

    #[test]
    fn hidden_accounts_wait_until_selected_before_fetching_pictures() {
        let mut a = app();
        a.avatars.shown = Some(true);
        a.inbox.data = Some(vec![dm(1)]);
        a.inbox_view = (0.0, 560.0);
        a.foreground = false;
        assert_eq!(a.want_avatars().units(), 0);
        assert_eq!(a.avatars.in_flight, 0);
        drop(a.set_foreground(true, false));
        assert!(a.avatars.in_flight > 0);
    }

    /// Only the inbox rows near the view are wanted, and at most `MAX_IN_FLIGHT` requests run;
    /// the rest follow as those finish.
    #[test]
    fn visible_rows_only_with_one_shared_limit() {
        let mut a = app();
        a.inbox.data = Some((0..5000).map(dm).collect());
        a.inbox_view = (56.0 * 1000.0, 560.0);
        let wanted = a.wanted_avatars();
        // 10 rows in view, a screen above and two below (rows overlapping the edges too).
        assert!(wanted.len() <= 1 + 32, "{}", wanted.len());
        assert!(wanted.contains(&(false, "u1000".into())) && !wanted.contains(&(false, "u0".into())));
        a.avatars.shown = Some(true);
        a.inbox_view = (0.0, 56.0 * 200.0); // a very tall window: 600 rows near
        let _ = a.want_avatars();
        assert_eq!(a.avatars.in_flight, MAX_IN_FLIGHT);
        assert_eq!(pending(&a), MAX_IN_FLIGHT * BATCH);
        let _ = a.want_avatars();
        assert_eq!(a.avatars.in_flight, MAX_IN_FLIGHT, "no more while those run");
        let g = a.avatars.generation;
        a.avatars_loaded(g, false, vec!["u0".into()], Ok(vec![]));
        let _ = a.want_avatars();
        assert_eq!(a.avatars.in_flight, MAX_IN_FLIGHT, "the next batch follows");
    }

    /// The people found and picked in "New chat", a group chat's participants in the info
    /// panel and the open conversation's bots are wanted; the search results' pictures are
    /// requested as they arrive, under the same setting.
    #[test]
    fn people_search_participants_and_bots_are_wanted() {
        use crate::backend::{BotCommand, BotCommands, UserHit};
        let mut a = app();
        let hit = |u: &str| UserHit { username: u.into(), full_name: None };
        a.new_chat = Some(crate::app::NewChat::default());
        a.new_chat.as_mut().unwrap().results = Some(vec![hit("Found1"), hit("found2")]);
        a.new_chat.as_mut().unwrap().picked = vec!["picked".into()];
        let w = a.wanted_avatars();
        for n in ["found1", "found2", "picked"] {
            assert!(w.contains(&(false, n.into())), "{n}");
        }
        // Off: nothing is requested.
        a.avatars.shown = Some(false);
        let _ = a.want_avatars();
        assert_eq!(pending(&a), 0);
        a.avatars.shown = Some(true);
        let _ = a.want_avatars();
        assert_eq!(pending(&a), 4, "the three and us");
        a.new_chat = None;
        let mut c = dm(1);
        c.participants = vec!["me".into(), "gm1".into(), "gm2".into()];
        let id = c.id.clone();
        a.inbox.data = Some(vec![c]);
        a.selected = Some(id.clone());
        let _ = a.team_update(crate::teams::TeamMsg::ToggleInfo);
        assert!(a.info.is_some());
        a.info.as_mut().unwrap().tab = InfoTab::Members;
        a.bot_cmds.insert(
            id,
            BotCommands {
                commands: vec![BotCommand {
                    bot: "helperbot".into(),
                    name: "help".into(),
                    description: String::new(),
                    usage: String::new(),
                    help: None,
                    listening: true,
                }],
                ..Default::default()
            },
        );
        let w = a.wanted_avatars();
        for n in ["gm1", "gm2", "helperbot"] {
            assert!(w.contains(&(false, n.into())), "{n}");
        }
    }

    fn sender_picker_app() -> (App, ConvId) {
        let mut a = app();
        let mut conversation = dm(0);
        conversation.participants = std::iter::once("me".into())
            .chain((0..5000).map(|i| format!("u{i:05}")))
            .collect();
        let id = conversation.id.clone();
        a.inbox.data = Some(vec![conversation]);
        (a, id)
    }

    #[test]
    fn sender_menu_requests_only_selected_chips_and_its_visible_window() {
        let (mut a, id) = sender_picker_app();
        a.selected = Some(id.clone());
        drop(a.search_update(crate::app::SearchMsg::Toggle));
        let search = a.search.as_mut().unwrap();
        search.from = "u00002".into();
        search.from_open = true;
        search.from_scroll = 32.0 * 1000.0;
        let window = a.search_sender_window(Some(&id), "u00002", 32.0 * 1000.0);
        assert!(!window.is_empty() && window.len() <= 10);
        let wanted = a.wanted_avatars();
        assert!(wanted.contains(&(false, "u00002".into())));
        for name in &window {
            assert!(wanted.contains(&(false, name.clone())), "{name}");
        }
        assert!(!wanted.contains(&(false, "u04000".into())));
        // The menu window, selected chip, ourselves and both people in the group avatar.
        assert!(wanted.len() <= window.len() + 4, "{}", wanted.len());
        a.avatars.shown = Some(true);
        drop(a.want_avatars());
        assert_eq!(pending(&a), wanted.len());

        a.search.as_mut().unwrap().from_open = false;
        let wanted = a.wanted_avatars();
        assert!(wanted.contains(&(false, "u00002".into())));
        assert!(window.iter().all(|n| !wanted.contains(&(false, n.clone()))));
        a.selected = None;
        assert!(!a.wanted_avatars().contains(&(false, "u00002".into())));
    }

    #[test]
    fn global_sender_pictures_follow_full_text_controls_visibility_and_scroll() {
        let (mut a, _) = sender_picker_app();
        a.all_from = "u00002".into();
        a.all_from_open = true;
        a.all_from_scroll = 32.0 * 1000.0;
        assert!(!a.wanted_avatars().contains(&(false, "u00002".into())),
            "conversation-name search does not show message filters");
        a.all_options_open = true;
        let first = a.search_sender_window(None, &a.all_from, a.all_from_scroll);
        let wanted = a.wanted_avatars();
        assert!(wanted.contains(&(false, "u00002".into())));
        assert!(first.iter().all(|n| wanted.contains(&(false, n.clone()))));
        a.all_from_scroll = 32.0 * 2000.0;
        let next = a.search_sender_window(None, &a.all_from, a.all_from_scroll);
        let wanted = a.wanted_avatars();
        assert!(next.iter().all(|n| wanted.contains(&(false, n.clone()))));
        assert!(first.iter().all(|n| !wanted.contains(&(false, n.clone()))));
        assert!(!wanted.contains(&(false, "u04000".into())));
        a.all_options_open = false;
        assert!(!a.wanted_avatars().contains(&(false, "u00002".into())));
    }

    #[test]
    fn sender_picture_requests_respect_privacy_and_retired_sessions() {
        let (mut a, _) = sender_picker_app();
        a.all_options_open = true;
        a.all_from_open = true;
        a.avatars.shown = Some(false);
        assert_eq!(a.want_avatars().units(), 0);
        assert_eq!(pending(&a), 0);
        a.avatars.shown = Some(true);
        drop(a.want_avatars());
        assert!(pending(&a) > 0);
        let generation = a.avatars.generation;
        a.end_session();
        assert_eq!(a.want_avatars().units(), 0);
        a.avatars_loaded(generation, false, vec!["u00001".into()], Ok(vec![("u00001".into(), img(24))]));
        assert!(a.avatars.entries.is_empty(), "late menu pictures stay out of the next session");
    }

    /// Turning pictures on requests nothing until the setting is saved; a stale or failed save
    /// leaves the checkbox with what the vault holds.
    #[test]
    fn setting_saves_are_versioned_and_fetching_waits_for_them() {
        let mut a = app();
        a.inbox.data = Some((0..3).map(dm).collect());
        let _ = a.avatars_setting(Ok(false));
        assert_eq!(a.avatars.shown, Some(false));
        let _ = a.set_avatars_shown(true);
        let first = a.avatars.setting_gen;
        assert!(a.avatars.checked() && pending(&a) == 0, "nothing before the save");
        let _ = a.want_avatars();
        assert_eq!(pending(&a), 0);
        // A second change waits until the accepted save answers.
        assert_eq!(a.set_avatars_shown(false).units(), 0);
        assert!(a.avatars.checked());
        let _ = a.avatars_saved(first, true, Ok(()));
        let _ = a.set_avatars_shown(false);
        let off = a.avatars.setting_gen;
        let _ = a.avatars_saved(first, true, Ok(()));
        assert!(!a.avatars.checked() && pending(&a) == 0);
        let _ = a.avatars_saved(off, false, Ok(()));
        assert_eq!((a.avatars.shown, a.avatars.saving), (Some(false), None));
        // On, saved: now it fetches.
        let _ = a.set_avatars_shown(true);
        let on = a.avatars.setting_gen;
        let _ = a.avatars_saved(on, true, Ok(()));
        assert!(pending(&a) > 0);
        // A failed save: unknown until read back, and nothing requested meanwhile.
        let _ = a.set_avatars_shown(false);
        let n = a.avatars.setting_gen;
        let _ = a.avatars_saved(n, false, Err(crate::backend::BackendError("disk full".into())));
        assert_eq!(a.avatars.shown, None);
        assert!(a.banner.is_some());
        let _ = a.want_avatars();
        assert_eq!(pending(&a), 0);
        let _ = a.avatars_setting(Ok(true));
        assert_eq!(a.avatars.shown, Some(true));
    }

    fn img(side: u32) -> Option<Image> {
        Some(Image { width: side, height: side, rgba: vec![0; (side * side * 4) as usize] })
    }

    #[test]
    fn bounded_by_bytes_least_recently_wanted_first() {
        let mut a = Avatars::default();
        let per = 96 * 96 * 4;
        let fit = MAX_BYTES / per;
        a.clock = 1;
        for i in 0..fit {
            a.store(false, format!("u{i}"), img(96));
        }
        assert_eq!(a.bytes, fit * per);
        // u0 is wanted again; then a new pass stores one more: the least recently wanted
        // goes (not u0).
        a.clock = 2;
        if let Some(Entry::Ready { used, .. }) = a.entries.get_mut(&(false, "u0".into())) {
            *used = 2;
        }
        a.clock = 3;
        a.store(false, "new".into(), img(96));
        assert!(a.bytes <= MAX_BYTES);
        assert!(a.get(false, "u0").is_some() && a.get(false, "new").is_some());
        assert_eq!(a.entries.values().filter(|e| matches!(e, Entry::Ready { .. })).count(), fit);
        // Even pictures of the latest pass go when they alone exceed the budget: they become
        // letters, not fetched again.
        a.clock = 10;
        for i in 0..fit + 5 {
            a.store(false, format!("w{i}"), img(96));
        }
        assert!(a.bytes <= MAX_BYTES);
        assert!(a.entries.values().any(|e| matches!(e, Entry::Missing)));
        // Bad pixel data is a letter avatar.
        a.store(true, "t".into(), Some(Image { width: 2, height: 2, rgba: vec![0; 3] }));
        assert!(a.get(true, "t").is_none());
        a.clear();
        assert_eq!(a.bytes, 0);
    }

    #[test]
    fn channel_member_avatars_do_not_expand_to_the_whole_team_or_hidden_tabs() {
        use crate::backend::{TeamInfo, TeamMember};
        let mut a = app();
        let mut c = dm(1);
        c.is_team = true; c.name = "avatar_team".into(); c.channel = Some("project".into());
        let conv = c.id.clone();
        a.inbox.data = Some(vec![c]); a.selected = Some(conv.clone());
        drop(a.open_info(conv, InfoTab::Members));
        let member = |name: &str| TeamMember { username: name.into(), role: "reader".into(), ..Default::default() };
        let info = a.info.as_mut().unwrap();
        info.channel_members = Some(Ok(vec![member("visible_channel_member")]));
        info.team_info = Some(Ok(TeamInfo { members: vec![member("visible_channel_member"), member("team_only_member")], ..Default::default() }));
        let wanted = a.wanted_avatars();
        assert!(wanted.contains(&(false, "visible_channel_member".into())));
        assert!(!wanted.contains(&(false, "team_only_member".into())));
        a.info.as_mut().unwrap().tab = InfoTab::Team;
        assert!(a.wanted_avatars().contains(&(false, "team_only_member".into())));
        a.info.as_mut().unwrap().tab = InfoTab::Settings;
        assert!(!a.wanted_avatars().contains(&(false, "visible_channel_member".into())));
        a.info.as_mut().unwrap().tab = InfoTab::Members;
        a.people.tab = Tab::Devices;
        assert!(!a.wanted_avatars().contains(&(false, "visible_channel_member".into())));
    }

}
