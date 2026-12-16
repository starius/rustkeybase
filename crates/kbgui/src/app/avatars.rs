//! Profile pictures of users and teams, in memory only: looked up in batches for the names
//! on screen (inbox, the open thread, its members, an open profile), never blocking anything:
//! the letter avatar shows until a picture arrives, and stays if there is none or it fails.
//! A bounded cache (by pixel bytes) drops the pictures wanted least recently. With Settings →
//! "Show profile pictures" off, nothing is requested at all.

use std::collections::{HashMap, HashSet};

use iced::Task;
use iced::widget::image;

use super::{App, Data, Msg, Res};
use crate::backend::Image;

/// Pixel bytes kept (a 96x96 picture takes 36 KiB: about 680 pictures).
const MAX_BYTES: usize = 24 << 20;
/// Names per request (the backend batches lookups by its own limit too).
const BATCH: usize = 50;

enum Entry {
    Pending,
    /// No picture, or it failed: the letter avatar.
    Missing,
    Ready { handle: image::Handle, bytes: usize, used: u64 },
}

#[derive(Default)]
pub struct Avatars {
    /// The setting; `None` until loaded (nothing is requested meanwhile).
    pub shown: Option<bool>,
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
        self.generation += 1;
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

    /// Drop the least recently wanted pictures beyond the budget (never those wanted by the
    /// latest pass, so what is on screen is not fetched again and again).
    fn evict(&mut self) {
        while self.bytes > MAX_BYTES {
            let oldest = self
                .entries
                .iter()
                .filter_map(|(k, e)| match e {
                    Entry::Ready { used, .. } if *used < self.clock => Some((*used, k.clone())),
                    _ => None,
                })
                .min();
            let Some((_, k)) = oldest else { break };
            if let Some(Entry::Ready { bytes, .. }) = self.entries.remove(&k) {
                self.bytes -= bytes;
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

    /// The names whose pictures are on screen or about to be: us, the inbox (teams, and the
    /// people of 1:1 and group chats), the open thread's senders, the info panel's members and
    /// an open profile.
    fn wanted_avatars(&self) -> HashSet<(bool, String)> {
        let mut out = HashSet::new();
        let mut user = |n: &str| {
            if !n.is_empty() {
                out.insert((false, n.to_ascii_lowercase()));
            }
        };
        user(&self.me);
        let mut teams = HashSet::new();
        for c in self.inbox.data.iter().flatten() {
            if c.is_team {
                teams.insert(c.name.to_ascii_lowercase());
            } else {
                c.participants.iter().for_each(|p| user(p));
            }
        }
        if let Some(t) = self.selected.as_ref().and_then(|s| self.threads.get(s)) {
            t.msgs.data.iter().flatten().for_each(|m| user(&m.sender));
        }
        if let Some(Ok(ti)) = self.info.as_ref().and_then(|i| i.team_info.as_ref()) {
            ti.members.iter().for_each(|m| user(&m.username));
        }
        if let Some(p) = &self.people.profile {
            user(&p.username);
        }
        out.extend(teams.into_iter().map(|t| (true, t)));
        out
    }

    /// Request the pictures wanted and not known yet (in batches), if pictures are shown.
    pub(super) fn want_avatars(&mut self) -> Task<Msg> {
        if self.avatars.shown != Some(true) || self.session.is_none() {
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
                None => {
                    self.avatars.entries.insert((team, name.clone()), Entry::Pending);
                    new[usize::from(team)].push(name);
                }
            }
        }
        let g = self.avatars.generation;
        let mut tasks = Vec::new();
        for (team, mut names) in [(false, std::mem::take(&mut new[0])), (true, std::mem::take(&mut new[1]))] {
            names.sort();
            for chunk in names.chunks(BATCH) {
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

    /// Settings → "Show profile pictures".
    pub(super) fn set_avatars_shown(&mut self, on: bool) -> Task<Msg> {
        self.avatars.clear();
        self.avatars.shown = Some(on);
        let save = self.spawn(self.backend.set_avatars_shown(on), |_| Data::Done);
        Task::batch([save, self.want_avatars()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // other than u0 goes.
        a.clock = 2;
        if let Some(Entry::Ready { used, .. }) = a.entries.get_mut(&(false, "u0".into())) {
            *used = 2;
        }
        a.clock = 3;
        a.store(false, "new".into(), img(96));
        assert!(a.bytes <= MAX_BYTES);
        assert!(a.get(false, "u0").is_some() && a.get(false, "new").is_some());
        assert_eq!(a.entries.values().filter(|e| matches!(e, Entry::Ready { .. })).count(), fit);
        // Bad pixel data is a letter avatar.
        a.store(true, "t".into(), Some(Image { width: 2, height: 2, rgba: vec![0; 3] }));
        assert!(a.get(true, "t").is_none());
        a.clear();
        assert_eq!(a.bytes, 0);
    }
}
