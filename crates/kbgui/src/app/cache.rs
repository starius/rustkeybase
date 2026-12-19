//! The message cache: its Settings (on/off, size, clear) and the "cache is full" bar.
//!
//! Every status load and change is one versioned request (`cache_gen`): only the answer to the
//! latest is applied. A change (on/off, size, clear) marks the controls busy until it and the
//! status after it answer; loads do not start meanwhile. The status is refreshed on unlock,
//! when Settings → This computer opens, and every [`REFRESH`] while unlocked (quietly: a failed
//! refresh shows nothing), which is what shows or hides the full bar.

use super::*;

/// The Settings page's scrollable ("Increase size" scrolls it to the size control).
pub const SETTINGS_ID: &str = "settings";

/// How often the status is refreshed while unlocked (the core has no change signal). A status
/// is the in-memory manifest's totals: cheap.
pub const REFRESH: Duration = Duration::from_secs(60);

/// The size presets of Settings (bytes).
pub const CAP_PRESETS: [u64; 8] = [256 << 20, 512 << 20, 1 << 30, 2 << 30, 4 << 30, 8 << 30, 16 << 30, 32 << 30];

#[derive(Debug, Clone)]
pub enum CacheMsg {
    /// Settings: a size was picked (bytes). A smaller one asks first.
    SetCap(u64),
    /// The answer to that question: lower it, or keep the size.
    ConfirmCap(bool),
    /// The full bar: open Settings at the size control, or hide the bar for this session.
    Increase,
    Dismiss,
    /// Time to refresh the status.
    Refresh,
}

impl App {
    pub(super) fn on_cache(&mut self, m: CacheMsg) -> Task<Msg> {
        match m {
            CacheMsg::SetCap(cap) => {
                self.cache_cap_confirm = None;
                let Some(c) = &self.cache else { return Task::none() };
                if !self.cache_controls_enabled() || c.cap == cap {
                    return Task::none();
                }
                // Every decrease asks first: what is stored may have grown since the status
                // shown (it is refreshed only now and then).
                if cap < c.cap {
                    self.cache_cap_confirm = Some(cap);
                    return Task::none();
                }
                let fut = self.backend.set_cache_cap(cap);
                return self.cache_change(fut);
            }
            CacheMsg::ConfirmCap(yes) => {
                let cap = self.cache_cap_confirm.take();
                if let (true, Some(cap)) = (yes, cap) {
                    let fut = self.backend.set_cache_cap(cap);
                    return self.cache_change(fut);
                }
            }
            CacheMsg::Increase => {
                self.people.tab = Tab::Settings;
                self.people.section = Section::Storage;
                self.confirm_logout = false;
                let snap = operation::snap_to(SETTINGS_ID, scrollable::RelativeOffset::END);
                return Task::batch([self.load_cache_status(false), snap]);
            }
            CacheMsg::Dismiss => {
                self.cache_notice_hidden = self.cache.as_ref().map(|c| c.full_since);
            }
            CacheMsg::Refresh => {
                // Quiet unless Settings shows the cache (there a failure is worth seeing).
                let shown = self.people.tab == Tab::Settings && self.people.section == Section::Storage;
                return self.load_cache_status(!shown);
            }
        }
        Task::none()
    }

    /// Load the message cache's state; `quiet`: a failure is not shown. Not while a change is
    /// under way (its own status follows it).
    pub(crate) fn load_cache_status(&mut self, quiet: bool) -> Task<Msg> {
        if self.cache_busy {
            return Task::none();
        }
        if !quiet {
            self.cache_error = None;
        }
        self.cache_quiet = quiet;
        self.cache_gen += 1;
        let g = self.cache_gen;
        self.spawn(self.backend.cache_status(), move |r| Data::Cache(g, r))
    }

    /// Run a change of the cache, then load its status (also after a failure: part of it may
    /// have been saved): the controls are busy until then.
    pub(super) fn cache_change(&mut self, fut: crate::backend::BoxFuture<()>) -> Task<Msg> {
        if self.cache_busy {
            return Task::none();
        }
        self.cache_busy = true;
        self.cache_error = None;
        self.cache_quiet = false;
        self.cache_cap_confirm = None;
        self.cache_gen += 1;
        let g = self.cache_gen;
        let backend = self.backend.clone();
        self.spawn(
            async move {
                let change = fut.await;
                (change, backend.cache_status().await)
            },
            move |(change, status)| Data::CacheChanged(g, change, status),
        )
    }

    /// The answer to the latest change: the status after it is shown, and its failure. If the
    /// status could not be loaded, the state is unknown (the controls wait for a reload).
    pub(super) fn on_cache_changed(&mut self, change: Res<()>, status: Res<CacheStatus>) {
        self.cache_busy = false;
        self.cache_quiet = false;
        match status {
            Ok(c) => {
                if !c.full {
                    self.cache_notice_hidden = None;
                }
                self.cache = Some(c);
            }
            Err(_) => self.cache = None,
        }
        self.cache_error = match (change, &self.cache) {
            (Err(e), _) => Some(e.0),
            (Ok(()), None) => Some("Couldn't check the message cache after the change.".into()),
            (Ok(()), Some(_)) => None,
        };
    }

    /// The answer to the latest status load or change.
    pub(super) fn on_cache_status(&mut self, r: Res<CacheStatus>) {
        self.cache_busy = false;
        let quiet = std::mem::take(&mut self.cache_quiet);
        match r {
            Ok(c) => {
                // Hidden until it is no longer full: when it fills up again, it shows again.
                if !c.full {
                    self.cache_notice_hidden = None;
                }
                self.cache = Some(c);
                if !quiet {
                    self.cache_error = None;
                }
            }
            Err(e) if !quiet => self.cache_error = Some(e.0),
            Err(_) => {}
        }
    }

    /// Whether the message cache can be turned on or off, resized or cleared now: its state
    /// is known and no change is under way.
    pub(crate) fn cache_controls_enabled(&self) -> bool {
        !self.cache_busy && self.cache.is_some()
    }

    /// The cache's status while the full bar is shown: it is on and full, and the bar was not
    /// hidden for this time of filling up.
    pub(crate) fn cache_full_notice(&self) -> Option<&CacheStatus> {
        self.cache.as_ref().filter(|c| c.enabled && c.full && self.cache_notice_hidden != Some(c.full_since))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::app;

    fn st(bytes: u64, cap: u64, full_since: Option<i64>) -> CacheStatus {
        CacheStatus { enabled: true, bytes, cap, full: full_since.is_some(), full_since, ..Default::default() }
    }

    fn started() -> App {
        let mut a = app();
        let _ = a.enter_main(Account { username: "me".into() });
        a
    }

    const GIB: u64 = 1 << 30;

    #[test]
    fn returning_to_the_storage_tab_refreshes_usage_without_interrupting_a_change() {
        let mut a = started();
        let switch = |a: &mut App, tab| drop(a.update(Msg::People(PeopleMsg::SetTab(tab))));
        switch(&mut a, Tab::Settings);
        drop(a.update(Msg::People(PeopleMsg::Section(Section::Storage))));
        drop(a.on_data(Data::Cache(a.cache_gen, Ok(st(100, GIB, None)))));
        switch(&mut a, Tab::Chat);
        drop(a.update(Msg::Cache(CacheMsg::Refresh)));
        let quiet = a.cache_gen;
        assert!(a.cache_quiet);

        switch(&mut a, Tab::Settings);
        let visible = a.cache_gen;
        assert!(visible > quiet && !a.cache_quiet);
        drop(a.on_data(Data::Cache(visible, Ok(st(400, GIB, None)))));
        drop(a.on_data(Data::Cache(quiet, Ok(st(200, GIB, None)))));
        assert_eq!(a.cache.as_ref().unwrap().bytes, 400);

        switch(&mut a, Tab::Chat);
        switch(&mut a, Tab::Settings);
        drop(a.on_data(Data::Cache(a.cache_gen, Err(BackendError("storage unavailable".into())))));
        assert_eq!(a.cache_error.as_deref(), Some("storage unavailable"));
        drop(a.update(Msg::ClearCache));
        let change = a.cache_gen;
        switch(&mut a, Tab::Chat);
        switch(&mut a, Tab::Settings);
        assert!(a.cache_busy && a.cache_gen == change);
        drop(a.on_data(Data::CacheChanged(change, Ok(()), Ok(st(0, GIB, None)))));
        assert!(a.cache_controls_enabled());
        assert_eq!(a.cache.as_ref().unwrap().bytes, 0);
    }

    #[test]
    fn size_change_is_one_versioned_request() {
        let mut a = started();
        // Unknown yet: nothing to change.
        let _ = a.on_cache(CacheMsg::SetCap(2 * GIB));
        assert!(!a.cache_busy);
        let _ = a.load_cache_status(false);
        let _ = a.on_data(Data::Cache(a.cache_gen, Ok(st(100 << 20, GIB, None))));
        // Raising: busy until its status answers; an older load's answer is dropped.
        let done = |a: &mut App, change: Res<()>, status: Res<CacheStatus>| {
            let _ = a.on_data(Data::CacheChanged(a.cache_gen, change, status));
        };
        let old = a.cache_gen;
        let _ = a.on_cache(CacheMsg::SetCap(2 * GIB));
        assert!(a.cache_busy && !a.cache_controls_enabled());
        assert!(a.cache_cap_confirm.is_none(), "raising asks nothing");
        assert!(a.load_cache_status(true).units() == 0, "no load while a change is under way");
        let _ = a.on_data(Data::Cache(old, Ok(st(0, GIB, None))));
        assert!(a.cache_busy);
        done(&mut a, Ok(()), Ok(st(100 << 20, 2 * GIB, None)));
        assert!(!a.cache_busy);
        assert_eq!(a.cache.as_ref().map(|c| c.cap), Some(2 * GIB));
        // Every decrease asks first, even one above the usage last seen (it may have grown);
        // "no" changes nothing.
        let _ = a.on_cache(CacheMsg::SetCap(GIB));
        assert_eq!(a.cache_cap_confirm, Some(GIB));
        assert!(!a.cache_busy);
        let _ = a.on_cache(CacheMsg::ConfirmCap(false));
        assert!(a.cache_cap_confirm.is_none() && !a.cache_busy);
        // "Yes" lowers it.
        let _ = a.on_cache(CacheMsg::SetCap(256 << 20));
        let _ = a.on_cache(CacheMsg::ConfirmCap(true));
        assert!(a.cache_busy && a.cache_cap_confirm.is_none());
        done(&mut a, Ok(()), Ok(st(100 << 20, 256 << 20, None)));
        assert_eq!(a.cache.as_ref().map(|c| c.cap), Some(256 << 20));
        // A change that fails after saving its cap: the status after it shows what holds, with
        // the error inline, and the controls stay usable.
        let _ = a.on_cache(CacheMsg::SetCap(GIB));
        done(&mut a, Err(BackendError("couldn't evict".into())), Ok(st(100 << 20, GIB, None)));
        assert!(a.cache_controls_enabled());
        assert_eq!(a.cache_error.as_deref(), Some("couldn't evict"));
        assert_eq!(a.cache.as_ref().map(|c| c.cap), Some(GIB));
        // If the status after a change cannot be loaded, the state is unknown: no control
        // shows a stale size; opening the section asks again.
        let _ = a.on_cache(CacheMsg::SetCap(2 * GIB));
        done(&mut a, Err(BackendError("too small".into())), Err(BackendError("locked".into())));
        assert!(a.cache.is_none() && !a.cache_controls_enabled());
        assert_eq!(a.cache_error.as_deref(), Some("too small"));
        let _ = a.on_cache(CacheMsg::SetCap(4 * GIB));
        assert!(!a.cache_busy, "nothing to change while unknown");
        let _ = a.on_cache(CacheMsg::SetCap(GIB));
        let _ = a.load_cache_status(false);
        let _ = a.on_data(Data::Cache(a.cache_gen, Ok(st(100 << 20, 2 * GIB, None))));
        assert!(a.cache_controls_enabled() && a.cache_error.is_none());
        // A successful change whose status cannot be loaded: unknown too, said so.
        let _ = a.on_cache(CacheMsg::SetCap(4 * GIB));
        done(&mut a, Ok(()), Err(BackendError("locked".into())));
        assert!(a.cache.is_none() && a.cache_error.is_some());
    }

    #[test]
    fn full_bar_shows_hides_and_comes_back() {
        let mut a = started();
        let shown = |a: &App| a.cache_full_notice().is_some();
        let answer = |a: &mut App, s| {
            let _ = a.load_cache_status(true);
            let _ = a.on_data(Data::Cache(a.cache_gen, Ok(s)));
        };
        // Room: nothing.
        answer(&mut a, st(100, GIB, None));
        assert!(!shown(&a));
        // Full: shown.
        answer(&mut a, st(GIB / 10 * 9, GIB, Some(1)));
        assert!(shown(&a));
        // Dismissed: hidden while it stays full.
        let _ = a.on_cache(CacheMsg::Dismiss);
        assert!(!shown(&a));
        answer(&mut a, st(GIB / 10 * 9, GIB, Some(1)));
        assert!(!shown(&a));
        // No longer full, then full again: shown again.
        answer(&mut a, st(100, 2 * GIB, None));
        assert!(!shown(&a));
        answer(&mut a, st(2 * GIB, 2 * GIB, Some(9)));
        assert!(shown(&a));
        // Full again with a new time even if the not-full answer was missed: shown again.
        let _ = a.on_cache(CacheMsg::Dismiss);
        answer(&mut a, st(2 * GIB, 2 * GIB, Some(12)));
        assert!(shown(&a));
        // A failed quiet refresh changes nothing and shows no error.
        let _ = a.load_cache_status(true);
        let _ = a.on_data(Data::Cache(a.cache_gen, Err(BackendError("locked".into()))));
        assert!(shown(&a) && a.cache_error.is_none());
        // Turned off: nothing.
        answer(&mut a, CacheStatus { enabled: false, ..Default::default() });
        assert!(!shown(&a));
        // A new session (a restart or unlock) shows it again if still full.
        answer(&mut a, st(GIB, GIB, Some(20)));
        let _ = a.on_cache(CacheMsg::Dismiss);
        a.end_session();
        let _ = a.enter_main(Account { username: "me".into() });
        answer(&mut a, st(GIB, GIB, Some(20)));
        assert!(shown(&a));
    }

    #[test]
    fn increase_opens_the_size_control() {
        let mut a = started();
        let _ = a.load_cache_status(true);
        let _ = a.on_data(Data::Cache(a.cache_gen, Ok(st(GIB, GIB, Some(1)))));
        let _ = a.on_cache(CacheMsg::Increase);
        assert_eq!((a.people.tab, a.people.section), (Tab::Settings, Section::Storage));
        assert!(a.cache_full_notice().is_some(), "the bar stays until it is no longer full");
    }
}
