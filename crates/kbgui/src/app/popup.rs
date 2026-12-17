//! The app's own notification popups, for desktops without a notification service (or when
//! chosen in Settings): small undecorated always-on-top windows stacked in the top-right corner
//! of the screen. Each shows what the privacy setting allows, hides itself after a few seconds
//! (not while the pointer is on it), and opens its conversation when clicked. Their text is
//! wiped when they go; nothing is shown while the app is locked.

use std::time::Duration;

use iced::{Point, Size, Task, window};
use zeroize::Zeroizing;

use super::{App, Msg};
use crate::backend::ConvId;

/// Popups shown at once; a new one replaces the oldest.
pub const MAX: usize = 3;
pub const SIZE: Size = Size::new(340.0, 76.0);
/// From the screen's edges.
const MARGIN: f32 = 16.0;
/// Between stacked popups.
const GAP: f32 = 8.0;
/// How long a popup stays.
pub const SHOW: Duration = Duration::from_secs(5);
/// How long it stays after the pointer leaves it.
const LINGER: Duration = Duration::from_secs(2);

pub struct Popup {
    pub window: window::Id,
    /// Its place in the stack (0: the top).
    slot: usize,
    pub conv: ConvId,
    pub title: Zeroizing<String>,
    pub body: Zeroizing<String>,
    pub hovered: bool,
    /// Bumped whenever its hiding is rescheduled: only the latest timer counts.
    timer: u64,
}

#[derive(Debug, Clone)]
pub enum PopupMsg {
    /// Its window exists now (it may have been closed before: then it goes at once).
    Opened(window::Id),
    Expire(window::Id, u64),
    Hover(window::Id, bool),
    Open(window::Id),
}

/// The top-left corner of a popup in stack slot `K`, given its size and the screen's
/// (logical) size. A function per slot: window positions are plain function pointers.
fn slot_position<const K: usize>(popup: Size, screen: Size) -> Point {
    position(K, popup, screen)
}

fn position(slot: usize, popup: Size, screen: Size) -> Point {
    Point::new(
        (screen.width - popup.width - MARGIN).max(0.0),
        MARGIN + slot as f32 * (popup.height + GAP),
    )
}

const SLOTS: [fn(Size, Size) -> Point; MAX] = [slot_position::<0>, slot_position::<1>, slot_position::<2>];

fn settings(slot: usize) -> window::Settings {
    window::Settings {
        size: SIZE,
        position: window::Position::SpecificWith(SLOTS[slot]),
        resizable: false,
        decorations: false,
        level: window::Level::AlwaysOnTop,
        platform_specific: window::settings::PlatformSpecific {
            application_id: "rustkeybase".into(),
            // X11: not managed by the window manager, so it takes no focus from the app the
            // user is typing in and stays where it is put (Wayland places windows itself).
            override_redirect: true,
        },
        ..window::Settings::default()
    }
}

fn expire(window: window::Id, timer: u64, after: Duration) -> Task<Msg> {
    Task::perform(async move { tokio::time::sleep(after).await }, move |_| Msg::Popup(PopupMsg::Expire(window, timer)))
}

impl App {
    /// Show a popup for a new message in `conv`.
    pub(super) fn popup(&mut self, conv: ConvId, title: String, body: String) -> Task<Msg> {
        let mut tasks = Vec::new();
        if self.popups.len() >= MAX {
            let old = self.popups.remove(0);
            tasks.push(window::close(old.window));
        }
        let slot = (0..MAX).find(|s| self.popups.iter().all(|p| p.slot != *s)).unwrap_or(0);
        let (id, open) = window::open(settings(slot));
        self.popups.push(Popup {
            window: id,
            slot,
            conv,
            title: Zeroizing::new(title),
            body: Zeroizing::new(body),
            hovered: false,
            timer: 0,
        });
        tasks.push(open.map(|id| Msg::Popup(PopupMsg::Opened(id))));
        tasks.push(expire(id, 0, SHOW));
        Task::batch(tasks)
    }

    pub(super) fn on_popup(&mut self, m: PopupMsg) -> Task<Msg> {
        match m {
            // Closed (expired, replaced, locked) before its window was made: a close asked then
            // may have found no window, so it goes now, never left on screen untracked.
            PopupMsg::Opened(id) if self.popup_of(id).is_none() => return window::close(id),
            PopupMsg::Opened(_) => {}
            PopupMsg::Expire(id, timer) => {
                if self.popups.iter().any(|p| p.window == id && p.timer == timer && !p.hovered) {
                    return self.close_popup(id);
                }
            }
            PopupMsg::Hover(id, on) => {
                if let Some(p) = self.popups.iter_mut().find(|p| p.window == id) {
                    p.hovered = on;
                    p.timer += 1;
                    if !on {
                        return expire(id, p.timer, LINGER);
                    }
                }
            }
            PopupMsg::Open(id) => {
                let Some(conv) = self.popups.iter().find(|p| p.window == id).map(|p| p.conv.clone()) else {
                    return Task::none();
                };
                // It and the others of that conversation.
                let same: Vec<_> = self.popups.iter().filter(|p| p.conv == conv).map(|p| p.window).collect();
                let close = Task::batch(same.into_iter().map(|w| self.close_popup(w)).collect::<Vec<_>>());
                let main = self.main_window;
                let select = self.update(Msg::Select(conv));
                return Task::batch([close, select, window::minimize(main, false), window::gain_focus(main)]);
            }
        }
        Task::none()
    }

    /// Close the popups of the conversation open in the focused main window.
    pub(super) fn drop_seen_popups(&mut self) -> Task<Msg> {
        let Some(open) = self.selected.as_ref().filter(|_| self.focused && self.session.is_some()) else {
            return Task::none();
        };
        let seen: Vec<window::Id> = self.popups.iter().filter(|p| &p.conv == open).map(|p| p.window).collect();
        Task::batch(seen.into_iter().map(|w| self.close_popup(w)).collect::<Vec<_>>())
    }

    pub(super) fn close_popup(&mut self, id: window::Id) -> Task<Msg> {
        self.popups.retain(|p| p.window != id);
        window::close(id)
    }

    /// Begin an orderly exit: invalidate notifications, wipe popup content and finish
    /// secret clipboard checks before exiting (with the existing bounded quit grace).
    pub(super) fn close_main_window(&mut self) -> Task<Msg> {
        if self.secret_clip.closing {
            return Task::none();
        }
        let notifications = self.notify_policy_changed();
        let close = self.close_requested();
        Task::batch([notifications, close])
    }

    /// A window closed: the main one still runs the clipboard exit guard; a popup is forgotten.
    pub(super) fn window_closed(&mut self, id: window::Id) -> Task<Msg> {
        if id == self.main_window {
            return self.close_main_window();
        }
        self.popups.retain(|p| p.window != id);
        Task::none()
    }

    /// Close every popup (lock, logout): their text goes with them.
    pub(super) fn close_popups(&mut self) -> Task<Msg> {
        Task::batch(self.popups.drain(..).map(|p| window::close(p.window)).collect::<Vec<_>>())
    }

    pub fn popup_of(&self, id: window::Id) -> Option<&Popup> {
        self.popups.iter().find(|p| p.window == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Data;
    use crate::app::links::tests::conv;
    use crate::backend::*;

    fn app(level: NotifyLevel, via: NotifyVia) -> App {
        let (mut a, _) = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        let _ = a.enter_main(Account { username: "me".into() });
        a.inbox.data = Some(vec![conv("alice", false, None, &["alice", "me"]), conv("team", true, Some("general"), &[])]);
        a.notify = Some(level);
        a.notify_via = Some(via);
        a
    }

    fn says(a: &mut App, conv: &str, id: MsgId, text: &str) {
        let m = msg(id, text);
        let g = a.session.as_ref().unwrap().generation;
        let _ = a.update(Msg::Data(g, Box::new(Data::Event(Event::NewMessage(ConvId(conv.into()), m)))));
    }

    fn msg(id: MsgId, text: &str) -> ChatMessage {
        ChatMessage {
            id,
            sender: "alice".into(),
            sender_device: String::new(),
            outbox_id: None,
            ts: 1,
            body: Body::Text(text.into()),
            edited: false,
            verification: Verification::Verified,
            reactions: vec![],
            reply_to: None,
            explode: None,
            sender_is_bot: false,
            bot: None,
        }
    }

    fn shown(a: &App) -> Vec<(String, String)> {
        a.popups.iter().map(|p| (p.title.to_string(), p.body.to_string())).collect()
    }

    #[test]
    fn popups_show_what_the_privacy_setting_allows() {
        let mut a = app(NotifyLevel::Full, NotifyVia::Popups);
        says(&mut a, "alice", 1, "the plan");
        says(&mut a, "team", 2, "hi all");
        assert_eq!(
            shown(&a),
            [("alice".into(), "the plan".into()), ("alice in team#general".into(), "hi all".into())]
        );
        let mut a = app(NotifyLevel::SenderOnly, NotifyVia::Popups);
        says(&mut a, "alice", 1, "the plan");
        says(&mut a, "team", 2, "hi all");
        assert_eq!(
            shown(&a),
            [(crate::APP_NAME.into(), "New message from alice".into()), ("team#general".into(), "New message from alice".into())]
        );
        let mut a = app(NotifyLevel::Off, NotifyVia::Popups);
        says(&mut a, "alice", 1, "the plan");
        assert!(a.popups.is_empty());
        // The desktop's service chosen: no popup.
        let mut a = app(NotifyLevel::Full, NotifyVia::Desktop);
        says(&mut a, "alice", 1, "the plan");
        assert!(a.popups.is_empty());
    }

    #[test]
    fn main_window_shutdown_closes_popups_and_suppresses_new_notifications() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _rt = rt.enter();
        for already_closed in [false, true] {
            let mut a = app(NotifyLevel::Full, NotifyVia::Popups);
            says(&mut a, "alice", 1, "private preview");
            assert_eq!(a.popups.len(), 1);
            let before = a.notifier.generation();
            let main = a.main_window;
            let _ = a.update(if already_closed { Msg::WindowClosed(main) } else { Msg::CloseRequestedOf(main) });
            assert!(a.secret_clip.closing && a.popups.is_empty());
            assert!(a.notifier.generation() > before, "queued desktop notifications must be fenced on exit");
            says(&mut a, "alice", 2, "a late preview");
            assert!(a.popups.is_empty(), "the quit grace must not admit new popups");
        }
    }

    #[test]
    fn a_few_popups_stack_and_go_by_themselves_unless_hovered() {
        let mut a = app(NotifyLevel::SenderOnly, NotifyVia::Popups);
        for id in 1..=4 {
            says(&mut a, "alice", id, "x");
        }
        // The oldest made room for the fourth, which took its slot.
        assert_eq!(a.popups.len(), MAX);
        assert_eq!(a.popups.iter().map(|p| p.slot).collect::<Vec<_>>(), [1, 2, 0]);
        let (w0, w1) = (a.popups[0].window, a.popups[1].window);
        let _ = a.on_popup(PopupMsg::Hover(w0, true));
        let _ = a.on_popup(PopupMsg::Expire(w0, 0));
        let _ = a.on_popup(PopupMsg::Expire(w1, 0));
        // The hovered one stays; its old timer no longer counts once the pointer leaves.
        assert_eq!(a.popups.iter().filter(|p| p.window == w0 || p.window == w1).count(), 1);
        let _ = a.on_popup(PopupMsg::Hover(w0, false));
        let _ = a.on_popup(PopupMsg::Expire(w0, 0));
        assert!(a.popup_of(w0).is_some());
        let _ = a.on_popup(PopupMsg::Expire(w0, 2));
        assert!(a.popup_of(w0).is_none());
    }

    #[test]
    fn a_click_opens_the_conversation_and_locking_closes_them_all() {
        let mut a = app(NotifyLevel::Full, NotifyVia::Popups);
        says(&mut a, "team", 1, "x");
        says(&mut a, "alice", 2, "y");
        says(&mut a, "alice", 3, "z");
        let w = a.popups[1].window;
        let _ = a.update(Msg::Popup(PopupMsg::Open(w)));
        assert_eq!(a.selected, Some(ConvId("alice".into())));
        // Both of alice's are gone, the team's stays.
        assert_eq!(shown(&a), [("alice in team#general".to_string(), "x".to_string())]);
        let _ = a.update(Msg::Lock);
        assert!(a.popups.is_empty());
        // Nothing is shown while locked.
        (a.notify, a.notify_via) = (Some(NotifyLevel::Full), Some(NotifyVia::Popups));
        let _ = a.notify(&ConvId("alice".into()), &msg(9, "w"));
        assert!(a.popups.is_empty());
    }

    #[test]
    fn popups_stack_down_from_the_top_right_corner() {
        let screen = Size::new(1920.0, 1080.0);
        let at = |k: usize| SLOTS[k](SIZE, screen);
        assert_eq!(at(0), Point::new(1920.0 - 340.0 - 16.0, 16.0));
        assert_eq!(at(1), Point::new(1920.0 - 340.0 - 16.0, 16.0 + 76.0 + 8.0));
        assert_eq!(at(2).y, 16.0 + 2.0 * 84.0);
        // A screen narrower than a popup: at its left edge, never off screen.
        assert_eq!(SLOTS[0](SIZE, Size::new(300.0, 600.0)).x, 0.0);
    }

    #[test]
    fn nothing_is_notified_until_both_settings_are_known_and_stale_loads_lose() {
        let mut a = app(NotifyLevel::Full, NotifyVia::Popups);
        a.notify_via = None;
        says(&mut a, "alice", 1, "x");
        assert!(a.popups.is_empty(), "no delivery before the mode is known");
        let before = a.via_gen;
        let _ = a.update(Msg::SetNotifyVia(NotifyVia::Popups));
        // The load asked before the choice answers late: the choice stays.
        let _ = a.on_data(Data::NotifyVia(before, Ok(NotifyVia::Desktop), false));
        assert_eq!(a.notify_via, Some(NotifyVia::Popups));
        says(&mut a, "alice", 2, "y");
        assert_eq!(a.popups.len(), 1);
        // A failed save: nothing is notified until the setting is loaded again.
        let g = a.via_gen;
        let _ = a.on_data(Data::NotifyVia(g, Err(BackendError("down".into())), true));
        assert_eq!(a.notify_via, None);
        assert!(a.popups.is_empty());
    }

    #[test]
    fn policy_changes_close_popups_and_drop_queued_desktop_notifications() {
        let mut a = app(NotifyLevel::Full, NotifyVia::Popups);
        says(&mut a, "alice", 1, "the full text");
        let w = a.popups[0].window;
        let _ = a.on_popup(PopupMsg::Hover(w, true));
        let fence = a.notifier.generation();
        // Less shown: the full-text popup goes, hovered or not.
        let _ = a.update(Msg::SetNotify(NotifyLevel::SenderOnly));
        assert!(a.popups.is_empty());
        assert!(a.notifier.generation() > fence);
        // Another delivery mode: queued desktop jobs are dropped (fenced) and popups go.
        says(&mut a, "alice", 2, "x");
        assert_eq!(a.popups.len(), 1);
        let fence = a.notifier.generation();
        let _ = a.update(Msg::SetNotifyVia(NotifyVia::Desktop));
        assert!(a.popups.is_empty());
        assert!(a.notifier.generation() > fence);
        let fence = a.notifier.generation();
        let _ = a.update(Msg::SetNotifyVia(NotifyVia::Popups));
        assert!(a.notifier.generation() > fence);
        // Back to full text: the sender-only popup goes as well.
        says(&mut a, "alice", 3, "x");
        let _ = a.update(Msg::SetNotify(NotifyLevel::Full));
        assert!(a.popups.is_empty());
    }

    #[test]
    fn a_window_closed_before_it_opened_goes_once_it_exists() {
        let mut a = app(NotifyLevel::Full, NotifyVia::Popups);
        says(&mut a, "alice", 1, "x");
        says(&mut a, "alice", 2, "y");
        let (gone, kept) = (a.popups[0].window, a.popups[1].window);
        let _ = a.on_popup(PopupMsg::Expire(gone, 0));
        assert_eq!(a.on_popup(PopupMsg::Opened(gone)).units(), 1, "closed when it appears");
        assert_eq!(a.on_popup(PopupMsg::Opened(kept)).units(), 0, "a current one stays");
        let _ = a.update(Msg::Lock);
        assert_eq!(a.on_popup(PopupMsg::Opened(kept)).units(), 1, "locked before it appeared");
    }

    #[test]
    fn popups_of_the_conversation_opened_in_the_focused_window_go() {
        let mut a = app(NotifyLevel::Full, NotifyVia::Popups);
        let _ = a.update(Msg::OnWindow(a.main_window, Box::new(Msg::WindowFocus(false))));
        says(&mut a, "alice", 1, "x");
        says(&mut a, "team", 2, "y");
        // The user opens alice's conversation in the window (not through the popup).
        let _ = a.update(Msg::Select(ConvId("alice".into())));
        assert_eq!(a.popups.len(), 2, "not while the window is not focused");
        let _ = a.update(Msg::OnWindow(a.main_window, Box::new(Msg::WindowFocus(true))));
        assert_eq!(shown(&a), [("alice in team#general".to_string(), "y".to_string())]);
        // A click closes its popup at once, whatever the focus.
        let _ = a.update(Msg::OnWindow(a.main_window, Box::new(Msg::WindowFocus(false))));
        let w = a.popups[0].window;
        let _ = a.update(Msg::Popup(PopupMsg::Open(w)));
        assert!(a.popups.is_empty());
    }

    #[test]
    fn session_end_forgets_prior_account_query_banner_and_navigation() {
        let mut a = app(NotifyLevel::Off, NotifyVia::Popups);
        let _ = a.update(Msg::Filter("private medical search".into()));
        a.banner = Some("old-account operation failed".into());
        a.pending_jump = Some((ConvId("alice".into()), 7));
        let _ = a.update(Msg::Lock);
        assert_eq!((a.filter.as_str(), a.banner.as_deref()), ("", None));
        assert!(a.pending_jump.is_none());
        let _ = a.enter_main(Account { username: "different_account".into() });
        assert_eq!((a.filter.as_str(), a.banner.as_deref()), ("", None));
        assert!(a.pending_jump.is_none());
        // A new account can still use the inbox search normally.
        let _ = a.update(Msg::Filter("new account query".into()));
        assert_eq!(a.filter, "new account query");
    }

}
