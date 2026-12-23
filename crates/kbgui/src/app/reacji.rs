//! The emoji picker (reactions): every standard emoji by category, search, recently used ones
//! first and a skin tone, after the official client (shared/chat/emoji-picker).
//!
//! The grid holds ~1,900 emoji, so it is virtual: every row has the same height and only the
//! rows in view (and one more on each side) are built; empty space stands for the rest.

use super::*;
use crate::emoji::{self, Cat, EMOJI, Idx};

pub const REACJI_GRID_ID: &str = "emoji-grid";
/// Emoji per row, and the height of every row (headers too).
pub const COLS: usize = 9;
pub const ROW_H: f32 = 36.0;
/// The official client's default top reacji (go/chat/storage/reacjis.go).
const DEFAULT_RECENT: [&str; 5] = ["+1", "-1", "joy", "sunglasses", "tada"];
/// Recently used: as many as the account's vault keeps.
const MAX_RECENT: usize = kbcore::client::MAX_RECENT_EMOJI;

#[derive(Debug)]
pub struct Reacji {
    /// Changes on every open, including reopening the same message.
    epoch: u64,
    /// The grid's scroll offset.
    pub scroll: f32,
    /// The emoji under the mouse (shown with its name).
    pub hover: Option<Idx>,
    /// Skin tone, 1..=5, or 0 for none.
    pub tone: u8,
    /// Recently used, most recent first (saved in the account's vault), then the defaults.
    pub recent: Vec<Idx>,
    /// Picked in this session before the saved list arrived: they stay first.
    early: Vec<Idx>,
    /// The saved list arrived.
    restored: bool,
    /// Search results for the picker's query.
    pub results: Vec<Idx>,
}

impl Default for Reacji {
    fn default() -> Self {
        let recent = DEFAULT_RECENT.iter().filter_map(|n| emoji::by_name(n)).collect();
        Reacji { epoch: 0, scroll: 0.0, hover: None, tone: 0, recent, early: Vec::new(), restored: false, results: Vec::new() }
    }
}

/// The conversation, message and opening that produced a picker event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReacjiContext {
    pub conv: ConvId,
    pub target: MsgId,
    epoch: u64,
}

#[derive(Debug, Clone)]
pub enum ReacjiMsg {
    Close,
    Query(String),
    /// The grid scrolled to this offset.
    Scrolled(f32),
    /// A category tab: scroll to its header.
    Jump(usize),
    Hover(Idx),
    Tone(u8),
    /// React to the message with this emoji.
    Pick(Idx),
    /// Enter in the search box: the first result.
    Submit,
}

/// A row of the grid.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum GridRow<'a> {
    Header(&'static str),
    Emoji(&'a [Idx]),
}

impl Reacji {
    /// Forget the session's choices and search, keeping the opening counter so a late event
    /// cannot match a new session's picker for the same conversation and message.
    pub(super) fn clear_session(&mut self) {
        *self = Self { epoch: self.epoch, ..Self::default() };
    }

    /// The picker was opened, or its search changed: back to the top.
    pub fn reset(&mut self, query: &str) -> Task<Msg> {
        self.results = emoji::search(query);
        self.scroll = 0.0;
        self.hover = None;
        operation::scroll_to(REACJI_GRID_ID, scrollable::AbsoluteOffset { x: None, y: Some(0.0) })
    }

    /// The grid's rows: search results, or "Frequently used" and every category with headers.
    pub fn rows(&self, searching: bool) -> Vec<GridRow<'_>> {
        if searching {
            return self.results.chunks(COLS).map(GridRow::Emoji).collect();
        }
        let mut rows = vec![GridRow::Header("Frequently used")];
        rows.extend(self.recent.chunks(COLS).map(GridRow::Emoji));
        for (i, c) in Cat::PICKER.iter().enumerate() {
            rows.push(GridRow::Header(c.title()));
            rows.extend(emoji::picker(i).chunks(COLS).map(GridRow::Emoji));
        }
        rows
    }

    /// The first row of each section (its header) when not searching: "Frequently used",
    /// then [`Cat::PICKER`]'s.
    pub fn sections(&self) -> Vec<usize> {
        let mut at = 0;
        let mut out = Vec::with_capacity(Cat::PICKER.len() + 1);
        out.push(at);
        at += 1 + self.recent.len().div_ceil(COLS);
        for i in 0..Cat::PICKER.len() {
            out.push(at);
            at += 1 + emoji::picker(i).len().div_ceil(COLS);
        }
        out
    }

    /// The section shown at the top of the grid.
    pub fn active_section(&self) -> usize {
        let top = ((self.scroll + 1.0) / ROW_H) as usize;
        self.sections().iter().rposition(|&s| s <= top).unwrap_or(0)
    }

    fn used(&mut self, i: Idx) {
        fn first(list: &mut Vec<Idx>, i: Idx) {
            list.retain(|&r| r != i);
            list.insert(0, i);
            list.truncate(MAX_RECENT);
        }
        first(&mut self.recent, i);
        if !self.restored { first(&mut self.early, i); }
    }

    /// The account's saved list (short names, newest first) arrived: after what was picked
    /// meanwhile, and before the defaults. Names this version does not know are skipped.
    pub(super) fn restore(&mut self, saved: &[String]) {
        let saved = saved.iter().filter_map(|n| emoji::by_name(n));
        let defaults = DEFAULT_RECENT.iter().filter_map(|n| emoji::by_name(n));
        let mut recent = Vec::with_capacity(MAX_RECENT);
        for i in self.early.drain(..).chain(saved).chain(defaults) {
            if !recent.contains(&i) && recent.len() < MAX_RECENT { recent.push(i); }
        }
        self.recent = recent;
        self.restored = true;
    }
}

impl App {
    pub(super) fn open_reacji(&mut self, conv: ConvId, target: MsgId) -> Task<Msg> {
        // A message button can have been queued before a conversation switch or deletion.
        if self.selected.as_ref() != Some(&conv) || self.target_gone(&conv, target) {
            return Task::none();
        }
        self.reacji.epoch += 1;
        self.picker = Some(ReacjiContext { conv, target, epoch: self.reacji.epoch });
        self.picker_query.clear();
        Task::batch([operation::focus(PICKER_ID), self.reacji.reset("")])
    }

    pub(super) fn on_reacji(&mut self, context: ReacjiContext, m: ReacjiMsg) -> Task<Msg> {
        // Guard before all state changes and backend calls: old input, close and tone events
        // must not affect a newer picker either.
        if self.picker.as_ref() != Some(&context) || self.selected.as_ref() != Some(&context.conv) {
            return Task::none();
        }
        match m {
            ReacjiMsg::Close => self.picker = None,
            ReacjiMsg::Query(q) => {
                self.picker_query = q;
                return self.reacji.reset(&self.picker_query);
            }
            ReacjiMsg::Scrolled(y) => self.reacji.scroll = y,
            ReacjiMsg::Jump(section) => {
                let y = self.reacji.sections().get(section).copied().unwrap_or(0) as f32 * ROW_H;
                self.reacji.scroll = y;
                return operation::scroll_to(REACJI_GRID_ID, scrollable::AbsoluteOffset { x: None, y: Some(y) });
            }
            ReacjiMsg::Hover(i) => self.reacji.hover = Some(i),
            ReacjiMsg::Tone(t) => self.reacji.tone = t.min(5),
            ReacjiMsg::Pick(i) => return self.pick_reacji(context, i),
            ReacjiMsg::Submit => {
                if let Some(&i) = self.reacji.results.first() {
                    return self.pick_reacji(context, i);
                }
            }
        }
        Task::none()
    }

    fn pick_reacji(&mut self, context: ReacjiContext, i: Idx) -> Task<Msg> {
        let Some(e) = EMOJI.get(i as usize) else { return Task::none() };
        self.reacji.used(i);
        // Remembered for this account (best effort: the reaction does not wait for it).
        let save = match e.n.first() {
            Some(name) => self.spawn(self.backend.emoji_used(name.to_string()), |_| Data::Done),
            None => Task::none(),
        };
        let react = self.update(Msg::React(context.conv, context.target, e.code(self.reacji.tone)));
        Task::batch([save, react])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockBackend;

    #[test]
    fn a_reaction_push_cannot_retarget_a_held_pill() {
        use crate::app::press_test_util::PointerUi;
        use iced::mouse;
        fn reactions(messages: Vec<Msg>) -> Vec<String> {
            messages.into_iter().flat_map(|message| match message {
                Msg::React(_, _, emoji) => vec![emoji],
                Msg::InConversation(_, message) => reactions(vec![*message]),
                _ => Vec::new(),
            }).collect()
        }
        let backend = std::sync::Arc::new(MockBackend::new());
        let (mut app, initial) = App::new(Handle(backend.clone()));
        drop(initial);
        drop(app.enter_main(Account { username: "me".into() }));
        let conv = ConvId("reaction-press".into());
        app.inbox.data = Some(vec![super::super::tests::summary(&conv)]);
        app.selected = Some(conv.clone());
        app.drafts.insert(conv.clone(), text_editor::Content::new());
        let mut message = ChatMessage {
            id: 8, sender: "alice".into(), sender_device: String::new(), outbox_id: None,
            ts: 1_700_000_000_000, body: Body::Text("A message with reactions".into()),
            edited: false, verification: Verification::Verified,
            reactions: [":+1:", ":joy:", ":tada:"].into_iter()
                .map(|emoji| (emoji.into(), vec!["alice".into()])).collect(),
            reply_to: None, explode: None, sender_is_bot: false, bot: None,
        };
        let mut thread = Thread::default();
        thread.msgs.data = Some(vec![message.clone()]);
        app.threads.insert(conv.clone(), thread);
        drop(app.update(Msg::Ignore));
        let mut ui = PointerUi::new();
        let joy = emoji::shortcodes_glyph(":joy:").unwrap();
        let point = ui.label(&app, &joy);
        drop(ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point));
        // A live update removes the preceding pill, moving :tada: into the held slot.
        message.reactions.remove(0);
        drop(app.update(Msg::Data(app.generation, Box::new(Data::Event(Event::Changed(conv.clone(), message))))));
        let emitted = reactions(ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point));
        assert!(emitted.is_empty(), "the replacement reaction was never pressed: {emitted:?}");
        let tada = emoji::shortcodes_glyph(":tada:").unwrap();
        let point = ui.label(&app, &tada);
        drop(ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point));
        let emitted = ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point);
        assert_eq!(reactions(emitted.clone()), [":tada:"]);
        for event in emitted { drop(app.update(event)); }
        assert_eq!(backend.reaction_requests(), [(conv, 8, ":tada:".into())]);
    }

    fn app() -> (App, std::sync::Arc<MockBackend>, ConvId) {
        let backend = std::sync::Arc::new(MockBackend::new());
        let (mut a, _) = App::new(Handle(backend.clone()));
        let conv = ConvId("first".into());
        a.selected = Some(conv.clone());
        (a, backend, conv)
    }

    fn open(a: &mut App, conv: &ConvId, target: MsgId) -> ReacjiContext {
        let _ = a.update_inner(Msg::OpenPicker(conv.clone(), target));
        a.picker.clone().unwrap()
    }

    #[test]
    fn saved_recent_emoji_follow_this_sessions_picks_and_precede_the_defaults() {
        let name = |i: Idx| EMOJI[i as usize].n[0];
        let mut r = Reacji::default();
        let eyes = emoji::by_name("eyes").unwrap();
        // Picked before the saved list arrived: it stays first.
        r.used(eyes);
        let mut saved: Vec<String> = ["wave", "no-such-emoji", "eyes", "joy"].map(String::from).to_vec();
        saved.extend(["fire", "heart", "rocket", "100", "clap", "pray", "smile", "wink", "ok_hand", "thinking_face",
            "muscle", "star", "sparkles", "rainbow", "sun_with_face", "zap", "snowflake", "coffee"].map(String::from));
        r.restore(&saved);
        assert_eq!(r.recent.len(), MAX_RECENT);
        let names: Vec<&str> = r.recent.iter().map(|&i| name(i)).collect();
        assert_eq!(&names[..4], ["eyes", "wave", "joy", "fire"]);
        assert!(!names.contains(&"no-such-emoji"));
        // A short saved list is followed by the defaults; later picks go first.
        let mut r = Reacji::default();
        r.restore(&["wave".to_string()]);
        let names: Vec<&str> = r.recent.iter().map(|&i| name(i)).collect();
        assert_eq!(names, ["wave", "+1", "-1", "joy", "sunglasses", "tada"]);
        r.used(eyes);
        assert_eq!(name(r.recent[0]), "eyes");
        assert!(r.early.is_empty(), "only picks before the saved list arrived are kept apart");
    }

    #[tokio::test]
    async fn picked_emoji_are_saved_for_the_account_and_come_back_after_a_restart() {
        use iced::futures::StreamExt;
        async fn run(task: Task<Msg>) -> Vec<Msg> {
            match iced_runtime::task::into_stream(task) {
                Some(stream) => stream.filter_map(|a| async move { match a { iced_runtime::Action::Output(m) => Some(m), _ => None } }).collect().await,
                None => Vec::new(),
            }
        }
        let (mut a, backend, conv) = app();
        drop(a.enter_main(Account { username: "me".into() }));
        a.selected = Some(conv.clone());
        let context = open(&mut a, &conv, 7);
        let wave = emoji::by_name("wave").unwrap();
        drop(run(a.on_reacji(context, ReacjiMsg::Pick(wave))).await);
        assert_eq!(backend.recent_emoji().await.unwrap(), ["wave"]);
        // Next session (a restart, or a lock): the defaults until the saved list arrives.
        a.end_session();
        assert_eq!(a.reacji.recent, Reacji::default().recent);
        for m in run(a.enter_main(Account { username: "me".into() })).await {
            if matches!(&m, Msg::Data(_, data) if matches!(**data, Data::RecentEmoji(_))) { drop(a.update(m)); }
        }
        assert_eq!(a.reacji.recent[0], wave);
    }

    #[test]
    fn closed_picker_cannot_send_a_queued_choice_or_submit() {
        let (mut a, backend, conv) = app();
        let context = open(&mut a, &conv, 7);
        let _ = a.on_reacji(context.clone(), ReacjiMsg::Query("eyes".into()));
        let _ = a.on_reacji(context.clone(), ReacjiMsg::Close);
        let recent = a.reacji.recent.clone();
        for event in [ReacjiMsg::Pick(emoji::by_name("eyes").unwrap()), ReacjiMsg::Submit] {
            assert_eq!(a.on_reacji(context.clone(), event).units(), 0);
        }
        assert!(a.picker.is_none());
        assert_eq!(a.reacji.recent, recent);
        assert!(backend.reaction_requests().is_empty());
    }

    #[test]
    fn switching_conversations_rejects_old_picker_and_pill_events() {
        let (mut a, backend, first) = app();
        let old = open(&mut a, &first, 7);
        let second = ConvId("second".into());
        let _ = a.update_inner(Msg::Select(second.clone()));
        // Message IDs are only unique within a conversation.
        let current = open(&mut a, &second, 7);
        let recent = a.reacji.recent.clone();
        assert_eq!(a.on_reacji(old.clone(), ReacjiMsg::Pick(emoji::by_name("eyes").unwrap())).units(), 0);
        assert_eq!(a.on_reacji(old, ReacjiMsg::Submit).units(), 0);
        // A queued button that originally opened the picker and an existing reaction pill
        // must not be reinterpreted as actions in the newly selected conversation either.
        assert_eq!(a.update_inner(Msg::OpenPicker(first.clone(), 7)).units(), 0);
        assert_eq!(a.update_inner(Msg::React(first, 7, ":eyes:".into())).units(), 0);
        assert_eq!(a.picker.as_ref(), Some(&current));
        assert_eq!(a.reacji.recent, recent);
        assert!(backend.reaction_requests().is_empty());
        // The selected conversation is checked independently of the stored picker.
        a.selected = Some(ConvId("third".into()));
        assert_eq!(a.on_reacji(current, ReacjiMsg::Pick(emoji::by_name("eyes").unwrap())).units(), 0);
        assert!(backend.reaction_requests().is_empty());
    }

    #[test]
    fn reopening_same_message_rejects_old_events_but_new_choices_work() {
        let (mut a, backend, conv) = app();
        let old = open(&mut a, &conv, 7);
        let current = open(&mut a, &conv, 7);
        assert_ne!(old, current);
        let recent = a.reacji.recent.clone();
        let eyes = emoji::by_name("eyes").unwrap();
        for event in [
            ReacjiMsg::Query("wrong query".into()),
            ReacjiMsg::Tone(5),
            ReacjiMsg::Scrolled(1000.0),
            ReacjiMsg::Jump(4),
            ReacjiMsg::Hover(eyes),
            ReacjiMsg::Close,
            ReacjiMsg::Pick(eyes),
            ReacjiMsg::Submit,
        ] {
            assert_eq!(a.on_reacji(old.clone(), event).units(), 0);
        }
        assert_eq!(a.picker.as_ref(), Some(&current));
        assert!(a.picker_query.is_empty());
        assert_eq!((a.reacji.tone, a.reacji.scroll, a.reacji.hover), (0, 0.0, None));
        assert_eq!(a.reacji.recent, recent);
        assert!(backend.reaction_requests().is_empty());

        let _ = a.on_reacji(current.clone(), ReacjiMsg::Query("eyes".into()));
        let _ = a.on_reacji(current, ReacjiMsg::Submit);
        assert!(a.picker.is_none());
        assert_eq!(a.reacji.recent[0], eyes);
        assert_eq!(backend.reaction_requests(), [(conv.clone(), 7, ":eyes:".into())]);

        let current = open(&mut a, &conv, 9);
        let _ = a.on_reacji(current.clone(), ReacjiMsg::Tone(3));
        let wave = emoji::by_name("wave").unwrap();
        let _ = a.on_reacji(current, ReacjiMsg::Pick(wave));
        assert!(a.picker.is_none());
        assert_eq!(a.reacji.recent[0], wave);
        assert_eq!(backend.reaction_requests()[1], (conv, 9, ":wave::skin-tone-4:".into()));
    }

    #[test]
    fn ending_session_forgets_emoji_state_without_reusing_picker_contexts() {
        let (mut a, backend, conv) = app();
        let context = open(&mut a, &conv, 7);
        let first_open = context.clone();
        let eyes = emoji::by_name("eyes").unwrap();
        let _ = a.on_reacji(context, ReacjiMsg::Pick(eyes));
        assert_eq!(a.reacji.recent[0], eyes);
        let old = open(&mut a, &conv, 7);
        let _ = a.on_reacji(old.clone(), ReacjiMsg::Query("germany".into()));
        let _ = a.on_reacji(old.clone(), ReacjiMsg::Hover(eyes));
        let _ = a.on_reacji(old.clone(), ReacjiMsg::Tone(5));
        let _ = a.on_reacji(old.clone(), ReacjiMsg::Scrolled(1000.0));
        assert!(!a.reacji.results.is_empty());

        // Both locking and signing out use this common session cleanup.
        a.end_session();
        assert!(a.picker.is_none());
        assert!(a.picker_query.is_empty());
        assert!(a.reacji.results.is_empty());
        assert_eq!((a.reacji.hover, a.reacji.tone, a.reacji.scroll), (None, 0, 0.0));
        let defaults = Reacji::default().recent;
        assert_eq!(a.reacji.recent, defaults);

        a.selected = Some(conv.clone());
        let current = open(&mut a, &conv, 7);
        // Resetting the counter would reuse the first opening's context here.
        assert_ne!(first_open, current);
        assert_ne!(old, current);
        let _ = a.on_reacji(current.clone(), ReacjiMsg::Query("eyes".into()));
        for stale in [first_open, old] {
            for event in [ReacjiMsg::Query("old session".into()), ReacjiMsg::Close, ReacjiMsg::Pick(eyes), ReacjiMsg::Submit] {
                assert_eq!(a.on_reacji(stale.clone(), event).units(), 0);
            }
        }
        assert_eq!(a.picker.as_ref(), Some(&current));
        assert_eq!(a.picker_query, "eyes");
        assert_eq!(a.reacji.recent, defaults);
        assert_eq!(backend.reaction_requests(), [(conv.clone(), 7, ":eyes:".into())]);

        let wave = emoji::by_name("wave").unwrap();
        let _ = a.on_reacji(current, ReacjiMsg::Pick(wave));
        assert_eq!(a.reacji.recent[0], wave);
        assert_eq!(backend.reaction_requests()[1], (conv, 7, ":wave:".into()));
    }

    #[test]
    fn rows_and_sections() {
        let mut r = Reacji::default();
        assert_eq!(r.recent.len(), 5);
        let rows = r.rows(false);
        let sections = r.sections();
        assert_eq!(sections.len(), 10);
        for (s, title) in sections.iter().zip(std::iter::once("Frequently used").chain(Cat::PICKER.iter().map(|c| c.title()))) {
            assert_eq!(rows[*s], GridRow::Header(title));
        }
        let shown: usize = rows.iter().map(|r| if let GridRow::Emoji(e) = r { e.len() } else { 0 }).sum();
        assert!(shown > 1800, "{shown}");
        r.scroll = sections[3] as f32 * ROW_H;
        assert_eq!(r.active_section(), 3);
        r.scroll = sections[3] as f32 * ROW_H - 2.0;
        assert_eq!(r.active_section(), 2);
        // Used ones go first, once.
        let eyes = emoji::by_name("eyes").unwrap();
        r.used(eyes);
        r.used(emoji::by_name("tada").unwrap());
        r.used(eyes);
        assert_eq!(r.recent[0], eyes);
        assert_eq!(r.recent.len(), 6);
        let _ = r.reset("eyes");
        assert_eq!(r.rows(true)[0], GridRow::Emoji(&r.results[..COLS.min(r.results.len())]));
        assert_eq!(EMOJI[r.results[0] as usize].n[0], "eyes");
    }
}
