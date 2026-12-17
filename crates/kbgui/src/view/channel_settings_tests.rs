//! Layout and scope checks for the channel settings panel.
use super::*;
use iced::advanced::layout::{Layout, Limits};
use iced::advanced::widget::{Id, Operation, Tree};
use iced::{Rectangle, Size};
use std::collections::BTreeMap;
use std::sync::Arc;

fn app() -> App {
    let (mut app, initial) = App::new(Handle(Arc::new(crate::mock::MockBackend::new_account())));
    drop(initial);
    let id = ConvId("layout-channel".into());
    app.screen = Screen::Main;
    app.selected = Some(id.clone());
    app.inbox.data = Some(vec![ConvSummary {
        id: id.clone(),
        name: "layout_team".into(),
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
        is_team: true,
        channel: Some("project_updates".into()),
        headline: None,
        participants: Vec::new(),
        reset: Vec::new(),
        public: false,
        finalized_by: None,
        superseded_by: None,
        supersedes: None,
        retention: Default::default(),
        error: None,
    }]);
    drop(app.open_info(id, InfoTab::Settings));
    app
}

#[derive(Default)]
struct Labels(BTreeMap<String, Rectangle>);
impl Operation for Labels {
    fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) {
        visit(self);
    }
    fn text(&mut self, _: Option<&Id>, bounds: Rectangle, value: &str) {
        self.0.insert(value.to_owned(), bounds);
    }
}

fn labels(app: &App) -> Labels {
    let renderer = iced::Renderer::new(style::REGULAR, 14.0.into());
    let mut panel = app.info_panel(app.info.as_ref().unwrap());
    let mut tree = Tree::new(panel.as_widget());
    let node = panel.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &Limits::new(Size::ZERO, Size::new(INFO_WIDTH, 900.0)),
    );
    let mut labels = Labels::default();
    panel
        .as_widget_mut()
        .operate(&mut tree, Layout::new(&node), &renderer, &mut labels);
    labels
}

#[test]
fn saving_keeps_notification_controls_in_place_and_channel_scope_stays_visible() {
    {
        let mut fonts = iced::advanced::graphics::text::font_system()
            .write()
            .unwrap();
        for bytes in style::FONTS {
            fonts.load_font(std::borrow::Cow::Borrowed(bytes));
        }
    }
    let mut app = app();
    let idle = labels(&app);
    assert!(idle.0.contains_key("layout_team"));
    assert!(idle.0.contains_key("#project_updates"));
    assert!(idle.0.contains_key("Settings for #project_updates"));
    assert!(
        idle.0
            .contains_key("Notifications below apply to this channel only.")
    );
    assert!(
        !idle.0.contains_key("Saving…"),
        "an idle panel does not announce a save"
    );
    app.info.as_mut().unwrap().busy = true;
    let saving = labels(&app);
    let status = saving
        .0
        .get("Saving…")
        .expect("a save shows its status above the form");
    for heading in ["Desktop notifications", "Mobile notifications"] {
        let original = idle.0.get(heading).expect("notification section exists");
        assert_eq!(
            saving.0.get(heading),
            Some(original),
            "saving moved {heading}"
        );
        assert!(status.y + status.height <= original.y);
    }
    app.info.as_mut().unwrap().busy = false;
    let saved = labels(&app);
    for heading in ["Desktop notifications", "Mobile notifications"] {
        assert_eq!(
            saved.0.get(heading),
            idle.0.get(heading),
            "finishing moved {heading}"
        );
    }
}

#[test]
fn channel_members_and_team_administration_have_separate_data_and_scope_labels() {
    let mut app = app();
    let info = app.info.as_mut().unwrap();
    info.channel_members = Some(Ok(vec![TeamMember {
        username: "channel_alice".into(),
        role: "reader".into(),
    }]));
    info.members_loading = false;
    info.team_info = Some(Ok(TeamInfo {
        name: "layout_team".into(),
        my_role: "owner".into(),
        members: vec![
            TeamMember {
                username: "channel_alice".into(),
                role: "reader".into(),
            },
            TeamMember {
                username: "team_only_bob".into(),
                role: "owner".into(),
            },
        ],
        ..Default::default()
    }));
    info.tab = InfoTab::Members;
    let members = labels(&app);
    assert!(members.0.contains_key("Members of #project_updates"));
    assert!(members.0.contains_key("channel_alice"));
    assert!(!members.0.contains_key("team_only_bob"));
    assert!(
        members
            .0
            .contains_key("Members of this channel. Roles shown are team-wide.")
    );
    app.info.as_mut().unwrap().tab = InfoTab::Team;
    let team = labels(&app);
    assert!(team.0.contains_key("Team layout_team"));
    assert!(
        team.0
            .contains_key("Membership, roles and description here apply to the entire team.")
    );
    assert!(team.0.contains_key("channel_alice"));
    assert!(team.0.contains_key("team_only_bob"));
}
