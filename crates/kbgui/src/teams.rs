//! Teams and channels (F5): the conversation info panel (members, channels, settings), the
//! "Create a team" and "Create a channel" dialogs, and conversation actions (mute, hide,
//! leave). Laid out after the official desktop client's `chat/conversation/info-panel` and
//! `teams/new-team` / `chat/create-channel`.

use iced::Task;
use iced::widget::operation;

use crate::app::{App, Data, Msg};
use crate::backend::*;

type Res<T> = Result<T, BackendError>;

pub const DIALOG_NAME_ID: &str = "dialog-name";
pub const ADD_MEMBER_ID: &str = "add-member";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfoTab {
    Members,
    Channels,
    Settings,
}

/// Actions that ask first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirm {
    Remove(String),
    LeaveTeam,
    LeaveChannel(ConvId),
}

/// The info panel on the right of the open conversation.
#[derive(Debug)]
pub struct Info {
    pub conv: ConvId,
    pub tab: InfoTab,
    /// The team of a team conversation.
    pub team: Option<String>,
    pub team_info: Option<Res<TeamInfo>>,
    pub channels: Option<Res<Vec<ChannelInfo>>>,
    pub add_user: String,
    pub add_role: String,
    /// Editing the team description / the channel description.
    pub desc_edit: Option<String>,
    pub headline_edit: Option<String>,
    /// An operation is running (buttons are disabled).
    pub busy: bool,
    pub error: Option<String>,
    pub confirm: Option<Confirm>,
    /// Loads of an older request are dropped.
    req: u64,
    /// A rendered panel's callback generation (separate from its load request).
    actions: u64,
}

/// A rendered info panel, including its session and confirmation/tab generation.
#[derive(Debug, Clone)]
pub struct PanelContext {
    generation: u64,
    conv: ConvId,
    actions: u64,
}

impl PanelContext {
    pub(crate) fn new(generation: u64, info: &Info) -> Self {
        Self { generation, conv: info.conv.clone(), actions: info.actions }
    }

    pub(crate) fn in_session(&self, generation: u64) -> bool {
        self.generation == generation
    }

    pub(crate) fn matches(&self, info: &Info) -> bool {
        self.conv == info.conv && self.actions == info.actions
    }

    pub(crate) fn wrap(&self, msg: Msg) -> Msg {
        Msg::InTeamPanel(self.clone(), Box::new(msg))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialogKind {
    Team,
    /// A new channel of this team.
    Channel(String),
}

#[derive(Debug)]
pub struct TeamDialog {
    pub kind: DialogKind,
    pub name: String,
    pub description: String,
    pub error: Option<String>,
    pub busy: bool,
}

#[derive(Debug, Clone)]
pub enum TeamMsg {
    ToggleInfo,
    Tab(InfoTab),
    /// Open the team's channel list (from its inbox heading).
    OpenTeam(String),
    AddUser(String),
    AddRole(String),
    AddMember,
    SetRole(String, String),
    Ask(Option<Confirm>),
    Confirmed,
    EditDesc(Option<String>),
    SaveDesc,
    EditHeadline(Option<String>),
    SaveHeadline,
    Join(ConvId),
    Open(ConvId),
    /// Forget our membership change that did not apply.
    Dismiss,
    /// Rebuild our unconfirmed membership change.
    Retry,
    Mute(bool),
    Hide(bool),
    Dialog(Option<DialogKind>),
    DialogName(String),
    DialogDesc(String),
    DialogSubmit,
}

#[derive(Debug, Clone)]
pub enum TeamData {
    Info(u64, Res<TeamInfo>),
    Channels(u64, Res<Vec<ChannelInfo>>),
    /// A member change or description save finished.
    Changed(Res<()>),
    LeftTeam(String, Res<()>),
    /// A conversation changed (joined, muted, hidden, new headline).
    Conv(Res<ConvSummary>),
    LeftChannel(ConvId, Res<()>),
    Created(Res<ConvSummary>),
}

fn team_data(d: TeamData) -> Data {
    Data::Team(d)
}

impl App {
    /// The team of a team conversation.
    fn team_of(&self, id: &ConvId) -> Option<String> {
        self.conv(id).filter(|c| c.is_team && c.channel.is_some()).map(|c| c.name.clone())
    }

    /// Open (or retarget) the info panel on conversation `id`.
    pub fn open_info(&mut self, id: ConvId, tab: InfoTab) -> Task<Msg> {
        let team = self.team_of(&id);
        let tab = if team.is_none() && tab == InfoTab::Channels { InfoTab::Members } else { tab };
        let req = self.req();
        self.info = Some(Info {
            conv: id,
            tab,
            team,
            team_info: None,
            channels: None,
            add_user: String::new(),
            add_role: "writer".into(),
            desc_edit: None,
            headline_edit: None,
            busy: false,
            error: None,
            confirm: None,
            req,
            actions: req,
        });
        self.load_team()
    }

    /// Load the panel's team members and channels.
    fn load_team(&mut self) -> Task<Msg> {
        let req = self.req();
        let Some(info) = &mut self.info else { return Task::none() };
        let Some(team) = info.team.clone() else { return Task::none() };
        info.req = req;
        info.actions = req;
        let a = self.spawn(self.backend.team_info(team.clone()), move |r| team_data(TeamData::Info(req, r)));
        let b = self.spawn(self.backend.channels(team), move |r| team_data(TeamData::Channels(req, r)));
        Task::batch([a, b])
    }

    /// Start a panel operation (one at a time).
    fn begin(&mut self) -> Option<(&mut Info, String)> {
        let info = self.info.as_mut().filter(|i| !i.busy)?;
        let team = info.team.clone()?;
        info.busy = true;
        info.error = None;
        info.confirm = None;
        Some((info, team))
    }

    pub fn team_update(&mut self, m: TeamMsg) -> Task<Msg> {
        match m {
            TeamMsg::ToggleInfo => {
                if self.info.is_some() {
                    self.info = None;
                } else if let Some(id) = self.selected.clone() {
                    let tab = if self.team_of(&id).is_some() { InfoTab::Members } else { InfoTab::Settings };
                    return self.open_info(id, tab);
                }
            }
            TeamMsg::Tab(tab) => {
                let actions = self.req();
                if let Some(i) = &mut self.info {
                    i.tab = tab;
                    i.confirm = None;
                    i.actions = actions;
                }
            }
            TeamMsg::OpenTeam(team) => {
                let convs = self.inbox.data.iter().flatten();
                let mut chans: Vec<&ConvSummary> = convs.filter(|c| c.is_team && c.name == team && c.channel.is_some()).collect();
                chans.sort_by_key(|c| c.channel.as_deref() != Some("general"));
                let Some(id) = chans.first().map(|c| c.id.clone()) else { return Task::none() };
                let select = self.update(Msg::Select(id.clone()));
                return Task::batch([select, self.open_info(id, InfoTab::Channels)]);
            }
            TeamMsg::AddUser(s) => {
                if let Some(i) = &mut self.info {
                    i.add_user = s;
                }
            }
            TeamMsg::AddRole(r) => {
                if let Some(i) = &mut self.info {
                    i.add_role = r;
                }
            }
            TeamMsg::AddMember => {
                let Some(i) = &self.info else { return Task::none() };
                let user = i.add_user.trim().trim_start_matches('@').to_string();
                if user.is_empty() {
                    return Task::none();
                }
                let Some((i, team)) = self.begin() else { return Task::none() };
                let role = i.add_role.clone();
                i.add_user.clear();
                let fut = self.backend.add_member(team, user, role);
                return self.spawn(fut, |r| team_data(TeamData::Changed(r)));
            }
            TeamMsg::SetRole(user, role) => {
                let Some((_, team)) = self.begin() else { return Task::none() };
                let fut = self.backend.set_role(team, user, role);
                return self.spawn(fut, |r| team_data(TeamData::Changed(r)));
            }
            TeamMsg::Ask(c) => {
                let actions = self.req();
                if let Some(i) = &mut self.info {
                    i.confirm = c;
                    i.actions = actions;
                }
            }
            TeamMsg::Confirmed => {
                let Some(c) = self.info.as_ref().and_then(|i| i.confirm.clone()) else { return Task::none() };
                if let Confirm::LeaveChannel(conv) = c {
                    let Some(i) = self.info.as_mut().filter(|i| !i.busy) else { return Task::none() };
                    (i.busy, i.error, i.confirm) = (true, None, None);
                    let fut = self.backend.leave_channel(conv.clone());
                    return self.spawn(fut, move |r| team_data(TeamData::LeftChannel(conv, r)));
                }
                let Some((_, team)) = self.begin() else { return Task::none() };
                return match c {
                    Confirm::Remove(user) => {
                        let fut = self.backend.remove_member(team, user);
                        self.spawn(fut, |r| team_data(TeamData::Changed(r)))
                    }
                    _ => {
                        let fut = self.backend.leave_team(team.clone());
                        self.spawn(fut, move |r| team_data(TeamData::LeftTeam(team, r)))
                    }
                };
            }
            TeamMsg::EditDesc(d) => {
                if let Some(i) = &mut self.info {
                    i.desc_edit = d;
                }
            }
            TeamMsg::SaveDesc => {
                let Some(text) = self.info.as_ref().and_then(|i| i.desc_edit.clone()) else { return Task::none() };
                let Some((i, team)) = self.begin() else { return Task::none() };
                i.desc_edit = None;
                let fut = self.backend.set_team_description(team, text.trim().to_string());
                return self.spawn(fut, |r| team_data(TeamData::Changed(r)));
            }
            TeamMsg::EditHeadline(d) => {
                if let Some(i) = &mut self.info {
                    i.headline_edit = d;
                }
            }
            TeamMsg::SaveHeadline => {
                let Some(i) = self.info.as_mut().filter(|i| !i.busy) else { return Task::none() };
                let Some(text) = i.headline_edit.take() else { return Task::none() };
                (i.busy, i.error) = (true, None);
                let fut = self.backend.set_headline(i.conv.clone(), text.trim().to_string());
                return self.spawn(fut, |r| team_data(TeamData::Conv(r)));
            }
            TeamMsg::Dismiss => {
                let Some((_, team)) = self.begin() else { return Task::none() };
                let fut = self.backend.dismiss_failed_change(team);
                return self.spawn(fut, |r| team_data(TeamData::Changed(r)));
            }
            TeamMsg::Retry => {
                let Some((_, team)) = self.begin() else { return Task::none() };
                let fut = self.backend.retry_change(team);
                return self.spawn(fut, |r| team_data(TeamData::Changed(r)));
            }
            TeamMsg::Join(conv) => {
                let Some(i) = self.info.as_mut().filter(|i| !i.busy) else { return Task::none() };
                (i.busy, i.error) = (true, None);
                let fut = self.backend.join_channel(conv);
                return self.spawn(fut, |r| team_data(TeamData::Conv(r)));
            }
            TeamMsg::Open(conv) => {
                let tab = self.info.as_ref().map_or(InfoTab::Channels, |i| i.tab);
                let select = self.update(Msg::Select(conv.clone()));
                return Task::batch([select, self.open_info(conv, tab)]);
            }
            TeamMsg::Mute(on) | TeamMsg::Hide(on) => {
                let Some(i) = self.info.as_mut().filter(|i| !i.busy) else { return Task::none() };
                (i.busy, i.error) = (true, None);
                let conv = i.conv.clone();
                let fut = if matches!(m, TeamMsg::Mute(_)) {
                    self.backend.set_muted(conv, on)
                } else {
                    self.backend.set_hidden(conv, on)
                };
                return self.spawn(fut, |r| team_data(TeamData::Conv(r)));
            }
            TeamMsg::Dialog(kind) => {
                if kind.is_none() {
                    self.dialog.take_if(|d| !d.busy);
                    return Task::none();
                }
                if self.session.is_some() {
                    self.dialog = kind.map(|kind| TeamDialog {
                        kind,
                        name: String::new(),
                        description: String::new(),
                        error: None,
                        busy: false,
                    });
                }
                return operation::focus(DIALOG_NAME_ID);
            }
            TeamMsg::DialogName(s) => {
                if let Some(d) = self.dialog.as_mut().filter(|d| !d.busy) {
                    d.name = s;
                }
            }
            TeamMsg::DialogDesc(s) => {
                if let Some(d) = self.dialog.as_mut().filter(|d| !d.busy) {
                    d.description = s;
                }
            }
            TeamMsg::DialogSubmit => {
                let Some(d) = self.dialog.as_mut().filter(|d| !d.busy && !d.name.trim().is_empty()) else {
                    return Task::none();
                };
                (d.busy, d.error) = (true, None);
                let name = d.name.trim().to_string();
                let fut = match &d.kind {
                    DialogKind::Team => self.backend.create_team(name),
                    DialogKind::Channel(team) => {
                        self.backend.create_channel(team.clone(), name, d.description.trim().to_string())
                    }
                };
                return self.spawn(fut, |r| team_data(TeamData::Created(r)));
            }
        }
        Task::none()
    }

    pub fn team_data(&mut self, d: TeamData) -> Task<Msg> {
        match d {
            TeamData::Info(req, r) => {
                if let Some(i) = self.info.as_mut().filter(|i| i.req == req) {
                    i.team_info = Some(r);
                }
            }
            TeamData::Channels(req, r) => {
                if let Some(i) = self.info.as_mut().filter(|i| i.req == req) {
                    i.channels = Some(r);
                }
            }
            TeamData::Changed(r) => {
                let Some(i) = &mut self.info else { return Task::none() };
                i.busy = false;
                match r {
                    Ok(()) => return self.load_team(),
                    Err(e) => i.error = Some(e.0),
                }
            }
            TeamData::LeftTeam(team, r) => {
                if let Some(i) = &mut self.info {
                    i.busy = false;
                }
                match r {
                    Ok(()) => {
                        let gone = |c: &ConvSummary| c.is_team && c.name == team && c.channel.is_some();
                        self.inbox.remove(gone);
                        if self.selected.as_ref().and_then(|s| self.conv(s)).is_none() {
                            self.selected = None;
                        }
                        self.info = None;
                    }
                    Err(e) => {
                        if let Some(i) = &mut self.info {
                            i.error = Some(e.0);
                        }
                    }
                }
            }
            TeamData::Conv(r) => {
                if let Some(i) = &mut self.info {
                    i.busy = false;
                }
                match r {
                    Ok(s) => {
                        self.apply_summary(s);
                        return self.load_team();
                    }
                    Err(e) => {
                        if let Some(i) = &mut self.info {
                            i.error = Some(e.0);
                        }
                    }
                }
            }
            TeamData::LeftChannel(conv, r) => {
                if let Some(i) = &mut self.info {
                    i.busy = false;
                }
                match r {
                    Ok(()) => {
                        self.inbox.remove(|c| c.id == conv);
                        if self.selected.as_ref() == Some(&conv) {
                            self.selected = None;
                            // Keep browsing the team's channels.
                            if let Some(i) = &mut self.info {
                                i.tab = InfoTab::Channels;
                            }
                        }
                        return self.load_team();
                    }
                    Err(e) => {
                        if let Some(i) = &mut self.info {
                            i.error = Some(e.0);
                        }
                    }
                }
            }
            TeamData::Created(r) => {
                let Some(d) = &mut self.dialog else { return Task::none() };
                d.busy = false;
                match r {
                    Ok(s) => {
                        self.dialog = None;
                        let id = s.id.clone();
                        self.inbox.push(s);
                        let select = self.update(Msg::Select(id.clone()));
                        let tab = if self.info.is_some() { InfoTab::Channels } else { InfoTab::Members };
                        let open = if self.info.is_some() { self.open_info(id, tab) } else { Task::none() };
                        return Task::batch([select, open]);
                    }
                    Err(e) => d.error = Some(e.0),
                }
            }
        }
        Task::none()
    }

    /// A pushed or returned conversation summary: channels we left leave the inbox.
    pub fn apply_summary(&mut self, s: ConvSummary) {
        if s.left {
            self.inbox.remove(|c| c.id == s.id);
        } else {
            let id = s.id.clone();
            self.inbox.push(s);
            self.read_summary(&id, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Handle;

    fn summary(id: &str, team: &str, channel: &str) -> ConvSummary {
        ConvSummary {
            id: ConvId(id.into()),
            name: team.into(),
            snippet: String::new(),
            snippet_warning: None,
            unread: false,
            unread_count: 0,
            muted: false,
            hidden: false,
            left: false,
            read_upto: 0,
            max_id: 0,
            last_ts: 0,
            is_team: true,
            channel: Some(channel.into()),
            headline: None,
            participants: vec![],
            reset: vec![],
            public: false,
            finalized_by: None,
            superseded_by: None,
            supersedes: None,
            retention: Default::default(),
            error: None,
        }
    }

    fn app() -> App {
        let (mut a, _) = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        a.inbox.data = Some(vec![summary("g", "t", "general"), summary("r", "t", "random"), summary("x", "u", "general")]);
        a
    }

    #[test]
    fn stale_team_loads_are_dropped() {
        let mut a = app();
        let _ = a.open_info(ConvId("g".into()), InfoTab::Members);
        let old = a.info.as_ref().unwrap().req;
        let _ = a.open_info(ConvId("r".into()), InfoTab::Members);
        let info = TeamInfo {
            name: "t".into(),
            description: String::new(),
            my_role: "owner".into(),
            ..Default::default()
        };
        let _ = a.team_data(TeamData::Info(old, Ok(info.clone())));
        assert!(a.info.as_ref().unwrap().team_info.is_none());
        let new = a.info.as_ref().unwrap().req;
        let _ = a.team_data(TeamData::Info(new, Ok(info)));
        assert!(a.info.as_ref().unwrap().team_info.is_some());
    }

    #[test]
    fn leaving_removes_conversations_from_the_inbox() {
        let mut a = app();
        a.selected = Some(ConvId("r".into()));
        let _ = a.open_info(ConvId("r".into()), InfoTab::Settings);
        let _ = a.team_data(TeamData::LeftChannel(ConvId("r".into()), Ok(())));
        assert_eq!(a.inbox.data.as_ref().unwrap().len(), 2);
        assert!(a.selected.is_none());
        // A pushed summary of a channel we left also removes it.
        let mut g = summary("g", "t", "general");
        g.left = true;
        a.apply_summary(g);
        assert_eq!(a.inbox.data.as_ref().unwrap().len(), 1);
        // Leaving a team removes all of its channels.
        a.inbox.data = Some(vec![summary("g", "t", "general"), summary("r", "t", "random"), summary("x", "u", "general")]);
        a.selected = Some(ConvId("g".into()));
        let _ = a.open_info(ConvId("g".into()), InfoTab::Settings);
        let _ = a.team_data(TeamData::LeftTeam("t".into(), Ok(())));
        assert_eq!(a.inbox.data.as_ref().unwrap().len(), 1);
        assert!(a.selected.is_none() && a.info.is_none());
    }

    #[test]
    fn failures_are_shown_and_unblock_the_panel() {
        let mut a = app();
        let _ = a.open_info(ConvId("g".into()), InfoTab::Members);
        let _ = a.team_update(TeamMsg::AddUser("alice".into()));
        let _ = a.team_update(TeamMsg::AddMember);
        assert!(a.info.as_ref().unwrap().busy);
        // A second operation waits for the first.
        let _ = a.team_update(TeamMsg::Ask(Some(Confirm::Remove("bob".into()))));
        let _ = a.team_update(TeamMsg::Confirmed);
        let _ = a.team_data(TeamData::Changed(Err(BackendError("not an admin".into()))));
        let i = a.info.as_ref().unwrap();
        assert!(!i.busy);
        assert_eq!(i.error.as_deref(), Some("not an admin"));
    }
}
