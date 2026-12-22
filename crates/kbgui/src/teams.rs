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
    /// Whole-team administration, separate from a channel's membership list.
    Team,
    Channels,
    Settings,
}

/// Actions that ask first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirm {
    Remove(TeamMember),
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
    pub channel_members: Option<Res<Vec<TeamMember>>>,
    pub members_loading: bool,
    members_req: u64,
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
    channels_req: u64,
    /// A rendered panel's callback generation (separate from its load request).
    actions: u64,
    /// This opening of the panel, and its one mutation currently in flight.
    instance: u64,
    operation: Option<u64>,
}

#[cfg(test)]
impl Info {
    pub(crate) fn operation(&self) -> PanelOperation {
        PanelOperation {
            instance: self.instance, request: self.operation.expect("operation in flight"),
            conv: self.conv.clone(), label: self.team.clone().unwrap_or_else(|| "the conversation".into()),
        }
    }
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
    request: u64,
}

/// A particular panel mutation. Loads and operations in another panel cannot release it.
#[derive(Debug, Clone)]
pub struct PanelOperation {
    instance: u64,
    request: u64,
    conv: ConvId,
    label: String,
}

impl PanelOperation {
    fn matches(&self, info: &Info) -> bool {
        self.instance == info.instance && self.conv == info.conv && info.operation == Some(self.request)
    }
}

/// A rendered create-team/channel dialog, or the creation submitted from it.
#[derive(Debug, Clone)]
pub struct DialogContext {
    generation: u64,
    request: u64,
}

impl DialogContext {
    pub(crate) fn new(generation: u64, dialog: &TeamDialog) -> Self {
        Self { generation, request: dialog.request }
    }

    pub(crate) fn in_session(&self, generation: u64) -> bool {
        self.generation == generation
    }

    pub(crate) fn matches(&self, dialog: &TeamDialog) -> bool {
        self.request == dialog.request
    }

    pub(crate) fn wrap(&self, msg: Msg) -> Msg {
        Msg::InTeamDialog(self.clone(), Box::new(msg))
    }
}

#[derive(Debug, Clone)]
pub enum TeamMsg {
    ToggleInfo,
    Tab(InfoTab),
    ReloadMembers,
    /// Open the team's channel list (from its inbox heading).
    OpenTeam(String),
    AddUser(String),
    AddRole(String),
    AddMember,
    SetRole(TeamMember, String),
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
    NotifyDesktop(NotificationMode),
    NotifyMobile(NotificationMode),
    IgnoreChannelMentions(bool),
    Hide(bool),
    Dialog(Option<DialogKind>),
    DialogName(String),
    DialogDesc(String),
    DialogSubmit,
}

#[derive(Debug, Clone)]
pub enum TeamData {
    Info(u64, Res<TeamInfo>),
    Members(u64, ConvId, Res<Vec<TeamMember>>),
    Channels(u64, Res<Vec<ChannelInfo>>),
    /// A member change finished.
    Changed(PanelOperation, Res<()>),
    SavedDesc(PanelOperation, Res<()>),
    SavedHeadline(PanelOperation, Res<ConvSummary>),
    LeftTeam(PanelOperation, String, Res<()>),
    /// A preference changed; this cannot establish new membership.
    Conv(PanelOperation, Res<ConvSummary>),
    /// An explicit join may add the requested conversation back into the inbox.
    Joined(PanelOperation, ConvId, Res<ConvSummary>),
    /// Notification settings read back from the server after an explicit change.
    Notifications(PanelOperation, Res<ConvSummary>),
    LeftChannel(PanelOperation, ConvId, Res<()>),
    Created(u64, Res<CreationOutcome>),
}

fn team_data(d: TeamData) -> Data {
    Data::Team(d)
}

/// A verified multi-user chat or team conversation. Personal chats retain their existing
/// mute control; unreadable and closed conversations cannot offer an editable preference.
pub(crate) fn notification_settings_available(c: &ConvSummary) -> bool {
    (c.is_team || c.participants.len() > 2)
        && !c.left
        && c.error.is_none()
        && c.finalized_by.is_none()
}

impl App {
    /// The team of a team conversation.
    fn team_of(&self, id: &ConvId) -> Option<String> {
        self.conv(id).filter(|c| c.is_team && c.channel.is_some()).map(|c| c.name.clone())
    }

    /// Open (or retarget) the info panel on conversation `id`.
    pub fn open_info(&mut self, id: ConvId, tab: InfoTab) -> Task<Msg> {
        let team = self.team_of(&id);
        let tab = if team.is_none() && matches!(tab, InfoTab::Channels | InfoTab::Team) { InfoTab::Members } else { tab };
        let req = self.req();
        self.info = Some(Info {
            conv: id,
            tab,
            team,
            team_info: None,
            channel_members: None,
            members_loading: false,
            members_req: 0,
            channels: None,
            add_user: String::new(),
            add_role: "writer".into(),
            desc_edit: None,
            headline_edit: None,
            busy: false,
            error: None,
            confirm: None,
            req,
            channels_req: req,
            actions: req,
            instance: req,
            operation: None,
        });
        self.load_team()
    }

    /// Load the panel's team members and channels.
    fn load_team(&mut self) -> Task<Msg> {
        let roster = self.load_team_roster();
        let Some(info) = &mut self.info else { return roster };
        let Some(team) = info.team.clone() else { return roster };
        let req = info.req;
        info.channels_req = req;
        let channels = self.spawn(self.backend.channels(team), move |r| team_data(TeamData::Channels(req, r)));
        Task::batch([roster, channels])
    }

    /// Membership and team-description changes do not need a scan of every channel.
    fn load_team_roster(&mut self) -> Task<Msg> {
        let req = self.req();
        let Some(info) = &mut self.info else { return Task::none() };
        let Some(team) = info.team.clone() else { return Task::none() };
        info.req = req;
        info.actions = req;
        info.channel_members = None;
        info.members_loading = false;
        info.members_req = 0;
        let members = info.tab == InfoTab::Members;
        let a = self.spawn(self.backend.team_info(team), move |r| team_data(TeamData::Info(req, r)));
        let c = if members { self.load_channel_members() } else { Task::none() };
        Task::batch([a, c])
    }

    /// A single bounded read for the explicitly opened channel-members list.
    fn load_channel_members(&mut self) -> Task<Msg> {
        let request = self.req();
        let Some(info) = self.info.as_mut().filter(|info| info.team.is_some() && !info.members_loading) else { return Task::none() };
        info.members_loading = true;
        info.members_req = request;
        let conv = info.conv.clone();
        self.spawn(self.backend.channel_members(conv.clone()), move |result| team_data(TeamData::Members(request, conv, result)))
    }

    /// Start a panel operation (one at a time).
    fn begin_panel(&mut self) -> Option<(&mut Info, PanelOperation)> {
        let label = self.info.as_ref().and_then(|i| self.conv(&i.conv)).map(|c| match &c.channel {
            Some(channel) => format!("{}#{channel}", c.name),
            None => c.name.clone(),
        }).unwrap_or_else(|| "the conversation".into());
        let request = self.req();
        let info = self.info.as_mut().filter(|i| !i.busy && i.operation.is_none())?;
        info.busy = true;
        info.error = None;
        info.confirm = None;
        info.operation = Some(request);
        info.actions = request;
        let operation = PanelOperation { instance: info.instance, request, conv: info.conv.clone(), label };
        Some((info, operation))
    }

    fn begin(&mut self) -> Option<(&mut Info, String, PanelOperation)> {
        let team = self.info.as_ref()?.team.clone()?;
        let (info, operation) = self.begin_panel()?;
        Some((info, team, operation))
    }

    fn finish_panel(&mut self, operation: &PanelOperation) -> bool {
        let actions = self.req();
        let Some(info) = self.info.as_mut().filter(|i| operation.matches(i)) else { return false };
        info.busy = false;
        info.operation = None;
        info.actions = actions;
        true
    }

    fn panel_failed(&mut self, operation: &PanelOperation, current: bool, error: BackendError) {
        if current {
            if let Some(info) = &mut self.info {
                info.error = Some(error.0);
            }
        } else {
            self.banner = Some(format!("Earlier action in {} failed: {}", operation.label, error.0));
        }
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
                let mut members = false;
                if let Some(i) = &mut self.info {
                    let tab = if i.team.is_none() && matches!(tab, InfoTab::Channels | InfoTab::Team) { InfoTab::Members } else { tab };
                    members = tab == InfoTab::Members && i.channel_members.is_none() && !i.members_loading;
                    i.tab = tab;
                    i.confirm = None;
                    i.actions = actions;
                }
                if members { return self.load_channel_members(); }
            }
            TeamMsg::ReloadMembers => {
                if self.info.as_ref().is_some_and(|info| info.tab == InfoTab::Members) {
                    return self.load_channel_members();
                }
            }
            TeamMsg::OpenTeam(team) => {
                let convs = self.inbox.data.iter().flatten();
                let mut chans: Vec<&ConvSummary> = convs.filter(|c| c.is_team && c.name == team && c.channel.is_some()).collect();
                chans.sort_by_key(|c| c.channel.as_deref() != Some("general"));
                let Some(id) = chans.first().map(|c| c.id.clone()) else { return Task::none() };
                let info = self.open_info(id.clone(), InfoTab::Channels);
                let select = self.update(Msg::Select(id));
                return Task::batch([select, info]);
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
                let Some((i, team, operation)) = self.begin() else { return Task::none() };
                let role = i.add_role.clone();
                i.add_user.clear();
                let fut = self.backend.add_member(team, user, role);
                return self.spawn(fut, move |r| team_data(TeamData::Changed(operation, r)));
            }
            TeamMsg::SetRole(user, role) => {
                let Some((_, team, operation)) = self.begin() else { return Task::none() };
                let fut = self.backend.set_role(team, user, role);
                return self.spawn(fut, move |r| team_data(TeamData::Changed(operation, r)));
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
                    let Some((_, operation)) = self.begin_panel() else { return Task::none() };
                    let fut = self.backend.leave_channel(conv.clone());
                    return self.spawn(fut, move |r| team_data(TeamData::LeftChannel(operation, conv, r)));
                }
                let Some((_, team, operation)) = self.begin() else { return Task::none() };
                return match c {
                    Confirm::Remove(user) => {
                        let fut = self.backend.remove_member(team, user);
                        self.spawn(fut, move |r| team_data(TeamData::Changed(operation, r)))
                    }
                    _ => {
                        let fut = self.backend.leave_team(team.clone());
                        self.spawn(fut, move |r| team_data(TeamData::LeftTeam(operation, team, r)))
                    }
                };
            }
            TeamMsg::EditDesc(d) => {
                if let Some(i) = &mut self.info && (!i.busy || d.is_none()) {
                    i.desc_edit = d;
                }
            }
            TeamMsg::SaveDesc => {
                let Some(text) = self.info.as_ref().and_then(|i| i.desc_edit.clone()) else { return Task::none() };
                let Some((_, team, operation)) = self.begin() else { return Task::none() };
                let fut = self.backend.set_team_description(team, text.trim().to_string());
                return self.spawn(fut, move |r| team_data(TeamData::SavedDesc(operation, r)));
            }
            TeamMsg::EditHeadline(d) => {
                if let Some(i) = &mut self.info && (!i.busy || d.is_none()) {
                    i.headline_edit = d;
                }
            }
            TeamMsg::SaveHeadline => {
                let Some(text) = self.info.as_ref().and_then(|i| i.headline_edit.clone()) else { return Task::none() };
                let Some((i, operation)) = self.begin_panel() else { return Task::none() };
                let conv = i.conv.clone();
                let fut = self.backend.set_headline(conv, text.trim().to_string());
                return self.spawn(fut, move |r| team_data(TeamData::SavedHeadline(operation, r)));
            }
            TeamMsg::Dismiss => {
                let Some((_, team, operation)) = self.begin() else { return Task::none() };
                let fut = self.backend.dismiss_failed_change(team);
                return self.spawn(fut, move |r| team_data(TeamData::Changed(operation, r)));
            }
            TeamMsg::Retry => {
                let Some((_, team, operation)) = self.begin() else { return Task::none() };
                let fut = self.backend.retry_change(team);
                return self.spawn(fut, move |r| team_data(TeamData::Changed(operation, r)));
            }
            TeamMsg::Join(conv) => {
                let Some((_, operation)) = self.begin_panel() else { return Task::none() };
                let fut = self.backend.join_channel(conv.clone());
                return self.spawn(fut, move |r| team_data(TeamData::Joined(operation, conv, r)));
            }
            TeamMsg::Open(conv) => {
                // Another device can leave this channel while the team's panel stays open.
                if self.inbox.data.is_some() && self.conv(&conv).is_none_or(|c| c.left) {
                    return Task::none();
                }
                let tab = self.info.as_ref().map_or(InfoTab::Channels, |i| i.tab);
                let info = self.open_info(conv.clone(), tab);
                let select = self.update(Msg::Select(conv));
                return Task::batch([select, info]);
            }
            TeamMsg::Mute(on) | TeamMsg::Hide(on) => {
                let Some((i, operation)) = self.begin_panel() else { return Task::none() };
                let conv = i.conv.clone();
                let fut = if matches!(m, TeamMsg::Mute(_)) {
                    self.backend.set_muted(conv, on)
                } else {
                    self.backend.set_hidden(conv, on)
                };
                return self.spawn(fut, move |r| team_data(TeamData::Conv(operation, r)));
            }
            TeamMsg::NotifyDesktop(_) | TeamMsg::NotifyMobile(_) | TeamMsg::IgnoreChannelMentions(_) => {
                let Some(c) = self.info.as_ref().and_then(|i| self.conv(&i.conv))
                    .filter(|c| notification_settings_available(c)) else { return Task::none() };
                // Change only the selected field of the current server snapshot. A callback
                // rendered before another-device update cannot overwrite the other options.
                let mut settings = c.notifications;
                match m {
                    TeamMsg::NotifyDesktop(mode) => settings.desktop = mode,
                    TeamMsg::NotifyMobile(mode) => settings.mobile = mode,
                    TeamMsg::IgnoreChannelMentions(ignore) => settings.channel_wide = !ignore,
                    _ => unreachable!(),
                }
                if settings == c.notifications { return Task::none(); }
                let Some((i, operation)) = self.begin_panel() else { return Task::none() };
                let conv = i.conv.clone();
                let fut = self.backend.set_chat_notifications(conv, settings);
                return self.spawn(fut, move |r| team_data(TeamData::Notifications(operation, r)));
            }
            TeamMsg::Dialog(kind) => {
                if kind.is_none() {
                    self.dialog.take_if(|d| !d.busy);
                    return Task::none();
                }
                if self.session.is_some() && self.dialog.as_ref().is_none_or(|d| !d.busy) {
                    let request = self.req();
                    self.dialog = kind.map(|kind| TeamDialog {
                        kind,
                        name: String::new(),
                        description: String::new(),
                        error: None,
                        busy: false,
                        request,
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
                let request = self.req();
                let Some(d) = self.dialog.as_mut().filter(|d| !d.busy && !d.name.trim().is_empty()) else {
                    return Task::none();
                };
                (d.busy, d.error, d.request) = (true, None, request);
                let name = d.name.trim().to_string();
                let fut: BoxFuture<CreationOutcome> = match &d.kind {
                    DialogKind::Team => {
                        let future = self.backend.create_team(name);
                        Box::pin(async move { future.await.map(CreationOutcome::from) })
                    }
                    DialogKind::Channel(team) => {
                        self.backend.create_channel(team.clone(), name, d.description.trim().to_string())
                    }
                };
                return self.spawn(fut, move |r| team_data(TeamData::Created(request, r)));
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
            TeamData::Members(request, conv, result) => {
                if let Some(info) = self.info.as_mut().filter(|info| info.members_req == request && info.conv == conv) {
                    info.members_loading = false;
                    info.channel_members = Some(result);
                }
            }
            TeamData::Channels(req, r) => {
                if let Some(i) = self.info.as_mut().filter(|i| i.channels_req == req) {
                    i.channels = Some(r);
                }
            }
            TeamData::Changed(operation, r) => {
                let current = self.finish_panel(&operation);
                match r {
                    Ok(()) if current => return self.load_team_roster(),
                    Ok(()) => {},
                    Err(e) => {
                        self.panel_failed(&operation, current, e);
                        // The operation may have lost a race to another administrator.
                        // Keep its error, but replace the stale roster and action epoch.
                        if current { return self.load_team_roster(); }
                    }
                }
            }
            TeamData::SavedDesc(operation, r) => {
                if r.is_ok() && let Some(info) = self.info.as_mut().filter(|info| operation.matches(info)) {
                    info.desc_edit = None;
                }
                return self.team_data(TeamData::Changed(operation, r));
            }
            TeamData::SavedHeadline(operation, r) => {
                if r.as_ref().is_ok_and(|summary| summary.id == operation.conv)
                    && let Some(info) = self.info.as_mut().filter(|info| operation.matches(info)) {
                    info.headline_edit = None;
                }
                return self.team_data(TeamData::Conv(operation, r));
            }
            TeamData::LeftTeam(operation, team, r) => {
                let current = self.finish_panel(&operation);
                match r {
                    Ok(()) => {
                        self.remove_inbox_team(&team);
                        // A successful leave invalidates panels of that team only.
                        if self.info.as_ref().is_some_and(|i| i.team.as_ref() == Some(&team)) {
                            self.info = None;
                        }
                    }
                    Err(e) => self.panel_failed(&operation, current, e),
                }
            }
            TeamData::Conv(operation, r) => {
                let current = self.finish_panel(&operation);
                match r {
                    Ok(s) if s.id == operation.conv => {
                        // The operation really changed this conversation, whichever panel is open.
                        self.apply_metadata_summary(s);
                        if current { return self.load_team(); }
                    }
                    Ok(_) => self.panel_failed(&operation, current, BackendError("The settings response belongs to another conversation.".into())),
                    Err(e) => self.panel_failed(&operation, current, e),
                }
            }
            TeamData::Joined(operation, target, r) => {
                let current = self.finish_panel(&operation);
                match r {
                    Ok(s) if s.id == target => {
                        self.apply_summary(s);
                        if current { return self.load_team(); }
                    }
                    Ok(_) => self.panel_failed(&operation, current, BackendError("The join response belongs to another conversation.".into())),
                    Err(e) => self.panel_failed(&operation, current, e),
                }
            }
            TeamData::Notifications(operation, r) => {
                let current = self.finish_panel(&operation);
                match r {
                    Ok(s) if s.id == operation.conv => self.apply_metadata_summary(s),
                    Ok(_) => self.panel_failed(&operation, current, BackendError("The settings response belongs to another conversation.".into())),
                    Err(e) => self.panel_failed(&operation, current, e),
                }
            }
            TeamData::LeftChannel(operation, conv, r) => {
                let current = self.finish_panel(&operation);
                match r {
                    Ok(()) => {
                        // Keep browsing the originating team's channels after leaving this one.
                        let browser = self.info.take_if(|i| current && i.conv == conv && i.team.is_some());
                        self.remove_inbox_chat(&conv);
                        if let Some(mut info) = browser {
                            info.tab = InfoTab::Channels;
                            self.info = Some(info);
                        }
                        if current { return self.load_team(); }
                    }
                    Err(e) => self.panel_failed(&operation, current, e),
                }
            }
            TeamData::Created(request, r) => {
                let current = self.dialog.as_ref().is_some_and(|d| d.request == request && d.busy);
                match r {
                    Ok(outcome) => {
                        let loaded = outcome.conversation.as_ref().is_some_and(|summary| summary.error.is_none());
                        let id = outcome.id;
                        if let Some(summary) = outcome.conversation { self.apply_summary(summary); }
                        if let Some(warning) = outcome.warning { self.banner = Some(warning); }
                        if !current { return Task::none(); }
                        self.dialog = None;
                        // Acknowledged creation is never left as a resubmittable
                        // failed dialog. Refresh instead if metadata is unavailable.
                        if !loaded { return self.load_inbox(); }
                        let tab = if self.info.is_some() { InfoTab::Channels } else { InfoTab::Members };
                        let open = if self.info.is_some() { self.open_info(id.clone(), tab) } else { Task::none() };
                        let select = self.update(Msg::Select(id));
                        return Task::batch([select, open]);
                    }
                    Err(e) if current => {
                        let d = self.dialog.as_mut().expect("checked above");
                        d.busy = false;
                        d.error = Some(e.0);
                    }
                    Err(e) => self.banner = Some(format!("Earlier team or channel creation failed: {}", e.0)),
                }
            }
        }
        Task::none()
    }

    /// A membership-bearing conversation summary: channels we left leave the inbox.
    pub fn apply_summary(&mut self, s: ConvSummary) {
        self.record_inbox_summary(&s.id);
        if let Some(fresh) = &mut self.policies_stale { fresh.insert(s.id.clone()); }
        if s.left {
            self.remove_inbox_chat(&s.id);
        } else {
            self.chat_notification_policy_changed(&s);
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
            unread_total: Some(0),
            muted: false,
            notifications: Default::default(),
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
    fn a_channel_members_refresh_cannot_retarget_a_held_mention_choice() {
        use crate::app::{SuggestMsg, Thread, press_test_util::PointerUi};
        use iced::{mouse, widget::text_editor};
        fn picks(messages: &[Msg]) -> Vec<String> {
            fn pick(message: &Msg) -> Option<String> {
                match message {
                    Msg::Suggest(SuggestMsg::MentionPick(_, username)) => Some(username.clone()),
                    Msg::InConversation(_, inner) => pick(inner),
                    _ => None,
                }
            }
            messages.iter().filter_map(pick).collect()
        }
        for remove_first in [false, true] {
            let mut app = app();
            drop(app.update(Msg::LoggedIn(Ok(Account { username: "me".into() }))));
            let conv = ConvId("g".into());
            app.selected = Some(conv.clone());
            let mut thread = Thread::default();
            thread.msgs.data = Some(Vec::new());
            app.threads.insert(conv.clone(), thread);
            let mut draft = text_editor::Content::with_text("@");
            draft.perform(text_editor::Action::Move(text_editor::Motion::DocumentEnd));
            app.drafts.insert(conv.clone(), draft);
            drop(app.open_info(conv.clone(), InfoTab::Members));
            let first = app.info.as_ref().unwrap().members_req;
            let mut names = vec!["bob", "carol", "dave", "erin", "frank", "george", "harry", "iris", "jane", "me"];
            if remove_first { names.insert(0, "alice"); }
            let members = |names: &[&str]| names.iter().map(|name| TeamMember { username: (*name).into(), role: "writer".into(), ..Default::default() }).collect();
            drop(app.team_data(TeamData::Members(first, conv.clone(), Ok(members(&names)))));
            drop(app.team_update(TeamMsg::ReloadMembers));
            let refresh = app.info.as_ref().unwrap().members_req;
            assert!(app.info.as_ref().unwrap().members_loading);
            // More than one viewport of members keeps the popup's top and height fixed
            // when a response inserts/removes the alphabetically first user.
            let mut ui = PointerUi::new();
            let point = ui.label(&app, "@bob");
            assert!(picks(&ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point)).is_empty());
            if remove_first { names.remove(0); } else { names.insert(0, "alice"); }
            drop(app.team_data(TeamData::Members(refresh, conv.clone(), Ok(members(&names)))));
            let messages = ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point);
            let emitted = picks(&messages);
            assert!(emitted.is_empty(), "the old Bob press must not pick a different member: {emitted:?}");
            assert_eq!(app.drafts[&conv].text(), "@");
            let point = ui.label(&app, "@bob");
            let _ = ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point);
            let messages = ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point);
            assert_eq!(picks(&messages), ["bob"]);
            for message in messages { drop(app.update(message)); }
            assert_eq!(app.drafts[&conv].text(), "@bob ");
            assert!(app.outboxes.is_empty());
        }
    }

    fn description_editor(app: &App, headline: bool) -> Option<&str> {
        let info = app.info.as_ref().unwrap();
        if headline { info.headline_edit.as_deref() } else { info.desc_edit.as_deref() }
    }

    fn edit_description(headline: bool, value: Option<&str>) -> TeamMsg {
        let value = value.map(str::to_owned);
        if headline { TeamMsg::EditHeadline(value) } else { TeamMsg::EditDesc(value) }
    }

    fn saved_description(headline: bool, operation: PanelOperation, result: Res<()>) -> TeamData {
        if headline {
            let mut changed = summary(&operation.conv.0, "t", "general");
            changed.headline = Some("Saved description".into());
            TeamData::SavedHeadline(operation, result.map(|()| changed))
        } else { TeamData::SavedDesc(operation, result) }
    }

    #[test]
    fn failed_description_saves_preserve_the_draft_for_retry_and_only_current_success_closes_it() {
        for headline in [false, true] {
            let mut app = app();
            drop(app.open_info(ConvId("g".into()), if headline { InfoTab::Settings } else { InfoTab::Team }));
            let save = if headline { TeamMsg::SaveHeadline } else { TeamMsg::SaveDesc };
            drop(app.team_update(edit_description(headline, Some("  Carefully written description  "))));
            drop(app.team_update(save.clone()));
            let failed = app.info.as_ref().unwrap().operation();
            assert!(app.info.as_ref().unwrap().busy);
            assert_eq!(description_editor(&app, headline), Some("  Carefully written description  "));
            // The retained editor is read-only until this request settles.
            drop(app.team_update(edit_description(headline, Some("typed during save"))));
            assert_eq!(app.team_update(save.clone()).units(), 0);
            assert_eq!(description_editor(&app, headline), Some("  Carefully written description  "));
            drop(app.team_data(saved_description(headline, failed.clone(), Err(BackendError("offline".into())))));
            assert!(!app.info.as_ref().unwrap().busy);
            assert_eq!(app.info.as_ref().unwrap().error.as_deref(), Some("offline"));
            assert_eq!(description_editor(&app, headline), Some("  Carefully written description  "));

            drop(app.team_update(edit_description(headline, Some("Revised retry"))));
            drop(app.team_update(save));
            let retry = app.info.as_ref().unwrap().operation();
            drop(app.team_data(saved_description(headline, failed, Ok(()))));
            assert!(app.info.as_ref().unwrap().busy);
            assert_eq!(description_editor(&app, headline), Some("Revised retry"));
            drop(app.team_data(saved_description(headline, retry.clone(), Ok(()))));
            assert!(!app.info.as_ref().unwrap().busy);
            assert!(description_editor(&app, headline).is_none());
            drop(app.team_update(edit_description(headline, Some("A later draft"))));
            drop(app.team_data(saved_description(headline, retry, Ok(()))));
            assert_eq!(description_editor(&app, headline), Some("A later draft"));
        }
    }

    #[test]
    fn description_save_results_do_not_restore_canceled_drafts_or_touch_a_new_panel() {
        for headline in [false, true] {
            let mut app = app();
            let tab = if headline { InfoTab::Settings } else { InfoTab::Team };
            let save = if headline { TeamMsg::SaveHeadline } else { TeamMsg::SaveDesc };
            drop(app.open_info(ConvId("g".into()), tab));
            drop(app.team_update(edit_description(headline, Some("Canceled draft"))));
            drop(app.team_update(save.clone()));
            let canceled = app.info.as_ref().unwrap().operation();
            drop(app.team_update(edit_description(headline, None)));
            assert!(app.info.as_ref().unwrap().busy);
            assert!(description_editor(&app, headline).is_none());
            drop(app.team_update(edit_description(headline, Some("Cannot reopen during save"))));
            assert!(description_editor(&app, headline).is_none());
            drop(app.team_data(saved_description(headline, canceled, Err(BackendError("offline".into())))));
            assert!(description_editor(&app, headline).is_none());

            drop(app.team_update(edit_description(headline, Some("Earlier panel draft"))));
            drop(app.team_update(save));
            let earlier = app.info.as_ref().unwrap().operation();
            // Even another opening of the same conversation owns its own editor.
            drop(app.open_info(ConvId("g".into()), tab));
            drop(app.team_update(edit_description(headline, Some("Current panel draft"))));
            drop(app.team_data(saved_description(headline, earlier.clone(), Ok(()))));
            drop(app.team_data(saved_description(headline, earlier, Err(BackendError("late failure".into())))));
            assert_eq!(description_editor(&app, headline), Some("Current panel draft"));
            assert!(app.info.as_ref().unwrap().error.is_none());
        }
    }

    #[test]
    fn unrelated_team_changes_and_wrong_headline_readbacks_keep_description_drafts() {
        let mut app = app();
        drop(app.open_info(ConvId("g".into()), InfoTab::Team));
        drop(app.team_update(TeamMsg::EditDesc(Some("Keep this description".into()))));
        drop(app.team_update(TeamMsg::SetRole("bob".into(), "reader".into())));
        let role = app.info.as_ref().unwrap().operation();
        drop(app.team_data(TeamData::Changed(role, Ok(()))));
        assert_eq!(description_editor(&app, false), Some("Keep this description"));
        drop(app.team_update(TeamMsg::EditHeadline(Some("Keep this headline".into()))));
        drop(app.team_update(TeamMsg::SaveHeadline));
        let headline = app.info.as_ref().unwrap().operation();
        drop(app.team_data(TeamData::SavedHeadline(headline, Ok(summary("x", "u", "general")))));
        assert_eq!(description_editor(&app, true), Some("Keep this headline"));
        assert!(!app.info.as_ref().unwrap().busy);
        assert!(app.info.as_ref().unwrap().error.as_deref().is_some_and(|error| error.contains("another conversation")));
    }

    #[test]
    fn a_team_refresh_cannot_retarget_an_open_member_role_menu() {
        use crate::app::press_test_util::PointerUi;
        use iced::{Point, mouse};
        fn changes(messages: &[Msg]) -> Vec<(TeamMember, String)> {
            fn change(message: &Msg) -> Option<(TeamMember, String)> {
                match message {
                    Msg::Team(TeamMsg::SetRole(user, role)) => Some((user.clone(), role.clone())),
                    Msg::InTeamPanel(_, inner) => change(inner),
                    _ => None,
                }
            }
            messages.iter().filter_map(change).collect()
        }
        let admin_point = |role: Point| {
            // Same 12px text, 1.3 line height and vertical padding as the real pick list.
            let option_height = 12.0 * 1.3 + 6.0;
            Point::new(role.x, role.y + if role.y < 360.0 { 2.0 * option_height } else { -3.0 * option_height })
        };
        for refreshed in [false, true] {
            let member = |name: &str| TeamMember { username: name.into(), role: "reader".into(), user_version: format!("{name}%1"), role_seqno: 3 };
            let mut app = app();
            drop(app.update(Msg::LoggedIn(Ok(Account { username: "me".into() }))));
            app.selected = Some(ConvId("g".into()));
            drop(app.open_info(ConvId("g".into()), InfoTab::Team));
            let initial = app.info.as_ref().unwrap().req;
            let mut team = TeamInfo { name: "t".into(), my_role: "owner".into(), members: vec![member("bob"), member("carol"), TeamMember { username: "me".into(), role: "owner".into(), ..Default::default() }], ..Default::default() };
            drop(app.team_data(TeamData::Info(initial, Ok(team.clone()))));
            // A successful membership edit reloads the team while the cached list remains usable.
            drop(app.team_update(TeamMsg::AddUser("aaron".into())));
            drop(app.team_update(TeamMsg::AddMember));
            let operation = app.info.as_ref().unwrap().operation();
            drop(app.team_data(TeamData::Changed(operation, Ok(()))));
            let refresh = app.info.as_ref().unwrap().req;
            assert!(!app.info.as_ref().unwrap().busy);
            let mut ui = PointerUi::new();
            let bob = ui.label(&app, "bob");
            // The role control is immediately before the trash button at the panel's right edge.
            let role = Point::new(1040.0, bob.y);
            let messages = ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), role);
            assert!(changes(&messages).is_empty());
            if refreshed {
                team.members.insert(0, member("aaron"));
                drop(app.team_data(TeamData::Info(refresh, Ok(team))));
            }
            let target = admin_point(role);
            let _ = ui.event(&app, mouse::Event::CursorMoved { position: target }, target);
            let messages = ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), target);
            if !refreshed {
                assert_eq!(changes(&messages), [(member("bob"), "admin".into())], "the no-refresh control establishes the real menu coordinates");
                continue;
            }
            assert!(changes(&messages).is_empty(), "the old Bob menu must not mutate a replacement member: {:?}", changes(&messages));

            // Close any newly hit control, then verify a fresh Bob selection remains available.
            let _ = ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), Point::new(20.0, 20.0));
            let bob = ui.label(&app, "bob");
            let role = Point::new(1040.0, bob.y);
            let _ = ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), role);
            let target = admin_point(role);
            let _ = ui.event(&app, mouse::Event::CursorMoved { position: target }, target);
            let messages = ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), target);
            assert_eq!(changes(&messages), [(member("bob"), "admin".into())]);
        }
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
        let (_, operation) = a.begin_panel().unwrap();
        let _ = a.team_data(TeamData::LeftChannel(operation, ConvId("r".into()), Ok(())));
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
        let (_, operation) = a.begin_panel().unwrap();
        let _ = a.team_data(TeamData::LeftTeam(operation, "t".into(), Ok(())));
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
        let operation = a.info.as_ref().unwrap().operation();
        let _ = a.team_data(TeamData::Changed(operation, Err(BackendError("not an admin".into()))));
        let i = a.info.as_ref().unwrap();
        assert!(!i.busy);
        assert_eq!(i.error.as_deref(), Some("not an admin"));
    }

    #[test]
    fn a_rejected_membership_race_refreshes_the_roster_without_hiding_its_error() {
        let mut a = app();
        drop(a.update(Msg::LoggedIn(Ok(Account { username: "me".into() }))));
        drop(a.open_info(ConvId("g".into()), InfoTab::Members));
        drop(a.team_update(TeamMsg::SetRole("bob".into(), "reader".into())));
        let operation = a.info.as_ref().unwrap().operation();
        let before = a.info.as_ref().unwrap().req;
        let task = a.team_data(TeamData::Changed(operation, Err(BackendError("membership changed; refresh".into()))));
        assert!(task.units() > 0);
        let info = a.info.as_ref().unwrap();
        assert!(!info.busy);
        assert_ne!(info.req, before);
        assert_eq!(info.error.as_deref(), Some("membership changed; refresh"));
    }

    #[test]
    fn mutation_results_only_release_their_own_panel_and_operation() {
        let mut a = app();
        drop(a.open_info(ConvId("g".into()), InfoTab::Members));
        drop(a.team_update(TeamMsg::SetRole("alice".into(), "reader".into())));
        let old_panel = a.info.as_ref().unwrap().operation();
        drop(a.open_info(ConvId("x".into()), InfoTab::Members));
        drop(a.team_update(TeamMsg::SetRole("bob".into(), "reader".into())));
        let old_operation = a.info.as_ref().unwrap().operation();
        drop(a.team_data(TeamData::Changed(old_panel, Err(BackendError("old failure".into())))));
        assert!(a.info.as_ref().unwrap().busy);
        assert!(a.info.as_ref().unwrap().error.is_none());
        assert!(a.banner.as_deref().is_some_and(|s| s.contains("Earlier action in t")));
        drop(a.team_data(TeamData::Changed(old_operation.clone(), Ok(()))));
        assert!(!a.info.as_ref().unwrap().busy);
        drop(a.team_update(TeamMsg::SetRole("carol".into(), "reader".into())));
        let current = a.info.as_ref().unwrap().operation();
        drop(a.team_data(TeamData::Changed(old_operation, Err(BackendError("duplicate late failure".into())))));
        assert!(a.info.as_ref().unwrap().busy);
        assert!(a.info.as_ref().unwrap().error.is_none());
        drop(a.team_data(TeamData::Changed(current, Err(BackendError("current failure".into())))));
        assert!(!a.info.as_ref().unwrap().busy);
        assert_eq!(a.info.as_ref().unwrap().error.as_deref(), Some("current failure"));
    }

    #[test]
    fn an_old_successful_leave_keeps_another_teams_panel_and_operation() {
        let mut a = app();
        a.selected = Some(ConvId("g".into()));
        drop(a.open_info(ConvId("g".into()), InfoTab::Settings));
        drop(a.team_update(TeamMsg::Ask(Some(Confirm::LeaveTeam))));
        drop(a.team_update(TeamMsg::Confirmed));
        let old = a.info.as_ref().unwrap().operation();
        a.selected = Some(ConvId("x".into()));
        drop(a.open_info(ConvId("x".into()), InfoTab::Members));
        drop(a.team_update(TeamMsg::SetRole("bob".into(), "reader".into())));
        drop(a.team_data(TeamData::LeftTeam(old, "t".into(), Ok(()))));
        assert!(a.inbox.data.iter().flatten().all(|c| c.name != "t"));
        assert_eq!(a.selected.as_ref(), Some(&ConvId("x".into())));
        let info = a.info.as_ref().unwrap();
        assert_eq!(info.team.as_deref(), Some("u"));
        assert!(info.busy);
    }

    #[test]
    fn an_old_conversation_result_still_updates_that_conversation_only() {
        let mut a = app();
        drop(a.open_info(ConvId("g".into()), InfoTab::Settings));
        drop(a.team_update(TeamMsg::Mute(true)));
        let old = a.info.as_ref().unwrap().operation();
        drop(a.open_info(ConvId("x".into()), InfoTab::Settings));
        drop(a.team_update(TeamMsg::Mute(true)));
        let mut changed = summary("g", "t", "general");
        changed.muted = true;
        drop(a.team_data(TeamData::Conv(old, Ok(changed))));
        assert!(a.conv(&ConvId("g".into())).unwrap().muted);
        assert!(a.info.as_ref().unwrap().busy);
        assert_eq!(a.info.as_ref().unwrap().conv, ConvId("x".into()));
    }

    #[test]
    fn conversation_and_join_readbacks_must_match_their_requested_target() {
        for join in [false, true] {
            let mut a = app();
            let conv = ConvId("g".into());
            drop(a.open_info(conv.clone(), InfoTab::Settings));
            drop(a.team_update(if join { TeamMsg::Join(conv.clone()) } else { TeamMsg::Mute(true) }));
            let operation = a.info.as_ref().unwrap().operation();
            let mut wrong = summary("x", "u", "general");
            wrong.muted = true;
            drop(a.team_data(if join { TeamData::Joined(operation, conv, Ok(wrong)) }
                else { TeamData::Conv(operation, Ok(wrong)) }));
            assert!(!a.conv(&ConvId("x".into())).unwrap().muted);
            assert!(a.info.as_ref().unwrap().error.as_deref().is_some_and(|error| error.contains("another conversation")));
        }
    }

    #[test]
    fn notification_controls_change_one_field_and_keep_mute_until_server_readback() {
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
        let (mut a, _) = App::new(Handle(backend.clone()));
        let mut original = summary("g", "t", "general");
        original.muted = true;
        original.notifications = ChatNotifications { desktop: NotificationMode::Never, mobile: NotificationMode::AnyActivity, channel_wide: true };
        a.inbox.data = Some(vec![original.clone()]);
        drop(a.open_info(original.id.clone(), InfoTab::Settings));
        drop(a.team_update(TeamMsg::NotifyDesktop(NotificationMode::Mentions)));
        let expected = ChatNotifications { desktop: NotificationMode::Mentions, ..original.notifications };
        assert_eq!(backend.notification_requests(), vec![(original.id.clone(), expected)]);
        assert_eq!(a.conv(&original.id).unwrap(), &original, "show the actual server state until readback");
        drop(a.team_update(TeamMsg::NotifyMobile(NotificationMode::Never)));
        assert_eq!(backend.notification_requests().len(), 1, "one operation at a time");
        let operation = a.info.as_ref().unwrap().operation();
        let mut accepted = original.clone();
        accepted.notifications = expected;
        drop(a.team_data(TeamData::Notifications(operation, Ok(accepted.clone()))));
        assert_eq!(a.conv(&original.id).unwrap(), &accepted);
        assert!(a.conv(&original.id).unwrap().muted);
        assert!(!a.info.as_ref().unwrap().busy);
        drop(a.team_update(TeamMsg::IgnoreChannelMentions(true)));
        assert_eq!(backend.notification_requests().last().unwrap().1, ChatNotifications { channel_wide: false, ..expected });
    }

    #[test]
    fn notification_results_cannot_release_another_panel_or_change_its_conversation() {
        let mut a = app();
        drop(a.open_info(ConvId("g".into()), InfoTab::Settings));
        drop(a.team_update(TeamMsg::NotifyDesktop(NotificationMode::Mentions)));
        let old = a.info.as_ref().unwrap().operation();
        drop(a.open_info(ConvId("x".into()), InfoTab::Settings));
        drop(a.team_update(TeamMsg::NotifyMobile(NotificationMode::AnyActivity)));
        let current = a.info.as_ref().unwrap().operation();
        let mut earlier = summary("g", "t", "general");
        earlier.notifications.desktop = NotificationMode::Mentions;
        drop(a.team_data(TeamData::Notifications(old, Ok(earlier))));
        assert!(a.info.as_ref().unwrap().busy);
        assert_eq!(a.conv(&ConvId("x".into())).unwrap().notifications, ChatNotifications::default());
        drop(a.team_data(TeamData::Notifications(current, Err(BackendError("could not read settings back".into())))));
        assert!(!a.info.as_ref().unwrap().busy);
        assert_eq!(a.info.as_ref().unwrap().error.as_deref(), Some("could not read settings back"));
        assert_eq!(a.conv(&ConvId("g".into())).unwrap().notifications.desktop, NotificationMode::Mentions);
    }

    #[test]
    fn notification_controls_are_only_available_for_open_readable_group_chats() {
        let mut c = summary("g", "t", "general");
        assert!(notification_settings_available(&c));
        c.is_team = false;
        c.channel = None;
        c.participants = vec!["me".into(), "alice".into()];
        assert!(!notification_settings_available(&c));
        c.participants.push("bob".into());
        assert!(notification_settings_available(&c));
        c.error = Some("unverified".into());
        assert!(!notification_settings_available(&c));
        c.error = None;
        c.left = true;
        assert!(!notification_settings_available(&c));
    }

    #[test]
    fn creation_and_dialog_callbacks_cannot_replace_a_newer_dialog() {
        let mut a = app();
        drop(a.update(Msg::LoggedIn(Ok(Account { username: "me".into() }))));
        drop(a.team_update(TeamMsg::Dialog(Some(DialogKind::Team))));
        let old_callback = a.team_dialog_context(a.dialog.as_ref().unwrap());
        drop(a.team_update(TeamMsg::DialogName("first".into())));
        drop(a.team_update(TeamMsg::DialogSubmit));
        let old_request = a.dialog.as_ref().unwrap().request;
        // A running creation cannot be replaced by another open command.
        drop(a.team_update(TeamMsg::Dialog(Some(DialogKind::Channel("t".into())))));
        assert_eq!(a.dialog.as_ref().unwrap().request, old_request);
        drop(a.team_data(TeamData::Created(old_request, Err(BackendError("refused".into())))));
        drop(a.team_update(TeamMsg::Dialog(None)));
        drop(a.team_update(TeamMsg::Dialog(Some(DialogKind::Channel("u".into())))));
        let current_request = a.dialog.as_ref().unwrap().request;
        assert_eq!(a.update(old_callback.wrap(Msg::Team(TeamMsg::DialogName("stale".into())))).units(), 0);
        assert!(a.dialog.as_ref().unwrap().name.is_empty());
        drop(a.team_data(TeamData::Created(old_request, Ok(summary("created", "first", "general").into()))));
        assert!(a.conv(&ConvId("created".into())).is_some());
        assert_eq!(a.dialog.as_ref().unwrap().request, current_request);
        assert_eq!(a.dialog.as_ref().unwrap().kind, DialogKind::Channel("u".into()));
        assert!(a.selected.is_none());
    }

    #[test]
    fn partial_channel_creation_closes_the_dialog_and_keeps_the_warning() {
        for loaded in [false, true] {
            let mut app = app();
            drop(app.update(Msg::LoggedIn(Ok(Account { username: "me".into() }))));
            drop(app.team_update(TeamMsg::Dialog(Some(DialogKind::Channel("first".into())))));
            drop(app.team_update(TeamMsg::DialogName("created".into())));
            drop(app.team_update(TeamMsg::DialogSubmit));
            let request = app.dialog.as_ref().unwrap().request;
            let outcome = CreationOutcome {
                id: ConvId("created".into()),
                conversation: loaded.then(|| summary("created", "first", "created")),
                warning: Some("Channel created, but its description could not be confirmed".into()),
            };
            let task = app.team_data(TeamData::Created(request, Ok(outcome)));
            assert!(app.dialog.is_none(), "never offer to create an acknowledged channel twice");
            assert!(app.banner.as_deref().unwrap().contains("description"));
            if loaded {
                assert_eq!(app.selected, Some(ConvId("created".into())));
                assert!(app.conv(&ConvId("created".into())).is_some());
            } else {
                assert!(task.units() > 0, "refresh the inbox after failed post-creation metadata");
            }
        }
    }

    #[test]
    fn channel_member_reads_are_single_flight_and_old_panels_cannot_replace_the_current_list() {
        let mut app = app();
        drop(app.open_info(ConvId("g".into()), InfoTab::Members));
        let first = app.info.as_ref().unwrap().members_req;
        assert!(app.info.as_ref().unwrap().members_loading);
        assert_eq!(app.team_update(TeamMsg::ReloadMembers).units(), 0);
        assert_eq!(app.info.as_ref().unwrap().members_req, first);
        drop(app.open_info(ConvId("r".into()), InfoTab::Members));
        let second = app.info.as_ref().unwrap().members_req;
        assert_ne!(first, second);
        let alice = vec![TeamMember { username: "alice".into(), role: "reader".into(), ..Default::default() }];
        drop(app.team_data(TeamData::Members(first, ConvId("g".into()), Ok(alice.clone()))));
        assert!(app.info.as_ref().unwrap().channel_members.is_none());
        drop(app.team_data(TeamData::Members(second, ConvId("g".into()), Ok(alice.clone()))));
        assert!(app.info.as_ref().unwrap().channel_members.is_none());
        drop(app.team_data(TeamData::Members(second, ConvId("r".into()), Ok(alice.clone()))));
        assert_eq!(app.info.as_ref().unwrap().channel_members.as_ref(), Some(&Ok(alice)));
        assert!(!app.info.as_ref().unwrap().members_loading);
        drop(app.team_update(TeamMsg::ReloadMembers));
        let third = app.info.as_ref().unwrap().members_req;
        assert_ne!(second, third);
        drop(app.team_data(TeamData::Members(second, ConvId("r".into()), Ok(Vec::new()))));
        assert!(app.info.as_ref().unwrap().members_loading, "an old refresh cannot finish a newer one");
    }

    #[test]
    fn failed_team_actions_refresh_the_roster_without_scanning_channels() {
        for description in [false, true] {
            let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
            let (mut app, _) = App::new(Handle(backend.clone()));
            app.inbox.data = Some(vec![summary("g", "t", "general")]);
            let tab = if description { InfoTab::Team } else { InfoTab::Members };
            drop(app.open_info(ConvId("g".into()), tab));
            let channels_request = app.info.as_ref().unwrap().req;
            let before = backend.team_read_requests();
            let (_, operation) = app.begin_panel().unwrap();
            let result = Err(BackendError("membership changed; refresh".into()));
            drop(app.team_data(if description { TeamData::SavedDesc(operation, result) } else { TeamData::Changed(operation, result) }));
            let after = backend.team_read_requests();
            assert_eq!(after.0, before.0 + 1, "refresh the team's verified roster");
            assert_eq!(after.1, before.1, "neither failure needs per-channel metadata");
            assert_eq!(after.2, before.2 + u64::from(!description));
            // The original channel scan is still useful; a roster-only request
            // must not fence its result out and leave Channels loading forever.
            drop(app.team_data(TeamData::Channels(channels_request, Ok(Vec::new()))));
            assert_eq!(app.info.as_ref().unwrap().channels, Some(Ok(Vec::new())));
        }
    }

    #[test]
    fn creating_a_channel_with_an_open_panel_starts_one_panel_load() {
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
        let (mut app, _) = App::new(Handle(backend.clone()));
        drop(app.update(Msg::LoggedIn(Ok(Account { username: "me".into() }))));
        app.inbox.data = Some(vec![summary("g", "t", "general")]);
        app.selected = Some(ConvId("g".into()));
        drop(app.open_info(ConvId("g".into()), InfoTab::Members));
        drop(app.team_update(TeamMsg::Dialog(Some(DialogKind::Channel("t".into())))));
        drop(app.team_update(TeamMsg::DialogName("created".into())));
        drop(app.team_update(TeamMsg::DialogSubmit));
        let request = app.dialog.as_ref().unwrap().request;
        let before = backend.team_read_requests();
        drop(app.team_data(TeamData::Created(request, Ok(summary("created", "t", "created").into()))));
        let after = backend.team_read_requests();
        assert_eq!((after.0 - before.0, after.1 - before.1, after.2 - before.2), (1, 1, 0));
        assert_eq!(app.info.as_ref().unwrap().tab, InfoTab::Channels);
        assert_eq!(app.info.as_ref().unwrap().conv, ConvId("created".into()));
    }

}
