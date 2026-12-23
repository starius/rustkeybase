//! Revision-checked, account-owned scheduling controls and persistent delivery attention.
use super::*;
use crate::scheduled::*;
use std::collections::{BTreeMap, HashSet};

pub const SCHEDULE_EDITOR: &str = "scheduled-message-editor";

#[derive(Default)]
pub struct Schedules {
    pub messages: Vec<ScheduledMessage>,
    pub receipts: Vec<ScheduledReceipt>,
    pub policy: Option<OverduePolicy>,
    pub loaded: bool,
    pub busy: bool,
    pub saving: bool,
    pub polling: bool,
    pub error: Option<String>,
    pub editor: Option<ScheduleEditor>,
    pub discard: Option<(ScheduledId, u64)>,
    pub chat: Option<ConvId>,
    request: u64,
    poll_request: u64,
    reload: bool,
    startup: bool,
    notified: HashSet<ScheduledId>,
    acknowledging: HashSet<ScheduledId>,
    read: HashSet<ScheduledId>,
    expired_views: HashSet<ScheduledId>,
}

pub struct ScheduleEditor {
    pub token: u64,
    pub conv: ConvId,
    pub target: Option<(ScheduledId, u64)>,
    pub body: text_editor::Content,
    pub date: String,
    pub time: String,
    pub reply_to: Option<MsgId>,
    pub lifetime: Option<u64>,
    pub error: Option<String>,
    pub conflict: bool,
    base: Option<(ScheduledDraft, i64)>,
    pub(super) plaintext_until_ms: Option<i64>,
    may_explode: bool,
    original: Option<(kbcore::vault::SecretString, Option<Compose>)>,
    /// The body's undo history (memory only).
    undo: super::undo::History,
}

impl ScheduleEditor {
    /// Apply an action of the body's editor; edits are recorded for undo.
    fn apply(&mut self, action: text_editor::Action) {
        if action.is_edit() {
            let kind = super::undo::Kind::of(&action);
            self.undo.edit(&mut self.body, kind, |body| body.perform(action));
        } else {
            self.undo.pause();
            self.body.perform(action);
        }
    }
}

#[derive(Debug, Clone)]
pub enum ScheduledMsg {
    Open(Option<ConvId>),
    OpenChat(ConvId),
    Compose,
    Edit(ScheduledId, u64),
    Body(u64, text_editor::Action),
    /// Undo, redo or a word deletion in the body.
    EditorKey(u64, super::EditorKey),
    RemoveReply(u64),
    CopyText(ScheduledId, u64),
    CopyEditor(u64),
    Date(u64, String),
    Time(u64, String),
    Save(u64),
    Close(u64),
    Cancel(ScheduledId, u64),
    SendNow(ScheduledId, u64),
    Retry(ScheduledId, u64),
    Policy(bool),
    Refresh,
    Read(ConvId),
    /// The exact delivered confirmations shown outside the available conversations.
    ReadUnavailable(Vec<ScheduledId>),
    Forget(ScheduledId, u64),
    ForgetConfirmed(ScheduledId, u64),
    Keep(ScheduledId, u64),
}

#[derive(Clone, Debug)]
pub enum ScheduledData {
    Snapshot(u64, Res<ScheduleSnapshot>, Option<u64>),
    Committed(u64, Res<ScheduleCommit>, Option<u64>),
    Poll(u64, Box<Res<SchedulePoll>>),
    Notified(ScheduledId, Res<()>),
    Acknowledged(ScheduledId, Res<()>),
}

pub fn parse_time(date: &str, time: &str, now: i64) -> Result<i64, &'static str> {
    let civil: jiff::civil::DateTime = format!("{}T{}:00", date.trim(), time.trim())
        .parse()
        .map_err(|_| "Enter a date as YYYY-MM-DD and a time as HH:MM.")?;
    let zoned = jiff::tz::TimeZone::system()
        .into_ambiguous_zoned(civil)
        .unambiguous()
        .map_err(|_| "That local time is ambiguous or does not exist. Choose another time.")?;
    let at = zoned.timestamp().as_millisecond();
    if at <= now {
        return Err("Choose a time in the future.");
    }
    Ok(at)
}

pub fn grouped<'a>(
    messages: impl Iterator<Item = &'a ScheduledMessage>,
) -> BTreeMap<String, Vec<&'a ScheduledMessage>> {
    let mut groups: BTreeMap<String, Vec<_>> = BTreeMap::new();
    for message in messages {
        groups
            .entry(message.conv.clone())
            .or_default()
            .push(message);
    }
    for group in groups.values_mut() {
        group.sort_by_key(|m| (m.send_at_ms, m.created_at_ms, m.id));
    }
    groups
}

impl App {
    pub fn schedule_message(&self, message: ScheduledMsg) -> Msg {
        Msg::Scheduled(self.generation, message)
    }

    pub(crate) fn scheduled_chat_available(&self, conv: &ConvId) -> bool {
        self.conv(conv).is_some_and(|chat| !chat.left)
    }

    fn can_schedule_new(&self, conv: &ConvId) -> bool {
        self.conv(conv).is_some_and(|chat| !chat.left && chat.error.is_none()
            && chat.reset.is_empty() && chat.finalized_by.is_none())
    }

    pub fn scheduled_unread(&self, conv: &ConvId) -> u32 {
        self.schedules
            .receipts
            .iter()
            .filter(|r| r.conv == conv.0)
            .count()
            .min(u32::MAX as usize) as u32
    }

    /// Absence is meaningful only after a successful complete inbox observation.
    pub(crate) fn unavailable_scheduled_receipts(&self) -> Vec<ScheduledId> {
        if self.inbox.data.is_none() || self.inbox.loading() || self.inbox.error.is_some() {
            return Vec::new();
        }
        self.schedules.receipts.iter()
            .filter(|receipt| self.conv(&ConvId(receipt.conv.clone())).is_none_or(|chat| chat.left))
            .map(|receipt| receipt.id).collect()
    }

    pub fn chat_has_unread(&self, conv: &ConvSummary) -> bool {
        // Muted chats can be omitted from full badge snapshots even though their
        // conversation marker still reports unread history. Keep that title bold.
        conv.unread || conv.unread_total.map_or(conv.unread_count > 0, |total| total > 0)
            || self.live_unread(conv) || self.scheduled_unread(&conv.id) > 0
    }

    pub fn scheduled_boundary(&self, conv: &ConvId) -> Option<MsgId> {
        self.schedules
            .receipts
            .iter()
            .filter(|r| r.conv == conv.0)
            .map(|r| r.message_id.saturating_sub(1))
            .min()
    }

    pub(super) fn load_schedules(&mut self, saved_editor: Option<u64>) -> Task<Msg> {
        if self.suspended || !self.is_signed_in() || self.secret_clip.closing {
            return Task::none();
        }
        if self.schedules.busy {
            self.schedules.reload = true;
            return Task::none();
        }
        self.schedules.reload = false;
        self.schedules.busy = true;
        let request = self.req();
        self.schedules.request = request;
        self.spawn(self.backend.schedule_snapshot(), move |r| {
            Data::Scheduled(ScheduledData::Snapshot(request, r, saved_editor))
        })
    }

    pub(super) fn poll_schedules(&mut self) -> Task<Msg> {
        if self.suspended
            || self.logout_busy
            || self.schedules.busy
            || !self.is_signed_in()
            || self.secret_clip.closing
        {
            return Task::none();
        }
        if !self.schedules.loaded {
            return self.load_schedules(None);
        }
        if self.schedules.polling {
            return self.load_schedules(None);
        }
        let now = crate::view::now_ms();
        let work = self.schedules.messages.iter().any(|m| {
            matches!(
                m.status,
                ScheduledStatus::Sending
                    | ScheduledStatus::RetryPending
                    | ScheduledStatus::Uncertain
            ) || (m.status == ScheduledStatus::Pending && m.send_at_ms <= now)
        });
        if !work {
            return Task::none();
        }
        self.schedules.polling = true;
        let request = self.req();
        self.schedules.poll_request = request;
        self.spawn(self.backend.schedule_poll(), move |r| {
            Data::Scheduled(ScheduledData::Poll(request, Box::new(r)))
        })
    }

    fn mutate_schedule(&mut self, action: ScheduleAction, editor: Option<u64>) -> Task<Msg> {
        if self.suspended
            || self.logout_busy
            || self.schedules.busy
            || !self.is_signed_in()
            || self.secret_clip.closing
        {
            return Task::none();
        }
        self.schedules.busy = true;
        self.schedules.saving = true;
        self.schedules.error = None;
        let request = self.req();
        self.schedules.request = request;
        self.spawn(self.backend.schedule_action(action), move |r| {
            Data::Scheduled(ScheduledData::Committed(request, r, editor))
        })
    }

    pub(super) fn scheduled_update(&mut self, message: ScheduledMsg) -> Task<Msg> {
        if !self.is_signed_in() || self.secret_clip.closing {
            return Task::none();
        }
        match message {
            ScheduledMsg::Open(chat) => {
                self.schedules.chat = chat;
                self.people.tab = Tab::Scheduled;
                return self.load_schedules(None);
            }
            ScheduledMsg::OpenChat(conv) => {
                if self.scheduled_chat_available(&conv) { return self.update(Msg::Select(conv)); }
            }
            ScheduledMsg::Compose => {
                let Some(conv) = self.selected.clone().filter(|_| {
                    self.foreground && self.people.tab == Tab::Chat && !self.has_modal()
                }) else {
                    return Task::none();
                };
                let compose = self.compose.get(&conv).copied();
                if !self.can_schedule_new(&conv) || matches!(compose, Some(Compose::Edit(_)))
                {
                    return Task::none();
                }
                let body = self.drafts.get(&conv).map(|d| d.text()).unwrap_or_default();
                if body.trim().is_empty() {
                    return Task::none();
                }
                if kbcore::chat::scheduled_composer_command(&body) {
                    self.banner = Some("This slash command cannot be scheduled. Choose its destination or action explicitly in the app.".into());
                    return Task::none();
                }
                let token = self.req();
                let at = crate::view::local(crate::view::now_ms().saturating_add(3_600_000));
                self.schedules.editor = Some(ScheduleEditor {
                    token,
                    conv: conv.clone(),
                    target: None,
                    body: text_editor::Content::with_text(&body),
                    date: at.strftime("%Y-%m-%d").to_string(),
                    time: at.strftime("%H:%M").to_string(),
                    reply_to: match compose {
                        Some(Compose::Reply(id)) => Some(id),
                        _ => None,
                    },
                    lifetime: self.composer_lifetime(&conv),
                    error: None,
                    conflict: false,
                    base: None,
                    plaintext_until_ms: None,
                    may_explode: false,
                    original: Some((kbcore::vault::SecretString::new(body), compose)),
                    undo: Default::default(),
                });
                return operation::focus(SCHEDULE_EDITOR);
            }
            ScheduledMsg::Edit(id, revision) => {
                let Some(message) = self
                    .schedules
                    .messages
                    .iter()
                    .find(|m| m.id == id && m.revision == revision && m.status.editable())
                    .cloned()
                else {
                    return Task::none();
                };
                let token = self.req();
                let at = crate::view::local(
                    message
                        .send_at_ms
                        .max(crate::view::now_ms().saturating_add(60_000)),
                );
                self.schedules.editor = Some(ScheduleEditor {
                    token,
                    conv: ConvId(message.conv.clone()),
                    target: Some((id, revision)),
                    body: text_editor::Content::with_text(message.draft.text.expose()),
                    date: at.strftime("%Y-%m-%d").to_string(),
                    time: at.strftime("%H:%M").to_string(),
                    reply_to: message.draft.reply_to,
                    lifetime: message.draft.lifetime,
                    error: None,
                    conflict: false,
                    base: Some((message.draft.clone(), message.send_at_ms)),
                    plaintext_until_ms: message.plaintext_until_ms,
                    may_explode: message.draft.lifetime.is_some() || self.conv(&ConvId(message.conv.clone()))
                        .is_some_and(|conv| conv.forced_lifetime().is_some()),
                    original: None,
                    undo: Default::default(),
                });
                return operation::focus(SCHEDULE_EDITOR);
            }
            ScheduledMsg::RemoveReply(token) => {
                if let Some(editor) = self.schedules.editor.as_mut().filter(|editor| editor.token == token && !self.schedules.saving) {
                    editor.reply_to = None;
                    editor.error = None;
                }
            }
            ScheduledMsg::CopyText(id, revision) => {
                self.expire_scheduled_views();
                if let Some(message) = self.schedules.messages.iter().find(|message| message.id == id && message.revision == revision
                    && message.status == ScheduledStatus::Uncertain) {
                    let text = message.draft.text.expose().to_string();
                    return self.update_inner(Msg::CopyValue(text));
                }
            }
            ScheduledMsg::CopyEditor(token) => {
                self.expire_scheduled_views();
                if let Some(editor) = self.schedules.editor.as_ref().filter(|editor| editor.token == token) {
                    return self.update_inner(Msg::CopyValue(editor.body.text()));
                }
            }
            ScheduledMsg::Body(token, action) => {
                if let Some(editor) = self
                    .schedules
                    .editor
                    .as_mut()
                    .filter(|e| e.token == token && !self.schedules.saving)
                {
                    editor.apply(action);
                    editor.error = None;
                }
            }
            ScheduledMsg::EditorKey(token, key) => {
                if let Some(editor) = self
                    .schedules
                    .editor
                    .as_mut()
                    .filter(|e| e.token == token && !self.schedules.saving)
                {
                    match key {
                        // One step, undone to before the word was selected for deletion.
                        super::EditorKey::DeleteWord(backward) => {
                            let actions = crate::app::word_deletion(&editor.body, backward);
                            editor.undo.edit(&mut editor.body, super::undo::Kind::Other, |body| {
                                for action in actions {
                                    body.perform(action);
                                }
                            });
                        }
                        super::EditorKey::Undo => drop(editor.undo.undo(&mut editor.body)),
                        super::EditorKey::Redo => drop(editor.undo.redo(&mut editor.body)),
                    }
                    editor.error = None;
                }
            }
            ScheduledMsg::Date(token, value) | ScheduledMsg::Time(token, value)
                if value.len() > 32 =>
            {
                let _ = token;
            }
            ScheduledMsg::Date(token, value) => {
                if let Some(editor) = self
                    .schedules
                    .editor
                    .as_mut()
                    .filter(|e| e.token == token && !self.schedules.saving)
                {
                    editor.date = value;
                    editor.error = None;
                }
            }
            ScheduledMsg::Time(token, value) => {
                if let Some(editor) = self
                    .schedules
                    .editor
                    .as_mut()
                    .filter(|e| e.token == token && !self.schedules.saving)
                {
                    editor.time = value;
                    editor.error = None;
                }
            }
            ScheduledMsg::Close(token) => {
                if !self.schedules.saving
                    && self
                        .schedules
                        .editor
                        .as_ref()
                        .is_some_and(|e| e.token == token)
                {
                    self.schedules.editor = None;
                }
            }
            ScheduledMsg::Save(token) => {
                if self.schedules.busy {
                    return Task::none();
                }
                self.expire_scheduled_views();
                if self.schedules.editor.as_ref().is_some_and(|editor| editor.token == token && editor.conflict) {
                    return Task::none();
                }
                if self.schedules.editor.as_ref().is_some_and(|editor| editor.token == token
                    && editor.target.is_none() && !self.can_schedule_new(&editor.conv)) {
                    self.schedules.editor.as_mut().unwrap().error = Some("This chat is no longer available for new messages.".into());
                    return Task::none();
                }
                let Some(editor) = self.schedules.editor.as_mut().filter(|e| e.token == token)
                else {
                    return Task::none();
                };
                let body = editor.body.text();
                if body.trim().is_empty() {
                    editor.error = Some("Enter a message.".into());
                    return Task::none();
                }
                if kbcore::chat::scheduled_composer_command(&body) {
                    editor.error = Some("This slash command cannot be scheduled. Choose its destination or action explicitly in the app.".into());
                    return Task::none();
                }
                let at = match parse_time(&editor.date, &editor.time, crate::view::now_ms()) {
                    Ok(at) => at,
                    Err(error) => {
                        editor.error = Some(error.into());
                        return Task::none();
                    }
                };
                let draft = ScheduledDraft {
                    text: kbcore::vault::SecretString::new(body),
                    reply_to: editor.reply_to,
                    lifetime: editor.lifetime,
                };
                let action = match editor.target {
                    Some((id, revision)) => ScheduleAction::Update {
                        id,
                        revision,
                        draft,
                        at,
                    },
                    None => ScheduleAction::Create {
                        conv: editor.conv.clone(),
                        draft,
                        at,
                    },
                };
                return self.mutate_schedule(action, Some(token));
            }
            ScheduledMsg::Cancel(id, revision) => {
                return self.mutate_schedule(ScheduleAction::Cancel(id, revision), None);
            }
            ScheduledMsg::SendNow(id, revision) => {
                return self.mutate_schedule(ScheduleAction::SendNow(id, revision), None);
            }
            ScheduledMsg::Retry(id, revision) => {
                return self.mutate_schedule(ScheduleAction::Retry(id, revision), None);
            }
            ScheduledMsg::Policy(automatic) => {
                return self.mutate_schedule(
                    ScheduleAction::Policy(if automatic {
                        OverduePolicy::SendAutomatically
                    } else {
                        OverduePolicy::HoldForReview
                    }),
                    None,
                );
            }
            ScheduledMsg::Refresh => {
                self.schedules.error = None;
                return self.load_schedules(None);
            }
            ScheduledMsg::Read(conv) if self.viewing_chat(&conv) => {
                return self.read_scheduled(&conv);
            }
            ScheduledMsg::Read(_) => {}
            ScheduledMsg::ReadUnavailable(ids) => {
                if self.suspended || self.logout_busy || !self.foreground || self.has_modal()
                    || self.people.tab != Tab::Scheduled || self.schedules.chat.is_some() {
                    return Task::none();
                }
                // A rejoin or a newly delivered confirmation can change this list while
                // a click is queued. Acknowledge only IDs actually shown and still absent.
                let mut available: HashSet<_> = self.unavailable_scheduled_receipts().into_iter().collect();
                let ids: Vec<_> = ids.into_iter().filter(|id| available.remove(id)
                    && !self.schedules.acknowledging.contains(id)).collect();
                if ids.is_empty() { return Task::none(); }
                self.schedules.error = None;
                return self.acknowledge_scheduled(ids);
            }
            ScheduledMsg::Forget(id, revision) => {
                if !self.has_modal()
                    && self.schedules.messages.iter().any(|m| {
                        m.id == id
                            && m.revision == revision
                            && m.status == ScheduledStatus::Uncertain
                    })
                {
                    self.schedules.discard = Some((id, revision));
                }
            }
            ScheduledMsg::ForgetConfirmed(id, revision)
                if self.schedules.discard == Some((id, revision)) && !self.schedules.busy =>
            {
                self.schedules.discard = None;
                return self.mutate_schedule(ScheduleAction::Forget(id, revision), None);
            }
            ScheduledMsg::Keep(id, revision) if self.schedules.discard == Some((id, revision)) => {
                self.schedules.discard = None
            }
            ScheduledMsg::ForgetConfirmed(..) | ScheduledMsg::Keep(..) => {}
        }
        Task::none()
    }

    fn finish_scheduled_editor(&mut self, token: u64) -> bool {
        if !self
            .schedules
            .editor
            .as_ref()
            .is_some_and(|e| e.token == token)
        {
            return false;
        }
        let editor = self.schedules.editor.take().unwrap();
        if let Some((original, compose)) = editor.original {
            let unchanged = self
                .drafts
                .get(&editor.conv)
                .is_some_and(|d| d.text() == original.expose())
                && self.compose.get(&editor.conv).copied() == compose;
            if unchanged {
                self.set_draft(&editor.conv, "");
                self.compose.remove(&editor.conv);
            }
        }
        true
    }

    pub(super) fn scheduled_data(&mut self, data: ScheduledData) -> Task<Msg> {
        match data {
            ScheduledData::Committed(request, result, saved)
                if self.schedules.request == request =>
            {
                self.schedules.busy = false;
                self.schedules.saving = false;
                match result {
                    Ok(commit) => {
                        self.schedules.error = None;
                        let closed = saved.is_some_and(|token| self.finish_scheduled_editor(token));
                        let refresh = if let Some(snapshot) = commit.snapshot {
                            self.scheduled_data(ScheduledData::Snapshot(
                                request,
                                Ok(snapshot),
                                None,
                            ))
                        } else {
                            self.schedules.error = Some("Change saved, but the queue could not be refreshed. Refresh to reload it.".into());
                            self.schedules.reload = true;
                            Task::none()
                        };
                        let toast = if closed {
                            self.show_toast("Message scheduled")
                        } else {
                            Task::none()
                        };
                        return Task::batch([refresh, toast]);
                    }
                    Err(error) => {
                        self.schedules.error = Some(error.0);
                        self.schedules.reload = true;
                    }
                }
            }
            ScheduledData::Snapshot(request, result, saved)
                if self.schedules.request == request =>
            {
                let mutated = self.schedules.saving;
                self.schedules.busy = false;
                self.schedules.saving = false;
                match result {
                    Ok(snapshot) => {
                        self.schedules.messages = snapshot.messages;
                        self.schedules.receipts = snapshot
                            .receipts
                            .into_iter()
                            .filter(|r| !self.schedules.read.contains(&r.id))
                            .collect();
                        self.schedules.policy = Some(snapshot.policy);
                        self.schedules.loaded = true;
                        if !self.schedules.startup {
                            self.schedules.startup = true;
                            if snapshot.policy == OverduePolicy::HoldForReview
                                && self
                                    .schedules
                                    .messages
                                    .iter()
                                    .any(|m| m.overdue && m.status == ScheduledStatus::Review)
                            {
                                self.people.tab = Tab::Scheduled;
                                self.schedules.chat = None;
                            }
                        }
                        if let Some(token) = saved
                            && self
                                .schedules
                                .editor
                                .as_ref()
                                .is_some_and(|e| e.token == token)
                        {
                            self.schedules.error = None;
                            let editor = self.schedules.editor.take().unwrap();
                            if let Some((original, compose)) = editor.original {
                                let unchanged = self
                                    .drafts
                                    .get(&editor.conv)
                                    .is_some_and(|d| d.text() == original.expose())
                                    && self.compose.get(&editor.conv).copied() == compose;
                                if unchanged {
                                    self.set_draft(&editor.conv, "");
                                    self.compose.remove(&editor.conv);
                                }
                            }
                            return self.show_toast("Message scheduled");
                        }
                        self.reconcile_schedule_editor();
                    }
                    Err(error) => {
                        self.schedules.error = Some(error.0);
                        if mutated {
                            self.schedules.reload = true;
                        }
                    }
                }
            }
            ScheduledData::Poll(request, result) if self.schedules.poll_request == request => {
                self.schedules.polling = false;
                match *result {
                    Ok(result) => {
                        let task = if let Some((receipt, message)) = result.sent {
                            if let Some(editor) = self.schedules.editor.as_mut()
                                .filter(|editor| editor.target.is_some_and(|(id, _)| id == receipt.id))
                            {
                                if let Some(deadline) = message.explode {
                                    editor.may_explode = true;
                                    editor.plaintext_until_ms = Some(editor.plaintext_until_ms.map_or(deadline, |at| at.min(deadline)));
                                }
                                editor.conflict = true;
                                editor.error = Some("This scheduled message was sent. Copy any unsaved text before closing this editor.".into());
                            }
                            let conv = ConvId(receipt.conv.clone());
                            // A concurrent snapshot can expose this delivery for acknowledgment
                            // before its poll completion reaches the UI.
                            if !self.schedules.read.contains(&receipt.id)
                                && !self.schedules.receipts.iter().any(|r| r.id == receipt.id)
                            {
                                self.schedules.receipts.push(receipt);
                            }
                            self.on_data(Data::Event(Event::NewMessage(conv, message)))
                        } else {
                            Task::none()
                        };
                        if result.changed {
                            return Task::batch([task, self.load_schedules(None)]);
                        }
                        return task;
                    }
                    Err(error) => self.schedules.error = Some(error.0),
                }
            }
            ScheduledData::Notified(id, result) => {
                if let Err(error) = result {
                    self.schedules.error = Some(error.0);
                } else if let Some(receipt) =
                    self.schedules.receipts.iter_mut().find(|r| r.id == id)
                {
                    receipt.notified = true;
                }
            }
            ScheduledData::Acknowledged(id, result) => {
                self.schedules.acknowledging.remove(&id);
                match result {
                    Ok(()) => {
                        self.schedules.read.insert(id);
                        self.schedules.receipts.retain(|r| r.id != id);
                    }
                    Err(error) => self.schedules.error = Some(error.0),
                }
            }
            _ => {}
        }
        Task::none()
    }

    /// Incoming snapshots and existing UI copies must obey the earliest local deadline,
    /// including when event delivery was paused while the core finished a send.
    pub(super) fn expire_scheduled_views(&mut self) {
        let now = crate::view::now_ms();
        for message in &mut self.schedules.messages {
            if message.plaintext_until_ms.is_some_and(|at| at <= now) {
                if message.status != ScheduledStatus::Expired
                    && self.schedules.expired_views.insert(message.id)
                {
                    self.schedules.reload = true;
                }
                message.draft = ScheduledDraft::default();
                message.status = ScheduledStatus::Expired;
                message.overdue = false;
            }
        }
        self.reconcile_schedule_editor();
        if self.schedules.discard.is_some_and(|(id, revision)| {
            !self.schedules.messages.iter().any(|m| {
                m.id == id && m.revision == revision && m.status == ScheduledStatus::Uncertain
            })
        }) {
            self.schedules.discard = None;
        }
    }

    /// Status/error-only revisions can be rebased; payload conflicts remain copyable,
    /// with obsolete saves blocked. Keep all copies under the earliest observed expiry.
    fn reconcile_schedule_editor(&mut self) {
        let forced = self.schedules.editor.as_ref().and_then(|editor| self.conv(&editor.conv))
            .is_some_and(|conv| conv.forced_lifetime().is_some());
        let Some(editor) = self.schedules.editor.as_mut() else { return };
        let Some((id, _)) = editor.target else { return };
        let current = self.schedules.messages.iter().find(|message| message.id == id);
        // Unsaved timer edits and a relaxed retention policy cannot remove the
        // privacy obligations of the saved message that may already be sending.
        editor.may_explode |= forced || current.is_some_and(|message| message.draft.lifetime.is_some()
            || message.plaintext_until_ms.is_some());
        if let Some(deadline) = current.and_then(|message| message.plaintext_until_ms) {
            editor.plaintext_until_ms = Some(editor.plaintext_until_ms.map_or(deadline, |at| at.min(deadline)));
        }
        let expired = editor.plaintext_until_ms.is_some_and(|at| at <= crate::view::now_ms())
            || current.is_some_and(|message| message.status == ScheduledStatus::Expired);
        // If a timer-bearing record disappeared without a deadline hint, do not
        // extend its plaintext lifetime while waiting for a lost delivery result.
        let unknown_expiry = current.is_none() && editor.plaintext_until_ms.is_none()
            && editor.may_explode;
        if expired || unknown_expiry {
            self.schedules.editor = None;
            return;
        }
        let unchanged = current.is_some_and(|message| message.status.editable()
            && message.conv == editor.conv.0
            && editor.base.as_ref().is_some_and(|(draft, at)| *draft == message.draft && *at == message.send_at_ms));
        if unchanged && !editor.conflict {
            editor.target = current.map(|message| (message.id, message.revision));
        } else {
            editor.conflict = true;
            editor.error = Some("This scheduled message changed or is no longer editable. Copy any unsaved text before closing this editor.".into());
        }
    }

    pub(super) fn schedule_refresh_if_needed(&mut self) -> Task<Msg> {
        if self.schedules.reload && !self.schedules.busy {
            self.load_schedules(None)
        } else {
            Task::none()
        }
    }

    /// Receipts keep local attention durable even though Keybase marks our own sends read.
    /// Notification policy is loaded before any receipt can leave the vault boundary.
    pub(super) fn scheduled_attention(&mut self) -> Task<Msg> {
        if self.suspended
            || self.logout_busy
            || self.secret_clip.closing
            || !self.is_signed_in()
            || self.notify.is_none()
            || self.inbox.data.is_none()
        {
            return Task::none();
        }
        let receipts: Vec<_> = self
            .schedules
            .receipts
            .iter()
            .filter(|r| !r.notified && !self.schedules.notified.contains(&r.id))
            .cloned()
            .collect();
        let mut tasks = Vec::new();
        for receipt in receipts {
            let conv = ConvId(receipt.conv.clone());
            let Some(chat) = self.conv(&conv) else {
                continue;
            };
            let allowed = !chat.muted
                && !chat.left
                && chat.error.is_none()
                && chat.notifications.allows_desktop("", &self.me, true)
                && self.notify != Some(NotifyLevel::Off);
            let place = chat.channel.as_ref().map_or_else(
                || chat.name.clone(),
                |channel| format!("{}#{channel}", chat.name),
            );
            self.schedules.notified.insert(receipt.id);
            if allowed {
                let summary = if self.embedded {
                    format!("{place} · {}", self.me)
                } else {
                    place.clone()
                };
                if self.viewing_chat(&conv) {
                    tasks.push(self.show_toast("Scheduled message sent"));
                } else {
                    tasks.push(self.show_notification(super::notify::NotificationOrigin::Scheduled { conv, id: receipt.id },
                        summary, "Scheduled message sent".into()));
                }
            }
            let id = receipt.id;
            tasks.push(self.spawn(self.backend.schedule_notified(id), move |r| {
                Data::Scheduled(ScheduledData::Notified(id, r))
            }));
        }
        Task::batch(tasks)
    }

    pub(super) fn scheduled_notification_current(&self, conv: &ConvId, id: &ScheduledId) -> bool {
        !self.schedules.read.contains(id) && !self.schedules.acknowledging.contains(id)
            && self.schedules.receipts.iter().any(|receipt| receipt.id == *id && receipt.conv == conv.0)
    }

    /// Explicit navigation to the conversation acknowledges delivery attention; the
    /// Scheduled page offers the same action for conversations no longer available.
    pub(super) fn read_scheduled(&mut self, conv: &ConvId) -> Task<Msg> {
        let ids: Vec<_> = self
            .schedules
            .receipts
            .iter()
            .filter(|r| r.conv == conv.0 && !self.schedules.acknowledging.contains(&r.id))
            .map(|r| r.id)
            .collect();
        self.acknowledge_scheduled(ids)
    }

    fn acknowledge_scheduled(&mut self, ids: Vec<ScheduledId>) -> Task<Msg> {
        let ids: Vec<_> = ids.into_iter().filter(|id| self.schedules.acknowledging.insert(*id)).collect();
        Task::batch(
            ids.into_iter()
                .map(|id| {
                    self.spawn(self.backend.schedule_ack(id), move |r| {
                        Data::Scheduled(ScheduledData::Acknowledged(id, r))
                    })
                })
                .collect::<Vec<_>>(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(id: u8, chat: &str, at: i64, overdue: bool) -> ScheduledMessage {
        ScheduledMessage {
            id: [id; 16],
            conv: chat.into(),
            draft: ScheduledDraft {
                text: kbcore::vault::SecretString::new("scheduled private text".into()),
                ..Default::default()
            },
            send_at_ms: at,
            created_at_ms: at - 1,
            revision: 1,
            status: if overdue {
                ScheduledStatus::Review
            } else {
                ScheduledStatus::Pending
            },
            overdue,
            error: None,
            plaintext_until_ms: None,
        }
    }

    fn receipt(id: u8, chat: &str) -> ScheduledReceipt {
        ScheduledReceipt {
            id: [id; 16],
            conv: chat.into(),
            message_id: u64::from(id),
            sent_at_ms: 10,
            scheduled_at_ms: 5,
            notified: false,
        }
    }

    fn app() -> App {
        let mut a = super::super::tests::app();
        drop(a.enter_main(Account {
            username: "me".into(),
        }));
        a.new_chat = None;
        a
    }

    #[test]
    fn background_schedule_status_changes_preserve_and_rebase_unsaved_edits() {
        let mut a = app();
        let queued = message(31, "chat", crate::view::now_ms() + 3_600_000, false);
        a.schedules.messages = vec![queued.clone()];
        drop(a.scheduled_update(ScheduledMsg::Edit(queued.id, queued.revision)));
        let editor = a.schedules.editor.as_mut().unwrap();
        editor.body = text_editor::Content::with_text("first unsaved paragraph\nsecond unsaved paragraph");
        editor.reply_to = Some(42);
        editor.time = "23:59".into();
        let token = editor.token;
        let mut changed = queued.clone();
        changed.revision += 1;
        changed.status = ScheduledStatus::Review;
        changed.error = Some("reply unavailable".into());
        let request = a.schedules.request;
        drop(a.scheduled_data(ScheduledData::Snapshot(request, Ok(ScheduleSnapshot {
            messages: vec![changed.clone()], ..Default::default()
        }), None)));
        a.expire_scheduled_views();
        let editor = a.schedules.editor.as_ref().expect("a status-only revision must not discard unsaved text");
        assert_eq!(editor.token, token);
        assert_eq!(editor.target, Some((queued.id, changed.revision)));
        assert_eq!(editor.body.text().trim_end(), "first unsaved paragraph\nsecond unsaved paragraph");
        assert_eq!(editor.reply_to, Some(42));
        assert_eq!(editor.time, "23:59");
    }

    #[tokio::test]
    async fn conflicting_schedule_snapshots_keep_unsaved_text_copyable_but_block_obsolete_saves() {
        use iced_runtime::{Action, clipboard};
        for status in [ScheduledStatus::Pending, ScheduledStatus::Sending, ScheduledStatus::Uncertain] {
            let mut a = app();
            let queued = message(32, "chat", crate::view::now_ms() + 3_600_000, false);
            a.schedules.messages = vec![queued.clone()];
            drop(a.scheduled_update(ScheduledMsg::Edit(queued.id, queued.revision)));
            let editor = a.schedules.editor.as_mut().unwrap();
            let token = editor.token;
            let unsaved = "first unsaved line\nsecond unsaved line\ncomplete last line";
            editor.body = text_editor::Content::with_text(unsaved);
            let mut changed = queued;
            changed.revision += 1;
            changed.status = status;
            changed.draft.text = kbcore::vault::SecretString::new("another saved payload".into());
            let request = a.schedules.request;
            drop(a.scheduled_data(ScheduledData::Snapshot(request, Ok(ScheduleSnapshot {
                messages: vec![changed], ..Default::default()
            }), None)));
            let editor = a.schedules.editor.as_ref().unwrap();
            assert!(editor.conflict);
            assert_eq!(editor.body.text().trim_end(), unsaved);
            assert_eq!(a.scheduled_update(ScheduledMsg::Save(token)).units(), 0);
            assert!(!a.schedules.saving);
            let mut effects = iced_runtime::task::into_stream(a.scheduled_update(ScheduledMsg::CopyEditor(token))).unwrap();
            let mut copied = false;
            while let Some(action) = effects.next().await {
                if let Action::Clipboard(clipboard::Action::Write { contents, .. }) = action {
                    assert_eq!(contents.trim_end(), unsaved);
                    copied = true;
                    break;
                }
            }
            assert!(copied);
            // A missing/deleted queue record must not turn this unsaved text into a new send.
            a.schedules.messages.clear();
            a.expire_scheduled_views();
            assert!(a.schedules.editor.as_ref().unwrap().conflict);
            assert_eq!(a.scheduled_update(ScheduledMsg::Save(token)).units(), 0);
        }
    }

    #[test]
    fn conflicted_schedule_editors_keep_the_earliest_deadline_and_expire_with_the_attempt() {
        let mut a = app();
        let mut queued = message(33, "chat", crate::view::now_ms() + 3_600_000, false);
        queued.draft.lifetime = Some(30);
        a.schedules.messages = vec![queued.clone()];
        drop(a.scheduled_update(ScheduledMsg::Edit(queued.id, queued.revision)));
        let first = crate::view::now_ms() + 20_000;
        let current = &mut a.schedules.messages[0];
        current.status = ScheduledStatus::Uncertain;
        current.revision += 1;
        current.plaintext_until_ms = Some(first);
        a.expire_scheduled_views();
        assert_eq!(a.schedules.editor.as_ref().unwrap().plaintext_until_ms, Some(first));
        assert!(a.schedules.editor.as_ref().unwrap().conflict);
        a.schedules.messages[0].plaintext_until_ms = Some(first + 60_000);
        a.expire_scheduled_views();
        assert_eq!(a.schedules.editor.as_ref().unwrap().plaintext_until_ms, Some(first));
        a.schedules.editor.as_mut().unwrap().plaintext_until_ms = Some(crate::view::now_ms() - 1);
        a.expire_scheduled_views();
        assert!(a.schedules.editor.is_none());
    }

    #[test]
    fn a_delivered_schedule_editor_keeps_its_plaintext_expiry_timer_subscribed() {
        let mut a = app();
        let idle = a.subscription_for(false).units();
        let mut queued = message(35, "chat", crate::view::now_ms() + 3_600_000, false);
        queued.draft.lifetime = Some(30);
        a.schedules.messages = vec![queued.clone()];
        drop(a.scheduled_update(ScheduledMsg::Edit(queued.id, queued.revision)));
        let editor = a.schedules.editor.as_mut().unwrap();
        editor.body = text_editor::Content::with_text("unsaved text after delivery");
        editor.plaintext_until_ms = Some(crate::view::now_ms() + 20_000);
        editor.conflict = true;
        // A delivered record disappears from the next queue snapshot, and this
        // conversation has never loaded a thread that could keep Tick alive.
        a.schedules.messages.clear();
        a.expire_scheduled_views();
        assert!(a.threads.is_empty() && !a.has_outgoing());
        assert_eq!(a.subscription_for(false).units(), idle + 1);
        a.schedules.editor.as_mut().unwrap().plaintext_until_ms = Some(crate::view::now_ms() - 1);
        drop(a.update(Msg::Tick));
        assert!(a.schedules.editor.is_none());
        assert_eq!(a.subscription_for(false).units(), idle);
    }

    #[test]
    fn removing_an_unsaved_timer_or_relaxing_policy_cannot_retain_an_expired_original_copy() {
        for forced in [false, true] {
            let mut a = app();
            inbox_ready(&mut a, &["chat"]);
            let mut queued = message(34, "chat", crate::view::now_ms() + 3_600_000, false);
            if forced {
                a.inbox.data.as_mut().unwrap()[0].retention.conv = Some(kbcore::chat::retention::Policy::Ephemeral(30));
            } else { queued.draft.lifetime = Some(30); }
            a.schedules.messages = vec![queued.clone()];
            drop(a.scheduled_update(ScheduledMsg::Edit(queued.id, queued.revision)));
            let editor = a.schedules.editor.as_mut().unwrap();
            assert!(editor.may_explode);
            editor.lifetime = None;
            editor.body = text_editor::Content::with_text("unsaved text must obey the original attempt's expiry");
            a.inbox.data.as_mut().unwrap()[0].retention = Default::default();
            // Its send result was lost; a snapshot no longer holds a deadline hint.
            a.schedules.messages.clear();
            a.expire_scheduled_views();
            assert!(a.schedules.editor.is_none(), "unknown expiry must use the original timer/policy, not unsaved controls");
        }
    }

    #[test]
    fn removed_commands_cannot_be_scheduled_or_saved_through_an_existing_editor() {
        for command in ["/dm @alice private text", "/msg acme#general private text", "/leave", "/topic secret", "/mute", "/unmute", "/me action", "/shrug"] {
            let mut app = app();
            inbox_ready(&mut app, &["chat"]);
            let request = app.schedules.request;
            drop(app.scheduled_data(ScheduledData::Snapshot(request, Ok(ScheduleSnapshot::default()), None)));
            let conv = ConvId("chat".into());
            app.selected = Some(conv.clone());
            app.set_draft(&conv, command);
            drop(app.scheduled_update(ScheduledMsg::Compose));
            assert!(app.schedules.editor.is_none(), "{command}");
            assert_eq!(app.drafts[&conv].text().trim_end(), command);
            assert!(app.banner.as_deref().is_some_and(|error| error.contains("cannot be scheduled")));
            app.set_draft(&conv, "ordinary scheduled text");
            drop(app.scheduled_update(ScheduledMsg::Compose));
            let editor = app.schedules.editor.as_mut().unwrap();
            editor.body = text_editor::Content::with_text(command);
            let token = editor.token;
            drop(app.scheduled_update(ScheduledMsg::Save(token)));
            assert!(!app.schedules.saving);
            assert!(app.schedules.editor.as_ref().unwrap().error.is_some());
            app.schedules.editor = None;
            app.schedules.messages = vec![message(9, &conv.0, crate::view::now_ms() + 3_600_000, false)];
            drop(app.scheduled_update(ScheduledMsg::Edit([9; 16], 1)));
            let editor = app.schedules.editor.as_mut().unwrap();
            editor.body = text_editor::Content::with_text(command);
            let token = editor.token;
            drop(app.scheduled_update(ScheduledMsg::Save(token)));
            assert!(!app.schedules.saving);
            assert_eq!(app.schedules.editor.as_ref().unwrap().body.text().trim_end(), command);
            assert!(app.schedules.editor.as_ref().unwrap().error.is_some());
        }
    }

    #[test]
    fn scheduled_reply_editor_can_explicitly_detach_a_parent_without_losing_multiline_text() {
        use crate::app::press_test_util::PointerUi;
        use iced::mouse;
        let mut app = app();
        app.people.tab = Tab::Scheduled;
        app.schedules.busy = false;
        let mut pending = message(7, "chat", crate::view::now_ms() + 3_600_000, false);
        let text = "first line\nsecond synthetic line\nthird line remains available";
        pending.status = ScheduledStatus::Review;
        pending.draft.text = kbcore::vault::SecretString::new(text.into());
        pending.draft.reply_to = Some(42);
        app.schedules.messages = vec![pending];
        drop(app.scheduled_update(ScheduledMsg::Edit([7; 16], 1)));
        let mut ui = PointerUi::new();
        let point = ui.label(&app, "Remove reply");
        for event in [mouse::Event::ButtonPressed(mouse::Button::Left), mouse::Event::ButtonReleased(mouse::Button::Left)] {
            for message in ui.event(&app, event, point) { drop(app.update(message)); }
        }
        let editor = app.schedules.editor.as_ref().unwrap();
        assert_eq!(editor.reply_to, None);
        assert_eq!(editor.body.text().trim_end(), text);
        assert!(app.outboxes.is_empty(), "removing the parent never sends the text immediately");
    }

    #[tokio::test]
    async fn uncertain_schedules_offer_the_full_text_without_mutating_the_original_payload() {
        use iced_runtime::{Action, clipboard};
        let mut app = app();
        let mut message = message(8, "chat", crate::view::now_ms(), false);
        let text = "first displayed line\nsecond synthetic line\nthird line";
        message.status = ScheduledStatus::Uncertain;
        message.draft.text = kbcore::vault::SecretString::new(text.into());
        message.draft.reply_to = Some(42);
        app.schedules.messages = vec![message.clone()];
        let mut effects = iced_runtime::task::into_stream(app.scheduled_update(ScheduledMsg::CopyText([8; 16], 1))).unwrap();
        let mut copied = false;
        while let Some(action) = effects.next().await {
            if let Action::Clipboard(clipboard::Action::Write { contents, .. }) = action {
                assert_eq!(contents, text);
                copied = true;
                break;
            }
        }
        assert!(copied);
        assert_eq!(app.schedules.messages[0], message);
        assert_eq!(app.scheduled_update(ScheduledMsg::CopyText([8; 16], 0)).units(), 0);
        drop(app.scheduled_update(ScheduledMsg::Edit([8; 16], 1)));
        assert!(app.schedules.editor.is_none(), "ambiguous payloads remain immutable");
        // A click can arrive after the deadline but before the next timer tick.
        app.schedules.messages[0].plaintext_until_ms = Some(crate::view::now_ms() - 1);
        assert_eq!(app.schedules.messages[0].status, ScheduledStatus::Uncertain);
        assert_eq!(app.scheduled_update(ScheduledMsg::CopyText([8; 16], 1)).units(), 0);
        assert_eq!(app.schedules.messages[0].status, ScheduledStatus::Expired);
        assert!(app.schedules.messages[0].draft.text.expose().is_empty());
    }

    #[test]
    fn held_scheduled_actions_cannot_retarget_after_background_delivery_removes_an_earlier_row() {
        use crate::app::press_test_util::PointerUi;
        use iced::mouse;
        fn actions(messages: &[Msg]) -> Vec<(u8, u8)> {
            messages.iter().filter_map(|message| match message {
                Msg::Scheduled(_, ScheduledMsg::Cancel(id, _)) => Some((0, id[0])),
                Msg::Scheduled(_, ScheduledMsg::SendNow(id, _)) => Some((1, id[0])),
                Msg::Scheduled(_, ScheduledMsg::OpenChat(conv)) => Some((2, match conv.0.as_str() { "a" => 1, "b" => 2, "c" => 3, _ => 0 })),
                _ => None,
            }).collect()
        }
        for (label, occurrence, grouped, action) in [("Cancel", 1, false, 0), ("Send now", 0, false, 1), ("Open chat", 1, true, 2)] {
            let mut app = app();
            let chats = if grouped { ["a", "b", "c"] } else { ["chat", "chat", "chat"] };
            inbox_ready(&mut app, if grouped { &["a", "b", "c"] } else { &["chat"] });
            for chat in app.inbox.data.iter_mut().flatten() { chat.name = chat.id.0.clone(); }
            app.people.tab = Tab::Scheduled;
            let now = crate::view::now_ms();
            let mut messages: Vec<_> = (1..=3).map(|id| {
                let mut message = message(id, chats[usize::from(id) - 1], now + i64::from(id) * 60_000, false);
                message.draft.text = kbcore::vault::SecretString::new(format!("Scheduled body {id}"));
                message.status = ScheduledStatus::Review;
                message
            }).collect();
            messages[0].status = ScheduledStatus::Pending;
            messages[0].send_at_ms = now - 1;
            let request = app.schedules.request;
            drop(app.scheduled_data(ScheduledData::Snapshot(request, Ok(ScheduleSnapshot {
                messages: messages.clone(), ..Default::default()
            }), None)));
            drop(app.poll_schedules());
            assert!(app.schedules.polling && !app.schedules.busy);
            let poll = app.schedules.poll_request;
            let mut ui = PointerUi::new();
            let point = ui.label_nth(&app, label, occurrence);
            assert!(actions(&ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point)).is_empty());
            let sent = ChatMessage {
                id: 100, sender: "me".into(), sender_device: String::new(), outbox_id: None, ts: now,
                body: Body::Text("Delivered first schedule".into()), edited: false,
                verification: Verification::Verified, reactions: vec![], reply_to: None,
                explode: None, sender_is_bot: false, bot: None,
            };
            let mut delivered = receipt(1, chats[0]);
            delivered.message_id = sent.id;
            drop(app.scheduled_data(ScheduledData::Poll(poll, Box::new(Ok(SchedulePoll {
                changed: true, sent: Some((delivered.clone(), sent)),
            })))));
            assert!(app.schedules.busy);
            // The real disabled frame between the poll and snapshot must not make a
            // pressed button reusable for a different record when controls re-enable.
            let _ = ui.event(&app, mouse::Event::CursorMoved { position: point }, point);
            let request = app.schedules.request;
            drop(app.scheduled_data(ScheduledData::Snapshot(request, Ok(ScheduleSnapshot {
                messages: messages.drain(1..).collect(), receipts: vec![delivered], ..Default::default()
            }), None)));
            let emitted = actions(&ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point));
            assert!(emitted.is_empty(), "a held {label} for record 2 must not act on its replacement: {emitted:?}");
            // A fresh click on the final row retains its ordinary action and target.
            let point = ui.label_nth(&app, label, 1);
            let _ = ui.event(&app, mouse::Event::ButtonPressed(mouse::Button::Left), point);
            let emitted = actions(&ui.event(&app, mouse::Event::ButtonReleased(mouse::Button::Left), point));
            assert_eq!(emitted, [(action, 3)]);
        }
    }

    fn recorded_app() -> (App, std::sync::Arc<crate::mock::MockBackend>) {
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
        let (mut app, initial) = App::new(Handle(backend.clone()));
        drop(initial);
        drop(app.enter_main(Account { username: "me".into() }));
        app.people.tab = Tab::Scheduled;
        app.schedules.loaded = true;
        (app, backend)
    }

    fn inbox_ready(app: &mut App, ids: &[&str]) {
        drop(app.load_inbox());
        let request = app.inbox.in_flight.unwrap();
        let summaries = ids.iter().map(|id| super::super::tests::summary(&ConvId((*id).into()))).collect();
        drop(app.on_data(Data::Inbox(request, Ok(summaries))));
    }

    #[test]
    fn unavailable_confirmations_wait_for_a_complete_inbox_and_explicit_acknowledgment() {
        let (mut app, backend) = recorded_app();
        app.schedules.receipts = vec![receipt(1, "gone"), receipt(2, "known")];
        assert!(app.unavailable_scheduled_receipts().is_empty());
        assert_eq!(app.scheduled_update(ScheduledMsg::ReadUnavailable(vec![[1; 16]])).units(), 0);
        assert!(backend.schedule_ack_requests().is_empty());

        // On restart the full inbox may finish before the persisted confirmations load.
        inbox_ready(&mut app, &["known"]);
        let pending = message(9, "gone", crate::view::now_ms() + 3_600_000, false);
        let snapshot = ScheduleSnapshot { messages: vec![pending.clone()],
            receipts: vec![receipt(1, "gone"), receipt(2, "known")], ..Default::default() };
        let request = app.schedules.request;
        drop(app.scheduled_data(ScheduledData::Snapshot(request, Ok(snapshot.clone()), None)));
        assert_eq!(app.unavailable_scheduled_receipts(), vec![[1; 16]]);
        assert_eq!(app.account_unread_count(), 2);
        assert!(backend.schedule_ack_requests().is_empty(), "delivery attention is never discarded automatically");
        drop(app.scheduled_update(ScheduledMsg::ReadUnavailable(vec![[1; 16]])));
        assert_eq!(backend.schedule_ack_requests(), vec![[1; 16]]);
        assert_eq!(app.schedules.receipts.len(), 2, "wait for durable acknowledgment");
        drop(app.scheduled_data(ScheduledData::Acknowledged([1; 16], Ok(()))));
        assert_eq!(app.schedules.receipts, vec![receipt(2, "known")]);
        assert_eq!(app.account_unread_count(), 1);
        assert_eq!(app.schedules.messages, vec![pending]);
        // A concurrent stale queue snapshot cannot restore the acknowledged confirmation.
        drop(app.scheduled_data(ScheduledData::Snapshot(request, Ok(snapshot), None)));
        assert!(app.unavailable_scheduled_receipts().is_empty());
        assert_eq!(app.schedules.receipts, vec![receipt(2, "known")]);
    }

    #[test]
    fn unavailable_confirmation_actions_keep_their_rendered_ids_membership_and_session() {
        let (mut app, backend) = recorded_app();
        inbox_ready(&mut app, &[]);
        app.schedules.receipts = vec![receipt(1, "rejoined"), receipt(2, "gone")];
        let shown = app.unavailable_scheduled_receipts();
        app.apply_summary(super::super::tests::summary(&ConvId("rejoined".into())));
        app.schedules.receipts.push(receipt(3, "gone"));
        drop(app.scheduled_update(ScheduledMsg::ReadUnavailable(shown)));
        assert_eq!(backend.schedule_ack_requests(), vec![[2; 16]], "new deliveries and rejoined chats need a fresh action");
        drop(app.scheduled_data(ScheduledData::Acknowledged([2; 16], Ok(()))));
        assert_eq!(app.schedules.receipts, vec![receipt(1, "rejoined"), receipt(3, "gone")]);
        let stale = app.schedule_message(ScheduledMsg::ReadUnavailable(vec![[3; 16]]));
        app.end_session();
        drop(app.enter_main(Account { username: "replacement".into() }));
        app.people.tab = Tab::Scheduled;
        inbox_ready(&mut app, &[]);
        app.schedules.receipts = vec![receipt(3, "gone")];
        drop(app.update(stale));
        assert_eq!(backend.schedule_ack_requests(), vec![[2; 16]]);
        assert_eq!(app.schedules.receipts.len(), 1);
        app.schedules.chat = Some(ConvId("gone".into()));
        assert_eq!(app.scheduled_update(ScheduledMsg::ReadUnavailable(vec![[3; 16]])).units(), 0);
    }

    #[test]
    fn failed_unavailable_acknowledgments_stay_visible_and_retry_only_when_requested() {
        let (mut app, backend) = recorded_app();
        inbox_ready(&mut app, &[]);
        let mut delivered = receipt(5, "gone");
        delivered.notified = true;
        app.schedules.receipts = vec![delivered];
        let ids = app.unavailable_scheduled_receipts();
        drop(app.scheduled_update(ScheduledMsg::ReadUnavailable(ids.clone())));
        assert_eq!(app.scheduled_update(ScheduledMsg::ReadUnavailable(ids.clone())).units(), 0);
        assert_eq!(backend.schedule_ack_requests(), vec![[5; 16]]);
        drop(app.scheduled_data(ScheduledData::Acknowledged([5; 16], Err(BackendError("synthetic save refusal".into())))));
        assert_eq!(app.schedules.receipts.len(), 1);
        assert_eq!(app.schedules.error.as_deref(), Some("synthetic save refusal"));
        drop(app.update(Msg::Ignore));
        assert_eq!(backend.schedule_ack_requests(), vec![[5; 16]], "no automatic retry loop");
        drop(app.scheduled_update(ScheduledMsg::ReadUnavailable(ids)));
        assert_eq!(backend.schedule_ack_requests(), vec![[5; 16]; 2]);
        assert!(app.schedules.error.is_none());
        drop(app.scheduled_data(ScheduledData::Acknowledged([5; 16], Ok(()))));
        assert!(app.schedules.receipts.is_empty() && app.unavailable_scheduled_receipts().is_empty());
    }

    #[test]
    fn grouping_keeps_each_chat_in_time_order_without_mixing_accounts() {
        let messages = [
            message(1, "z", 90, false),
            message(2, "a", 80, false),
            message(3, "z", 40, true),
        ];
        let grouped = grouped(messages.iter());
        assert_eq!(
            grouped["z"]
                .iter()
                .map(|m| m.send_at_ms)
                .collect::<Vec<_>>(),
            [40, 90]
        );
        assert_eq!(grouped["a"].len(), 1);
        assert!(parse_time("bad-date", "12:00", 0).is_err());
        assert!(parse_time("2000-01-01", "00:00", crate::view::now_ms()).is_err());
    }

    #[test]
    fn held_overdue_startup_opens_the_management_tab_once_but_auto_does_not() {
        for (policy, expected) in [
            (OverduePolicy::HoldForReview, Tab::Scheduled),
            (OverduePolicy::SendAutomatically, Tab::Chat),
        ] {
            let mut a = app();
            a.schedules.request = 9;
            let snapshot = ScheduleSnapshot {
                messages: vec![message(1, "chat", 1, true)],
                policy,
                ..Default::default()
            };
            drop(a.scheduled_data(ScheduledData::Snapshot(9, Ok(snapshot.clone()), None)));
            assert_eq!(a.people.tab, expected);
            a.people.tab = Tab::Chat;
            drop(a.scheduled_data(ScheduledData::Snapshot(9, Ok(snapshot), None)));
            assert_eq!(
                a.people.tab,
                Tab::Chat,
                "an ordinary refresh must not steal navigation"
            );
        }
    }

    #[test]
    fn old_queue_results_and_editors_cannot_mutate_the_current_session() {
        let mut a = app();
        a.schedules.request = 10;
        a.schedules.busy = true;
        drop(a.scheduled_data(ScheduledData::Snapshot(
            9,
            Ok(ScheduleSnapshot {
                messages: vec![message(1, "old", 1, true)],
                ..Default::default()
            }),
            None,
        )));
        assert!(a.schedules.messages.is_empty() && a.schedules.busy);
        let old_generation = a.generation;
        a.end_session();
        drop(a.enter_main(Account {
            username: "replacement".into(),
        }));
        drop(a.update(Msg::Scheduled(
            old_generation,
            ScheduledMsg::Open(Some(ConvId("old".into()))),
        )));
        assert!(a.schedules.chat.is_none());
        assert_eq!(a.people.tab, Tab::Chat);
    }

    #[test]
    fn confirmed_delivery_attention_survives_refresh_until_explicit_chat_read() {
        let mut a = app();
        let id = [5; 16];
        let conv = ConvId("chat".into());
        a.schedules.receipts = vec![receipt(5, "chat"), receipt(6, "other")];
        assert_eq!(a.scheduled_unread(&conv), 1);
        assert_eq!(a.scheduled_boundary(&conv), Some(4));
        drop(a.scheduled_data(ScheduledData::Acknowledged(id, Ok(()))));
        assert_eq!(a.scheduled_unread(&conv), 0);
        // An older concurrent load cannot restore a receipt acknowledged after its read.
        a.schedules.request = 1;
        drop(a.scheduled_data(ScheduledData::Snapshot(
            1,
            Ok(ScheduleSnapshot {
                receipts: vec![receipt(5, "chat"), receipt(6, "other")],
                ..Default::default()
            }),
            None,
        )));
        assert_eq!(a.scheduled_unread(&conv), 0);
        assert_eq!(a.schedules.receipts.len(), 1);
    }

    #[test]
    fn scheduled_send_notifies_like_a_mention_and_honors_each_chat_and_account_policy() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _rt = rt.enter();
        for (mode, muted, level, expected) in [
            (
                NotificationMode::Mentions,
                false,
                NotifyLevel::SenderOnly,
                1,
            ),
            (NotificationMode::Never, false, NotifyLevel::SenderOnly, 0),
            (NotificationMode::AnyActivity, true, NotifyLevel::Full, 0),
            (NotificationMode::AnyActivity, false, NotifyLevel::Off, 0),
        ] {
            let mut a = app();
            let conv = ConvId("chat".into());
            let mut summary = super::super::tests::summary(&conv);
            summary.notifications.desktop = mode;
            summary.muted = muted;
            a.inbox.data = Some(vec![summary]);
            a.notify = Some(level);
            a.schedules.receipts = vec![receipt(5, "chat")];
            drop(a.scheduled_attention());
            assert_eq!(a.popups.len(), expected);
            assert_eq!(
                a.scheduled_unread(&conv),
                1,
                "notification policy does not discard attention"
            );
            drop(a.scheduled_attention());
            assert_eq!(
                a.popups.len(),
                expected,
                "one notification per receipt in this run"
            );
            if expected > 0 {
                assert_eq!(a.popups[0].body.as_str(), "Scheduled message sent");
                assert!(!a.popups[0].body.contains("private"));
            }
        }
    }
}

#[cfg(test)]
mod regression_tests {
    use super::*;

    fn app() -> App {
        let mut a = super::super::tests::app();
        drop(a.enter_main(Account {
            username: "me".into(),
        }));
        a.new_chat = None;
        a.schedules.busy = false;
        a.inbox.data = Some(vec![super::super::tests::summary(&ConvId("chat".into()))]);
        a
    }

    fn message(id: u8, chat: &str) -> ScheduledMessage {
        ScheduledMessage {
            id: [id; 16],
            conv: chat.into(),
            draft: ScheduledDraft {
                text: kbcore::vault::SecretString::new("private scheduled text".into()),
                ..Default::default()
            },
            send_at_ms: crate::view::now_ms() + 3_600_000,
            created_at_ms: 1,
            revision: 1,
            status: ScheduledStatus::Pending,
            overdue: false,
            error: None,
            plaintext_until_ms: None,
        }
    }

    fn receipt(id: u8, chat: &str) -> ScheduledReceipt {
        ScheduledReceipt {
            id: [id; 16],
            conv: chat.into(),
            message_id: u64::from(id),
            sent_at_ms: 10,
            scheduled_at_ms: 5,
            notified: false,
        }
    }

    #[tokio::test]
    async fn explicitly_opening_a_popup_reads_only_its_receipts_before_main_window_focus() {
        let mut a = app();
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
        a.backend = Handle(backend.clone());
        let conv = ConvId("chat".into());
        a.focused = false;
        a.schedules.receipts = vec![receipt(5, "chat"), receipt(6, "other")];
        drop(a.popup(conv.clone(), "Delivery".into(), "Scheduled message sent".into()));
        let popup = a.popups[0].window;
        drop(a.update(Msg::Popup(super::super::popup::PopupMsg::Open(popup))));
        assert_eq!(a.selected.as_ref(), Some(&conv));
        assert_eq!(backend.schedule_ack_requests(), vec![[5; 16]]);
        assert!(!a.schedules.acknowledging.contains(&[6; 16]));
        // A duplicate click or delayed focus does not duplicate the durable acknowledgment.
        drop(a.update(Msg::Popup(super::super::popup::PopupMsg::Open(popup))));
        drop(a.update(Msg::WindowFocus(true)));
        assert_eq!(backend.schedule_ack_requests(), vec![[5; 16]]);
    }

    #[tokio::test]
    async fn popup_navigation_blocked_by_a_modal_does_not_read_scheduled_receipts() {
        let mut a = app();
        let backend = std::sync::Arc::new(crate::mock::MockBackend::new());
        a.backend = Handle(backend.clone());
        a.focused = false;
        a.about = true;
        a.schedules.receipts = vec![receipt(5, "chat")];
        drop(a.popup(ConvId("chat".into()), "Delivery".into(), "Scheduled message sent".into()));
        let popup = a.popups[0].window;
        drop(a.update(Msg::Popup(super::super::popup::PopupMsg::Open(popup))));
        assert!(backend.schedule_ack_requests().is_empty());
        assert!(!a.schedules.acknowledging.contains(&[5; 16]));
    }

    #[tokio::test]
    async fn leaving_closes_only_an_unsubmitted_new_schedule_and_preserves_its_draft() {
        let mut a = app();
        let conv = ConvId("chat".into());
        a.selected = Some(conv.clone());
        a.set_draft(&conv, "draft kept after leaving");
        a.schedules.messages = vec![message(1, "chat")];
        drop(a.scheduled_update(ScheduledMsg::Compose));
        let token = a.schedules.editor.as_ref().unwrap().token;
        let mut left = a.conv(&conv).unwrap().clone();
        left.left = true;

        drop(a.on_event(Event::ConvUpdated(left)));

        assert!(a.schedules.editor.is_none() && a.selected.is_none());
        assert_eq!(a.drafts[&conv].text().trim_end(), "draft kept after leaving");
        assert_eq!(a.schedules.messages.len(), 1);
        assert_eq!(a.scheduled_update(ScheduledMsg::Save(token)).units(), 0);
        assert!(!a.schedules.saving);
        // Existing records still have their ordinary edit/reschedule and cancel actions.
        drop(a.scheduled_update(ScheduledMsg::Edit([1; 16], 1)));
        let token = a.schedules.editor.as_ref().unwrap().token;
        assert!(a.scheduled_update(ScheduledMsg::Save(token)).units() > 0);
        assert!(a.schedules.saving);
    }

    #[tokio::test]
    async fn word_deletion_undo_and_redo_edit_the_open_schedule_body() {
        let mut a = app();
        let conv = ConvId("chat".into());
        a.selected = Some(conv.clone());
        a.set_draft(&conv, "see you tomorrow");
        a.schedules.messages = vec![message(1, "chat")];
        drop(a.scheduled_update(ScheduledMsg::Compose));
        let editor = a.schedules.editor.as_mut().unwrap();
        let token = editor.token;
        editor.body = text_editor::Content::with_text("see you tomorrow");
        editor.body.perform(text_editor::Action::Move(text_editor::Motion::DocumentEnd));
        drop(a.scheduled_update(ScheduledMsg::EditorKey(token, crate::app::EditorKey::DeleteWord(true))));
        assert_eq!(a.schedules.editor.as_ref().unwrap().body.text(), "see you ");
        // Undone and redone with Ctrl+Z and Ctrl+Y; a new edit is a step of its own.
        drop(a.scheduled_update(ScheduledMsg::EditorKey(token, crate::app::EditorKey::Undo)));
        assert_eq!(a.schedules.editor.as_ref().unwrap().body.text(), "see you tomorrow");
        assert!(a.schedules.editor.as_ref().unwrap().body.selection().is_none_or(|s| s.is_empty()));
        drop(a.scheduled_update(ScheduledMsg::EditorKey(token, crate::app::EditorKey::Redo)));
        assert_eq!(a.schedules.editor.as_ref().unwrap().body.text(), "see you ");
        drop(a.scheduled_update(ScheduledMsg::Body(token, text_editor::Action::Edit(text_editor::Edit::Insert('x')))));
        drop(a.scheduled_update(ScheduledMsg::EditorKey(token, crate::app::EditorKey::Undo)));
        assert_eq!(a.schedules.editor.as_ref().unwrap().body.text(), "see you ");
        // Not for an editor opened since, nor while saving.
        drop(a.scheduled_update(ScheduledMsg::EditorKey(token + 1, crate::app::EditorKey::DeleteWord(true))));
        a.schedules.saving = true;
        drop(a.scheduled_update(ScheduledMsg::EditorKey(token, crate::app::EditorKey::DeleteWord(true))));
        assert_eq!(a.schedules.editor.as_ref().unwrap().body.text(), "see you ");
    }

    #[tokio::test]
    async fn new_schedules_require_a_joined_readable_chat_at_open_and_save() {
        for unavailable in 0..5 {
            let mut a = app();
            let conv = ConvId("chat".into());
            a.selected = Some(conv.clone());
            a.set_draft(&conv, "private draft");
            drop(a.scheduled_update(ScheduledMsg::Compose));
            let token = a.schedules.editor.as_ref().unwrap().token;
            let mut changed = a.conv(&conv).unwrap().clone();
            match unavailable {
                0 => changed.left = true,
                1 => changed.error = Some("unverified conversation".into()),
                2 => changed.reset = vec!["alice".into()],
                3 => changed.finalized_by = Some("alice".into()),
                _ => {}
            }
            a.inbox.data = if unavailable == 4 { Some(vec![]) } else { Some(vec![changed]) };

            assert_eq!(a.scheduled_update(ScheduledMsg::Save(token)).units(), 0);
            assert!(!a.schedules.saving && !a.schedules.busy);
            let editor = a.schedules.editor.as_ref().unwrap();
            assert!(editor.error.as_deref().is_some_and(|error| error.contains("no longer available")));
            assert_eq!(editor.body.text().trim_end(), "private draft");
            drop(a.scheduled_update(ScheduledMsg::Close(token)));
            assert_eq!(a.scheduled_update(ScheduledMsg::Compose).units(), 0);
            assert!(a.schedules.editor.is_none());
        }
    }

    #[tokio::test]
    async fn removing_another_chat_or_an_already_submitted_schedule_does_not_close_the_editor() {
        let mut a = app();
        let conv = ConvId("chat".into());
        a.selected = Some(conv.clone());
        a.set_draft(&conv, "accepted scheduled text");
        drop(a.scheduled_update(ScheduledMsg::Compose));
        let token = a.schedules.editor.as_ref().unwrap().token;
        a.remove_inbox_chat(&ConvId("another-chat".into()));
        assert_eq!(a.schedules.editor.as_ref().unwrap().token, token);
        drop(a.scheduled_update(ScheduledMsg::Save(token)));
        let request = a.schedules.request;
        a.remove_inbox_chat(&conv);
        assert_eq!(a.schedules.editor.as_ref().unwrap().token, token);
        drop(a.scheduled_data(ScheduledData::Committed(request, Ok(ScheduleCommit {
            snapshot: Some(ScheduleSnapshot::default()),
        }), Some(token))));
        assert!(a.schedules.editor.is_none());
        assert!(a.drafts[&conv].text().trim().is_empty());
    }

    #[tokio::test]
    async fn scheduled_chat_navigation_cannot_reopen_a_departed_chat_but_allows_a_rejoin() {
        let mut a = app();
        let conv = ConvId("chat".into());
        let summary = a.conv(&conv).unwrap().clone();
        let rendered = a.schedule_message(ScheduledMsg::OpenChat(conv.clone()));
        a.schedules.receipts = vec![receipt(5, "chat")];
        a.people.tab = Tab::Scheduled;
        a.remove_inbox_chat(&conv);
        assert_eq!(a.update(rendered).units(), 0);
        assert!(a.selected.is_none() && !a.drafts.contains_key(&conv));
        assert_eq!(a.people.tab, Tab::Scheduled);
        assert!(!a.schedules.acknowledging.contains(&[5; 16]));
        a.apply_summary(summary);
        drop(a.scheduled_update(ScheduledMsg::OpenChat(conv.clone())));
        assert_eq!(a.selected, Some(conv));
        assert_eq!(a.people.tab, Tab::Chat);
        assert!(a.schedules.acknowledging.contains(&[5; 16]));
    }

    #[tokio::test]
    async fn successful_save_closes_creation_editor_even_when_readback_fails() {
        let mut a = app();
        let conv = ConvId("chat".into());
        a.selected = Some(conv.clone());
        a.drafts.insert(
            conv.clone(),
            text_editor::Content::with_text("private scheduled text"),
        );
        drop(a.scheduled_update(ScheduledMsg::Compose));
        let token = a.schedules.editor.as_ref().unwrap().token;
        drop(a.scheduled_update(ScheduledMsg::Save(token)));
        let request = a.schedules.request;
        drop(a.scheduled_data(ScheduledData::Committed(
            request,
            Ok(ScheduleCommit { snapshot: None }),
            Some(token),
        )));
        assert!(
            a.schedules.editor.is_none(),
            "a committed creation cannot be submitted a second time"
        );
        assert!(a.drafts[&conv].text().is_empty());
        assert!(
            a.schedules.reload
                && a.schedules
                    .error
                    .as_deref()
                    .is_some_and(|e| e.starts_with("Change saved"))
        );
        a.schedules.busy = false;
        assert_eq!(a.scheduled_update(ScheduledMsg::Save(token)).units(), 0);
    }

    #[tokio::test]
    async fn opening_the_current_chat_from_schedules_navigates_and_acknowledges_attention() {
        let mut a = app();
        let conv = ConvId("chat".into());
        a.selected = Some(conv.clone());
        a.people.tab = Tab::Scheduled;
        a.schedules.receipts = vec![receipt(5, "chat")];
        drop(a.scheduled_update(ScheduledMsg::OpenChat(conv)));
        assert_eq!(a.people.tab, Tab::Chat);
        assert!(a.schedules.acknowledging.contains(&[5; 16]));
    }

    #[tokio::test]
    async fn a_different_schedule_can_be_canceled_while_a_send_is_in_flight() {
        let mut a = app();
        let queued = message(1, "chat");
        a.schedules.messages = vec![queued.clone()];
        a.schedules.loaded = true;
        a.schedules.polling = true;
        a.schedules.poll_request = 70;
        drop(a.scheduled_update(ScheduledMsg::Cancel(queued.id, queued.revision)));
        assert!(a.schedules.busy && a.schedules.saving && a.schedules.polling);
        let mutation = a.schedules.request;
        drop(a.scheduled_data(ScheduledData::Poll(
            70,
            Box::new(Ok(SchedulePoll {
                changed: true,
                sent: None,
            })),
        )));
        assert!(a.schedules.busy && !a.schedules.polling && a.schedules.reload);
        assert_eq!(
            a.schedules.request, mutation,
            "a poll cannot replace the local mutation's response token"
        );
        drop(a.scheduled_data(ScheduledData::Committed(
            mutation,
            Ok(ScheduleCommit {
                snapshot: Some(ScheduleSnapshot::default()),
            }),
            None,
        )));
        assert!(!a.schedules.busy && a.schedules.messages.is_empty());
    }

    #[tokio::test]
    async fn stale_editors_close_and_expired_view_copies_request_persistent_cleanup() {
        let mut a = app();
        let queued = message(1, "chat");
        a.schedules.messages = vec![queued.clone()];
        drop(a.scheduled_update(ScheduledMsg::Edit(queued.id, queued.revision)));
        assert!(a.schedules.editor.is_some());
        let current = &mut a.schedules.messages[0];
        current.status = ScheduledStatus::Sending;
        current.plaintext_until_ms = Some(crate::view::now_ms() - 1);
        a.expire_scheduled_views();
        assert!(a.schedules.editor.is_none());
        assert!(a.schedules.messages[0].draft.text.expose().is_empty());
        assert_eq!(a.schedules.messages[0].status, ScheduledStatus::Expired);
        assert!(
            a.schedules.reload,
            "local redaction must also request durable core expiry"
        );
        a.schedules.reload = false;
        a.expire_scheduled_views();
        assert!(
            !a.schedules.reload,
            "already redacted views must not loop on refresh"
        );
        // A core send may still be finishing its expiry write. A late snapshot of that
        // same record must be redacted again without starting another refresh loop.
        a.schedules.messages[0].status = ScheduledStatus::Sending;
        a.schedules.messages[0].draft.text =
            kbcore::vault::SecretString::new("stale snapshot text".into());
        a.expire_scheduled_views();
        assert!(!a.schedules.reload);
        assert!(a.schedules.messages[0].draft.text.expose().is_empty());
    }

    #[tokio::test]
    async fn scheduled_receipts_wait_for_a_pending_sign_out_to_finish_or_be_refused() {
        let mut a = app();
        let conv = ConvId("chat".into());
        a.inbox.data = Some(vec![super::super::tests::summary(&conv)]);
        a.notify = Some(NotifyLevel::SenderOnly);
        a.schedules.receipts = vec![receipt(5, "chat")];
        a.logout_busy = true;
        drop(a.scheduled_attention());
        assert!(a.popups.is_empty() && a.schedules.notified.is_empty());
        a.logout_busy = false;
        drop(a.scheduled_attention());
        assert_eq!(a.popups.len(), 1);
        assert!(a.schedules.notified.contains(&[5; 16]));
    }

    #[tokio::test]
    async fn visible_scheduled_confirmations_keep_attention_and_show_a_toast() {
        let mut a = app();
        let conv = ConvId("chat".into());
        a.selected = Some(conv.clone());
        a.inbox.data = Some(vec![super::super::tests::summary(&conv)]);
        a.notify = Some(NotifyLevel::SenderOnly);
        a.schedules.receipts = vec![receipt(5, "chat")];
        drop(a.scheduled_attention());
        assert!(
            a.popups.is_empty(),
            "the visible chat uses an in-window confirmation"
        );
        assert_eq!(
            a.toast.as_ref().map(|(text, _)| *text),
            Some("Scheduled message sent")
        );
        assert_eq!(
            a.scheduled_unread(&conv),
            1,
            "a toast does not silently acknowledge delivery attention"
        );
    }

    #[tokio::test]
    async fn a_delayed_poll_keeps_the_sent_message_without_restoring_acknowledged_attention() {
        let mut a = app();
        let conv = ConvId("chat".into());
        a.inbox.data = Some(vec![super::super::tests::summary(&conv)]);
        a.threads.entry(conv.clone()).or_default().msgs.data = Some(vec![]);
        let mut queued = message(5, "chat");
        queued.send_at_ms = 0;
        a.schedules.messages = vec![queued];
        a.schedules.loaded = true;
        drop(a.poll_schedules());
        let poll = a.schedules.poll_request;
        assert!(a.schedules.polling);

        // The next tick reads the committed receipt while delivery's result is queued.
        drop(a.poll_schedules());
        let snapshot = a.schedules.request;
        assert!(a.schedules.busy && a.schedules.polling);
        drop(a.scheduled_data(ScheduledData::Snapshot(snapshot, Ok(ScheduleSnapshot {
            receipts: vec![receipt(5, "chat")],
            ..Default::default()
        }), None)));
        assert_eq!(a.scheduled_unread(&conv), 1);
        drop(a.update(Msg::Select(conv.clone())));
        assert!(a.schedules.acknowledging.contains(&[5; 16]));
        drop(a.scheduled_data(ScheduledData::Acknowledged([5; 16], Ok(()))));
        assert_eq!(a.scheduled_unread(&conv), 0);

        let sent = ChatMessage {
            id: 5, sender: "me".into(), sender_device: String::new(),
            outbox_id: Some(OutboxId([5; 16])), ts: 10, body: Body::Text("delivered".into()),
            edited: false, verification: Verification::Verified, reactions: vec![], reply_to: None,
            explode: None, sender_is_bot: false, bot: None,
        };
        drop(a.scheduled_data(ScheduledData::Poll(poll, Box::new(Ok(SchedulePoll {
            changed: true,
            sent: Some((receipt(5, "chat"), sent.clone())),
        })))));
        assert_eq!(a.msg(&conv, 5), Some(&sent));
        assert_eq!(a.scheduled_unread(&conv), 0);
        assert_eq!(a.scheduled_boundary(&conv), None);
        let refresh = a.schedules.request;
        assert!(a.schedules.busy && refresh != snapshot);
        drop(a.scheduled_data(ScheduledData::Snapshot(refresh, Err(BackendError("offline".into())), None)));
        a.notify = Some(NotifyLevel::SenderOnly);
        assert_eq!(a.scheduled_attention().units(), 0);
        assert_eq!(a.account_unread_count(), 0);
    }

    #[tokio::test]
    async fn delayed_scheduled_send_results_cannot_resurrect_expired_exploded_or_deleted_text() {
        for (deleted, exploded, deadline) in [
            (true, false, None),
            (false, true, Some(crate::view::now_ms() + 60_000)),
            (false, false, Some(crate::view::now_ms() - 1)),
        ] {
            let mut a = app();
            let conv = ConvId("chat".into());
            a.selected = Some(conv.clone());
            a.inbox.data = Some(vec![super::super::tests::summary(&conv)]);
            let original = ChatMessage {
                id: 5,
                sender: "me".into(),
                sender_device: String::new(),
                outbox_id: Some(OutboxId([5; 16])),
                ts: 1,
                body: Body::Text("must never resurrect".into()),
                edited: false,
                verification: Verification::Verified,
                reactions: vec![],
                reply_to: None,
                explode: deadline,
                sender_is_bot: false,
                bot: None,
            };
            if deleted {
                a.deleted.insert((conv.clone(), 5));
            }
            if exploded {
                a.exploded.insert((conv.clone(), 5));
            }
            let mut thread = Thread::default();
            thread.msgs.data = Some(vec![]);
            a.threads.insert(conv.clone(), thread);
            a.schedules.poll_request = 9;
            a.schedules.polling = true;
            drop(a.scheduled_data(ScheduledData::Poll(
                9,
                Box::new(Ok(SchedulePoll {
                    changed: false,
                    sent: Some((receipt(5, "chat"), original)),
                })),
            )));
            let shown = a.threads[&conv]
                .msgs
                .data
                .as_ref()
                .unwrap()
                .iter()
                .find(|m| m.id == 5)
                .unwrap();
            assert!(
                matches!(shown.body, Body::Deleted | Body::Exploded { .. }),
                "a late successful send must pass the usual message redaction path"
            );
        }
    }
}
