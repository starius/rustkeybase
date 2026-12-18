//! Account- and dialog-scoped team join confirmation. Invitation input is never saved.

use super::*;

pub const JOIN_INPUT_ID: &str = "join-team-input";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinContext {
    generation: u64,
    dialog: u64,
}

pub struct JoinDialog {
    pub context: JoinContext,
    pub input: Secret,
    pub preview: Option<JoinPreview>,
    pub outcome: Option<JoinOutcome>,
    pub error: Option<String>,
    pub busy: bool,
    pub request: u64,
    run: Option<iced::task::Handle>,
}

impl std::fmt::Debug for JoinDialog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinDialog")
            .field("context", &self.context)
            .field("busy", &self.busy)
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

impl Drop for JoinDialog {
    fn drop(&mut self) {
        if let Some(run) = &self.run {
            run.abort();
        }
        self.input.zeroize();
    }
}

#[derive(Clone)]
pub enum JoinMsg {
    Open,
    Close(JoinContext),
    Input(JoinContext, Secret),
    Prepare(JoinContext),
    Back(JoinContext, u64),
    Confirm(JoinContext, u64),
    Refresh(JoinContext),
}

impl std::fmt::Debug for JoinMsg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JoinMsg(..)")
    }
}

#[derive(Clone, Debug)]
pub enum JoinData {
    Prepared(JoinContext, u64, Res<JoinPreview>),
    Accepted(JoinContext, u64, Res<Box<JoinOutcome>>),
}

impl App {
    fn join_current(&self, context: JoinContext) -> bool {
        !self.secret_clip.closing
            && matches!(self.screen, Screen::Main)
            && self
                .session
                .as_ref()
                .is_some_and(|s| s.generation == context.generation)
            && self
                .team_join
                .as_ref()
                .is_some_and(|d| d.context == context)
    }

    pub(super) fn join_update(&mut self, msg: JoinMsg) -> Task<Msg> {
        let context = match &msg {
            JoinMsg::Open => None,
            JoinMsg::Close(c)
            | JoinMsg::Input(c, _)
            | JoinMsg::Prepare(c)
            | JoinMsg::Back(c, _)
            | JoinMsg::Confirm(c, _)
            | JoinMsg::Refresh(c) => Some(*c),
        };
        if context.is_some_and(|c| !self.join_current(c)) {
            return Task::none();
        }
        match msg {
            JoinMsg::Open => {
                let Some(session) = self.session.as_ref().filter(|_| {
                    matches!(self.screen, Screen::Main)
                        && !self.secret_clip.closing
                        && !self.has_modal()
                }) else {
                    return Task::none();
                };
                let generation = session.generation;
                let dialog = self.req();
                self.team_join = Some(JoinDialog {
                    context: JoinContext { generation, dialog },
                    input: Secret::default(),
                    preview: None,
                    outcome: None,
                    error: None,
                    busy: false,
                    request: 0,
                    run: None,
                });
                return operation::focus(JOIN_INPUT_ID);
            }
            JoinMsg::Close(_) => self.team_join = None,
            JoinMsg::Input(_, input) => {
                if let Some(d) = self
                    .team_join
                    .as_mut()
                    .filter(|d| !d.busy && d.preview.is_none() && d.outcome.is_none())
                {
                    d.input = input;
                    d.error = None;
                }
            }
            JoinMsg::Prepare(c) => {
                let request = self.req();
                let Some(d) = self.team_join.as_mut().filter(|d| {
                    !d.busy
                        && d.preview.is_none()
                        && d.outcome.is_none()
                        && !d.input.trim().is_empty()
                }) else {
                    return Task::none();
                };
                let input = std::mem::take(&mut d.input);
                d.error = None;
                d.busy = true;
                d.request = request;
                let future = self.backend.prepare_team_join(input);
                let (task, run) = self
                    .spawn(future, move |r| {
                        Data::Join(JoinData::Prepared(c, request, r))
                    })
                    .abortable();
                self.team_join.as_mut().unwrap().run = Some(run.abort_on_drop());
                return task;
            }
            JoinMsg::Back(_, request) => {
                if let Some(d) = self
                    .team_join
                    .as_mut()
                    .filter(|d| !d.busy && d.preview.is_some() && d.request == request)
                {
                    if let Some(p) = d.preview.take().filter(|p| !p.invitation) {
                        d.input = Secret::new(p.name);
                    }
                    d.error = None;
                    return operation::focus(JOIN_INPUT_ID);
                }
            }
            JoinMsg::Confirm(c, prepared) => {
                let request = self.req();
                let Some(d) = self
                    .team_join
                    .as_mut()
                    .filter(|d| !d.busy && d.preview.is_some() && d.request == prepared)
                else {
                    return Task::none();
                };
                let preview = d.preview.take().unwrap();
                d.busy = true;
                d.request = request;
                d.error = None;
                let future = self.backend.accept_team_join(preview);
                let (task, run) = self
                    .spawn(future, move |r| {
                        Data::Join(JoinData::Accepted(c, request, r.map(Box::new)))
                    })
                    .abortable();
                self.team_join.as_mut().unwrap().run = Some(run.abort_on_drop());
                return task;
            }
            JoinMsg::Refresh(_) => {
                if self.team_join.as_ref().is_some_and(|d| d.outcome.is_some())
                    && !self.inbox.loading()
                {
                    return self.load_inbox();
                }
            }
        }
        Task::none()
    }

    pub(super) fn join_data(&mut self, data: JoinData) -> Task<Msg> {
        let (context, request) = match &data {
            JoinData::Prepared(c, r, _) | JoinData::Accepted(c, r, _) => (*c, *r),
        };
        if !self.join_current(context) {
            return Task::none();
        }
        let Some(d) = self
            .team_join
            .as_mut()
            .filter(|d| d.busy && d.request == request)
        else {
            return Task::none();
        };
        d.busy = false;
        if let Some(run) = d.run.take() {
            run.abort();
        }
        match data {
            JoinData::Prepared(_, _, Ok(p)) => d.preview = Some(p),
            JoinData::Accepted(_, _, Ok(mut o)) => {
                if let Some(c) = o.conversation.take().filter(|c| {
                    o.state == TeamJoinState::Joined
                        && c.error.is_none()
                        && !c.left
                        && c.is_team
                        && c.channel.as_deref() == Some("general")
                        && c.name == o.name
                }) {
                    let id = c.id.clone();
                    self.apply_summary(c);
                    self.team_join = None;
                    return self.update(Msg::Select(id));
                }
                if o.state == TeamJoinState::Joined {
                    o.state = TeamJoinState::PendingKeys;
                    o.verification_error =
                        Some("Team chat access has not been verified yet.".into());
                }
                d.outcome = Some(*o);
            }
            JoinData::Prepared(_, _, Err(e)) | JoinData::Accepted(_, _, Err(e)) => {
                d.error = Some(e.0)
            }
        }
        Task::none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn app() -> (App, Arc<crate::mock::MockBackend>) {
        let b = Arc::new(crate::mock::MockBackend::new());
        let (mut a, _) = App::new(Handle(b.clone()));
        drop(a.enter_main(Account {
            username: "me".into(),
        }));
        drop(a.join_update(JoinMsg::Open));
        (a, b)
    }

    fn preview(name: &str) -> JoinPreview {
        JoinPreview {
            name: name.into(),
            inviter: None,
            invitation: false,
            open: false,
            already_member: false,
            prepared: None,
        }
    }

    fn ready(a: &mut App, name: &str) -> (JoinContext, u64) {
        let c = a.team_join.as_ref().unwrap().context;
        drop(a.join_update(JoinMsg::Input(c, Secret::new(name.into()))));
        drop(a.join_update(JoinMsg::Prepare(c)));
        let request = a.team_join.as_ref().unwrap().request;
        assert!(a.team_join.as_ref().unwrap().input.is_empty());
        drop(a.join_data(JoinData::Prepared(c, request, Ok(preview(name)))));
        (c, request)
    }

    #[test]
    fn joining_requires_the_exact_confirmed_preview_and_cannot_double_submit() {
        let (mut a, b) = app();
        let (c, request) = ready(&mut a, "first_team");
        assert!(
            b.team_join_requests().is_empty(),
            "preparation never accepts a request"
        );
        drop(a.join_update(JoinMsg::Back(c, request)));
        let (_, new_request) = ready(&mut a, "second_team");
        assert_ne!(request, new_request);
        assert_eq!(a.join_update(JoinMsg::Confirm(c, request)).units(), 0);
        assert_eq!(a.join_update(JoinMsg::Back(c, request)).units(), 0);
        assert!(b.team_join_requests().is_empty());
        drop(a.join_update(JoinMsg::Confirm(c, new_request)));
        assert_eq!(b.team_join_requests(), ["second_team"]);
        assert_eq!(a.join_update(JoinMsg::Confirm(c, new_request)).units(), 0);
        assert_eq!(b.team_join_requests(), ["second_team"]);
        assert!(a.team_join.as_ref().unwrap().busy);
        assert!(a.team_join.as_ref().unwrap().preview.is_none());
    }

    #[test]
    fn closing_aborts_the_request_and_old_dialog_callbacks_cannot_touch_a_new_one() {
        let (mut a, b) = app();
        let old = a.team_join.as_ref().unwrap().context;
        drop(a.join_update(JoinMsg::Input(old, Secret::new("first_team".into()))));
        drop(a.join_update(JoinMsg::Prepare(old)));
        let d = a.team_join.as_ref().unwrap();
        let (request, handle) = (d.request, d.run.as_ref().unwrap().clone());
        drop(a.join_update(JoinMsg::Close(old)));
        assert!(handle.is_aborted());
        drop(a.join_update(JoinMsg::Open));
        let current = a.team_join.as_ref().unwrap().context;
        assert_ne!(old, current);
        drop(a.join_data(JoinData::Prepared(old, request, Ok(preview("old_team")))));
        drop(a.join_update(JoinMsg::Input(old, Secret::new("stale".into()))));
        drop(a.join_update(JoinMsg::Close(old)));
        assert_eq!(a.team_join.as_ref().unwrap().context, current);
        assert!(a.team_join.as_ref().unwrap().preview.is_none());
        assert!(a.team_join.as_ref().unwrap().input.is_empty());
        assert!(b.team_join_requests().is_empty());
    }

    #[test]
    fn an_api_acknowledgement_does_not_add_or_select_unverified_membership() {
        let (mut a, _) = app();
        let (c, request) = ready(&mut a, "private_team");
        drop(a.join_update(JoinMsg::Confirm(c, request)));
        let request = a.team_join.as_ref().unwrap().request;
        let before = a.inbox.data.clone();
        drop(a.join_data(JoinData::Accepted(
            c,
            request,
            Ok(Box::new(JoinOutcome {
                name: "private_team".into(),
                state: TeamJoinState::PendingKeys,
                conversation: None,
                verification_error: None,
            })),
        )));
        assert_eq!(a.inbox.data, before);
        assert!(a.selected.is_none());
        assert_eq!(
            a.team_join
                .as_ref()
                .unwrap()
                .outcome
                .as_ref()
                .unwrap()
                .state,
            TeamJoinState::PendingKeys
        );
        // Even a malformed backend acknowledgement cannot label empty access as verified.
        drop(a.join_update(JoinMsg::Close(c)));
        drop(a.join_update(JoinMsg::Open));
        let (c, request) = ready(&mut a, "other_team");
        drop(a.join_update(JoinMsg::Confirm(c, request)));
        let request = a.team_join.as_ref().unwrap().request;
        drop(a.join_data(JoinData::Accepted(
            c,
            request,
            Ok(Box::new(JoinOutcome {
                name: "other_team".into(),
                state: TeamJoinState::Joined,
                conversation: None,
                verification_error: None,
            })),
        )));
        assert_eq!(
            a.team_join
                .as_ref()
                .unwrap()
                .outcome
                .as_ref()
                .unwrap()
                .state,
            TeamJoinState::PendingKeys
        );
    }

    #[test]
    fn retiring_a_session_and_orderly_quit_block_late_team_actions() {
        let (mut a, b) = app();
        let (c, request) = ready(&mut a, "private_team");
        let generation = a.session.as_ref().unwrap().generation;
        a.end_session();
        assert!(a.team_join.is_none());
        drop(a.enter_main(Account {
            username: "successor".into(),
        }));
        drop(a.update(Msg::Data(
            generation,
            Box::new(Data::Join(JoinData::Prepared(
                c,
                request,
                Ok(preview("old_team")),
            ))),
        )));
        assert!(a.team_join.is_none());
        assert_eq!(a.join_update(JoinMsg::Confirm(c, request)).units(), 0);
        assert!(b.team_join_requests().is_empty());
        drop(a.join_update(JoinMsg::Open));
        let (c, request) = ready(&mut a, "new_team");
        a.secret_clip.closing = true;
        assert_eq!(a.join_update(JoinMsg::Confirm(c, request)).units(), 0);
        assert!(b.team_join_requests().is_empty());
    }

    #[test]
    fn invitation_input_is_cleared_on_preparation_and_redacted_from_debug() {
        let (mut a, _) = app();
        let c = a.team_join.as_ref().unwrap().context;
        let secret =
            "https://keybase.io/i/t/pqfqqdb9mak7a5gqyrbw3scx8x#abcdefg+hjkmnpqrsuvwxyz23456";
        drop(a.join_update(JoinMsg::Input(c, Secret::new(secret.into()))));
        assert!(!format!("{:?}", a.team_join.as_ref().unwrap()).contains(secret));
        assert!(!format!("{:?}", JoinMsg::Input(c, Secret::new(secret.into()))).contains(secret));
        drop(a.join_update(JoinMsg::Prepare(c)));
        assert!(a.team_join.as_ref().unwrap().input.is_empty());
        let handle = a.team_join.as_ref().unwrap().run.as_ref().unwrap().clone();
        drop(a.join_update(JoinMsg::Close(c)));
        assert!(handle.is_aborted());
        assert!(a.team_join.is_none());
    }
}
