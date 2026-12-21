//! Expiry and delivery reconciliation of uncertain outgoing plaintext copies.

use super::*;

#[derive(Debug)]
pub struct Outgoing {
    pub id: OutboxId,
    pub text: String,
    pub reply_to: Option<MsgId>,
    /// Protocol lifetime, unchanged on retry; the local copy's deadline is independent.
    pub explode: Option<u64>,
    pub error: Option<String>,
    pub rejected: bool,
    pub reply_unavailable: bool,
    /// The local plaintext deadline elapsed; only an acknowledgement/dismissal remains.
    pub expired: bool,
    pub(super) resumed: bool,
    serial: u64,
    deadline: Option<Instant>,
    handle: Option<iced::task::Handle>,
}

impl Outgoing {
    pub(super) fn new(id: OutboxId, text: String, reply_to: Option<MsgId>, explode: Option<u64>, serial: u64) -> Self {
        let now = Instant::now();
        let deadline = explode.map(|l| now.checked_add(Duration::from_secs(l)).unwrap_or(now));
        Self { id, text, reply_to, explode, error: None, rejected: false, reply_unavailable: false, expired: false, resumed: false, serial, deadline, handle: None }
    }

    pub fn remaining(&self) -> Option<i64> {
        self.deadline.map(|d| d.saturating_duration_since(Instant::now()).as_millis().min(i64::MAX as u128) as i64)
    }

    pub(super) fn delivery_pending(&self) -> bool { self.handle.is_some() && self.error.is_none() }

    pub(super) fn plaintext_expires(&self) -> bool {
        self.expired || self.deadline.is_some() || self.explode.is_some()
    }
}

impl Drop for Outgoing {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() { handle.abort(); }
        self.text.zeroize();
        if let Some(error) = &mut self.error { error.zeroize(); }
        self.reply_to = None;
    }
}

#[derive(Default)]
pub(super) struct OutboxState {
    query: Option<u64>,
    forget: Vec<(ConvId, OutboxId)>,
}

/// The exact entries present when a local metadata query was issued.
#[derive(Debug, Clone)]
pub struct DeadlineQuery {
    request: u64,
    entries: Vec<(ConvId, OutboxId, u64)>,
}

impl App {
    /// Sent texts and uploaded attachments obey the same window and unread boundaries.
    /// Return whether the completed send may scroll the currently displayed window.
    pub(super) fn settle_sent_message(&mut self, conv: &ConvId, mut message: ChatMessage) -> (Task<Msg>, bool) {
        // The outbox acknowledgement still stands if history was cleared
        // while a send or attachment upload was in flight.
        if self.deleted.by_history(conv, message.id) {
            window::wipe(&mut message);
            return (Task::none(), false);
        }
        // A delayed completion already shown before "Mark as unread" cannot undo it.
        let fenced = self.kept_unread.as_ref().is_some_and(|(id, tail)| id == conv && message.id <= *tail);
        if let Some(thread) = self.threads.get_mut(conv) {
            if !fenced {
                (thread.new_after, thread.marked_unread) = (None, false);
            }
            thread.note_during(&message);
            if !thread.has_live_tail() {
                thread.msgs.push_pending(message);
            } else {
                thread.msgs.push(message);
            }
        }
        if !fenced {
            self.kept_unread.take_if(|(id, _)| id == conv);
        }
        let bound = self.bound(conv);
        let scroll = !fenced && self.threads.get(conv).is_some_and(|thread| {
            thread.has_live_tail() && thread.around.is_none() && !thread.msgs.loading()
        });
        (bound, scroll)
    }

    pub(super) fn has_outgoing(&self) -> bool {
        self.outboxes.values().flatten().any(|o| !o.expired)
    }

    pub(super) fn send(&mut self, conv: ConvId, out: OutboxId, text: String, reply_to: Option<MsgId>, explode: Option<u64>) -> Task<Msg> {
        self.expire_outgoing(Instant::now());
        let Some(o) = self.outboxes.get_mut(&conv).and_then(|v| v.iter_mut().find(|o| o.id == out)) else {
            let mut text = text;
            text.zeroize();
            return Task::none();
        };
        if o.expired {
            let mut text = text;
            text.zeroize();
            return Task::none();
        }
        // A refusal of a later retry says nothing about an earlier unconfirmed post.
        let retry = o.handle.is_some() || o.resumed;
        if let Some(handle) = o.handle.take() { handle.abort(); }
        if kbcore::chat::disabled_composer_command(&text) {
            o.rejected = true;
            o.error = Some("This slash command is disabled. Restore the text and choose its destination or action explicitly.".into());
            let mut text = text;
            text.zeroize();
            return Task::none();
        }
        if kbcore::chat::check_composer_text(&text, reply_to).is_err() {
            o.rejected = true;
            o.error = Some("This message exceeds Keybase's byte limit. Restore the full draft and shorten it before sending.".into());
            let mut text = text;
            text.zeroize();
            return Task::none();
        }
        let deadline = o.deadline;
        let recovery = self.checkpoint_unsent();
        let future = self.backend.checked_send(conv.clone(), out, text, reply_to, explode);
        let future = async move {
            recovery.await?;
            match deadline {
                Some(d) => tokio::time::timeout_at(d.into(), future).await.unwrap_or_else(|_| Err(BackendError("Outgoing local copy expired before delivery was confirmed.".into()))),
                None => future.await,
            }
        };
        let c = conv.clone();
        let (task, handle) = self.spawn(future, move |result| completed_send(c, out, retry, result)).abortable();
        if let Some(o) = self.outboxes.get_mut(&conv).and_then(|v| v.iter_mut().find(|o| o.id == out)) {
            o.handle = Some(handle.abort_on_drop());
        }
        task
    }

    pub(super) fn reject_outgoing(&mut self, conv: &ConvId, out: OutboxId, error: &str) {
        if let Some(message) = self.outboxes.get_mut(conv).and_then(|messages| messages.iter_mut().find(|m| m.id == out)) {
            if message.expired { return; }
            if let Some(handle) = message.handle.take() { handle.abort(); }
            message.rejected = true;
            message.error = Some(error.into());
        }
    }

    pub(crate) fn can_restore_outgoing(&self, conv: &ConvId) -> bool {
        self.selected.as_ref() == Some(conv) && self.is_signed_in() && !self.has_modal()
            && !self.compose.contains_key(conv)
            && self.drafts.get(conv).is_none_or(|draft| draft.is_empty())
    }

    pub(super) fn restore_outgoing(&mut self, conv: ConvId, out: OutboxId) -> Task<Msg> {
        self.expire_outgoing(Instant::now());
        if !self.can_restore_outgoing(&conv) { return Task::none(); }
        let Some(message) = self.outboxes.get(&conv).and_then(|messages| messages.iter().find(|m| m.id == out && m.rejected && !m.expired)) else { return Task::none() };
        let (text, reply_to, lifetime) = (message.text.clone(), message.reply_to.filter(|_| !message.reply_unavailable), message.explode);
        self.set_draft(&conv, &text);
        if let Some(reply) = reply_to.filter(|id| !self.target_gone(&conv, *id)) { self.compose.insert(conv.clone(), Compose::Reply(reply)); }
        if let Some(seconds) = lifetime {
            self.explode.entry(conv.clone()).and_modify(|current| *current = (*current).min(seconds)).or_insert(seconds);
        }
        self.acknowledge_outgoing(&conv, out);
        operation::focus(COMPOSER_ID)
    }

    pub(super) fn expire_outgoing(&mut self, now: Instant) {
        for (conv, outgoing) in &mut self.outboxes {
            for o in outgoing {
                let expired = o.deadline.is_some_and(|deadline| deadline <= now);
                if expired && !o.expired {
                    if let Some(handle) = o.handle.take() { handle.abort(); }
                    o.text.zeroize();
                    o.reply_to = None;
                    if let Some(error) = &mut o.error { error.zeroize(); }
                    o.error = Some("Exploding message not confirmed sent. Its local copy has expired.".into());
                    o.rejected = false;
                    o.reply_unavailable = false;
                    o.expired = true;
                    o.deadline = None;
                    self.outbox_state.forget.push((conv.clone(), o.id));
                }
            }
        }
    }

    pub(super) fn acknowledge_outgoing(&mut self, conv: &ConvId, out: OutboxId) {
        if let Some(outgoing) = self.outboxes.get_mut(conv) {
            let before = outgoing.len();
            outgoing.retain(|o| o.id != out);
            if outgoing.len() != before { self.outbox_state.forget.push((conv.clone(), out)); }
        }
    }

    pub(super) fn poll_outbox_metadata(&mut self) -> Task<Msg> {
        if self.outbox_state.query.is_some()
            || (!self.outboxes.values().flatten().any(|o| !o.expired) && self.outbox_state.forget.is_empty())
            || self.secret_clip.closing {
            return Task::none();
        }
        let entries: Vec<_> = self.outboxes.iter().flat_map(|(conv, entries)| entries.iter().filter(|o| !o.expired).map(|o| (conv.clone(), o.id, o.serial))).collect();
        let requested = entries.iter().map(|(conv, id, _)| (conv.clone(), *id)).collect();
        let forget = std::mem::take(&mut self.outbox_state.forget);
        let request = self.req();
        self.outbox_state.query = Some(request);
        let query = DeadlineQuery { request, entries };
        self.spawn(self.backend.outgoing_deadlines(requested, forget), move |r| Data::OutgoingDeadlines(query, r))
    }

    /// Completion/expiry cleanup is flushed promptly; ongoing deadlines are polled only on
    /// Tick, never in a feedback loop of immediate local query responses.
    pub(super) fn flush_outbox_metadata(&mut self) -> Task<Msg> {
        if self.outbox_state.forget.is_empty() { Task::none() } else { self.poll_outbox_metadata() }
    }

    pub(super) fn outgoing_deadlines(&mut self, query: DeadlineQuery, result: Res<Vec<OutgoingDeadline>>) {
        if self.outbox_state.query != Some(query.request) { return; }
        self.outbox_state.query = None;
        if let Ok(deadlines) = result {
            for (conv, id, deadline) in deadlines {
                let Some((_, _, serial)) = query.entries.iter().find(|(c, o, _)| *c == conv && *o == id) else { continue };
                if let Some(o) = self.outboxes.get_mut(&conv).and_then(|v| v.iter_mut().find(|o| o.id == id && o.serial == *serial && !o.expired)) {
                    o.deadline = Some(o.deadline.map_or(deadline, |old| old.min(deadline)));
                    // A shorter deadline learned after the send future started must cancel
                    // that future too once Tick expires this copy.
                }
            }
        }
        self.expire_outgoing(Instant::now());
    }

    fn accept_outgoing_message(&mut self, conv: &ConvId, message: &mut ChatMessage) {
        if let Some(id) = self.normalize_outgoing_message(conv, message) {
            self.acknowledge_upload(conv, id);
        }
    }

    fn normalize_outgoing_message(&mut self, conv: &ConvId, message: &mut ChatMessage) -> Option<OutboxId> {
        // Metadata is forwarded only from an authenticated original header. Never use an
        // unsigned outer-header id, another sender's id, or a request's guessed message id.
        let accepted = (message.sender == self.me).then_some(message.outbox_id).flatten();
        if let Some(id) = accepted {
            self.acknowledge_outgoing(conv, id);
        }
        // Preserve an authenticated delivery acknowledgement, but never
        // display old content or create an individual tombstone per row.
        if self.deleted.by_history(conv, message.id) {
            window::wipe(message);
            message.body = Body::Deleted;
            message.reactions.clear();
            return accepted;
        }
        let expired = message.explode.is_some_and(|at| at <= crate::view::now_ms());
        if expired || matches!(message.body, Body::Exploded { .. }) || self.exploded.contains(&(conv.clone(), message.id)) {
            if !matches!(message.body, Body::Exploded { .. }) { explode(message); }
            self.purge_exploded(conv, message.id);
        } else if self.deleted.contains(&(conv.clone(), message.id)) && !matches!(message.body, Body::Deleted) {
            window::wipe(message);
            message.body = Body::Deleted;
            message.reactions.clear();
        }
        if matches!(message.body, Body::Deleted) {
            // Deletion is permanent even when learned from an older page whose request
            // was superseded. Retire every held copy and composer reference as well.
            self.purge_deleted(conv, message.id);
        }
        self.settle_quoted_parent(conv, message);
        accepted
    }

    pub(super) fn normalize_outbox_data(&mut self, data: &mut Data) {
        match data {
            Data::Thread(conv, _, Ok((messages, _))) | Data::Older(conv, _, Ok((messages, _)))
                | Data::Newer(conv, _, Ok((messages, _))) | Data::ThreadCached(conv, _, Ok(Some((messages, _))))
                | Data::Around(conv, _, Ok((messages, _, _))) | Data::Changed(conv, Ok(messages))
                | Data::Edited(conv, _, _, _, Ok(messages)) => {
                    for message in &mut *messages { self.accept_outgoing_message(conv, message); }
                    if let Some(&upto) = self.deleted.before.get(conv) {
                        messages.retain(|message| message.id >= upto);
                    }
                    // A parent tombstone may follow its reply in this very batch.
                    for message in messages { self.settle_quoted_parent(conv, message); }
                }
            Data::Sent(conv, _, Ok(message)) | Data::Event(Event::NewMessage(conv, message) | Event::Changed(conv, message)) => {
                self.accept_outgoing_message(conv, message);
            }
            Data::Search(conv, _, Some(Ok(page))) => {
                for message in &mut page.hits { self.accept_outgoing_message(conv, message); }
                for message in &mut page.hits { self.settle_quoted_parent(conv, message); }
            }
            Data::All(_, Some(AllEvent::Conv { state, hits, .. })) => {
                let conv = ConvId(state.conv.clone());
                for message in &mut *hits { self.accept_outgoing_message(&conv, message); }
                for message in hits { self.settle_quoted_parent(&conv, message); }
            }
            Data::Attach(attach::AttachData::Upload(conv, _, transfer)) => {
                // Its own completion still needs the row to install the returned message
                // through the normal upload settlement path.
                if let Transfer::Done(Ok(message)) = &mut **transfer { let _ = self.normalize_outgoing_message(conv, message); }
            }
            _ => {}
        }
    }
}

/// A local refusal cannot make a possibly delivered earlier attempt editable.
fn completed_send(conv: ConvId, out: OutboxId, retry: bool, result: Res<SendOutcome>) -> Data {
    match result {
        Ok(SendOutcome::Sent(message)) => Data::Sent(conv, out, Ok(*message)),
        Ok(SendOutcome::TooLong) if !retry => Data::SendTooLong(conv, out),
        Ok(SendOutcome::ReplyUnavailable) if !retry => Data::SendReplyUnavailable(conv, out),
        Ok(SendOutcome::ExplodingBotUnsupported) if !retry => Data::SendExplodingBotUnsupported(conv, out),
        Ok(SendOutcome::TooLong) => Data::Sent(conv, out, Err(BackendError("This retry exceeds Keybase's byte limit; an earlier attempt may already have been delivered. Check the chat before retrying the original message.".into()))),
        Ok(SendOutcome::ReplyUnavailable) => Data::Sent(conv, out, Err(BackendError("The reply target is unavailable on this retry; an earlier attempt may already have been delivered. Check the chat before retrying the original message.".into()))),
        Ok(SendOutcome::ExplodingBotUnsupported) => Data::Sent(conv, out, Err(BackendError("Exploding messages to restricted bots are unsupported on this retry; an earlier attempt may already have been delivered. Check the chat before retrying the original message.".into()))),
        Err(error) => Data::Sent(conv, out, Err(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> (App, ConvId) {
        let (mut a, _) = App::new(Handle(std::sync::Arc::new(crate::mock::MockBackend::new())));
        let _ = a.enter_main(Account { username: "me".into() });
        let conv = ConvId("c1".into());
        a.selected = Some(conv.clone());
        let mut thread = Thread::default();
        thread.msgs.data = Some(Vec::new());
        a.threads.insert(conv.clone(), thread);
        (a, conv)
    }

    fn queue(a: &mut App, conv: &ConvId, lifetime: Option<u64>) -> OutboxId {
        if let Some(l) = lifetime { a.explode.insert(conv.clone(), l); }
        let _ = a.send_text(conv.clone(), "private outgoing text".into(), Some(Compose::Reply(7)));
        a.outboxes[conv].last().unwrap().id
    }

    fn message(id: MsgId, outbox_id: OutboxId, expiry: i64) -> ChatMessage {
        ChatMessage {
            id, outbox_id: Some(outbox_id), sender: "me".into(), sender_device: "test".into(), ts: crate::view::now_ms(),
            body: Body::Text("accepted private text".into()), edited: false, verification: Verification::Verified,
            reactions: vec![], reply_to: None, explode: Some(expiry), sender_is_bot: false, bot: None,
        }
    }

    fn query(a: &mut App) -> DeadlineQuery {
        let _ = a.poll_outbox_metadata();
        DeadlineQuery {
            request: a.outbox_state.query.unwrap(),
            entries: a.outboxes.iter().flat_map(|(conv, entries)| entries.iter().map(|o| (conv.clone(), o.id, o.serial))).collect(),
        }
    }

    #[test]
    fn uncertain_expiring_copies_stop_their_send_and_cannot_be_retried_after_expiry() {
        let (mut a, conv) = app();
        let out = queue(&mut a, &conv, Some(30));
        let original = &a.outboxes[&conv][0];
        let handle = original.handle.as_ref().unwrap().clone();
        let deadline = original.deadline.unwrap();
        let _ = a.on_data(Data::Sent(conv.clone(), out, Err(BackendError("reply timed out".into()))));
        assert_eq!(a.outboxes[&conv][0].text, "private outgoing text");
        a.expire_outgoing(deadline);
        assert!(a.outboxes[&conv][0].expired);
        assert!(a.outboxes[&conv][0].text.is_empty());
        assert!(a.outboxes[&conv][0].reply_to.is_none());
        assert!(handle.is_aborted(), "the actual pending future is cancelled with its plaintext copy");
        assert_eq!(a.update_inner(Msg::Resend(conv.clone(), out)).units(), 0);
        let fresh = queue(&mut a, &conv, Some(30));
        assert_ne!(fresh, out, "an explicit new message receives a new id");
        assert!(a.outbox_state.forget.contains(&(conv, out)));
    }

    #[test]
    fn retry_keeps_original_protocol_lifetime_and_local_deadline() {
        let (mut a, conv) = app();
        let out = queue(&mut a, &conv, Some(30));
        let deadline = a.outboxes[&conv][0].deadline;
        let _ = a.on_data(Data::Sent(conv.clone(), out, Err(BackendError("temporary failure".into()))));
        let _ = a.update_inner(Msg::Resend(conv.clone(), out));
        let pending = &a.outboxes[&conv][0];
        assert_eq!((pending.id, pending.explode, pending.deadline), (out, Some(30), deadline));
    }

    #[test]
    fn signed_own_push_reconciles_an_ambiguous_send_without_trusting_other_senders() {
        let (mut a, conv) = app();
        let out = queue(&mut a, &conv, Some(30));
        let mut forged = message(40, out, crate::view::now_ms() + 60_000);
        forged.sender = "someone_else".into();
        let _ = a.on_data(Data::Event(Event::NewMessage(conv.clone(), forged)));
        assert_eq!(a.outboxes[&conv].len(), 1);
        let mut unsigned = message(41, out, crate::view::now_ms() + 60_000);
        unsigned.outbox_id = None;
        let _ = a.on_data(Data::Event(Event::NewMessage(conv.clone(), unsigned)));
        assert_eq!(a.outboxes[&conv].len(), 1);
        let _ = a.on_data(Data::Event(Event::NewMessage(conv.clone(), message(42, out, crate::view::now_ms() + 60_000))));
        assert!(a.outboxes[&conv].is_empty());
        let _ = a.on_data(Data::Sent(conv.clone(), out, Err(BackendError("lost reply".into()))));
        assert!(a.outboxes[&conv].is_empty());
    }

    #[test]
    fn local_copy_expiry_does_not_falsely_explode_a_verified_still_live_message() {
        let (mut a, conv) = app();
        let out = queue(&mut a, &conv, Some(30));
        a.expire_outgoing(a.outboxes[&conv][0].deadline.unwrap());
        let accepted = message(40, out, crate::view::now_ms() + 60_000);
        let _ = a.on_data(Data::Event(Event::NewMessage(conv.clone(), accepted.clone())));
        assert!(matches!(a.threads[&conv].msgs.data.as_ref().unwrap().last().unwrap().body, Body::Text(_)));
        assert!(!a.exploded.contains(&(conv.clone(), 40)));
        a.compose.insert(conv.clone(), Compose::Reply(40));
        let mut expired = accepted.clone();
        expired.explode = Some(crate::view::now_ms() - 1);
        let _ = a.on_data(Data::Event(Event::Changed(conv.clone(), expired)));
        assert!(matches!(a.threads[&conv].msgs.data.as_ref().unwrap().last().unwrap().body, Body::Exploded { .. }));
        assert!(!a.compose.contains_key(&conv));
        let _ = a.on_data(Data::Sent(conv.clone(), out, Ok(accepted)));
        assert!(matches!(a.threads[&conv].msgs.data.as_ref().unwrap().last().unwrap().body, Body::Exploded { .. }), "late results cannot revive an observed explosion");
    }

    #[test]
    fn core_retention_hints_shorten_only_the_exact_queried_entry() {
        let (mut a, conv) = app();
        let out = queue(&mut a, &conv, None);
        let q = query(&mut a);
        let earlier = Instant::now() + Duration::from_secs(20);
        a.outgoing_deadlines(q.clone(), Ok(vec![(conv.clone(), out, earlier)]));
        assert_eq!(a.outboxes[&conv][0].deadline, Some(earlier));
        let current = query(&mut a);
        a.outgoing_deadlines(q, Ok(vec![(conv.clone(), out, Instant::now() - Duration::from_secs(1))]));
        assert_eq!(a.outbox_state.query, Some(current.request), "an old response cannot finish a newer query");
        a.outgoing_deadlines(current, Ok(vec![(conv.clone(), out, earlier + Duration::from_secs(50))]));
        assert_eq!(a.outboxes[&conv][0].deadline, Some(earlier), "retry hints never extend the copy's deadline");
        let old_entry = query(&mut a);
        let serial = a.req();
        a.outboxes.get_mut(&conv).unwrap()[0] = Outgoing::new(out, "replacement".into(), None, None, serial);
        a.outgoing_deadlines(old_entry, Ok(vec![(conv.clone(), out, Instant::now() - Duration::from_secs(1))]));
        assert_eq!(a.outboxes[&conv][0].text, "replacement");
        assert!(a.outboxes[&conv][0].deadline.is_none());
    }

    #[test]
    fn all_incoming_pages_clear_already_expired_body_text_before_display() {
        let (mut a, conv) = app();
        let expired = message(40, OutboxId([8; 16]), crate::view::now_ms() - 1);
        let mut incoming = vec![
            Data::Thread(conv.clone(), 1, Ok((vec![expired.clone()], None))),
            Data::ThreadCached(conv.clone(), 1, Ok(Some((vec![expired.clone()], None)))),
            Data::Older(conv.clone(), 1, Ok((vec![expired.clone()], None))),
            Data::Newer(conv.clone(), 1, Ok((vec![expired.clone()], None))),
            Data::Around(conv.clone(), 1, Ok((vec![expired.clone()], None, None))),
            Data::Changed(conv.clone(), Ok(vec![expired.clone()])),
            Data::Sent(conv.clone(), OutboxId([8; 16]), Ok(expired.clone())),
        ];
        for data in &mut incoming { a.normalize_outbox_data(data); }
        for data in incoming {
            let m = match data {
                Data::Thread(_, _, Ok((mut m, _))) | Data::Older(_, _, Ok((mut m, _))) | Data::Newer(_, _, Ok((mut m, _)))
                    | Data::Around(_, _, Ok((mut m, _, _))) | Data::ThreadCached(_, _, Ok(Some((mut m, _)))) | Data::Changed(_, Ok(mut m)) => m.remove(0),
                Data::Sent(_, _, Ok(m)) => m,
                _ => panic!("the fixture only contains message results"),
            };
            assert!(matches!(m.body, Body::Exploded { .. }));
        }
    }
    #[test]
    fn expiry_seen_in_a_stale_page_clears_the_current_thread_and_reply() {
        let (mut a, conv) = app();
        let out = OutboxId([8; 16]);
        a.threads.get_mut(&conv).unwrap().msgs.data = Some(vec![message(40, out, crate::view::now_ms() + 60_000)]);
        a.compose.insert(conv.clone(), Compose::Reply(40));
        // Request 0 is not the active thread load, but an authenticated explosion is final.
        let expired = message(40, out, crate::view::now_ms() - 1);
        let _ = a.on_data(Data::Thread(conv.clone(), 0, Ok((vec![expired], None))));
        assert!(matches!(a.threads[&conv].msgs.data.as_ref().unwrap()[0].body, Body::Exploded { .. }));
        assert!(!a.compose.contains_key(&conv));
    }

    #[test]
    fn an_elapsed_core_retention_hint_aborts_the_original_send() {
        let (mut a, conv) = app();
        let out = queue(&mut a, &conv, None);
        let handle = a.outboxes[&conv][0].handle.as_ref().unwrap().clone();
        let query = query(&mut a);
        a.outgoing_deadlines(query, Ok(vec![(conv.clone(), out, Instant::now() - Duration::from_secs(1))]));
        assert!(a.outboxes[&conv][0].expired && a.outboxes[&conv][0].text.is_empty());
        assert!(handle.is_aborted());
        assert!(a.outbox_state.forget.contains(&(conv, out)));
    }

    #[tokio::test]
    async fn unsupported_exploding_bot_first_attempt_keeps_recovery_controls() {
        use iced_runtime::{Action, clipboard};
        let (mut a, conv) = app();
        let out = queue(&mut a, &conv, Some(30));
        let original = a.outboxes[&conv][0].text.clone();
        drop(a.on_data(completed_send(conv.clone(), out, false, Ok(SendOutcome::ExplodingBotUnsupported))));
        assert!(a.outboxes[&conv][0].rejected);
        assert!(a.outboxes[&conv][0].handle.is_none());
        assert_eq!(a.update(Msg::Resend(conv.clone(), out)).units(), 0);
        a.set_draft(&conv, "newer unfinished draft");
        drop(a.update(Msg::RestoreOutgoing(conv.clone(), out)));
        assert_eq!(a.drafts[&conv].text().trim_end(), "newer unfinished draft");
        let mut effects = iced_runtime::task::into_stream(a.update(Msg::CopyOutgoing(conv.clone(), out))).unwrap();
        let mut copied = false;
        while let Some(action) = effects.next().await {
            if let Action::Clipboard(clipboard::Action::Write { contents, .. }) = action {
                assert_eq!(contents, original);
                copied = true;
                break;
            }
        }
        assert!(copied);
        a.set_draft(&conv, "");
        drop(a.update(Msg::RestoreOutgoing(conv.clone(), out)));
        assert_eq!(a.drafts[&conv].text().trim_end(), original);
        assert_eq!(a.compose.get(&conv), Some(&Compose::Reply(7)));
        assert_eq!(a.explode.get(&conv), Some(&30));
        assert!(a.outboxes[&conv].is_empty());
    }

    #[test]
    fn unsupported_exploding_bot_retry_remains_immutable() {
        let (mut a, conv) = app();
        let out = queue(&mut a, &conv, Some(30));
        let original = a.outboxes[&conv][0].text.clone();
        let deadline = a.outboxes[&conv][0].deadline;
        drop(a.on_data(completed_send(conv.clone(), out, true, Ok(SendOutcome::ExplodingBotUnsupported))));
        assert!(!a.outboxes[&conv][0].rejected);
        drop(a.update(Msg::RestoreOutgoing(conv.clone(), out)));
        assert!(a.drafts.get(&conv).is_none_or(|draft| draft.is_empty()));
        let pending = &a.outboxes[&conv][0];
        assert_eq!((pending.id, &pending.text, pending.reply_to, pending.explode, pending.deadline),
            (out, &original, Some(7), Some(30), deadline));
        assert!(pending.error.as_ref().is_some_and(|error| error.contains("earlier attempt")));
    }

    #[test]
    fn expiry_retains_a_body_free_outcome_until_acknowledgement_or_discard() {
        for acknowledged in [false, true] {
            let (mut a, conv) = app();
            let out = queue(&mut a, &conv, Some(30));
            let deadline = a.outboxes[&conv][0].deadline.unwrap();
            a.expire_outgoing(deadline);
            // In the real completion path expiry runs before the timeout result.
            drop(a.on_data(Data::Sent(conv.clone(), out, Err(BackendError("late timeout detail".into())))));
            let entry = &a.outboxes[&conv][0];
            assert!(entry.expired && entry.text.is_empty() && entry.reply_to.is_none());
            assert!(entry.handle.is_none() && entry.remaining().is_none());
            assert_eq!(entry.error.as_deref(), Some("Exploding message not confirmed sent. Its local copy has expired."));
            assert_eq!(a.update_inner(Msg::Resend(conv.clone(), out)).units(), 0);
            assert_eq!(a.update_inner(Msg::RestoreOutgoing(conv.clone(), out)).units(), 0);
            assert_eq!(a.update_inner(Msg::CopyOutgoing(conv.clone(), out)).units(), 0);
            assert!(a.drafts.get(&conv).is_none_or(|d| d.is_empty()));
            if acknowledged {
                drop(a.on_data(Data::Event(Event::NewMessage(conv.clone(), message(42, out, crate::view::now_ms() + 60_000)))));
            } else {
                drop(a.update(Msg::DiscardOutgoing(conv.clone(), out)));
            }
            assert!(a.outboxes[&conv].is_empty());
        }
    }

}

#[cfg(test)]
mod reply_recovery_tests {
    use super::*;

    #[test]
    fn unavailable_replies_are_editable_only_before_any_ambiguous_attempt() {
        let conv = ConvId("chat".into());
        let out = OutboxId([41; 16]);
        assert!(matches!(completed_send(conv.clone(), out, false, Ok(SendOutcome::ReplyUnavailable)), Data::SendReplyUnavailable(_, _)));
        assert!(matches!(completed_send(conv, out, true, Ok(SendOutcome::ReplyUnavailable)), Data::Sent(_, _, Err(_))));
    }
}
