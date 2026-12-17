//! Synthetic account-local queues. No disk, network, or Keybase accounts are used.
use super::*;

#[derive(Clone, Default)]
pub(super) struct MockSchedule {
    data: ScheduleSnapshot,
    owner: String,
    unlocked_at: Option<i64>,
    recovered: bool,
    deadlines: BTreeMap<ScheduledId, i64>,
}

impl MockSchedule {
    pub(super) fn lock(&mut self) {
        self.unlocked_at = None;
    }
}

impl State {
    pub(super) fn scheduled_unlock(&mut self) {
        let me = self.me();
        if self.scheduled.owner != me {
            self.scheduled = MockSchedule {
                owner: me,
                ..Default::default()
            };
        }
        self.scheduled.unlocked_at = Some(now());
        self.scheduled.recovered = false;
    }
}

fn bump(message: &mut ScheduledMessage) -> Result<(), BackendError> {
    message.revision = message
        .revision
        .checked_add(1)
        .ok_or_else(|| BackendError("The message revision cannot be changed.".into()))?;
    Ok(())
}

fn checked(
    data: &mut ScheduleSnapshot,
    id: ScheduledId,
    revision: u64,
) -> Result<&mut ScheduledMessage, BackendError> {
    data.messages
        .iter_mut()
        .find(|m| m.id == id && m.revision == revision)
        .ok_or_else(|| {
            BackendError("This scheduled message changed. Refresh before trying again.".into())
        })
}

fn valid(draft: &ScheduledDraft, at: i64) -> Result<(), BackendError> {
    if draft.text.expose().trim().is_empty() || draft.text.expose().len() > 10_000 {
        return fail("A scheduled message needs text, up to 10,000 UTF-8 bytes.");
    }
    if draft.reply_to == Some(0)
        || draft.lifetime.is_some_and(|l| {
            !(kbcore::ephemeral::MIN_LIFETIME..=kbcore::ephemeral::MAX_LIFETIME).contains(&l)
        })
    {
        return fail("The scheduled reply or exploding lifetime is invalid.");
    }
    if at <= now() || at > 253_402_300_799_999 {
        return fail("Choose a future time for this message.");
    }
    Ok(())
}

fn recover(st: &mut State) -> Result<bool, BackendError> {
    let Some(opened) = st.scheduled.unlocked_at else {
        return fail("Unlock this account to manage its scheduled messages.");
    };
    if st.terminal_revocation.is_some() || st.account.is_none() || st.me() != st.scheduled.owner {
        return fail("This account is no longer authorized.");
    }
    let schedule = &mut st.scheduled;
    let mut changed = false;
    for m in &mut schedule.data.messages {
        if schedule.deadlines.get(&m.id).is_some_and(|at| *at <= now())
            && m.status != ScheduledStatus::Expired
        {
            m.draft = ScheduledDraft::default();
            m.status = ScheduledStatus::Expired;
            m.overdue = false;
            m.error = Some("The local copy of this attempted exploding message expired.".into());
            bump(m)?;
            changed = true;
            continue;
        }
        if m.status == ScheduledStatus::Sending {
            m.status = ScheduledStatus::Uncertain;
            m.error = Some("Delivery was interrupted. Retry this exact outgoing message.".into());
            bump(m)?;
            changed = true;
        }
        if !schedule.recovered
            && schedule.data.policy == OverduePolicy::HoldForReview
            && m.send_at_ms < opened
        {
            if m.status == ScheduledStatus::Pending {
                m.status = ScheduledStatus::Review;
                m.overdue = true;
                m.error = None;
                bump(m)?;
                changed = true;
            } else if m.status == ScheduledStatus::RetryPending {
                m.status = ScheduledStatus::Uncertain;
                m.error = Some("The retry was missed while the account was closed.".into());
                bump(m)?;
                changed = true;
            }
        }
    }
    schedule.recovered = true;
    schedule
        .data
        .messages
        .sort_by_key(|m| (m.send_at_ms, m.created_at_ms, m.id));
    Ok(changed)
}

pub(super) fn snapshot(st: &mut State) -> Result<ScheduleSnapshot, BackendError> {
    recover(st)?;
    let mut snapshot = st.scheduled.data.clone();
    for message in &mut snapshot.messages {
        message.plaintext_until_ms = st.scheduled.deadlines.get(&message.id).copied();
    }
    Ok(snapshot)
}

pub(super) fn action(
    st: &mut State,
    action: ScheduleAction,
) -> Result<ScheduleSnapshot, BackendError> {
    let forgotten = if let ScheduleAction::Forget(id, _) = &action {
        Some(*id)
    } else {
        None
    };
    if forgotten.is_some_and(|id| {
        st.scheduled.data.messages.iter().any(|m| {
            m.id == id
                && matches!(
                    m.status,
                    ScheduledStatus::Sending | ScheduledStatus::RetryPending
                )
        })
    }) {
        return fail("A running delivery or queued retry cannot be removed.");
    }
    recover(st)?;
    let mut data = st.scheduled.data.clone();
    let retry = matches!(&action, ScheduleAction::Retry(..));
    match action {
        ScheduleAction::Create { conv, draft, at } => {
            valid(&draft, at)?;
            st.conv(&conv)?;
            let id = OutboxId::random().0;
            if data.messages.iter().any(|m| m.id == id) || data.receipts.iter().any(|r| r.id == id)
            {
                return fail("An outgoing id collided. Try again.");
            }
            data.messages.push(ScheduledMessage {
                id,
                conv: conv.0,
                draft,
                send_at_ms: at,
                created_at_ms: now(),
                revision: 1,
                status: ScheduledStatus::Pending,
                plaintext_until_ms: None,
                overdue: false,
                error: None,
            });
        }
        ScheduleAction::Update {
            id,
            revision,
            draft,
            at,
        } => {
            valid(&draft, at)?;
            let m = checked(&mut data, id, revision)?;
            if !m.status.editable() {
                return fail("This message may already be sending. Check delivery before editing.");
            }
            m.draft = draft;
            m.send_at_ms = at;
            m.status = ScheduledStatus::Pending;
            m.overdue = false;
            m.error = None;
            bump(m)?;
        }
        ScheduleAction::Cancel(id, revision) => {
            let m = checked(&mut data, id, revision)?;
            if !m.status.editable() && m.status != ScheduledStatus::Expired {
                return fail("Check delivery before canceling this attempted message.");
            }
            data.messages.retain(|m| m.id != id);
        }
        ScheduleAction::Forget(id, revision) => {
            let m = checked(&mut data, id, revision)?;
            if !matches!(
                m.status,
                ScheduledStatus::Uncertain | ScheduledStatus::Expired
            ) {
                return fail("Only an uncertain or expired local copy may be removed.");
            }
            data.messages.retain(|m| m.id != id);
        }
        ScheduleAction::SendNow(id, revision) | ScheduleAction::Retry(id, revision) => {
            let m = checked(&mut data, id, revision)?;
            if retry && m.status == ScheduledStatus::Uncertain {
                m.status = ScheduledStatus::RetryPending;
            } else if m.status.editable() {
                m.status = ScheduledStatus::Pending;
            } else {
                return fail("This message cannot be sent in its current state.");
            }
            m.send_at_ms = now();
            m.overdue = false;
            m.error = None;
            bump(m)?;
        }
        ScheduleAction::Policy(policy) => {
            data.policy = policy;
            for m in &mut data.messages {
                if policy == OverduePolicy::SendAutomatically
                    && m.status == ScheduledStatus::Review
                    && m.overdue
                {
                    m.status = ScheduledStatus::Pending;
                    m.overdue = false;
                    m.error = None;
                    bump(m)?;
                } else if policy == OverduePolicy::HoldForReview
                    && m.status == ScheduledStatus::Pending
                    && m.send_at_ms < st.scheduled.unlocked_at.unwrap_or(0)
                {
                    m.status = ScheduledStatus::Review;
                    m.overdue = true;
                    m.error = None;
                    bump(m)?;
                }
            }
        }
    }
    if data.messages.len() + data.receipts.len() > 500
        || data
            .messages
            .iter()
            .map(|m| m.draft.text.expose().len())
            .sum::<usize>()
            > 8 * 1024 * 1024
    {
        return fail("The account's scheduled-message queue is full.");
    }
    st.scheduled.data = data;
    if let Some(id) = forgotten {
        st.scheduled.deadlines.remove(&id);
    }
    snapshot(st)
}

pub(super) fn notified(st: &mut State, id: ScheduledId) -> Result<(), BackendError> {
    recover(st)?;
    if let Some(receipt) = st.scheduled.data.receipts.iter_mut().find(|r| r.id == id) {
        receipt.notified = true;
    }
    Ok(())
}

pub(super) fn ack(st: &mut State, id: ScheduledId) -> Result<(), BackendError> {
    recover(st)?;
    st.scheduled.data.receipts.retain(|r| r.id != id);
    Ok(())
}

pub(super) fn poll(st: &mut State) -> Result<SchedulePoll, BackendError> {
    let changed = recover(st)?;
    let Some(index) = st.scheduled.data.messages.iter().position(|m| {
        m.send_at_ms <= now()
            && matches!(
                m.status,
                ScheduledStatus::Pending | ScheduledStatus::RetryPending
            )
    }) else {
        return Ok(SchedulePoll {
            changed,
            sent: None,
        });
    };
    let m = &mut st.scheduled.data.messages[index];
    m.status = ScheduledStatus::Sending;
    bump(m)?;
    let m = m.clone();
    let forced = st.conv(&ConvId(m.conv.clone()))?.summary.forced_lifetime();
    let lifetime = match (m.draft.lifetime, forced) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    if let Some(lifetime) = lifetime {
        st.scheduled
            .deadlines
            .entry(m.id)
            .and_modify(|at| *at = (*at).min(now() + lifetime as i64 * 1000))
            .or_insert_with(|| now() + lifetime as i64 * 1000);
    }
    match st.send_text(
        ConvId(m.conv.clone()),
        OutboxId(m.id),
        m.draft.text.expose().into(),
        m.draft.reply_to,
        lifetime,
    ) {
        Ok(message) => {
            let receipt = ScheduledReceipt {
                id: m.id,
                conv: m.conv,
                message_id: message.id,
                sent_at_ms: message.ts,
                scheduled_at_ms: m.send_at_ms,
                notified: false,
            };
            st.scheduled.data.messages.remove(index);
            st.scheduled.deadlines.remove(&m.id);
            st.scheduled.data.receipts.push(receipt.clone());
            Ok(SchedulePoll {
                changed: true,
                sent: Some((receipt, message)),
            })
        }
        Err(_) => {
            let m = &mut st.scheduled.data.messages[index];
            m.status = ScheduledStatus::Uncertain;
            m.error =
                Some("Delivery is uncertain. Retry checks the same outgoing identifier.".into());
            bump(m)?;
            Ok(SchedulePoll {
                changed: true,
                sent: None,
            })
        }
    }
}

impl State {
    /// Both immediate and scheduled mock sends share the same fixed-outbox-id deduplication.
    pub(super) fn send_text(
        &mut self,
        conv: ConvId,
        outbox_id: OutboxId,
        text: String,
        reply_to: Option<MsgId>,
        lifetime: Option<u64>,
    ) -> Result<ChatMessage, BackendError> {
        if let Some(m) = self.sent.get(&outbox_id) {
            return Ok(m.clone());
        }
        // Lets the "Failed to send / Retry" path be exercised by hand.
        if text.starts_with("/fail") && self.failed_once.insert(outbox_id) {
            return fail("simulated network error");
        }
        let me = self
            .account
            .as_ref()
            .map(|a| a.username.clone())
            .unwrap_or_default();
        self.next_id += 1;
        let c = self
            .convs
            .get_mut(&conv.0)
            .ok_or(BackendError("unknown conversation".into()))?;
        let reply_to = reply_to.map(|id| ReplyRef {
            id,
            parent: c
                .msgs
                .iter()
                .find(|m| m.id == id)
                .and_then(|m| match &m.body {
                    Body::Text(t) => Some((m.sender.clone(), t.clone())),
                    _ => None,
                }),
            warnings: vec![],
        });
        let msg = ChatMessage {
            id: self.next_id,
            sender: me,
            sender_device: "paperkey".into(),
            outbox_id: Some(outbox_id),
            ts: now(),
            body: Body::Text(text.clone()),
            edited: false,
            verification: Verification::Verified,
            reactions: Vec::new(),
            reply_to,
            explode: lifetime.map(|l| now() + l as i64 * 1000),
            sender_is_bot: false,
            bot: None,
        };
        c.msgs.push(msg.clone());
        c.summary.snippet = if lifetime.is_some() {
            "[exploding message]".into()
        } else {
            text
        };
        c.summary.snippet_warning = None;
        c.summary.last_ts = msg.ts;
        self.sent.insert(outbox_id, msg.clone());
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> State {
        let mut st = State {
            account: Some(Account {
                username: "synthetic_account".into(),
            }),
            next_id: 1000,
            ..Default::default()
        };
        seed(&mut st);
        st.scheduled_unlock();
        st
    }

    fn create(st: &mut State, text: &str) -> ScheduledMessage {
        action(
            st,
            ScheduleAction::Create {
                conv: ConvId("c1".into()),
                draft: ScheduledDraft {
                    text: kbcore::vault::SecretString::new(text.into()),
                    ..Default::default()
                },
                at: now() + 60_000,
            },
        )
        .unwrap()
        .messages
        .pop()
        .unwrap()
    }

    #[tokio::test]
    async fn backend_actions_acknowledge_saved_changes_and_reject_failed_mutations() {
        let backend = MockBackend {
            st: Arc::new(Mutex::new(fixture())),
        };
        let committed = backend
            .schedule_action(ScheduleAction::Create {
                conv: ConvId("c1".into()),
                draft: ScheduledDraft {
                    text: kbcore::vault::SecretString::new(
                        "one committed synthetic schedule".into(),
                    ),
                    ..Default::default()
                },
                at: now() + 60_000,
            })
            .await
            .unwrap();
        let snapshot = committed
            .snapshot
            .expect("mock refresh accompanies its durable acknowledgement");
        assert_eq!(snapshot.messages.len(), 1);
        let message = snapshot.messages[0].clone();
        assert!(
            backend
                .schedule_action(ScheduleAction::Cancel(message.id, message.revision - 1))
                .await
                .is_err()
        );
        assert_eq!(
            backend.schedule_snapshot().await.unwrap().messages,
            vec![message.clone()]
        );
        let committed = backend
            .schedule_action(ScheduleAction::Cancel(message.id, message.revision))
            .await
            .unwrap();
        assert!(committed.snapshot.unwrap().messages.is_empty());
    }

    #[test]
    fn scheduled_send_and_receipt_actions_are_revision_checked_and_idempotent() {
        let mut st = fixture();
        let m = create(&mut st, "a synthetic scheduled text");
        let released = action(&mut st, ScheduleAction::SendNow(m.id, m.revision))
            .unwrap()
            .messages
            .pop()
            .unwrap();
        assert!(action(&mut st, ScheduleAction::Cancel(m.id, m.revision)).is_err());
        let result = poll(&mut st).unwrap();
        let (receipt, sent) = result.sent.unwrap();
        assert_eq!(sent.outbox_id, Some(OutboxId(m.id)));
        assert_eq!(receipt.id, m.id);
        assert_eq!(receipt.scheduled_at_ms, released.send_at_ms);
        assert!(!receipt.notified);
        assert!(poll(&mut st).unwrap().sent.is_none());
        assert!(snapshot(&mut st).unwrap().messages.is_empty());
        notified(&mut st, m.id).unwrap();
        notified(&mut st, m.id).unwrap();
        st.scheduled.lock();
        assert!(snapshot(&mut st).is_err());
        assert!(poll(&mut st).is_err());
        st.scheduled_unlock();
        assert!(snapshot(&mut st).unwrap().receipts[0].notified);
        ack(&mut st, m.id).unwrap();
        ack(&mut st, m.id).unwrap();
        assert!(snapshot(&mut st).unwrap().receipts.is_empty());
    }

    #[test]
    fn ambiguous_mock_send_waits_for_explicit_same_id_retry() {
        let mut st = fixture();
        let m = create(&mut st, "/fail synthetic scheduled send");
        action(&mut st, ScheduleAction::SendNow(m.id, m.revision)).unwrap();
        assert!(poll(&mut st).unwrap().sent.is_none());
        let uncertain = snapshot(&mut st).unwrap().messages.pop().unwrap();
        assert_eq!(uncertain.status, ScheduledStatus::Uncertain);
        assert_eq!(uncertain.draft, m.draft);
        assert!(!poll(&mut st).unwrap().changed);
        assert!(action(&mut st, ScheduleAction::SendNow(m.id, uncertain.revision)).is_err());
        assert!(action(&mut st, ScheduleAction::Cancel(m.id, uncertain.revision)).is_err());
        action(
            &mut st,
            ScheduleAction::Policy(OverduePolicy::SendAutomatically),
        )
        .unwrap();
        assert_eq!(
            snapshot(&mut st).unwrap().messages[0].status,
            ScheduledStatus::Uncertain
        );
        action(&mut st, ScheduleAction::Retry(m.id, uncertain.revision)).unwrap();
        let (_, sent) = poll(&mut st).unwrap().sent.unwrap();
        assert_eq!(sent.outbox_id, Some(OutboxId(m.id)));
        assert_eq!(st.sent.len(), 1);
    }

    #[test]
    fn missed_times_need_review_and_an_account_change_cannot_release_another_queue() {
        let mut st = fixture();
        let m = create(&mut st, "missed scheduled send");
        st.scheduled.data.messages[0].send_at_ms = 1;
        st.scheduled.lock();
        st.scheduled_unlock();
        let held = snapshot(&mut st).unwrap().messages.pop().unwrap();
        assert_eq!(held.id, m.id);
        assert_eq!(held.status, ScheduledStatus::Review);
        assert!(held.overdue);
        action(
            &mut st,
            ScheduleAction::Policy(OverduePolicy::SendAutomatically),
        )
        .unwrap();
        assert!(poll(&mut st).unwrap().sent.is_some());
        st.account = Some(Account {
            username: "another_synthetic_account".into(),
        });
        st.scheduled_unlock();
        let fresh = snapshot(&mut st).unwrap();
        assert!(fresh.messages.is_empty());
        assert!(fresh.receipts.is_empty());
        assert_eq!(fresh.policy, OverduePolicy::HoldForReview);
    }

    #[test]
    fn expired_attempted_exploding_text_is_wiped_before_retry() {
        let mut st = fixture();
        let m = create(&mut st, "/fail attempted exploding text");
        st.scheduled.data.messages[0].draft.lifetime = Some(30);
        action(&mut st, ScheduleAction::SendNow(m.id, m.revision)).unwrap();
        poll(&mut st).unwrap();
        st.scheduled.deadlines.insert(m.id, 1);
        let expired = snapshot(&mut st).unwrap().messages.pop().unwrap();
        assert_eq!(expired.status, ScheduledStatus::Expired);
        assert!(expired.draft.text.expose().is_empty());
        assert!(action(&mut st, ScheduleAction::Retry(m.id, expired.revision)).is_err());
        action(&mut st, ScheduleAction::Cancel(m.id, expired.revision)).unwrap();
        assert!(snapshot(&mut st).unwrap().messages.is_empty());
    }

    #[test]
    fn forget_discards_only_an_uncertain_local_copy_without_posting_or_retrying() {
        let mut st = fixture();
        let m = create(&mut st, "/fail synthetic local-only forget");
        assert!(action(&mut st, ScheduleAction::Forget(m.id, m.revision)).is_err());
        action(&mut st, ScheduleAction::SendNow(m.id, m.revision)).unwrap();
        poll(&mut st).unwrap();
        let uncertain = snapshot(&mut st).unwrap().messages.pop().unwrap();
        assert_eq!(uncertain.status, ScheduledStatus::Uncertain);
        assert!(action(&mut st, ScheduleAction::Forget(m.id, m.revision)).is_err());
        let removed = action(&mut st, ScheduleAction::Forget(m.id, uncertain.revision)).unwrap();
        assert!(removed.messages.is_empty());
        assert!(removed.receipts.is_empty());
        assert!(st.sent.is_empty());
        assert!(poll(&mut st).unwrap().sent.is_none());
        for status in [ScheduledStatus::Sending, ScheduledStatus::RetryPending] {
            let m = create(&mut st, "a running attempt");
            st.scheduled
                .data
                .messages
                .iter_mut()
                .find(|item| item.id == m.id)
                .unwrap()
                .status = status;
            assert!(action(&mut st, ScheduleAction::Forget(m.id, m.revision)).is_err());
            st.scheduled.data.messages.clear();
        }
    }
}
