//! Revision-checked, encrypted scheduled texts. Polling is driven by the GUI, only for an
//! already initialized and connected account. A claimed send is never retried automatically.

use super::*;
use crate::scheduled::{Owner, ScheduledStore, StoredMessage, StoredReceipt};
use std::sync::atomic::{AtomicBool, Ordering};

const MAX_MESSAGES: usize = 500;
const MAX_TEXT_BYTES: usize = 10_000;
const MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;
const MAX_DATE_MS: i64 = 253_402_300_799_999;
const RETRY_DELAY: Duration = Duration::from_secs(30);

pub(super) struct Runtime {
    opened_at_ms: i64,
    recovered: AtomicBool,
    active: AtomicBool,
    claim: Mutex<Option<Claim>>,
    next_attempt: Mutex<HashMap<(ScheduledId, u64), Instant>>,
    service_retry: Mutex<Option<Instant>>,
    deadline: watch::Sender<Option<Instant>>,
}

impl Runtime {
    pub(super) fn new() -> Self {
        Self {
            opened_at_ms: chat::now_ms(),
            recovered: AtomicBool::new(false),
            active: AtomicBool::new(false),
            claim: Mutex::new(None),
            next_attempt: Mutex::new(HashMap::new()),
            service_retry: Mutex::new(None),
            deadline: watch::channel(None).0,
        }
    }

    fn defer_service(&self, error: &Error) {
        if service_throttled(error) {
            let until = Instant::now() + RETRY_DELAY;
            let mut deadline = self.service_retry.lock().unwrap();
            *deadline = Some(deadline.map_or(until, |current| current.max(until)));
        }
    }

    fn service_limited(&self) -> bool {
        let mut deadline = self.service_retry.lock().unwrap();
        if deadline.is_some_and(|until| until > Instant::now()) { true }
        else { *deadline = None; false }
    }
}

/// Bound to the durable claim owned by this runtime's single dispatcher. A local
/// preparation is distinct from handing the same immutable payload to transport.
struct Claim {
    conv: String,
    id: ScheduledId,
    revision: u64,
    first: bool,
    post_started: bool,
}

/// Cancellation releases the dispatch claim in memory. Its durable Sending record remains
/// immutable and becomes Uncertain at the next local recovery, never a new automatic send.
struct Active(Arc<Store>);

impl Active {
    fn acquire(store: &Arc<Store>) -> Option<Self> {
        store
            .scheduled
            .active
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| Self(store.clone()))
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.0.scheduled.deadline.send_replace(None);
        *self.0.scheduled.claim.lock().unwrap() = None;
        self.0.scheduled.active.store(false, Ordering::SeqCst);
    }
}

fn failure(message: &str) -> Error {
    client_err(message)
}

fn owner(data: &VaultState) -> Result<Owner> {
    if data.uid.is_empty() || data.device_id.is_empty() {
        return Err(failure("Log in to an account before scheduling messages."));
    }
    Ok(Owner {
        uid: data.uid.clone(),
        device_id: data.device_id.clone(),
    })
}

fn valid_draft(draft: &ScheduledDraft) -> Result<()> {
    if chat::scheduled_composer_command(draft.text.expose()) {
        return Err(failure("This slash command is disabled for scheduled messages. Edit the scheduled text and choose its destination or action explicitly."));
    }
    if draft.text.expose().trim().is_empty() {
        return Err(failure("A scheduled message cannot be empty."));
    }
    if draft.text.expose().len() > MAX_TEXT_BYTES {
        return Err(failure(
            "A scheduled message is too long (maximum 10,000 UTF-8 bytes).",
        ));
    }
    if draft.reply_to == Some(0) {
        return Err(failure("A reply must name an existing message."));
    }
    // Reply UIDs are fixed-width. A zero UID gives the exact encoded size without
    // resolving the selected chat or touching the network before its delivery time.
    chat::Draft::text(
        draft.text.expose(),
        draft
            .reply_to
            .map(|id| (id, "00000000000000000000000000000000")),
    )?
    .check_text_bounds(chat::TOPIC_CHAT)?;
    if let Some(lifetime) = draft.lifetime
        && !(crate::ephemeral::MIN_LIFETIME..=crate::ephemeral::MAX_LIFETIME).contains(&lifetime)
    {
        return Err(failure(
            "An exploding message lives between 30 seconds and 7 days.",
        ));
    }
    Ok(())
}

fn valid_time(send_at_ms: i64, now: i64) -> Result<()> {
    if send_at_ms <= now || send_at_ms > MAX_DATE_MS {
        return Err(failure("Choose a future time for this message."));
    }
    Ok(())
}

fn valid_conv(conv: &str) -> Result<String> {
    let bytes =
        hex::decode(conv).map_err(|_| failure("The scheduled conversation id is invalid."))?;
    if bytes.len() != 32 {
        return Err(failure("The scheduled conversation id is invalid."));
    }
    Ok(hex::encode(bytes))
}

fn bump(message: &mut ScheduledMessage) -> Result<()> {
    message.revision = message
        .revision
        .checked_add(1)
        .ok_or_else(|| failure("The scheduled message revision cannot be changed."))?;
    Ok(())
}

fn checked<'a>(
    queue: &'a mut ScheduledStore,
    id: ScheduledId,
    revision: u64,
    current: &Owner,
) -> Result<&'a mut StoredMessage> {
    let stored = queue
        .messages
        .get_mut(&id)
        .filter(|m| m.owner == *current)
        .ok_or_else(|| failure("This scheduled message no longer exists in this account."))?;
    if stored.message.revision != revision {
        return Err(failure(
            "This scheduled message changed. Refresh it before trying again.",
        ));
    }
    Ok(stored)
}

fn quota(queue: &ScheduledStore) -> Result<()> {
    if queue.messages.len() + queue.receipts.len() > MAX_MESSAGES {
        return Err(failure("The account's scheduled-message queue is full."));
    }
    if queue
        .messages
        .values()
        .map(|m| m.message.draft.text.expose().len())
        .sum::<usize>()
        > MAX_TOTAL_BYTES
    {
        return Err(failure(
            "The account's scheduled-message text exceeds the 8 MiB limit.",
        ));
    }
    Ok(())
}

fn expire(stored: &mut StoredMessage, now: i64) -> Result<bool> {
    if stored.plaintext_until_ms.is_some_and(|at| at <= now)
        && stored.message.status != ScheduledStatus::Expired
    {
        stored.message.draft = ScheduledDraft::default();
        stored.message.status = ScheduledStatus::Expired;
        stored.message.overdue = false;
        stored.message.error = Some("The local copy of this attempted exploding message expired. Delivery may already have completed.".into());
        bump(&mut stored.message)?;
        return Ok(true);
    }
    Ok(false)
}

/// Called only while owning Active: no real send can be running as old Sending records
/// are normalized. The first unlock cutoff is stable even if login or the first tick is late.
fn recover(
    queue: &mut ScheduledStore,
    current: &Owner,
    first: bool,
    opened_at_ms: i64,
    now: i64,
) -> Result<bool> {
    let before = (queue.messages.len(), queue.receipts.len());
    queue.messages.retain(|_, m| m.owner == *current);
    queue.receipts.retain(|_, r| r.owner == *current);
    let mut changed = before != (queue.messages.len(), queue.receipts.len());
    for stored in queue.messages.values_mut() {
        if expire(stored, now)? {
            changed = true;
            continue;
        }
        let m = &mut stored.message;
        if m.status == ScheduledStatus::Sending {
            m.status = ScheduledStatus::Uncertain;
            m.error = Some(
                "Delivery was interrupted. Check or retry this exact message before changing it."
                    .into(),
            );
            bump(m)?;
            changed = true;
        }
        if first && queue.policy == OverduePolicy::HoldForReview && m.send_at_ms < opened_at_ms {
            if m.status == ScheduledStatus::Pending {
                m.status = ScheduledStatus::Review;
                m.overdue = true;
                m.error = None;
                bump(m)?;
                changed = true;
            } else if m.status == ScheduledStatus::RetryPending {
                m.status = ScheduledStatus::Uncertain;
                m.error = Some("This retry was missed while the account was closed. Check delivery before retrying.".into());
                bump(m)?;
                changed = true;
            }
        }
    }
    Ok(changed)
}

async fn recover_store(store: &Arc<Store>) -> Result<bool> {
    let first = !store.scheduled.recovered.load(Ordering::SeqCst);
    let (opened, now) = (store.scheduled.opened_at_ms, chat::now_ms());
    let mut changed = false;
    store
        .update(|d| {
            let current = owner(d)?;
            changed = recover(&mut d.scheduled, &current, first, opened, now)?;
            Ok(changed)
        })
        .await?;
    store.scheduled.recovered.store(true, Ordering::SeqCst);
    Ok(changed)
}

fn view(stored: &StoredMessage, store: &Store) -> ScheduledMessage {
    let mut message = stored.message.clone();
    message.plaintext_until_ms = stored.plaintext_until_ms;
    if message.status == ScheduledStatus::Sending
        && (stored.claim_store != Some(store.id) || !store.scheduled.active.load(Ordering::SeqCst))
    {
        message.status = ScheduledStatus::Uncertain;
    }
    message
}

async fn claim_message(
    store: &Arc<Store>,
    candidate: &StoredMessage,
) -> Result<Option<StoredMessage>> {
    let mut claimed = None;
    store
        .update(|d| {
            let current = owner(d)?;
            // Edits/cancellation during preparation win. Nothing was posted yet.
            let Some(stored) = d
                .scheduled
                .messages
                .get_mut(&candidate.message.id)
                .filter(|m| {
                    m.owner == current
                        && m.message.revision == candidate.message.revision
                        && matches!(
                            m.message.status,
                            ScheduledStatus::Pending | ScheduledStatus::RetryPending
                        )
                })
            else {
                return Ok(false);
            };
            if expire(stored, chat::now_ms())? {
                return Ok(true);
            }
            stored.message.status = ScheduledStatus::Sending;
            stored.message.overdue = false;
            stored.message.error = None;
            stored.claim_store = Some(store.id);
            bump(&mut stored.message)?;
            claimed = Some(stored.clone());
            Ok(true)
        })
        .await?;
    if let Some(claimed) = &claimed {
        *store.scheduled.claim.lock().unwrap() = Some(Claim {
            conv: claimed.message.conv.clone(), id: claimed.message.id,
            revision: claimed.message.revision, first: candidate.message.status == ScheduledStatus::Pending,
            post_started: false,
        });
    }
    Ok(claimed)
}

async fn confirm_message(
    store: &Arc<Store>,
    claimed: &StoredMessage,
    message: &ChatMessage,
) -> Result<ScheduledReceipt> {
    // The verified authenticated original must vouch for the exact id we submitted.
    if message.outbox_id.as_slice() != claimed.message.id.as_slice()
        || message.id == 0
        || message.sender != store.read(|d| d.username.clone())
        || message.verification != Verification::Verified
    {
        return Err(failure(
            "The confirmed message has a different outgoing identifier.",
        ));
    }
    let receipt = ScheduledReceipt {
        id: claimed.message.id,
        conv: claimed.message.conv.clone(),
        message_id: message.id,
        sent_at_ms: message.ts,
        scheduled_at_ms: claimed.message.send_at_ms,
        notified: false,
    };
    store
        .update(|d| {
            let current = owner(d)?;
            let stored = checked(
                &mut d.scheduled,
                claimed.message.id,
                claimed.message.revision,
                &current,
            )?;
            if stored.message.status != ScheduledStatus::Sending
                || stored.claim_store != Some(store.id)
            {
                return Err(failure("The scheduled delivery claim changed."));
            }
            d.scheduled.messages.remove(&receipt.id);
            d.scheduled.receipts.insert(
                receipt.id,
                StoredReceipt {
                    receipt: receipt.clone(),
                    owner: current,
                },
            );
            Ok(true)
        })
        .await?;
    Ok(receipt)
}

impl Client {
    /// Local encrypted metadata only: no login, DNS, HTTP or chat connection is started.
    pub async fn scheduled_overdue_policy(&self) -> Result<OverduePolicy> {
        let (store, _, _) = self.current().await?;
        Ok(store.read(|d| d.scheduled.policy))
    }

    /// Enabling automatic delivery explicitly releases previously held overdue messages.
    /// Uncertain deliveries and verification failures are never retried by this switch.
    pub async fn set_scheduled_overdue_policy(&self, policy: OverduePolicy) -> Result<()> {
        let (store, _, _) = self.current().await?;
        let opened = store.scheduled.opened_at_ms;
        store
            .guard(store.update(|d| {
                let current = owner(d)?;
                let mut changed = d.scheduled.policy != policy;
                d.scheduled.policy = policy;
                for stored in d
                    .scheduled
                    .messages
                    .values_mut()
                    .filter(|m| m.owner == current)
                {
                    let m = &mut stored.message;
                    if policy == OverduePolicy::SendAutomatically
                        && m.status == ScheduledStatus::Review
                        && m.overdue
                    {
                        m.status = ScheduledStatus::Pending;
                        m.overdue = false;
                        m.error = None;
                        bump(m)?;
                        changed = true;
                    } else if policy == OverduePolicy::HoldForReview
                        && m.status == ScheduledStatus::Pending
                        && m.send_at_ms < opened
                    {
                        m.status = ScheduledStatus::Review;
                        m.overdue = true;
                        m.error = None;
                        bump(m)?;
                        changed = true;
                    }
                }
                Ok(changed)
            }))
            .await
    }

    /// Recover missed times and interrupted sends locally, then return this account's queue.
    pub async fn scheduled_messages(&self) -> Result<Vec<ScheduledMessage>> {
        let (store, _, _) = self.current().await?;
        if let Some(_active) = Active::acquire(&store) {
            store.guard(recover_store(&store)).await?;
        }
        store.read(|d| {
            let current = owner(d)?;
            let mut messages: Vec<_> = d
                .scheduled
                .messages
                .values()
                .filter(|m| m.owner == current)
                .map(|m| view(m, &store))
                .collect();
            messages.sort_by_key(|m| (m.send_at_ms, m.created_at_ms, m.id));
            Ok(messages)
        })
    }

    pub async fn schedule_message(
        &self,
        conv: &str,
        draft: &ScheduledDraft,
        send_at_ms: i64,
    ) -> Result<ScheduledMessage> {
        valid_draft(draft)?;
        valid_time(send_at_ms, chat::now_ms())?;
        let conv = valid_conv(conv)?;
        let (store, _, _) = self.current().await?;
        let id = crate::crypto::random_bytes::<16>();
        let mut made = None;
        store
            .guard(store.update(|d| {
                let current = owner(d)?;
                if d.scheduled.messages.contains_key(&id) || d.scheduled.receipts.contains_key(&id)
                {
                    return Err(failure(
                        "A scheduled-message identifier collided. Try again.",
                    ));
                }
                let message = ScheduledMessage {
                    id,
                    conv,
                    draft: draft.clone(),
                    send_at_ms,
                    created_at_ms: chat::now_ms(),
                    revision: 1,
                    status: ScheduledStatus::Pending,
                    plaintext_until_ms: None,
                    overdue: false,
                    error: None,
                };
                d.scheduled.messages.insert(
                    id,
                    StoredMessage {
                        message: message.clone(),
                        owner: current,
                        claim_store: None,
                        prepared_lifetime: None,
                        plaintext_until_ms: None,
                    },
                );
                quota(&d.scheduled)?;
                made = Some(message);
                Ok(true)
            }))
            .await?;
        made.ok_or_else(|| failure("The scheduled message was not saved."))
    }

    pub async fn update_scheduled_message(
        &self,
        id: ScheduledId,
        revision: u64,
        draft: &ScheduledDraft,
        send_at_ms: i64,
    ) -> Result<ScheduledMessage> {
        valid_draft(draft)?;
        valid_time(send_at_ms, chat::now_ms())?;
        let (store, _, _) = self.current().await?;
        let mut updated = None;
        store
            .guard(store.update(|d| {
                let current = owner(d)?;
                let stored = checked(&mut d.scheduled, id, revision, &current)?;
                if !stored.message.status.editable() {
                    return Err(failure(
                        "This message may already be sending. Check delivery before editing it.",
                    ));
                }
                let m = &mut stored.message;
                m.draft = draft.clone();
                m.send_at_ms = send_at_ms;
                m.status = ScheduledStatus::Pending;
                m.overdue = false;
                m.error = None;
                bump(m)?;
                updated = Some(m.clone());
                quota(&d.scheduled)?;
                Ok(true)
            }))
            .await?;
        updated.ok_or_else(|| failure("The scheduled message was not changed."))
    }

    pub async fn cancel_scheduled_message(&self, id: ScheduledId, revision: u64) -> Result<()> {
        let (store, _, _) = self.current().await?;
        store.guard(store.update(|d| {
            let current = owner(d)?;
            let stored = checked(&mut d.scheduled, id, revision, &current)?;
            if !stored.message.status.editable() && stored.message.status != ScheduledStatus::Expired {
                return Err(failure("Delivery may already have started. Check or retry this exact message before canceling it."));
            }
            d.scheduled.messages.remove(&id);
            Ok(true)
        })).await
    }

    /// Remove only this account's local copy of an uncertain or expired attempt. This
    /// makes no network call and cannot cancel a delivery that already reached Keybase.
    /// The caller must explain that distinction before accepting the user's choice.
    pub async fn forget_scheduled_message(&self, id: ScheduledId, revision: u64) -> Result<()> {
        let (store, _, _) = self.current().await?;
        store.guard(store.update(|d| {
            let current = owner(d)?;
            let stored = checked(&mut d.scheduled, id, revision, &current)?;
            if store.scheduled.active.load(Ordering::SeqCst)
                || !matches!(stored.message.status, ScheduledStatus::Uncertain | ScheduledStatus::Expired)
            {
                return Err(failure("This local copy cannot be removed while delivery is running or a retry is queued."));
            }
            d.scheduled.messages.remove(&id);
            Ok(true)
        })).await
    }

    /// Explicit immediate delivery of a never-attempted message, including one held overdue.
    pub async fn send_scheduled_now(
        &self,
        id: ScheduledId,
        revision: u64,
    ) -> Result<ScheduledMessage> {
        self.release_scheduled(id, revision, false).await
    }

    /// Explicit reconciliation/retry of the original immutable payload and signed outbox id.
    pub async fn retry_scheduled_message(
        &self,
        id: ScheduledId,
        revision: u64,
    ) -> Result<ScheduledMessage> {
        self.release_scheduled(id, revision, true).await
    }

    async fn release_scheduled(
        &self,
        id: ScheduledId,
        revision: u64,
        retry: bool,
    ) -> Result<ScheduledMessage> {
        let (store, _, _) = self.current().await?;
        let mut updated = None;
        let mut expired = false;
        store
            .guard(store.update(|d| {
                let current = owner(d)?;
                let stored = checked(&mut d.scheduled, id, revision, &current)?;
                if stored.message.status == ScheduledStatus::Sending
                    && store.scheduled.active.load(Ordering::SeqCst) {
                    return Err(failure("This scheduled message is already sending."));
                }
                if expire(stored, chat::now_ms())? {
                    expired = true;
                    return Ok(true);
                }
                let uncertain = stored.message.status == ScheduledStatus::Uncertain
                    || (stored.message.status == ScheduledStatus::Sending
                        && !store.scheduled.active.load(Ordering::SeqCst));
                if retry && uncertain {
                    stored.message.status = ScheduledStatus::RetryPending;
                } else if stored.message.status.editable() {
                    stored.message.status = ScheduledStatus::Pending;
                } else {
                    return Err(failure(
                        "This scheduled message cannot be sent or retried in its current state.",
                    ));
                }
                stored.message.send_at_ms = chat::now_ms();
                stored.message.overdue = false;
                stored.message.error = None;
                bump(&mut stored.message)?;
                updated = Some(view(stored, &store));
                Ok(true)
            }))
            .await?;
        if expired {
            return Err(failure(
                "The local copy of this attempted exploding message expired.",
            ));
        }
        updated.ok_or_else(|| failure("The scheduled message was not released."))
    }

    pub async fn scheduled_receipts(&self) -> Result<Vec<ScheduledReceipt>> {
        let (store, _, _) = self.current().await?;
        store.read(|d| {
            let current = owner(d)?;
            let mut receipts: Vec<_> = d
                .scheduled
                .receipts
                .values()
                .filter(|r| r.owner == current)
                .map(|r| r.receipt.clone())
                .collect();
            receipts.sort_by_key(|r| (r.sent_at_ms, r.id));
            Ok(receipts)
        })
    }

    pub async fn acknowledge_scheduled(&self, id: ScheduledId) -> Result<()> {
        let (store, _, _) = self.current().await?;
        store
            .guard(store.update(|d| {
                let current = owner(d)?;
                if d.scheduled
                    .receipts
                    .get(&id)
                    .is_some_and(|r| r.owner == current)
                {
                    d.scheduled.receipts.remove(&id);
                    Ok(true)
                } else {
                    Ok(false)
                }
            }))
            .await
    }

    /// Keep unread attention until the chat is read, while avoiding a new desktop
    /// notification every time this account is unlocked. This operation is idempotent.
    pub async fn mark_scheduled_notified(&self, id: ScheduledId) -> Result<()> {
        let (store, _, _) = self.current().await?;
        store
            .guard(store.update(|d| {
                let current = owner(d)?;
                let Some(stored) = d
                    .scheduled
                    .receipts
                    .get_mut(&id)
                    .filter(|r| r.owner == current)
                else {
                    return Ok(false);
                };
                let changed = !stored.receipt.notified;
                stored.receipt.notified = true;
                Ok(changed)
            }))
            .await
    }

    /// Attempt at most one explicitly scheduled due text. This never initializes a login
    /// or chat connection, and never retries a potentially posted message on its own.
    pub async fn poll_scheduled(&self) -> Result<ScheduledPoll> {
        let (store, cell, _) = self.current().await?;
        let Some(_active) = Active::acquire(&store) else {
            return Ok(ScheduledPoll::default());
        };
        store
            .guard(async {
                let mut outcome = ScheduledPoll {
                    changed: recover_store(&store).await?,
                    sent: None,
                };
                let now = chat::now_ms();
                let next = store.next_scheduled(now)?;
                let Some(candidate) = next else {
                    return Ok(outcome);
                };
                let Some(online) = cell.get().cloned() else {
                    return Ok(outcome);
                };
                if online.is_closed() {
                    return Err(store.closed_error());
                }
                if !online.conn.connected() {
                    return Ok(outcome);
                }
                let conv = hex::decode(&candidate.message.conv)
                    .map_err(|_| failure("The scheduled conversation id is invalid."))?;
                // Before the durable claim, no post is possible: failures here can safely stay
                // pending for a bounded network retry, or be held for verification review.
                let ready = online
                    .guard(timed("prepare scheduled message", async {
                        valid_draft(&candidate.message.draft)?;
                        Box::pin(online.refresh_me()).await?;
                        let me = online.me();
                        if candidate.owner.uid != me.user.uid
                            || candidate.owner.device_id != online.device_id
                        {
                            return Err(failure(
                                "This schedule belongs to another account or device.",
                            ));
                        }
                        let (conversation, mut history) = Box::pin(online.recent(&conv)).await?;
                        if let Some(parent) = candidate.message.draft.reply_to {
                            let items = Box::pin(online.action_history(&conversation, &mut history, &[parent], false)).await?;
                            validate_scheduled_reply(&items, parent)?;
                        }
                        if conversation.forced_lifetime().is_some() && online.paper_only {
                            return Err(Error::Ephemeral(EXPLODING_PAPER_ONLY_FORCED.into()));
                        }
                        Ok(())
                    }))
                    .await;
                if let Err(error) = ready {
                    if store.closed() || online.is_closed() {
                        return Err(error);
                    }
                    outcome.changed |= preparation_failed(&store, &candidate, &error).await?;
                    return Ok(outcome);
                }
                let claimed = claim_message(&store, &candidate).await?;
                let Some(claimed) = claimed else {
                    outcome.changed = true;
                    return Ok(outcome);
                };
                outcome.changed = true;
                let deadline = claimed.plaintext_until_ms.map(|at| {
                    Instant::now()
                        + Duration::from_millis(at.saturating_sub(chat::now_ms()).max(0) as u64)
                });
                store.scheduled.deadline.send_replace(deadline);
                let receiver = store.scheduled.deadline.subscribe();
                let lifetime = shortest(claimed.message.draft.lifetime, claimed.prepared_lifetime);
                let result = online
                    .guard(timed(
                        "scheduled send",
                        send_before_expiry(
                            Box::pin(online.send(
                                &conv,
                                &claimed.message.id,
                                claimed.message.draft.text.expose(),
                                claimed.message.draft.reply_to,
                                lifetime,
                            )),
                            receiver,
                        ),
                    ))
                    .await;
                if store.closed() || online.is_closed() {
                    return Err(store.closed_error());
                }
                match result {
                    Ok(message) => {
                        let receipt = confirm_message(&store, &claimed, &message).await?;
                        outcome.sent = Some(ScheduledSent { receipt, message });
                    }
                    Err(error) => {
                        store.scheduled.defer_service(&error);
                        if record_scheduled_send_failure(&store, &claimed, candidate.message.status, &error).await? {
                            // No post was attempted: an explicit edit may choose a new
                            // timer. Do not retain local hints from discarded boxing.
                            online.send_lifetimes.lock().unwrap().remove(claimed.message.id.as_slice());
                            online.pending_sends.lock().unwrap().forget(&conv, claimed.message.id);
                        }
                    }
                }
                Ok(outcome)
            })
            .await
    }
}

fn validate_scheduled_reply(items: &[chat::Item], parent: u64) -> Result<()> {
    chat::target_sender(items, parent).map(|_| ()).map_err(|_| Error::ReplyUnavailable)
}

/// First-attempt local refusals are editable. A retry may follow an earlier post,
/// so it must keep the original ID and payload even when this attempt was local.
async fn record_scheduled_send_failure(store: &Arc<Store>, claimed: &StoredMessage,
    previous: ScheduledStatus, error: &Error) -> Result<bool> {
    let posted = store.scheduled.claim.lock().unwrap().as_ref().is_some_and(|c|
        c.id == claimed.message.id && c.revision == claimed.message.revision && c.post_started);
    let definitive = previous == ScheduledStatus::Pending
        && !posted;
    let reason = if definitive {
        match error {
            Error::ReplyUnavailable => "The reply target is unavailable. Edit this scheduled message and remove its reply before sending.".into(),
            Error::ExplodingBotUnsupported => "Exploding messages to restricted bots are not supported. Edit this message, its timer, or the chat retention policy before sending.".into(),
            Error::MessageTooLong => "This message exceeds Keybase's byte limit after mentions are encoded. Edit its text before sending.".into(),
            _ => format!("This message was not posted: {}. Review or edit it before sending.", error.kind()),
        }
    } else { format!("Delivery is uncertain: {}. Retry checks the same outgoing identifier.", error.kind()) };
    store.update(|data| {
        let current = owner(data)?;
        let stored = checked(&mut data.scheduled, claimed.message.id, claimed.message.revision, &current)?;
        if definitive {
            stored.message.status = ScheduledStatus::Review;
            stored.message.error = Some(reason);
            stored.claim_store = None;
            stored.prepared_lifetime = None;
            stored.plaintext_until_ms = None;
            bump(&mut stored.message)?;
        } else if !expire(stored, chat::now_ms())? {
            stored.message.status = ScheduledStatus::Uncertain;
            stored.message.error = Some(reason);
            bump(&mut stored.message)?;
        }
        Ok(true)
    }).await?;
    Ok(definitive)
}

impl Store {
    /// Keep a conversation's own order while letting other chat heads proceed.
    fn next_scheduled(&self, now: i64) -> Result<Option<StoredMessage>> {
        self.read(|data| {
            let current = owner(data)?;
            if self.scheduled.service_limited() { return Ok(None); }
            let eligible = |message: &&StoredMessage| message.owner == current
                && matches!(message.message.status, ScheduledStatus::Pending | ScheduledStatus::RetryPending);
            let current_versions: BTreeSet<_> = data.scheduled.messages.values().filter(eligible)
                .map(|message| (message.message.id, message.message.revision)).collect();
            let mut attempts = self.scheduled.next_attempt.lock().unwrap();
            attempts.retain(|version, _| current_versions.contains(version));
            let mut heads: HashMap<&str, &StoredMessage> = HashMap::new();
            let order = |message: &StoredMessage| (message.message.send_at_ms, message.message.created_at_ms, message.message.id);
            for message in data.scheduled.messages.values().filter(eligible)
                .filter(|message| message.message.send_at_ms <= now) {
                let head = heads.entry(&message.message.conv).or_insert(message);
                if order(message) < order(head) { *head = message; }
            }
            let clock = Instant::now();
            let retry_at = |message: &StoredMessage| attempts.get(&(message.message.id, message.message.revision)).copied();
            // Untried heads win even if a sparse poll arrives after a failed
            // head's delay. Retried heads then rotate by their next-attempt time.
            Ok(heads.into_values().filter(|message| retry_at(message).is_none_or(|at| at <= clock))
                .min_by_key(|message| (retry_at(message), order(message))).cloned())
        })
    }
}

async fn preparation_failed(store: &Arc<Store>, candidate: &StoredMessage, error: &Error) -> Result<bool> {
    store.scheduled.defer_service(error);
    let transient = transient_preparation(error);
    let reason = if matches!(&error, Error::ReplyUnavailable) {
        if candidate.message.status == ScheduledStatus::RetryPending {
            "The original delivery is uncertain and its reply is unavailable. Check the chat; copy its full text before removing the local copy if needed.".into()
        } else {
            "The reply target is unavailable. Edit this scheduled message and remove its reply before sending.".into()
        }
    } else { format!("Scheduled delivery is delayed: {}.", error.kind()) };
    let mut changed = false;
    let mut retry_revision = None;
    store.update(|data| {
        let current = owner(data)?;
        if candidate.owner != current { return Ok(false); }
        let Some(stored) = data.scheduled.messages.get_mut(&candidate.message.id)
            .filter(|stored| stored.owner == current && stored.message.revision == candidate.message.revision)
        else { return Ok(false); };
        let status = if transient { stored.message.status }
            else if stored.message.status == ScheduledStatus::RetryPending { ScheduledStatus::Uncertain }
            else { ScheduledStatus::Review };
        if stored.message.status != status || stored.message.error.as_ref() != Some(&reason) {
            stored.message.status = status;
            stored.message.overdue = false;
            stored.message.error = Some(reason);
            bump(&mut stored.message)?;
            changed = true;
        }
        if transient { retry_revision = Some(stored.message.revision); }
        Ok(changed)
    }).await?;
    if let Some(revision) = retry_revision {
        store.scheduled.next_attempt.lock().unwrap().insert((candidate.message.id, revision), Instant::now() + RETRY_DELAY);
    }
    Ok(changed)
}

fn service_throttled(error: &Error) -> bool {
    matches!(error, Error::Api { status, .. } if matches!(status.http, 429 | 503) || matches!(status.code, 210 | 602))
}

fn transient_preparation(error: &Error) -> bool {
    matches!(error, Error::Http { .. } | Error::Io(_))
        || matches!(error, Error::Api { status, .. } if status.http == 429 || status.http >= 500)
        || matches!(error, Error::Decode(message) if message == "chat server unreachable" || message == "chat connection stopped")
        || matches!(error, Error::Decode(message) if message == "rpc: connection closed" || message == "rpc: write failed"
            || message.starts_with("rpc: io: ")
            || message.strip_prefix("rpc: ").and_then(|m| m.strip_suffix(" timed out"))
                .is_some_and(|method| !method.is_empty() && method.len() <= 128
                    && method.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')))
        || matches!(error, Error::Login(message) if message == "prepare scheduled message timed out")
}

async fn send_before_expiry<T>(
    send: impl Future<Output = Result<T>>,
    mut deadline: watch::Receiver<Option<Instant>>,
) -> Result<T> {
    tokio::pin!(send);
    loop {
        let until = *deadline.borrow_and_update();
        if until.is_some_and(|at| at <= Instant::now()) {
            return Err(Error::Ephemeral(
                "The scheduled outgoing plaintext copy expired before delivery was confirmed."
                    .into(),
            ));
        }
        let expire = async move {
            match until {
                Some(at) => tokio::time::sleep_until(at.into()).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            biased;
            changed = deadline.changed() => if changed.is_err() { return Err(locked()); },
            _ = expire => return Err(Error::Ephemeral("The scheduled outgoing plaintext copy expired before delivery was confirmed.".into())),
            result = &mut send => return result,
        }
    }
}

impl Online {
    /// Only the exact active scheduled claim can be marked. Ordinary sends with
    /// unrelated outgoing IDs cannot change this account's scheduled outcome.
    pub(super) fn scheduled_post_started(&self, conv: &[u8], outbox: &[u8]) {
        let Ok(id) = ScheduledId::try_from(outbox) else { return };
        if !self.store.scheduled.active.load(Ordering::SeqCst) { return; }
        let claim = self.store.read(|data| {
            let current = owner(data).ok()?;
            let stored = data.scheduled.messages.get(&id)?;
            (stored.owner == current && stored.message.conv == hex::encode(conv)
                && stored.message.status == ScheduledStatus::Sending
                && stored.claim_store == Some(self.store.id))
                .then_some((id, stored.message.revision))
        });
        if let Some((id, revision)) = claim
            && let Some(active) = self.store.scheduled.claim.lock().unwrap().as_mut()
            && active.id == id && active.revision == revision {
            active.post_started = true;
        }
    }

    pub(super) fn check_scheduled_deadline(&self, conv: &[u8], outbox: &[u8]) -> Result<()> {
        let Ok(id) = ScheduledId::try_from(outbox) else {
            return Ok(());
        };
        self.store.check_scheduled_deadline(conv, id)
    }

    /// Save a scheduled send's effective exploding lifetime before boxing/posting. The
    /// watch also cancels a network wait when the earliest local plaintext deadline arrives.
    pub(super) async fn scheduled_prepared(
        &self,
        conv: &[u8],
        outbox: &[u8],
        lifetime: u64,
    ) -> Result<()> {
        let Ok(id) = ScheduledId::try_from(outbox) else {
            return Ok(());
        };
        let uid = self.me().user.uid.clone();
        self.store
            .record_scheduled_lifetime(conv, id, lifetime, &uid, &self.device_id)
            .await
    }
}

impl Store {
    pub(super) fn first_scheduled_unposted(&self, conv: &[u8], outbox: &[u8]) -> bool {
        self.scheduled.active.load(Ordering::SeqCst)
            && self.scheduled.claim.lock().unwrap().as_ref().is_some_and(|claim|
                claim.first && !claim.post_started && claim.id.as_slice() == outbox
                    && claim.conv == hex::encode(conv))
    }

    fn check_scheduled_deadline(&self, conv: &[u8], id: ScheduledId) -> Result<()> {
        if self.closed() {
            return Err(self.closed_error());
        }
        self.read(|d| {
            let Some(stored) = d.scheduled.messages.get(&id) else {
                return Ok(());
            };
            if stored.owner != owner(d)?
                || stored.message.conv != hex::encode(conv)
                || stored.message.status != ScheduledStatus::Sending
                || stored.claim_store != Some(self.id)
            {
                return Err(failure(
                    "The scheduled message is no longer authorized to send.",
                ));
            }
            if stored
                .plaintext_until_ms
                .is_some_and(|at| at <= chat::now_ms())
                || self
                    .scheduled
                    .deadline
                    .borrow()
                    .is_some_and(|at| at <= Instant::now())
            {
                return Err(Error::Ephemeral(
                    "The scheduled outgoing plaintext copy expired before posting.".into(),
                ));
            }
            Ok(())
        })
    }

    async fn record_scheduled_lifetime(
        self: &Arc<Self>,
        conv: &[u8],
        id: ScheduledId,
        lifetime: u64,
        uid: &str,
        device_id: &str,
    ) -> Result<()> {
        let conversation = hex::encode(conv);
        let matches = self.read(|d| {
            d.scheduled.messages.get(&id).is_some_and(|m| {
                m.owner.uid == uid
                    && m.owner.device_id == device_id
                    && m.message.conv == conversation
                    && m.message.status == ScheduledStatus::Sending
                    && m.claim_store == Some(self.id)
            })
        });
        if !matches {
            return Ok(());
        }
        let now = Instant::now();
        let next = now
            .checked_add(Duration::from_secs(lifetime))
            .unwrap_or(now);
        self.scheduled
            .deadline
            .send_modify(|at| *at = Some(at.map_or(next, |old| old.min(next))));
        let until = chat::now_ms()
            .saturating_add(i64::try_from(lifetime.saturating_mul(1000)).unwrap_or(i64::MAX));
        self.update(|d| {
            let Some(stored) = d.scheduled.messages.get_mut(&id).filter(|m| {
                m.owner.uid == uid
                    && m.owner.device_id == device_id
                    && m.message.conv == conversation
                    && m.message.status == ScheduledStatus::Sending
                    && m.claim_store == Some(self.id)
            }) else {
                return Err(failure("The scheduled message is no longer sending."));
            };
            let old = (stored.prepared_lifetime, stored.plaintext_until_ms);
            stored.prepared_lifetime = shortest(stored.prepared_lifetime, Some(lifetime));
            stored.plaintext_until_ms = Some(
                stored
                    .plaintext_until_ms
                    .map_or(until, |old| old.min(until)),
            );
            Ok(old != (stored.prepared_lifetime, stored.plaintext_until_ms))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{KdfParams, SecretString};

    const PASSWORD: &str = "synthetic scheduled password";
    const CONV: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    #[test]
    fn removed_commands_are_rejected_before_claiming_old_scheduled_payloads() {
        for text in ["/msg @alice private", "/dm @alice private", " /JOIN #private", "/leave", "/headline secret", "/topic secret", "/hide @alice", "/unhide @alice", "/mute", "/unmute", "/shh", "/me action", "/shrug"] {
            let error = valid_draft(&draft(text)).unwrap_err();
            assert!(error.to_string().contains("disabled"), "{text}");
            assert!(!transient_preparation(&error), "a pending schedule is held for editing, not retried blindly");
        }
        for text in ["ordinary text", "/unknown literal"] {
            valid_draft(&draft(text)).unwrap();
        }
    }

    fn reply_item(body: chat::Body) -> chat::Item {
        chat::Item { id: 42, ctime: 1, msg: Ok(chat::Message {
            id: 42, ctime: 1, typ: chat::MT_TEXT, sender_uid: "aa".repeat(16),
            sender_device: String::new(), sender_name: "synthetic_sender".into(), device_name: String::new(),
            revoked_later: false, past_incarnation: false, sender_eldest_seqno: 1, body,
            header_hash: [0; 32], body_hash: None, prev: vec![], outbox_id: vec![], bot_uid: None,
        }), explode: None, sender: None, cached_edit: None }
    }

    #[test]
    fn scheduled_reply_validation_rejects_missing_deleted_and_exploded_parents_locally() {
        let parent = reply_item(chat::Body::Text { body: "synthetic parent".into(), reply_to: None });
        validate_scheduled_reply(std::slice::from_ref(&parent), 42).unwrap();
        let mut unverified = parent;
        unverified.msg = Err("synthetic unavailable sender".into());
        for items in [vec![], vec![reply_item(chat::Body::Deleted)], vec![reply_item(chat::Body::Exploded)], vec![unverified]] {
            let error = validate_scheduled_reply(&items, 42).unwrap_err();
            assert!(matches!(error, Error::ReplyUnavailable));
            assert!(!transient_preparation(&error));
        }
    }

    #[tokio::test]
    async fn local_exploding_bot_refusals_do_not_arm_or_erase_an_unsent_schedule() {
        for retry in [false, true] {
            let fixture = Fixture::new().await;
            let store = fixture.store().await;
            let original = ScheduledDraft { text: SecretString::new("Weather?".into()), lifetime: Some(30), ..Default::default() };
            let message = fixture.client.schedule_message(CONV, &original, chat::now_ms() + 60_000).await.unwrap();
            if retry {
                store.update(|data| {
                    let stored = data.scheduled.messages.get_mut(&message.id).unwrap();
                    stored.message.status = ScheduledStatus::Uncertain;
                    bump(&mut stored.message)?;
                    Ok(true)
                }).await.unwrap();
                let current = fixture.client.scheduled_messages().await.unwrap().pop().unwrap();
                fixture.client.retry_scheduled_message(message.id, current.revision).await.unwrap();
            }
            let candidate = store.read(|data| data.scheduled.messages[&message.id].clone());
            let active = Active::acquire(&store).unwrap();
            let claimed = claim_message(&store, &candidate).await.unwrap().unwrap();
            let online = Online {
                api: Api::for_test("http://127.0.0.1:9/".into()), device_id: "bb".repeat(16), keys: DeviceKeys::generate(),
                merkle: Arc::new(Merkle::new(None)),
                me: Mutex::new(Arc::new(Me { user: User { uid: "aa".repeat(16), username: "synthetic_account".into(), ..Default::default() }, puks: PukRing::default() })),
                me_refreshed: Default::default(), store: store.clone(), conn: ChatConn::disconnected_for_test(),
                users: Cache::new(), teams: Cache::new(), convs: Default::default(), send_lifetimes: Default::default(),
                pending_sends: Default::default(), subteam_ids: Default::default(), auditor: Default::default(),
                rotations: Default::default(), tlf_teams: Default::default(), index: Default::default(), loaded: Default::default(),
                prefetch: Default::default(), unread: Default::default(), unread_total: Default::default(), connection_epoch: Default::default(),
                team_locks: Default::default(), bot_commands: Default::default(), teambot_keys: Default::default(),
                events: broadcast::channel(16).0, closed: watch::channel(false).0, paper_only: false, ephemeral: Default::default(),
                ident: Default::default(), reloads: Default::default(),
            };
            let conv = Conversation {
                id: hex::decode(CONV).unwrap(), tlfid: vec![], topic_type: chat::TOPIC_CHAT, topic_id: vec![],
                members_type: 0, visibility: 0, status: 0, notifications: Default::default(), member_status: 0,
                read_msgid: 0, max_msgid: 0, mtime: 0, version: 0, summaries: vec![], reset_uids: vec![], finalized_by: None,
                supersedes: vec![], superseded_by: vec![], retention: Default::default(), expunge_upto: 0,
            };
            let unboxed = Unboxed { items: vec![], team: Arc::new(Team::default()), users: HashMap::new() };
            let mut draft = chat::Draft::text("Weather?", None).unwrap();
            // Routing already resolved this message to a restricted bot; no network or
            // actual bot receives the synthetic text in this disconnected fixture.
            draft.bot_uid = Some(vec![0xcc; 16]);
            let previous_deadline = if retry {
                store.record_scheduled_lifetime(&conv.id, message.id, 20, &"aa".repeat(16), &online.device_id).await.unwrap();
                store.read(|data| data.scheduled.messages[&message.id].plaintext_until_ms)
            } else { None };
            let error = online.post_once(&conv, &unboxed, &message.id, draft, Some(30)).await.unwrap_err();
            assert_eq!(store.read(|data| data.scheduled.messages[&message.id].plaintext_until_ms), previous_deadline,
                "a local refusal must not arm a first attempt or extend an earlier deadline");
            assert!(online.send_lifetimes.lock().unwrap().is_empty());
            record_scheduled_send_failure(&store, &claimed, candidate.message.status, &error).await.unwrap();
            let current = fixture.client.scheduled_messages().await.unwrap().pop().unwrap();
            assert_eq!(current.status, if retry { ScheduledStatus::Uncertain } else { ScheduledStatus::Review });
            assert_eq!(current.draft, original);
            assert_eq!(current.id, message.id);
            store.update(|data| {
                let stored = data.scheduled.messages.get_mut(&message.id).unwrap();
                assert_eq!(expire(stored, chat::now_ms() + 60_000)?, retry);
                if retry { assert!(stored.message.draft.text.expose().is_empty()); }
                else { assert_eq!(stored.message.draft, original); }
                Ok(true)
            }).await.unwrap();
            drop(active);
            drop(online);
            fixture.finish().await;
        }
    }

    #[tokio::test]
    async fn definitive_first_attempt_reply_rejection_restores_editability_but_prior_attempts_stay_immutable() {
        for (retry, error) in [(false, Error::ReplyUnavailable), (true, Error::ReplyUnavailable),
            (false, Error::MessageTooLong), (false, Error::Decode("remote says message not found".into()))] {
            let fixture = Fixture::new().await;
            let text = "first synthetic line\nsecond complete line\nthird line must remain editable";
            let mut original = draft(text);
            original.reply_to = Some(42);
            let message = fixture.client.schedule_message(CONV, &original, chat::now_ms() + 60_000).await.unwrap();
            let store = fixture.store().await;
            if retry {
                store.update(|data| {
                    let stored = data.scheduled.messages.get_mut(&message.id).unwrap();
                    stored.message.status = ScheduledStatus::Uncertain;
                    bump(&mut stored.message)?;
                    Ok(true)
                }).await.unwrap();
                let current = fixture.client.scheduled_messages().await.unwrap().pop().unwrap();
                fixture.client.retry_scheduled_message(message.id, current.revision).await.unwrap();
            }
            // Preparation rejects an unavailable parent before a claim. This check also
            // models the parent vanishing after preparation but before send_once posts.
            assert!(matches!(validate_scheduled_reply(&[reply_item(chat::Body::Deleted)], 42), Err(Error::ReplyUnavailable)));
            let candidate = store.read(|data| data.scheduled.messages[&message.id].clone());
            let active = Active::acquire(&store).unwrap();
            let claimed = claim_message(&store, &candidate).await.unwrap().unwrap();
            if matches!(error, Error::Decode(_)) {
                // This case models a reply received after entering the post
                // transport, unlike the locally checked typed refusals.
                store.scheduled.claim.lock().unwrap().as_mut().unwrap().post_started = true;
            }
            record_scheduled_send_failure(&store, &claimed, candidate.message.status, &error).await.unwrap();
            let current = fixture.client.scheduled_messages().await.unwrap().pop().unwrap();
            let editable = !retry && matches!(error, Error::ReplyUnavailable | Error::MessageTooLong);
            assert_eq!(current.status, if editable { ScheduledStatus::Review } else { ScheduledStatus::Uncertain });
            assert_eq!(current.draft, original);
            assert_eq!(current.id, message.id);
            if editable {
                assert!(store.read(|data| data.scheduled.messages[&message.id].claim_store.is_none()));
                let mut detached = current.draft.clone();
                detached.reply_to = None;
                let updated = fixture.client.update_scheduled_message(current.id, current.revision, &detached,
                    chat::now_ms() + 120_000).await.unwrap();
                assert_eq!(updated.draft.text.expose(), text);
                assert_eq!(updated.draft.reply_to, None);
            } else {
                assert!(fixture.client.update_scheduled_message(current.id, current.revision, &draft("changed"),
                    chat::now_ms() + 120_000).await.is_err());
            }
            drop(active);
            fixture.finish().await;
        }
    }

    #[test]
    fn polling_future_keeps_network_work_off_the_callers_stack() {
        let client = Client::new(PathBuf::from("unused-synthetic-vault"));
        let future = client.poll_scheduled();
        let bytes = std::mem::size_of_val(&future);
        assert!(
            bytes < 128 * 1024,
            "scheduled polling future uses {bytes} bytes"
        );
    }

    #[test]
    fn service_limits_count_utf8_and_include_reply_and_mention_encoding() {
        let at_limit = draft(&"😀".repeat(2500));
        assert_eq!(at_limit.text.expose().len(), 10_000);
        valid_draft(&at_limit).unwrap();
        let mut reply = at_limit.clone();
        reply.reply_to = Some(u64::MAX);
        valid_draft(&reply).unwrap();
        assert!(valid_draft(&draft(&format!("{}x", at_limit.text.expose()))).is_err());
        let mut resolved = chat::Draft::text(at_limit.text.expose(), None).unwrap();
        resolved.mention(
            (0..100)
                .map(|i| (format!("synthetic_{i}"), vec![i as u8; 16]))
                .collect(),
            chat::CHANNEL_MENTION_NONE,
        );
        assert!(matches!(
            resolved.check_text_bounds(chat::TOPIC_CHAT),
            Err(Error::MessageTooLong)
        ));
    }

    #[test]
    fn only_known_rpc_transport_errors_are_retryable_before_claim() {
        for message in [
            "rpc: connection closed",
            "rpc: write failed",
            "rpc: chat.1.remote.getThreadRemote2 timed out",
            "rpc: io: unexpected end of file",
        ] {
            assert!(transient_preparation(&Error::Decode(message.into())));
        }
        assert!(transient_preparation(&Error::Login(
            "prepare scheduled message timed out".into()
        )));
        for message in [
            "rpc: malformed frame",
            "rpc: bad response seqid",
            "rpc: unexpected response",
            "arbitrary text timed out",
        ] {
            assert!(!transient_preparation(&Error::Decode(message.into())));
        }
        assert!(!transient_preparation(&Error::Crypto(
            "a failed signature".into()
        )));
        assert!(!transient_preparation(&Error::PinMismatch(
            "changed identity".into()
        )));
    }

    #[tokio::test]
    async fn expired_ready_send_is_never_polled() {
        let polled = AtomicBool::new(false);
        let send = async {
            polled.store(true, Ordering::SeqCst);
            Ok(())
        };
        let (_deadline, receiver) = watch::channel(Some(Instant::now() - Duration::from_secs(1)));
        assert!(matches!(
            send_before_expiry(send, receiver).await,
            Err(Error::Ephemeral(_))
        ));
        assert!(!polled.load(Ordering::SeqCst));
    }

    struct Fixture {
        client: Client,
        dir: PathBuf,
    }

    impl Fixture {
        async fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "kb-scheduled-{}",
                hex::encode(crate::crypto::random_bytes::<8>())
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("vault.bin");
            let data = VaultState {
                username: "synthetic_account".into(),
                uid: "aa".repeat(16),
                device_id: "bb".repeat(16),
                ..Default::default()
            };
            drop(
                Vault::create_with(
                    &path,
                    PASSWORD,
                    &data,
                    KdfParams {
                        m_cost_kib: 64,
                        t_cost: 1,
                        p_cost: 1,
                    },
                )
                .unwrap(),
            );
            let client = Client::new(path);
            client.unlock(PASSWORD).await.unwrap();
            Self { client, dir }
        }

        async fn store(&self) -> Arc<Store> {
            self.client.current().await.unwrap().0
        }

        async fn add(&self, body: &str) -> ScheduledMessage {
            self.client
                .schedule_message(CONV, &draft(body), chat::now_ms() + 60_000)
                .await
                .unwrap()
        }

        async fn restart(&self) {
            self.client.lock().await;
            self.client.unlock(PASSWORD).await.unwrap();
        }

        async fn finish(self) {
            self.client.lock().await;
            std::fs::remove_dir_all(self.dir).unwrap();
        }
    }

    fn draft(text: &str) -> ScheduledDraft {
        ScheduledDraft {
            text: SecretString::new(text.into()),
            reply_to: None,
            lifetime: None,
        }
    }

    #[tokio::test]
    async fn unavailable_reply_preparation_preserves_recovery_without_blocking_other_chats() {
        for retry in [false, true] {
            let f = Fixture::new().await;
            let at = chat::now_ms() + 60_000;
            let mut original = draft("first line\ncomplete second line\ncomplete third line");
            original.reply_to = Some(42);
            let first = f.client.schedule_message(CONV, &original, at).await.unwrap();
            let other = f.client.schedule_message(&"22".repeat(32), &draft("another chat"), at + 1).await.unwrap();
            let store = f.store().await;
            if retry {
                store.update(|data| {
                    let stored = data.scheduled.messages.get_mut(&first.id).unwrap();
                    stored.message.status = ScheduledStatus::Uncertain;
                    bump(&mut stored.message)?;
                    Ok(true)
                }).await.unwrap();
                let revision = store.read(|data| data.scheduled.messages[&first.id].message.revision);
                f.client.retry_scheduled_message(first.id, revision).await.unwrap();
            }
            let candidate = store.next_scheduled(at + 10).unwrap().unwrap();
            assert_eq!(candidate.message.id, first.id);
            assert!(preparation_failed(&store, &candidate, &Error::ReplyUnavailable).await.unwrap());
            let current = store.read(|data| data.scheduled.messages[&first.id].message.clone());
            assert_eq!(current.status, if retry { ScheduledStatus::Uncertain } else { ScheduledStatus::Review });
            assert_eq!(current.draft, original);
            let reason = current.error.as_deref().unwrap();
            if retry {
                assert!(reason.contains("uncertain") && reason.contains("copy"));
                assert!(!reason.contains("Edit"), "an immutable retry must not promise editing");
            } else {
                assert!(reason.contains("Edit") && reason.contains("remove its reply"));
            }
            assert!(!store.scheduled.next_attempt.lock().unwrap().contains_key(&(current.id, current.revision)));
            assert_eq!(store.next_scheduled(at + 10).unwrap().unwrap().message.id, other.id);
            f.finish().await;
        }
    }

    #[tokio::test]
    async fn scheduled_preparation_failures_do_not_block_other_conversations() {
        let f = Fixture::new().await;
        let at = chat::now_ms() + 60_000;
        let initial = f.client.schedule_message(CONV, &draft("first chat, first message"), at).await.unwrap();
        let later = f.client.schedule_message(CONV, &draft("first chat, later message"), at + 1).await.unwrap();
        let other_conv = "22".repeat(32);
        let other = f.client.schedule_message(&other_conv, &draft("another chat remains usable"), at + 2).await.unwrap();
        let store = f.store().await;
        let first = store.next_scheduled(at + 10).unwrap().unwrap();
        assert_eq!(first.message.id, initial.id);
        let failure = Error::Login("prepare scheduled message timed out".into());
        assert!(preparation_failed(&store, &first, &failure).await.unwrap());
        let delayed = store.read(|data| data.scheduled.messages[&first.message.id].clone());
        assert_eq!(delayed.message.status, ScheduledStatus::Pending);
        assert!(delayed.message.revision > first.message.revision);
        assert!(store.scheduled.next_attempt.lock().unwrap().contains_key(&(delayed.message.id, delayed.message.revision)));
        assert_eq!(store.next_scheduled(at + 10).unwrap().unwrap().message.id, other.id,
            "one chat's preparation failure cannot stop another chat");
        store.update(|data| { data.scheduled.messages.remove(&other.id); Ok(true) }).await.unwrap();
        assert!(store.next_scheduled(at + 10).unwrap().is_none(), "later messages cannot overtake the blocked head of their own chat");
        store.scheduled.next_attempt.lock().unwrap().insert((delayed.message.id, delayed.message.revision), Instant::now() - Duration::from_secs(1));
        assert_eq!(store.next_scheduled(at + 10).unwrap().unwrap().message.id, delayed.message.id);
        store.update(|data| { data.scheduled.messages.remove(&delayed.message.id); Ok(true) }).await.unwrap();
        assert_eq!(store.next_scheduled(at + 10).unwrap().unwrap().message.id, later.id);
        assert!(store.scheduled.next_attempt.lock().unwrap().is_empty(), "removed revisions do not accumulate backoff state");
        f.finish().await;
    }

    #[tokio::test]
    async fn sparse_polls_and_send_now_do_not_starve_other_scheduled_chats() {
        let f = Fixture::new().await;
        let at = chat::now_ms() + 60_000;
        let first = f.client.schedule_message(CONV, &draft("repeatedly failing chat"), at).await.unwrap();
        let other = f.client.schedule_message(&"22".repeat(32), &draft("another due chat"), at + 1).await.unwrap();
        let store = f.store().await;
        let failure = Error::Login("prepare scheduled message timed out".into());
        let candidate = store.next_scheduled(at + 10).unwrap().unwrap();
        assert_eq!(candidate.message.id, first.id);
        preparation_failed(&store, &candidate, &failure).await.unwrap();
        let delayed = store.read(|data| data.scheduled.messages[&first.id].clone());
        store.scheduled.next_attempt.lock().unwrap().insert((first.id, delayed.message.revision), Instant::now() - Duration::from_secs(1));
        let untried = store.next_scheduled(at + 10).unwrap().unwrap();
        assert_eq!(untried.message.id, other.id, "an untried head wins even if a sparse poll arrives after the earlier retry delay");
        preparation_failed(&store, &untried, &failure).await.unwrap();
        assert_eq!(store.next_scheduled(at + 10).unwrap().unwrap().message.id, first.id);
        let current = store.read(|data| data.scheduled.messages[&other.id].message.clone());
        let released = f.client.send_scheduled_now(other.id, current.revision).await.unwrap();
        assert!(released.revision > current.revision);
        assert_eq!(store.next_scheduled(at + 10).unwrap().unwrap().message.id, other.id,
            "an explicit Send now creates a fresh revision unaffected by old backoff");
        f.finish().await;
    }

    #[tokio::test]
    async fn stale_preparation_failures_cannot_delay_an_edited_schedule() {
        let f = Fixture::new().await;
        let at = chat::now_ms() + 60_000;
        let first = f.client.schedule_message(CONV, &draft("old scheduled draft"), at).await.unwrap();
        let store = f.store().await;
        let old = store.next_scheduled(at + 10).unwrap().unwrap();
        let updated = f.client.update_scheduled_message(first.id, first.revision, &draft("edited scheduled draft"), at + 1).await.unwrap();
        assert!(!preparation_failed(&store, &old, &Error::Login("prepare scheduled message timed out".into())).await.unwrap());
        assert!(store.scheduled.next_attempt.lock().unwrap().is_empty());
        let next = store.next_scheduled(at + 10).unwrap().unwrap();
        assert_eq!(next.message.id, first.id);
        assert_eq!(next.message.revision, updated.revision);
        assert_eq!(next.message.draft.text.expose(), "edited scheduled draft");
        assert!(next.message.error.is_none());
        f.finish().await;
    }

    #[tokio::test]
    async fn explicit_scheduler_throttles_pause_all_chats_without_losing_fairness() {
        let f = Fixture::new().await;
        let at = chat::now_ms() + 60_000;
        let first = f.client.schedule_message(CONV, &draft("throttled chat"), at).await.unwrap();
        let other = f.client.schedule_message(&"22".repeat(32), &draft("another chat"), at + 1).await.unwrap();
        let store = f.store().await;
        let candidate = store.next_scheduled(at + 10).unwrap().unwrap();
        assert_eq!(candidate.message.id, first.id);
        let throttle = |code, http| Error::Api { endpoint: "chat.1.remote.postRemote".into(),
            status: crate::error::ApiStatus { code, http, ..Default::default() } };
        preparation_failed(&store, &candidate, &throttle(210, 0)).await.unwrap();
        assert_eq!(store.read(|data| data.scheduled.messages[&first.id].message.status), ScheduledStatus::Review,
            "the service cooldown must not broaden which failures are automatically retried");
        assert!(store.next_scheduled(at + 10).unwrap().is_none(), "RPC throttles also pause untouched chats");
        let released = f.client.send_scheduled_now(other.id, other.revision).await.unwrap();
        assert!(store.next_scheduled(at + 10).unwrap().is_none(), "Send now cannot bypass an explicit service cooldown");
        *store.scheduled.service_retry.lock().unwrap() = Some(Instant::now() - Duration::from_secs(1));
        assert_eq!(store.next_scheduled(at + 10).unwrap().unwrap().message.id, released.id);
        for error in [throttle(602, 0), throttle(-1, 429), throttle(-1, 503)] {
            // The same helper is called after a post error as before a claim.
            store.scheduled.defer_service(&error);
            assert!(store.next_scheduled(at + 10).unwrap().is_none());
            *store.scheduled.service_retry.lock().unwrap() = None;
        }
        store.scheduled.defer_service(&Error::Login("prepare scheduled message timed out".into()));
        assert!(store.next_scheduled(at + 10).unwrap().is_some(), "ordinary chat failures remain isolated");
        f.finish().await;
    }

    fn confirmed(message: &ScheduledMessage) -> ChatMessage {
        ChatMessage {
            id: 17,
            outbox_id: message.id.to_vec(),
            sender: "synthetic_account".into(),
            sender_device: "test device".into(),
            ts: chat::now_ms(),
            body: MsgBody::Text("confirmed".into()),
            edited: false,
            verification: Verification::Verified,
            reactions: vec![],
            reply_to: None,
            explode: None,
            sender_is_bot: false,
            bot: None,
        }
    }

    #[tokio::test]
    async fn a_published_schedule_with_a_sync_error_pauses_retries_until_reopened() {
        let f = Fixture::new().await;
        let store = f.store().await;
        store.vault.lock().unwrap().fail_directory_sync_once();
        let at = chat::now_ms() + 3_600_000;
        let error = f.client.schedule_message(CONV, &draft("one saved schedule"), at).await.unwrap_err();
        assert!(error.to_string().contains("lock and unlock"), "{error}");
        assert!(store.closed() && f.client.vault_write_failed());
        assert_eq!(store.read(|d| d.scheduled.messages.len()), 1);
        let saved = std::fs::read(&f.client.path).unwrap();

        // Neither the failed Create's retry nor a queued cache-closing write can
        // duplicate or overwrite the already published queue.
        assert!(f.client.schedule_message(CONV, &draft("duplicate retry"), at).await.is_err());
        assert!(f.client.send(CONV, [7; 16], "blocked send", None).await.is_err());
        let changed = std::sync::atomic::AtomicBool::new(false);
        assert!(store.update_closing(|d| {
            changed.store(true, Ordering::SeqCst);
            d.scheduled = Default::default();
            Ok(true)
        }).await.is_err());
        assert!(!changed.load(Ordering::SeqCst));
        assert!(store.guard(async { Ok(()) }).await.unwrap_err().to_string().contains("lock and unlock"));
        assert_eq!(std::fs::read(&f.client.path).unwrap(), saved);

        f.restart().await;
        assert!(!f.client.vault_write_failed());
        let messages = f.client.scheduled_messages().await.unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].draft.text.expose(), "one saved schedule");
        let current = f.store().await;
        assert_ne!(store.id, current.id);
        // A detached old state may still observe its failure; it cannot poison this one.
        store.write_durability_failed();
        assert!(!f.client.vault_write_failed());
        current.update(|d| { d.hints.insert("reopened".into(), "yes".into()); Ok(true) }).await.unwrap();
        f.finish().await;
    }

    #[tokio::test]
    async fn a_save_refused_before_replacement_keeps_the_old_state_and_can_be_retried() {
        let f = Fixture::new().await;
        let store = f.store().await;
        let backup = f.dir.join("original-vault");
        std::fs::rename(&f.client.path, &backup).unwrap();
        // A directory cannot be replaced by the file rename; nothing is published.
        std::fs::create_dir(&f.client.path).unwrap();
        let result = store.update(|d| { d.hints.insert("change".into(), "failed".into()); Ok(true) }).await;
        assert!(result.is_err());
        assert!(!f.client.vault_write_failed() && !store.closed());
        assert!(store.read(|d| !d.hints.contains_key("change")));
        std::fs::remove_dir(&f.client.path).unwrap();
        std::fs::rename(backup, &f.client.path).unwrap();
        store.update(|d| { d.hints.insert("change".into(), "saved".into()); Ok(true) }).await.unwrap();
        assert_eq!(store.read(|d| d.hints.get("change").cloned()).as_deref(), Some("saved"));
        f.finish().await;
    }

    #[tokio::test]
    async fn encrypted_restart_edit_and_stale_editor_fences() {
        let f = Fixture::new().await;
        let body = "unique scheduled plaintext never stored outside the synthetic vault";
        let mut original = draft(body);
        original.reply_to = Some(42);
        original.lifetime = Some(60);
        let first = f
            .client
            .schedule_message(CONV, &original, chat::now_ms() + 120_000)
            .await
            .unwrap();
        assert_eq!(first.draft, original);
        assert!(!format!("{first:?}").contains(body));
        let bytes = std::fs::read(&f.client.path).unwrap();
        assert!(
            !bytes
                .windows(body.len())
                .any(|part| part == body.as_bytes())
        );
        let next = f
            .client
            .update_scheduled_message(
                first.id,
                first.revision,
                &draft("edited"),
                chat::now_ms() + 180_000,
            )
            .await
            .unwrap();
        assert_eq!(next.id, first.id);
        assert!(next.revision > first.revision);
        assert!(
            f.client
                .cancel_scheduled_message(first.id, first.revision)
                .await
                .is_err()
        );
        assert!(
            f.client
                .update_scheduled_message(
                    first.id,
                    first.revision,
                    &original,
                    chat::now_ms() + 240_000
                )
                .await
                .is_err()
        );
        f.restart().await;
        assert_eq!(
            f.client.scheduled_messages().await.unwrap(),
            vec![next.clone()]
        );
        f.client
            .cancel_scheduled_message(next.id, next.revision)
            .await
            .unwrap();
        f.restart().await;
        assert!(f.client.scheduled_messages().await.unwrap().is_empty());
        f.finish().await;
    }

    #[tokio::test]
    async fn invalid_requests_and_idle_poll_neither_write_nor_start_network() {
        let f = Fixture::new().await;
        let future = chat::now_ms() + 60_000;
        let (_, cell, _) = f.client.current().await.unwrap();
        let bytes = std::fs::read(&f.client.path).unwrap();
        for invalid in [
            draft("  \n"),
            draft(&"x".repeat(MAX_TEXT_BYTES + 1)),
            ScheduledDraft {
                reply_to: Some(0),
                ..draft("reply")
            },
            ScheduledDraft {
                lifetime: Some(1),
                ..draft("lifetime")
            },
        ] {
            assert!(
                f.client
                    .schedule_message(CONV, &invalid, future)
                    .await
                    .is_err()
            );
        }
        assert!(
            f.client
                .schedule_message("1234", &draft("body"), future)
                .await
                .is_err()
        );
        assert!(
            f.client
                .schedule_message(CONV, &draft("body"), chat::now_ms() - 1)
                .await
                .is_err()
        );
        assert!(
            f.client
                .schedule_message(CONV, &draft("body"), i64::MAX)
                .await
                .is_err()
        );
        assert!(f.client.scheduled_messages().await.unwrap().is_empty());
        for _ in 0..3 {
            assert!(!f.client.poll_scheduled().await.unwrap().changed);
        }
        assert!(cell.get().is_none());
        assert_eq!(std::fs::read(&f.client.path).unwrap(), bytes);
        let pending = f.add("offline due message").await;
        let due = f
            .client
            .send_scheduled_now(pending.id, pending.revision)
            .await
            .unwrap();
        assert!(!f.client.poll_scheduled().await.unwrap().changed);
        assert_eq!(f.client.scheduled_messages().await.unwrap(), vec![due]);
        assert!(cell.get().is_none());
        f.finish().await;
    }

    #[tokio::test]
    async fn overdue_policy_releases_only_missed_times_and_persists_per_account() {
        let f = Fixture::new().await;
        assert_eq!(
            f.client.scheduled_overdue_policy().await.unwrap(),
            OverduePolicy::HoldForReview
        );
        let overdue = f.add("missed while closed").await;
        let uncertain = f.add("possibly delivered").await;
        let security = f.add("needs verification").await;
        let store = f.store().await;
        store
            .update(|d| {
                d.scheduled
                    .messages
                    .get_mut(&overdue.id)
                    .unwrap()
                    .message
                    .send_at_ms = 1;
                let m = &mut d.scheduled.messages.get_mut(&uncertain.id).unwrap().message;
                m.status = ScheduledStatus::Uncertain;
                m.send_at_ms = 1;
                let m = &mut d.scheduled.messages.get_mut(&security.id).unwrap().message;
                m.status = ScheduledStatus::Review;
                m.send_at_ms = 1;
                Ok(true)
            })
            .await
            .unwrap();
        f.restart().await;
        let held = f.client.scheduled_messages().await.unwrap();
        assert!(
            held.iter()
                .any(|m| m.id == overdue.id && m.status == ScheduledStatus::Review && m.overdue)
        );
        f.client
            .set_scheduled_overdue_policy(OverduePolicy::SendAutomatically)
            .await
            .unwrap();
        let released = f.client.scheduled_messages().await.unwrap();
        assert!(
            released
                .iter()
                .any(|m| m.id == overdue.id && m.status == ScheduledStatus::Pending && !m.overdue)
        );
        assert!(
            released
                .iter()
                .any(|m| m.id == uncertain.id && m.status == ScheduledStatus::Uncertain)
        );
        assert!(
            released
                .iter()
                .any(|m| m.id == security.id && m.status == ScheduledStatus::Review && !m.overdue)
        );
        f.restart().await;
        assert_eq!(
            f.client.scheduled_overdue_policy().await.unwrap(),
            OverduePolicy::SendAutomatically
        );
        assert!(
            f.client
                .scheduled_messages()
                .await
                .unwrap()
                .iter()
                .any(|m| m.id == overdue.id && m.status == ScheduledStatus::Pending)
        );
        f.client
            .set_scheduled_overdue_policy(OverduePolicy::HoldForReview)
            .await
            .unwrap();
        let held = f
            .client
            .scheduled_messages()
            .await
            .unwrap()
            .into_iter()
            .find(|m| m.id == overdue.id)
            .unwrap();
        assert!(held.overdue);
        let now = f
            .client
            .send_scheduled_now(held.id, held.revision)
            .await
            .unwrap();
        assert_eq!(now.id, held.id);
        assert_eq!(now.draft, held.draft);
        assert_eq!(now.status, ScheduledStatus::Pending);
        assert!(!now.overdue);
        assert!(
            !f.client
                .scheduled_messages()
                .await
                .unwrap()
                .iter()
                .find(|m| m.id == now.id)
                .unwrap()
                .overdue
        );
        f.finish().await;
    }

    #[tokio::test]
    async fn interrupted_claim_is_immutable_and_retry_keeps_identifier() {
        let f = Fixture::new().await;
        let m = f.add("one immutable synthetic outgoing payload").await;
        let store = f.store().await;
        let active = Active::acquire(&store).unwrap();
        assert!(Active::acquire(&store).is_none());
        let candidate = store.read(|d| d.scheduled.messages[&m.id].clone());
        let claimed = claim_message(&store, &candidate).await.unwrap().unwrap();
        assert_eq!(claimed.message.status, ScheduledStatus::Sending);
        assert!(
            f.client
                .cancel_scheduled_message(m.id, claimed.message.revision)
                .await
                .is_err()
        );
        assert!(
            f.client
                .update_scheduled_message(
                    m.id,
                    claimed.message.revision,
                    &draft("replacement"),
                    chat::now_ms() + 60_000
                )
                .await
                .is_err()
        );
        drop(active); // A cancelled dispatcher must not leave the in-memory lock held.
        let uncertain = f.client.scheduled_messages().await.unwrap().pop().unwrap();
        assert_eq!(uncertain.status, ScheduledStatus::Uncertain);
        assert_eq!(uncertain.draft, m.draft);
        assert!(
            f.client
                .send_scheduled_now(m.id, uncertain.revision)
                .await
                .is_err()
        );
        let retry = f
            .client
            .retry_scheduled_message(m.id, uncertain.revision)
            .await
            .unwrap();
        assert_eq!(retry.id, m.id);
        assert_eq!(retry.draft, m.draft);
        assert_eq!(retry.status, ScheduledStatus::RetryPending);
        f.restart().await;
        let recovered = f.client.scheduled_messages().await.unwrap().pop().unwrap();
        assert_eq!(recovered.status, ScheduledStatus::Uncertain);
        assert_eq!(recovered.id, m.id);
        assert_eq!(recovered.draft, m.draft);
        f.finish().await;
    }

    #[tokio::test]
    async fn a_stale_dispatcher_cannot_claim_an_edited_or_deleted_draft() {
        let f = Fixture::new().await;
        let m = f.add("old text").await;
        let store = f.store().await;
        let candidate = store.read(|d| d.scheduled.messages[&m.id].clone());
        let edited = f
            .client
            .update_scheduled_message(
                m.id,
                m.revision,
                &draft("new text"),
                chat::now_ms() + 120_000,
            )
            .await
            .unwrap();
        assert!(claim_message(&store, &candidate).await.unwrap().is_none());
        let candidate = store.read(|d| d.scheduled.messages[&m.id].clone());
        f.client
            .cancel_scheduled_message(edited.id, edited.revision)
            .await
            .unwrap();
        assert!(claim_message(&store, &candidate).await.unwrap().is_none());
        f.client.lock().await;
        assert!(claim_message(&store, &candidate).await.is_err());
        assert!(f.client.poll_scheduled().await.is_err());
        f.finish().await;
    }

    #[tokio::test]
    async fn forgetting_is_local_revision_and_owner_checked_and_never_races_a_send() {
        let f = Fixture::new().await;
        let m = f
            .add("an uncertain synthetic message to remove locally")
            .await;
        let store = f.store().await;
        let (_, cell, _) = f.client.current().await.unwrap();
        assert!(
            f.client
                .forget_scheduled_message(m.id, m.revision)
                .await
                .is_err()
        );
        let active = Active::acquire(&store).unwrap();
        let candidate = store.read(|d| d.scheduled.messages[&m.id].clone());
        let claimed = claim_message(&store, &candidate).await.unwrap().unwrap();
        assert!(
            f.client
                .forget_scheduled_message(m.id, claimed.message.revision)
                .await
                .is_err()
        );
        drop(active);
        let uncertain = f.client.scheduled_messages().await.unwrap().pop().unwrap();
        assert_eq!(uncertain.status, ScheduledStatus::Uncertain);
        assert!(
            f.client
                .forget_scheduled_message(m.id, m.revision)
                .await
                .is_err()
        );
        let active = Active::acquire(&store).unwrap();
        assert!(
            f.client
                .forget_scheduled_message(m.id, uncertain.revision)
                .await
                .is_err()
        );
        drop(active);
        let retry = f
            .client
            .retry_scheduled_message(m.id, uncertain.revision)
            .await
            .unwrap();
        assert!(
            f.client
                .forget_scheduled_message(m.id, retry.revision)
                .await
                .is_err()
        );
        let current = store.read(|d| owner(d).unwrap());
        store
            .update(|d| {
                let stored = d.scheduled.messages.get_mut(&m.id).unwrap();
                stored.message.status = ScheduledStatus::Uncertain;
                bump(&mut stored.message)?;
                stored.owner.uid = "another synthetic account".into();
                Ok(true)
            })
            .await
            .unwrap();
        let revision = store.read(|d| d.scheduled.messages[&m.id].message.revision);
        assert!(
            f.client
                .forget_scheduled_message(m.id, revision)
                .await
                .is_err()
        );
        assert!(store.read(|d| d.scheduled.messages.contains_key(&m.id)));
        store
            .update(|d| {
                d.scheduled.messages.get_mut(&m.id).unwrap().owner = current;
                Ok(true)
            })
            .await
            .unwrap();
        f.client
            .forget_scheduled_message(m.id, revision)
            .await
            .unwrap();
        assert!(
            cell.get().is_none(),
            "local removal must not initialize a session"
        );
        f.restart().await;
        assert!(f.client.scheduled_messages().await.unwrap().is_empty());
        assert!(f.client.scheduled_receipts().await.unwrap().is_empty());
        let expired = f.add("expired synthetic local record").await;
        let store = f.store().await;
        store
            .update(|d| {
                let m = &mut d.scheduled.messages.get_mut(&expired.id).unwrap().message;
                m.status = ScheduledStatus::Expired;
                m.draft = ScheduledDraft::default();
                bump(m)?;
                Ok(true)
            })
            .await
            .unwrap();
        let revision = store.read(|d| d.scheduled.messages[&expired.id].message.revision);
        f.client
            .forget_scheduled_message(expired.id, revision)
            .await
            .unwrap();
        assert!(f.client.scheduled_messages().await.unwrap().is_empty());
        f.finish().await;
    }

    #[tokio::test]
    async fn confirmed_send_atomically_removes_text_and_retains_unread_receipt() {
        let f = Fixture::new().await;
        let m = f
            .add("remove this queued body when the verified result is durable")
            .await;
        let store = f.store().await;
        let active = Active::acquire(&store).unwrap();
        let candidate = store.read(|d| d.scheduled.messages[&m.id].clone());
        let claimed = claim_message(&store, &candidate).await.unwrap().unwrap();
        let mut wrong = confirmed(&m);
        wrong.outbox_id = vec![0; 16];
        assert!(confirm_message(&store, &claimed, &wrong).await.is_err());
        wrong = confirmed(&m);
        wrong.sender = "another_account".into();
        assert!(confirm_message(&store, &claimed, &wrong).await.is_err());
        wrong = confirmed(&m);
        wrong.verification = Verification::Warning("synthetic warning".into());
        assert!(confirm_message(&store, &claimed, &wrong).await.is_err());
        let receipt = confirm_message(&store, &claimed, &confirmed(&m))
            .await
            .unwrap();
        assert!(!receipt.notified);
        assert_eq!(receipt.conv, m.conv);
        assert_eq!(receipt.message_id, 17);
        assert!(store.read(|d| d.scheduled.messages.is_empty()));
        drop(active);
        f.restart().await;
        assert!(f.client.scheduled_messages().await.unwrap().is_empty());
        assert_eq!(f.client.scheduled_receipts().await.unwrap(), vec![receipt]);
        f.client.mark_scheduled_notified(m.id).await.unwrap();
        let bytes = std::fs::read(&f.client.path).unwrap();
        f.client.mark_scheduled_notified(m.id).await.unwrap();
        assert_eq!(std::fs::read(&f.client.path).unwrap(), bytes);
        f.restart().await;
        assert!(f.client.scheduled_receipts().await.unwrap()[0].notified);
        f.client.acknowledge_scheduled(m.id).await.unwrap();
        f.restart().await;
        assert!(f.client.scheduled_receipts().await.unwrap().is_empty());
        f.finish().await;
    }

    #[tokio::test]
    async fn exploding_deadline_is_account_bound_and_never_lengthens() {
        let f = Fixture::new().await;
        let m = f.add("attempted exploding plaintext").await;
        let store = f.store().await;
        let active = Active::acquire(&store).unwrap();
        let candidate = store.read(|d| d.scheduled.messages[&m.id].clone());
        let claimed = claim_message(&store, &candidate).await.unwrap().unwrap();
        let current = store.read(|d| owner(d).unwrap());
        let conv = hex::decode(CONV).unwrap();
        store.check_scheduled_deadline(&conv, m.id).unwrap();
        store
            .record_scheduled_lifetime(&conv, m.id, 30, "wrong uid", &current.device_id)
            .await
            .unwrap();
        assert!(store.read(|d| d.scheduled.messages[&m.id].plaintext_until_ms.is_none()));
        store
            .record_scheduled_lifetime(&conv, m.id, 60, &current.uid, &current.device_id)
            .await
            .unwrap();
        let first = store.read(|d| d.scheduled.messages[&m.id].clone());
        let monotonic = *store.scheduled.deadline.borrow();
        store
            .record_scheduled_lifetime(&conv, m.id, 120, &current.uid, &current.device_id)
            .await
            .unwrap();
        assert_eq!(store.read(|d| d.scheduled.messages[&m.id].clone()), first);
        assert_eq!(*store.scheduled.deadline.borrow(), monotonic);
        store
            .record_scheduled_lifetime(&conv, m.id, 30, &current.uid, &current.device_id)
            .await
            .unwrap();
        let shorter = store.read(|d| d.scheduled.messages[&m.id].clone());
        assert_eq!(shorter.prepared_lifetime, Some(30));
        assert!(shorter.plaintext_until_ms < first.plaintext_until_ms);
        assert_eq!(shorter.message.revision, claimed.message.revision);
        store
            .update(|d| {
                d.scheduled
                    .messages
                    .get_mut(&m.id)
                    .unwrap()
                    .plaintext_until_ms = Some(1);
                Ok(true)
            })
            .await
            .unwrap();
        assert!(store.check_scheduled_deadline(&conv, m.id).is_err());
        drop(active);
        f.restart().await;
        let expired = f.client.scheduled_messages().await.unwrap().pop().unwrap();
        assert_eq!(expired.status, ScheduledStatus::Expired);
        assert!(expired.draft.text.expose().is_empty());
        assert!(
            f.client
                .retry_scheduled_message(expired.id, expired.revision)
                .await
                .is_err()
        );
        f.client
            .cancel_scheduled_message(expired.id, expired.revision)
            .await
            .unwrap();
        f.finish().await;
    }

    #[tokio::test]
    async fn public_plaintext_deadline_is_a_view_hint_and_expired_recovery_clears_the_body() {
        let f = Fixture::new().await;
        let m = f
            .add("an attempted exploding snapshot must not outlive its deadline")
            .await;
        assert_eq!(m.plaintext_until_ms, None);
        let store = f.store().await;
        let deadline = chat::now_ms() + 60_000;
        store
            .update(|d| {
                let stored = d.scheduled.messages.get_mut(&m.id).unwrap();
                stored.message.status = ScheduledStatus::Uncertain;
                stored.plaintext_until_ms = Some(deadline);
                Ok(true)
            })
            .await
            .unwrap();
        let visible = f.client.scheduled_messages().await.unwrap().pop().unwrap();
        assert_eq!(visible.plaintext_until_ms, Some(deadline));
        let encoded = Zeroizing::new(rmp_serde::to_vec_named(&visible).unwrap());
        let fields = crate::msgpack::decode(&encoded).unwrap();
        assert!(crate::msgpack::get(&fields, "plaintext_until_ms").is_none());
        let decoded: ScheduledMessage = rmp_serde::from_slice(&encoded).unwrap();
        assert_eq!(decoded.plaintext_until_ms, None);
        assert_eq!(decoded.draft, visible.draft);
        f.restart().await;
        let store = f.store().await;
        assert_eq!(
            store.read(|d| d.scheduled.messages[&m.id].message.plaintext_until_ms),
            None
        );
        assert_eq!(
            f.client.scheduled_messages().await.unwrap()[0].plaintext_until_ms,
            Some(deadline)
        );
        store
            .update(|d| {
                d.scheduled
                    .messages
                    .get_mut(&m.id)
                    .unwrap()
                    .plaintext_until_ms = Some(1);
                Ok(true)
            })
            .await
            .unwrap();
        let expired = f.client.scheduled_messages().await.unwrap().pop().unwrap();
        assert_eq!(expired.plaintext_until_ms, Some(1));
        assert_eq!(expired.status, ScheduledStatus::Expired);
        assert!(expired.draft.text.expose().is_empty());
        f.finish().await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_earlier_exploding_deadline_cancels_the_waiting_send() {
        struct Dropped(Arc<AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = Dropped(dropped.clone());
        let send = async move {
            let _guard = guard;
            std::future::pending::<Result<()>>().await
        };
        let (deadline, receiver) = watch::channel(None);
        let task = tokio::spawn(send_before_expiry(send, receiver));
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        deadline.send_replace(Some(Instant::now() + Duration::from_secs(30)));
        tokio::time::advance(Duration::from_secs(31)).await;
        assert!(matches!(task.await.unwrap(), Err(Error::Ephemeral(_))));
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn slow_first_preparation_keeps_exploding_text_editable_without_arming_expiry() {
        let f = Fixture::new().await;
        let original = ScheduledDraft { text: SecretString::new("keep this unposted scheduled text".into()),
            lifetime: Some(30), ..Default::default() };
        let message = f.client.schedule_message(CONV, &original, chat::now_ms() + 60_000).await.unwrap();
        let store = f.store().await;
        let active = Active::acquire(&store).unwrap();
        let candidate = store.read(|data| data.scheduled.messages[&message.id].clone());
        let claimed = claim_message(&store, &candidate).await.unwrap().unwrap();
        let (ready, wait) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(send_before_expiry(async move {
            wait.await.unwrap();
            Err::<(), _>(Error::Ephemeral("synthetic key preparation refused before posting".into()))
        }, store.scheduled.deadline.subscribe()));
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::task::yield_now().await;
        assert!(!task.is_finished(), "key preparation must not spend the message's lifetime");
        assert!(store.read(|d| d.scheduled.messages[&message.id].plaintext_until_ms.is_none()));
        assert!(store.scheduled.deadline.borrow().is_none());
        ready.send(()).unwrap();
        let error = task.await.unwrap().unwrap_err();
        record_scheduled_send_failure(&store, &claimed, candidate.message.status, &error).await.unwrap();
        let visible = f.client.scheduled_messages().await.unwrap().pop().unwrap();
        assert_eq!(visible.status, ScheduledStatus::Review);
        assert_eq!(visible.draft, original);
        assert!(visible.plaintext_until_ms.is_none());
        f.client.update_scheduled_message(message.id, visible.revision, &draft("edited before any post"),
            chat::now_ms() + 120_000).await.unwrap();
        drop(active);
        f.finish().await;
    }

    #[tokio::test]
    async fn first_unposted_policy_refusal_disarms_instead_of_repreparing_under_its_timer() {
        for retry in [false, true] {
            let f = Fixture::new().await;
            let original = ScheduledDraft { text: SecretString::new("unposted policy change".into()),
                lifetime: Some(60), ..Default::default() };
            let message = f.client.schedule_message(CONV, &original, chat::now_ms() + 60_000).await.unwrap();
            let store = f.store().await;
            if retry {
                store.update(|d| {
                    let stored = d.scheduled.messages.get_mut(&message.id).unwrap();
                    stored.message.status = ScheduledStatus::RetryPending;
                    stored.prepared_lifetime = Some(60);
                    stored.plaintext_until_ms = Some(chat::now_ms() + 60_000);
                    Ok(true)
                }).await.unwrap();
            }
            let active = Active::acquire(&store).unwrap();
            let candidate = store.read(|d| d.scheduled.messages[&message.id].clone());
            let claimed = claim_message(&store, &candidate).await.unwrap().unwrap();
            let current = store.read(|d| owner(d).unwrap());
            let conv = hex::decode(CONV).unwrap();
            store.record_scheduled_lifetime(&conv, message.id, 60, &current.uid, &current.device_id).await.unwrap();
            let until = store.read(|d| d.scheduled.messages[&message.id].plaintext_until_ms);
            assert_eq!(store.first_scheduled_unposted(&conv, &message.id), !retry,
                "the post path must return a first no-post refusal instead of starting another EK preparation");
            if !retry {
                // A GUI action cannot expire the active unposted claim while its
                // durable hook is still finishing; the dispatch result settles it.
                store.update(|d| { d.scheduled.messages.get_mut(&message.id).unwrap().plaintext_until_ms = Some(1); Ok(true) }).await.unwrap();
                assert!(f.client.retry_scheduled_message(message.id, claimed.message.revision).await.is_err());
                assert_eq!(store.read(|d| d.scheduled.messages[&message.id].message.draft.clone()), original);
            }
            let definitive = record_scheduled_send_failure(&store, &claimed, candidate.message.status,
                &Error::Ephemeral(chat::RETENTION_TIGHTENED.into())).await.unwrap();
            assert_eq!(definitive, !retry);
            let stored = store.read(|d| d.scheduled.messages[&message.id].clone());
            assert_eq!(stored.message.draft, original);
            assert_eq!(stored.message.status, if retry { ScheduledStatus::Uncertain } else { ScheduledStatus::Review });
            assert_eq!(stored.plaintext_until_ms, if retry { until } else { None });
            assert_eq!(stored.prepared_lifetime, retry.then_some(60));
            drop(active);
            f.finish().await;
        }
    }

    #[tokio::test]
    async fn startup_cutoff_holds_closed_times_but_not_a_late_live_tick() {
        let f = Fixture::new().await;
        let m = f.add("late live tick").await;
        let foreign = f.add("different device cannot send this").await;
        let store = f.store().await;
        let opened = store.scheduled.opened_at_ms;
        store
            .update(|d| {
                d.scheduled
                    .messages
                    .get_mut(&m.id)
                    .unwrap()
                    .message
                    .send_at_ms = opened + 1;
                d.scheduled
                    .messages
                    .get_mut(&foreign.id)
                    .unwrap()
                    .owner
                    .device_id = "other device".into();
                let current = owner(d)?;
                assert!(recover(
                    &mut d.scheduled,
                    &current,
                    true,
                    opened,
                    opened + 100_000
                )?);
                Ok(true)
            })
            .await
            .unwrap();
        let listed = f.client.scheduled_messages().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].status, ScheduledStatus::Pending);
        assert!(!listed[0].overdue);
        f.finish().await;
    }
}
