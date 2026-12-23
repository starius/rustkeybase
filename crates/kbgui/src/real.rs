//! [`Backend`] on top of `kbcore::client::Client`.

use std::sync::Arc;

use iced::futures::stream;
use kbcore::client as kc;
use kbcore::conn::ConnState;
use kbcore::vault as kv;
use tokio::sync::broadcast::error::RecvError;

use crate::backend::*;
use crate::scheduled::*;

pub struct RealBackend {
    /// `Err` when there is no usable data directory.
    client: Result<kc::Client, String>,
}

impl RealBackend {
    /// An independent client for one account slot. Its encrypted cache is a sibling of
    /// this vault, so account slots never share credentials or message-cache state.
    pub fn for_vault(path: std::path::PathBuf) -> Self {
        Self { client: Ok(kc::Client::new(path)) }
    }

    /// Run `f` with a clone of the client, converting (and logging) errors.
    #[track_caller]
    fn with<T, F, Fut>(&self, f: F) -> BoxFuture<T>
    where
        T: Send + 'static,
        F: FnOnce(kc::Client) -> Fut + Send + 'static,
        Fut: Future<Output = kbcore::Result<T>> + Send + 'static,
    {
        let client = self.client.clone();
        let at = std::panic::Location::caller();
        Box::pin(async move {
            let c = client.map_err(BackendError)?;
            f(c).await.map_err(|e| backend_err(at, e))
        })
    }
}

/// Log a failed backend call (named by its line in this file) and convert the error.
fn backend_err(at: &std::panic::Location, e: kbcore::Error) -> BackendError {
    kbcore::log::failed(module_path!(), &format!("backend call at real.rs:{}", at.line()), &e);
    BackendError(e.to_string())
}

fn inbox_err(at: &std::panic::Location, error: kbcore::Error) -> InboxError {
    let retryable = !matches!(error, kbcore::Error::AccountUnavailable | kbcore::Error::DeviceRevoked);
    InboxError { error: backend_err(at, error), retryable }
}

fn checked_send_result(result: kbcore::Result<kc::ChatMessage>) -> kbcore::Result<SendOutcome> {
    match result {
        Ok(sent) => Ok(SendOutcome::Sent(Box::new(message(sent)))),
        Err(kbcore::Error::MessageTooLong) => Ok(SendOutcome::TooLong),
        Err(kbcore::Error::ReplyUnavailable) => Ok(SendOutcome::ReplyUnavailable),
        Err(kbcore::Error::ExplodingBotUnsupported) => Ok(SendOutcome::ExplodingBotUnsupported),
        Err(error) => Err(error),
    }
}

fn conn(c: ConnState) -> Connection {
    match c {
        ConnState::Connecting => Connection::Connecting,
        ConnState::Connected => Connection::Connected,
        ConnState::Offline => Connection::Offline,
    }
}

fn summary(s: kc::ConvSummary) -> ConvSummary {
    ConvSummary {
        id: ConvId(s.id),
        name: s.name,
        snippet: s.snippet,
        snippet_warning: s.snippet_warning,
        unread: s.unread,
        unread_count: s.unread_count,
        unread_total: s.unread_total,
        muted: s.muted,
        notifications: s.notifications,
        hidden: s.hidden,
        left: s.left,
        read_upto: s.read_upto,
        max_id: s.max_msgid,
        last_ts: s.last_ts,
        is_team: s.is_team,
        channel: s.channel,
        headline: s.headline,
        participants: s.participants,
        reset: s.reset,
        public: s.public,
        finalized_by: s.finalized_by,
        superseded_by: s.superseded_by.map(ConvId),
        supersedes: s.supersedes.map(ConvId),
        retention: s.retention,
        error: s.error,
    }
}

fn message(m: kc::ChatMessage) -> ChatMessage {
    ChatMessage {
        id: m.id,
        sender: m.sender,
        sender_device: m.sender_device,
        outbox_id: <[u8; 16]>::try_from(m.outbox_id.as_slice()).ok().map(OutboxId),
        ts: m.ts,
        body: match m.body {
            kc::MsgBody::Text(t) => Body::Text(t),
            kc::MsgBody::Placeholder(p) => Body::Placeholder(p),
            kc::MsgBody::Attachment(a) => Body::Attachment(attachment(a)),
            kc::MsgBody::Deleted => Body::Deleted,
            kc::MsgBody::Exploded { by } => Body::Exploded { by },
        },
        edited: m.edited,
        verification: match m.verification {
            kc::Verification::Verified => Verification::Verified,
            kc::Verification::Warning(w) => Verification::Warning(w),
        },
        reactions: m.reactions,
        reply_to: m.reply_to.map(|r| ReplyRef { id: r.id, parent: r.parent, warnings: r.warnings }),
        explode: m.explode,
        sender_is_bot: m.sender_is_bot,
        bot: m.bot,
    }
}

fn dims(d: Option<(i64, i64)>) -> Option<(u32, u32)> {
    d.and_then(|(w, h)| Some((u32::try_from(w).ok()?, u32::try_from(h).ok()?)))
}

fn attachment(a: kbcore::attachments::AttachmentMeta) -> Attachment {
    Attachment {
        filename: a.filename,
        title: a.title,
        size: a.size,
        mime_type: a.mime_type,
        dims: dims(a.dims),
        preview: a.preview.map(|p| dims(p.dims)),
        ready: a.ready,
    }
}

/// Run a transfer: `f` gets a progress callback; its result ends the stream. Progress is
/// reported per percent at most.
#[track_caller]
fn transfer<T, F, Fut>(client: Result<kc::Client, String>, f: F) -> TransferStream<T>
where
    T: Send + 'static,
    F: FnOnce(kc::Client, Box<dyn Fn(u64, u64) + Send + Sync>) -> Fut + Send + 'static,
    Fut: Future<Output = kbcore::Result<T>> + Send + 'static,
{
    let (tx, rx) = iced::futures::channel::mpsc::unbounded();
    let last = std::sync::atomic::AtomicU64::new(u64::MAX);
    let progress = Box::new(move |done: u64, total: u64| {
        let pct = done.saturating_mul(100) / total.max(1);
        if last.swap(pct, std::sync::atomic::Ordering::Relaxed) != pct {
            let _ = tx.unbounded_send(Transfer::Progress(done, total));
        }
    });
    let at = std::panic::Location::caller();
    let done = stream::once(async move {
        let r = match client {
            Ok(c) => f(c, progress).await.map_err(|e| backend_err(at, e)),
            Err(e) => Err(BackendError(e)),
        };
        Transfer::Done(r)
    });
    Box::pin(stream::select(rx, done))
}

fn messages(v: Vec<kc::ChatMessage>) -> Vec<ChatMessage> {
    v.into_iter().map(message).collect()
}

async fn schedule_snapshot(client: &kc::Client) -> kbcore::Result<ScheduleSnapshot> {
    Ok(ScheduleSnapshot { messages: client.scheduled_messages().await?,
        receipts: client.scheduled_receipts().await?, policy: client.scheduled_overdue_policy().await? })
}

/// Group a hex fingerprint as `94AA 3A5B ...`.
fn fingerprint(hex: &str) -> String {
    let up = hex.to_uppercase();
    up.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(" ")
}

fn profile(id: &kbcore::identify::Identity) -> Profile {
    let proofs = id
        .proofs
        .iter()
        .map(|r| {
            let status = match &r.result {
                Some(Ok(())) => ProofStatus::Ok,
                Some(Err(e)) if e.status == kbcore::pvl::ProofStatus::UNCHECKED => ProofStatus::Unchecked(e.desc.clone()),
                // Temporary failures (network, DNS): not a verdict on the proof.
                Some(Err(e)) if e.status.is_soft() => ProofStatus::Unchecked(format!("Couldn't check: {}", e.desc)),
                Some(Err(e)) => ProofStatus::Failed(e.desc.clone()),
                None => ProofStatus::Unchecked("not checked".into()),
            };
            // The official tracker: the follow diff, else the remote diff, when it says something.
            let diff = [&r.diff, &r.remote_diff]
                .into_iter()
                .flatten()
                .find(|d| d.breaks_tracking())
                .or_else(|| [&r.diff, &r.remote_diff].into_iter().flatten().find(|d| !d.same_as_tracked()));
            ProofRow {
                service: r.kind.service().to_string(),
                value: r.kind.value().to_string(),
                url: r.human_url.clone(),
                status,
                note: id.following_since.and(diff.map(|d| d.text())),
                breaks: r.breaks(),
            }
        })
        .collect();
    let mut crypto = id.crypto.clone();
    if let Some(s) = &id.stellar {
        crypto.push(("stellar".into(), s.clone()));
    }
    Profile {
        username: id.username.clone(),
        full_name: id.profile.full_name.clone(),
        bio: id.profile.bio.clone(),
        location: id.profile.location.clone(),
        proofs,
        pgp: id.pgp_keys.iter().map(|(_, fp)| fingerprint(fp)).collect(),
        crypto,
        devices: id.devices.iter().filter(|d| d.active).map(|d| (d.name.clone(), d.typ.clone())).collect(),
        following: id.following_since.is_some(),
        following_since: id.following_since.map(|t| t * 1000),
        problems: if id.broken() { id.problems() } else { Vec::new() },
    }
}

impl Backend for RealBackend {
    fn recovery_write_failed(&self) -> bool { self.client.as_ref().is_ok_and(kc::Client::recovery_write_failed) }
    fn acknowledge_recovery_failure(&self) { if let Ok(client) = &self.client { client.acknowledge_recovery_failure(); } }
    fn recovered_work(&self) -> Result<RecoverySnapshot, BackendError> {
        self.client.as_ref().map_err(|e| BackendError(e.clone()))?
            .recovered_work().map_err(|e| backend_err(std::panic::Location::caller(), e))
    }

    fn checkpoint_recovery(&self, snapshot: RecoverySnapshot) -> BoxFuture<()> {
        // Capture and admit into this account's current Store now, not after a
        // deferred task might run beneath another lock/unlock lifecycle.
        let request = self.client.as_ref().map(|c| c.checkpoint_recovery(snapshot)).map_err(Clone::clone);
        Box::pin(async move { request.map_err(BackendError)?.await.map_err(|e| backend_err(std::panic::Location::caller(), e)) })
    }
    fn schedule_snapshot(&self) -> BoxFuture<ScheduleSnapshot> {
        self.with(|c| async move { schedule_snapshot(&c).await })
    }

    fn schedule_action(&self, action: ScheduleAction) -> BoxFuture<ScheduleCommit> {
        self.with(move |c| async move {
            match action {
                ScheduleAction::Create { conv, draft, at } => { c.schedule_message(&conv.0, &draft, at).await?; }
                ScheduleAction::Update { id, revision, draft, at } => { c.update_scheduled_message(id, revision, &draft, at).await?; }
                ScheduleAction::Cancel(id, revision) => c.cancel_scheduled_message(id, revision).await?,
                ScheduleAction::Forget(id, revision) => c.forget_scheduled_message(id, revision).await?,
                ScheduleAction::SendNow(id, revision) => { c.send_scheduled_now(id, revision).await?; }
                ScheduleAction::Retry(id, revision) => { c.retry_scheduled_message(id, revision).await?; }
                ScheduleAction::Policy(policy) => c.set_scheduled_overdue_policy(policy).await?,
            }
            // The mutation above has already been saved. A failed refresh must retain
            // that acknowledgement rather than invite a second Create with a new id.
            let snapshot = match schedule_snapshot(&c).await {
                Ok(snapshot) => Some(snapshot),
                Err(error) => {
                    kbcore::log::failed(module_path!(), "refreshing scheduled messages after saving", &error);
                    None
                }
            };
            Ok(ScheduleCommit { snapshot })
        })
    }

    fn schedule_poll(&self) -> BoxFuture<SchedulePoll> {
        self.with(|c| async move {
            let result = c.poll_scheduled().await?;
            Ok(SchedulePoll { changed: result.changed, sent: result.sent.map(|s| (s.receipt, message(s.message))) })
        })
    }

    fn schedule_notified(&self, id: ScheduledId) -> BoxFuture<()> {
        self.with(move |c| async move { c.mark_scheduled_notified(id).await })
    }

    fn schedule_ack(&self, id: ScheduledId) -> BoxFuture<()> {
        self.with(move |c| async move { c.acknowledge_scheduled(id).await })
    }

    fn prepare_team_join(&self, input: Secret) -> BoxFuture<JoinPreview> {
        self.with(move |c| async move {
            let p = c.prepare_team_join(&input).await?;
            Ok(JoinPreview { name: p.name().into(), inviter: p.inviter().map(str::to_string), invitation: p.is_invitation(), open: p.is_open(), already_member: p.already_member(), prepared: Some(p) })
        })
    }

    fn accept_team_join(&self, preview: JoinPreview) -> BoxFuture<JoinOutcome> {
        self.with(move |c| async move {
            let prepared = preview.prepared.ok_or_else(|| kbcore::Error::Team("The invitation belongs to another backend. Open it again.".into()))?;
            let o = c.accept_team_join(prepared).await?;
            Ok(JoinOutcome { name: o.name, state: o.state, conversation: o.conversation.map(summary), verification_error: o.verification_error })
        })
    }

    fn vault_state(&self) -> BoxFuture<VaultState> {
        self.with(|c| async move {
            Ok(match c.vault_state_checked()? {
                kc::VaultPresence::Missing => VaultState::Missing,
                kc::VaultPresence::Locked => VaultState::Locked,
            })
        })
    }

    fn create_vault(&self, password: Secret) -> BoxFuture<()> {
        self.with(|c| async move { c.create_vault(&password).await })
    }

    fn unlock(&self, password: Secret) -> BoxFuture<Option<Account>> {
        self.with(|c| async move {
            Ok(c.unlock(&password).await?.map(|a| Account { username: a.username }))
        })
    }

    fn login(&self, username: String, paper_key: Secret, device_name: Option<String>) -> BoxFuture<Account> {
        self.with(|c| async move {
            let mode = match device_name {
                Some(n) => kc::LoginMode::Provision(n),
                None => kc::LoginMode::PaperOnly,
            };
            let a = c.login(&username, &paper_key, mode).await?;
            Ok(Account { username: a.username })
        })
    }

    fn device_login(&self, username: String, device_name: String, phone: bool) -> BoxFuture<DeviceLogin> {
        self.with(move |c| async move {
            let other = if phone { kc::OtherDevice::Phone } else { kc::OtherDevice::Computer };
            let dl = c.start_device_login(&username, &device_name, other).await?;
            Ok(DeviceLogin(Arc::new(RealDeviceLogin { c, dl })))
        })
    }

    fn username_availability(&self, username: String) -> BoxFuture<Availability> {
        self.with(move |c| async move { c.username_availability(&username).await })
    }

    fn signup(&self, username: String, device_name: String) -> BoxFuture<Account> {
        self.with(move |c| async move {
            let a = c.signup(&username, None, &device_name).await?;
            Ok(Account { username: a.username })
        })
    }

    fn create_paper_key(&self) -> BoxFuture<CreatedPaperKey> {
        self.with(|c| async move {
            let k = c.create_paper_key().await?;
            Ok(CreatedPaperKey { id: k.device_id().into(), phrase: Secret::new(k.phrase().into()) })
        })
    }

    fn paper_key_prompt(&self) -> BoxFuture<bool> {
        self.with(|c| async move { c.paper_key_prompt().await })
    }

    fn paper_key_prompt_done(&self, saved: Option<String>) -> BoxFuture<()> {
        self.with(move |c| async move { c.paper_key_prompt_done(saved.as_deref()).await })
    }

    fn finish_login(&self) -> BoxFuture<Option<Account>> {
        self.with(|c| async move { Ok(c.finish_pending().await?.map(|a| Account { username: a.username })) })
    }

    fn pending_login(&self) -> BoxFuture<Option<Account>> {
        self.with(|c| async move { Ok(c.pending_login().await?.map(|a| Account { username: a.username })) })
    }

    fn device(&self) -> BoxFuture<DeviceInfo> {
        self.with(|c| async move {
            let d = c.device().await?;
            Ok(DeviceInfo { name: d.name, paper_only: d.paper_only, pending: d.pending })
        })
    }

    fn logout_checked(&self, recovery: Option<String>) -> BoxFuture<()> {
        // Construct now so the core request captures this unlocked session, even if
        // the GUI task is first polled after a lock/unlock cycle.
        let request = self.client.as_ref().map(|c| c.logout_checked(recovery)).map_err(Clone::clone);
        let at = std::panic::Location::caller();
        Box::pin(async move { request.map_err(BackendError)?.await.map_err(|e| backend_err(at, e)) })
    }

    fn logout_safety(&self) -> BoxFuture<LogoutSafety> {
        self.with(|c| async move { c.logout_safety().await })
    }

    fn lock(&self) -> BoxFuture<()> {
        self.with(|c| async move {
            c.lock().await;
            Ok(())
        })
    }

    fn vault_write_failed(&self) -> bool {
        self.client.as_ref().is_ok_and(kc::Client::vault_write_failed)
    }

    fn device_revocation(&self) -> Option<u64> {
        self.client.as_ref().ok().and_then(kc::Client::device_revocation)
    }

    fn wait_revoked_device(&self, token: u64) -> BoxFuture<()> {
        self.with(move |c| async move { c.wait_revoked_device(token).await })
    }

    fn forget_revoked_device(&self, token: u64) -> BoxFuture<()> {
        self.with(move |c| async move { c.forget_revoked_device(token).await })
    }

    fn revocations(&self) -> RevocationStream {
        let Ok(c) = &self.client else { return Box::pin(stream::empty()) };
        let (c, rx) = (c.clone(), c.subscribe());
        Box::pin(stream::unfold((c, rx, None), |(c, mut rx, last)| async move {
            loop {
                if let Some(token) = c.device_revocation() && last != Some(token) {
                    return Some((token, (c, rx, Some(token))));
                }
                match rx.recv().await {
                    Ok(_) | Err(RecvError::Lagged(_)) => {},
                    Err(RecvError::Closed) => return None,
                }
            }
        }))
    }

    fn unread_badges(&self) -> BoxFuture<Vec<kbcore::client::UnreadBadge>> {
        self.with(|client| async move { client.unread_badges().await })
    }

    fn inbox(&self) -> BoxFuture<Vec<ConvSummary>, InboxError> {
        let client = self.client.clone();
        let at = std::panic::Location::caller();
        Box::pin(async move {
            let client = client.map_err(|error| InboxError { error: BackendError(error), retryable: false })?;
            client.inbox().await.map(|inbox| inbox.into_iter().map(summary).collect())
                .map_err(|error| inbox_err(at, error))
        })
    }

    fn thread(&self, conv: ConvId) -> BoxFuture<(Vec<ChatMessage>, Option<MsgId>)> {
        self.with(|c| async move {
            let (v, cursor) = c.thread_page(&conv.0).await?;
            Ok((messages(v), cursor))
        })
    }

    fn thread_cached(&self, conv: ConvId) -> BoxFuture<Option<(Vec<ChatMessage>, Option<MsgId>)>> {
        self.with(|c| async move {
            Ok(c.thread_cached(&conv.0).await?.map(|(v, cursor)| (messages(v), cursor)))
        })
    }

    fn cache_status(&self) -> BoxFuture<CacheStatus> {
        self.with(|c| async move {
            let s = c.cache_status().await?;
            Ok(CacheStatus {
                enabled: s.enabled,
                bytes: s.bytes,
                conversations: s.conversations,
                messages: s.messages,
                cap: s.cap,
                full: s.full,
                full_since: s.full_since,
                vault: s.vault,
                dir: s.dir,
            })
        })
    }

    fn set_cache_enabled(&self, on: bool) -> BoxFuture<()> {
        self.with(move |c| async move { c.set_cache_enabled(on).await })
    }

    fn set_cache_cap(&self, cap: u64) -> BoxFuture<()> {
        self.with(move |c| async move { c.set_cache_cap(cap).await })
    }

    fn clear_cache(&self) -> BoxFuture<()> {
        self.with(|c| async move { c.clear_cache().await })
    }

    fn older(&self, conv: ConvId, before: MsgId) -> BoxFuture<(Vec<ChatMessage>, Option<MsgId>)> {
        self.with(move |c| async move {
            let (v, next) = c.older(&conv.0, before).await?;
            Ok((messages(v), next))
        })
    }

    fn newer(&self, conv: ConvId, after: MsgId) -> BoxFuture<(Vec<ChatMessage>, Option<MsgId>)> {
        self.with(move |c| async move {
            let (v, next) = c.newer(&conv.0, after).await?;
            Ok((messages(v), next))
        })
    }

    fn around(&self, conv: ConvId, id: MsgId) -> BoxFuture<(Vec<ChatMessage>, Option<MsgId>, Option<MsgId>)> {
        self.with(move |c| async move {
            let (v, older, newer) = c.around(&conv.0, id).await?;
            Ok((messages(v), older, newer))
        })
    }

    fn trim(&self, conv: ConvId, keep: Option<(MsgId, MsgId)>) -> BoxFuture<()> {
        self.with(move |c| async move { c.trim(&conv.0, keep.map(|(a, b)| a..=b)).await })
    }

    fn search(&self, conv: ConvId, query: Query, before: Option<MsgId>) -> SearchStream {
        let client = self.client.clone();
        let start = client.map_err(BackendError).and_then(|c| {
            let scan = c.scan(&conv.0, before).map_err(|e| backend_err(std::panic::Location::caller(), e))?;
            Ok((c, scan))
        });
        Box::pin(stream::unfold(Some(start), move |st| {
            let query = query.clone();
            async move {
                let (c, mut scan) = match st? {
                    Ok(x) => x,
                    Err(e) => return Some((Err(e), None)),
                };
                match c.scan_page(&mut scan).await {
                    Ok(None) => None,
                    Ok(Some(p)) => {
                        let hits = p.messages.into_iter().filter(|m| query.matches(m)).collect();
                        let page = SearchPage { hits: messages(hits), scanned: p.raw, oldest: p.oldest, next: p.next };
                        Some((Ok(page), Some(Ok((c, scan)))))
                    }
                    Err(e) => Some((Err(backend_err(std::panic::Location::caller(), e)), None)),
                }
            }
        }))
    }

    fn search_all(&self, query: Query, plan: Option<AllPlan>, limit: usize) -> AllStream {
        match self.client.clone() {
            Ok(c) => all_stream(AllSource(c), query, plan, limit),
            Err(e) => Box::pin(stream::once(async move { AllEvent::Error(e) })),
        }
    }

    fn checked_send(&self, conv: ConvId, outbox_id: OutboxId, text: String,
        reply_to: Option<MsgId>, lifetime: Option<u64>) -> BoxFuture<SendOutcome> {
        let text = Secret::new(text);
        self.with(move |client| async move {
            let result = match lifetime {
                Some(seconds) => client.send_exploding(&conv.0, outbox_id.0, &text, reply_to, seconds).await,
                None => client.send(&conv.0, outbox_id.0, &text, reply_to).await,
            };
            checked_send_result(result)
        })
    }

    fn send(&self, conv: ConvId, outbox_id: OutboxId, text: String, reply_to: Option<MsgId>) -> BoxFuture<ChatMessage> {
        let text = Secret::new(text);
        self.with(move |c| async move { Ok(message(c.send(&conv.0, outbox_id.0, &text, reply_to).await?)) })
    }

    fn send_exploding(
        &self,
        conv: ConvId,
        outbox_id: OutboxId,
        text: String,
        reply_to: Option<MsgId>,
        lifetime: u64,
    ) -> BoxFuture<ChatMessage> {
        let text = Secret::new(text);
        self.with(move |c| async move {
            Ok(message(c.send_exploding(&conv.0, outbox_id.0, &text, reply_to, lifetime).await?))
        })
    }

    fn outgoing_deadlines(&self, requested: Vec<(ConvId, OutboxId)>, forget: Vec<(ConvId, OutboxId)>) -> BoxFuture<Vec<OutgoingDeadline>> {
        self.with(move |c| async move {
            let requested: Vec<_> = requested.into_iter().map(|(conv, id)| (conv.0, id.0)).collect();
            let forget: Vec<_> = forget.into_iter().map(|(conv, id)| (conv.0, id.0)).collect();
            Ok(c.outgoing_deadlines(&requested, &forget).await?.into_iter().map(|(conv, id, deadline)| (ConvId(conv), OutboxId(id), deadline)).collect())
        })
    }

    fn edit(&self, conv: ConvId, id: MsgId, text: String) -> BoxFuture<Vec<ChatMessage>> {
        self.with(move |c| async move { Ok(messages(c.edit(&conv.0, id, &text).await?)) })
    }

    fn delete(&self, conv: ConvId, id: MsgId) -> BoxFuture<Vec<ChatMessage>> {
        self.with(move |c| async move { Ok(messages(c.delete(&conv.0, id).await?)) })
    }

    fn react(&self, conv: ConvId, id: MsgId, emoji: String) -> BoxFuture<Vec<ChatMessage>> {
        self.with(move |c| async move { Ok(messages(c.react(&conv.0, id, &emoji).await?)) })
    }

    fn typing(&self, conv: ConvId, typing: bool) -> BoxFuture<()> {
        self.with(move |c| async move { c.typing(&conv.0, typing).await })
    }

    fn notify_level(&self) -> BoxFuture<NotifyLevel> {
        self.with(|c| async move {
            Ok(match c.notify_level().await? {
                kv::NotifyLevel::Full => NotifyLevel::Full,
                kv::NotifyLevel::SenderOnly => NotifyLevel::SenderOnly,
                kv::NotifyLevel::Off => NotifyLevel::Off,
            })
        })
    }

    fn avatars(&self, teams: bool, names: Vec<String>) -> BoxFuture<Vec<(String, Option<Image>)>> {
        self.with(move |c| async move {
            Ok(c.avatars(teams, names)
                .await?
                .into_iter()
                .map(|(n, i)| (n, i.map(|(width, height, rgba)| Image { width, height, rgba })))
                .collect())
        })
    }

    fn avatars_shown(&self) -> BoxFuture<bool> {
        self.with(|c| async move { c.avatars_shown().await })
    }

    fn set_avatars_shown(&self, on: bool) -> BoxFuture<()> {
        self.with(move |c| async move { c.set_avatars_shown(on).await })
    }

    fn recent_emoji(&self) -> BoxFuture<Vec<String>> {
        self.with(|c| async move { c.recent_emoji().await })
    }

    fn emoji_used(&self, name: String) -> BoxFuture<()> {
        self.with(move |c| async move { c.emoji_used(&name).await })
    }

    fn set_notify_level(&self, level: NotifyLevel) -> BoxFuture<()> {
        let l = match level {
            NotifyLevel::Full => kv::NotifyLevel::Full,
            NotifyLevel::SenderOnly => kv::NotifyLevel::SenderOnly,
            NotifyLevel::Off => kv::NotifyLevel::Off,
        };
        self.with(move |c| async move { c.set_notify_level(l).await })
    }

    fn bot_commands(&self, conv: ConvId) -> BoxFuture<BotCommands> {
        self.with(move |c| async move {
            let b = c.bot_commands(&conv.0).await?;
            Ok(BotCommands {
                commands: b
                    .commands
                    .into_iter()
                    .map(|cmd| BotCommand {
                        listening: !b.disabled.contains(&cmd.bot),
                        bot: cmd.bot,
                        name: cmd.name,
                        description: cmd.description,
                        usage: cmd.usage,
                        help: cmd.extended,
                    })
                    .collect(),
                aliases: b.aliases,
            })
        })
    }

    fn mark_read(&self, conv: ConvId, upto: MsgId) -> BoxFuture<()> {
        self.with(move |c| async move { c.mark_read(&conv.0, upto).await })
    }

    fn mark_unread(&self, conv: ConvId, from: MsgId) -> BoxFuture<()> {
        self.with(move |c| async move { c.mark_unread(&conv.0, from).await })
    }

    fn search_users(&self, query: String) -> BoxFuture<Vec<UserHit>> {
        self.with(move |c| async move {
            Ok(c.search_users(&query)
                .await?
                .into_iter()
                .map(|h| UserHit { username: h.username, full_name: h.full_name })
                .collect())
        })
    }

    fn new_conversation(&self, usernames: Vec<String>) -> BoxFuture<ConvSummary> {
        self.with(move |c| async move { Ok(summary(c.new_conversation(&usernames).await?)) })
    }

    fn find_conversation(&self, usernames: Vec<String>) -> BoxFuture<Option<ConvSummary>> {
        self.with(move |c| async move { Ok(c.find_conversation(&usernames).await?.map(summary)) })
    }

    fn user_display_names(&self, usernames: Vec<String>) -> BoxFuture<Vec<UserHit>> {
        self.with(move |c| async move {
            Ok(c.user_display_names(&usernames).await?.into_iter().map(|(username, name)| UserHit {
                username, full_name: (!name.is_empty()).then_some(name),
            }).collect())
        })
    }

    fn attachment_preview(&self, conv: ConvId, id: MsgId) -> BoxFuture<Image> {
        self.with(move |c| async move {
            let data = c.attachment_preview(&conv.0, id).await?;
            let (width, height, rgba) = kbcore::attachments::decode_preview(data).await?;
            Ok(Image { width, height, rgba })
        })
    }

    fn download(&self, conv: ConvId, id: MsgId, dest: std::path::PathBuf, mode: SaveMode) -> TransferStream<std::path::PathBuf> {
        transfer(self.client.clone(), move |c, progress| async move {
            Ok(c.download_attachment(&conv.0, id, &dest, mode, &*progress).await?.1)
        })
    }

    fn upload(&self, conv: ConvId, outbox_id: OutboxId, path: std::path::PathBuf, title: String, expected: FileVersion) -> TransferStream<ChatMessage> {
        transfer(self.client.clone(), move |c, progress| async move {
            Ok(message(c.upload_attachment_versioned(&conv.0, outbox_id.0, &path, &title, &*progress, expected).await?))
        })
    }

    fn team_info(&self, team: String) -> BoxFuture<TeamInfo> {
        self.with(move |c| async move {
            let t = c.team_info(&team).await?;
            Ok(TeamInfo {
                name: t.name,
                description: t.description,
                my_role: t.my_role,
                failed_change: t.failed_change,
                pending_change: t.pending_change,
                subteams: t.subteams,
                implicit_admin: t.implicit_admin,
                warning: t.audit_warning,
                members: t.members.into_iter().map(|m| TeamMember {
                    username: m.username, role: m.role, user_version: m.user_version, role_seqno: m.role_seqno,
                }).collect(),
            })
        })
    }

    fn channel_members(&self, conv: ConvId) -> BoxFuture<Vec<TeamMember>> {
        self.with(move |c| async move {
            Ok(c.channel_members(&conv.0).await?.into_iter().map(|member| TeamMember {
                username: member.username, role: member.role, user_version: member.user_version, role_seqno: member.role_seqno,
            }).collect())
        })
    }

    fn create_team(&self, name: String) -> BoxFuture<ConvSummary> {
        self.with(move |c| async move { Ok(summary(c.create_team(&name).await?)) })
    }

    fn add_member(&self, team: String, username: String, role: String) -> BoxFuture<()> {
        self.with(move |c| async move { c.add_member(&team, &username, &role).await })
    }

    fn remove_member(&self, team: String, member: TeamMember) -> BoxFuture<()> {
        self.with(move |c| async move {
            let member = kbcore::client::TeamMember {
                username: member.username, role: member.role, user_version: member.user_version, role_seqno: member.role_seqno,
            };
            c.remove_member_if_unchanged(&team, &member).await
        })
    }

    fn set_role(&self, team: String, member: TeamMember, role: String) -> BoxFuture<()> {
        self.with(move |c| async move {
            let member = kbcore::client::TeamMember {
                username: member.username, role: member.role, user_version: member.user_version, role_seqno: member.role_seqno,
            };
            c.set_role_if_unchanged(&team, &member, &role).await
        })
    }

    fn leave_team(&self, team: String) -> BoxFuture<()> {
        self.with(move |c| async move { c.leave_team(&team).await })
    }

    fn dismiss_failed_change(&self, team: String) -> BoxFuture<()> {
        self.with(move |c| async move { c.dismiss_failed_change(&team).await })
    }

    fn retry_change(&self, team: String) -> BoxFuture<()> {
        self.with(move |c| async move { c.retry_change(&team).await })
    }

    fn set_team_description(&self, team: String, text: String) -> BoxFuture<()> {
        self.with(move |c| async move { c.set_team_description(&team, &text).await })
    }

    fn channels(&self, team: String) -> BoxFuture<Vec<ChannelInfo>> {
        self.with(move |c| async move {
            Ok(c.channels(&team)
                .await?
                .into_iter()
                .map(|ch| ChannelInfo { conv: ConvId(ch.conv), name: ch.name, headline: ch.headline, joined: ch.joined })
                .collect())
        })
    }

    fn create_channel(&self, team: String, name: String, description: String) -> BoxFuture<CreationOutcome> {
        self.with(move |c| async move {
            let outcome = c.create_channel(&team, &name, &description).await?;
            Ok(CreationOutcome {
                id: ConvId(outcome.id), conversation: outcome.conversation.map(summary), warning: outcome.warning,
            })
        })
    }

    fn join_channel(&self, conv: ConvId) -> BoxFuture<ConvSummary> {
        self.with(move |c| async move { Ok(summary(c.join_channel(&conv.0).await?)) })
    }

    fn leave_channel(&self, conv: ConvId) -> BoxFuture<()> {
        self.with(move |c| async move { c.leave_conversation(&conv.0).await })
    }

    fn set_headline(&self, conv: ConvId, text: String) -> BoxFuture<ConvSummary> {
        self.with(move |c| async move { Ok(summary(c.set_headline(&conv.0, &text).await?)) })
    }

    fn set_muted(&self, conv: ConvId, muted: bool) -> BoxFuture<ConvSummary> {
        self.with(move |c| async move { Ok(summary(c.set_muted(&conv.0, muted).await?)) })
    }

    fn set_chat_notifications(&self, conv: ConvId, settings: ChatNotifications) -> BoxFuture<ConvSummary> {
        self.with(move |c| async move { Ok(summary(c.set_chat_notifications(&conv.0, settings).await?)) })
    }

    fn set_hidden(&self, conv: ConvId, hidden: bool) -> BoxFuture<ConvSummary> {
        self.with(move |c| async move { Ok(summary(c.set_hidden(&conv.0, hidden).await?)) })
    }

    fn profile(&self, username: String, background: bool) -> BoxFuture<Profile> {
        self.with(move |c| async move {
            let mode = if background { kc::IdentifyMode::Background } else { kc::IdentifyMode::Profile };
            Ok(profile(&*c.identify(&username, mode).await?))
        })
    }

    fn follow_counts(&self, username: String) -> BoxFuture<FollowCounts> {
        self.with(move |client| async move { client.follow_counts(&username).await })
    }

    fn follow_list(&self, username: String, direction: FollowDirection) -> BoxFuture<Vec<FollowUser>> {
        self.with(move |client| async move { client.follow_list(&username, direction).await })
    }

    fn following_usernames(&self) -> BoxFuture<Vec<String>> {
        self.with(move |client| async move { client.following_usernames().await })
    }

    fn own_full_name(&self) -> BoxFuture<String> {
        self.with(|c| async move { c.own_full_name().await })
    }

    fn set_full_name(&self, name: String) -> BoxFuture<()> {
        self.with(move |c| async move { c.set_full_name(&name).await })
    }

    fn follow(&self, username: String, follow: bool) -> BoxFuture<Profile> {
        self.with(move |c| async move {
            let id = if follow { c.follow(&username).await? } else { c.unfollow(&username).await? };
            Ok(profile(&id))
        })
    }

    fn devices(&self) -> BoxFuture<Vec<DeviceRow>> {
        self.with(|c| async move {
            Ok(c.devices()
                .await?
                .into_iter()
                .map(|d| DeviceRow {
                    id: d.id,
                    name: d.name,
                    typ: d.typ,
                    active: d.active,
                    unconfirmed: d.unconfirmed,
                    revocation_pending: d.revocation_pending,
                    added: d.added * 1000,
                    revoked: d.revoked.map(|t| t * 1000),
                    last_used: d.last_used.map(|t| t * 1000),
                    current: d.current,
                })
                .collect())
        })
    }

    fn revoke_device(&self, id: String) -> BoxFuture<()> {
        self.with(move |c| async move { c.revoke_device(&id).await })
    }

    fn add_device_readiness(&self) -> BoxFuture<AddReadiness> {
        self.with(|c| async move {
            Ok(match c.add_device_readiness().await? {
                kc::AddDeviceReadiness::Ready => AddReadiness::Ready,
                kc::AddDeviceReadiness::NeedSecret { changed, random_password, fetch_failed } => {
                    AddReadiness::NeedSecret { changed, random_password, fetch_failed }
                }
            })
        })
    }

    fn enter_keybase_password(&self, password: Secret) -> BoxFuture<()> {
        self.with(move |c| async move { c.enter_keybase_password(&password).await })
    }

    fn has_random_password(&self) -> BoxFuture<bool> {
        self.with(|c| async move { c.has_random_password().await })
    }

    fn add_device(&self, phone: bool) -> BoxFuture<AddDevice> {
        self.with(move |c| async move {
            let other = if phone { kc::OtherDevice::Phone } else { kc::OtherDevice::Computer };
            let ad = c.start_add_device(other).await?;
            Ok(AddDevice(Arc::new(RealAddDevice { c, ad })))
        })
    }

    fn events(&self) -> EventStream {
        let Ok(c) = &self.client else { return Box::pin(stream::empty()) };
        // Subscribe before reading the snapshot so a concurrent deletion
        // cannot fall through. Replay locally without flooding the broadcast.
        Box::pin(stream::unfold((c.clone(), c.subscribe(), None), |(c, mut rx, replay)| async move {
            let mut replay = match replay {
                Some(pending) => pending,
                None => c.history_cutoffs().await,
            };
            if let Some((id, upto)) = replay.pop() {
                return Some((Event::HistoryDeleted(ConvId(id), upto), (c, rx, Some(replay))));
            }
            let ev = match rx.recv().await {
                Ok(kc::Event::NewMessage(id, m)) => Event::NewMessage(ConvId(id), message(m)),
                Ok(kc::Event::Changed(id, m)) => Event::Changed(ConvId(id), message(m)),
                Ok(kc::Event::HistoryDeleted(id, upto)) => Event::HistoryDeleted(ConvId(id), upto),
                Ok(kc::Event::ThreadStale(id)) => Event::ThreadStale(ConvId(id)),
                Ok(kc::Event::Unread(id, n)) => Event::Unread(ConvId(id), n),
                Ok(kc::Event::UnreadTotal(id, n)) => Event::UnreadTotal(ConvId(id), n),
                Ok(kc::Event::Typing { conv, username, typing }) => Event::Typing(ConvId(conv), username, typing),
                Ok(kc::Event::ConvUpdated(s)) => Event::ConvUpdated(summary(s)),
                Ok(kc::Event::Policy { conv, muted, notifications }) => Event::Policy { conv: ConvId(conv), muted, notifications },
                Ok(kc::Event::ConvMetadataUpdated(s)) => Event::ConvMetadataUpdated(summary(s)),
                Ok(kc::Event::Connection(s)) => Event::Connection(conn(s)),
                Ok(kc::Event::TeamWarning { team, message }) => Event::TeamWarning(format!("{team}: {message}")),
                Ok(kc::Event::TeamWarningCleared { team, message }) => Event::TeamWarningCleared(format!("{team}: {message}")),
                Ok(kc::Event::DeviceRevoked { store_id }) => Event::DeviceRevoked(store_id),
                Err(RecvError::Lagged(_)) => return Some((Event::Resync, (c, rx, None))),
                Err(RecvError::Closed) => return None,
            };
            Some((ev, (c, rx, Some(replay))))
        }))
    }
}

struct RealDeviceLogin {
    c: kc::Client,
    dl: kc::DeviceLogin,
}

impl DeviceLoginOps for RealDeviceLogin {
    fn phrase(&self) -> &str {
        self.dl.phrase()
    }

    fn enter_phrase(&self, phrase: Secret) -> BoxFuture<()> {
        let dl = self.dl.clone();
        Box::pin(async move { dl.enter_phrase(&phrase).await.map_err(|e| BackendError(e.to_string())) })
    }

    fn finish(&self) -> BoxFuture<Account> {
        let (c, dl) = (self.c.clone(), self.dl.clone());
        Box::pin(async move {
            let a = c.finish_device_login(&dl).await.map_err(|e| BackendError(e.to_string()))?;
            Ok(Account { username: a.username })
        })
    }

    fn cancel(&self) {
        self.dl.cancel()
    }
}

struct RealAddDevice {
    c: kc::Client,
    ad: kc::AddDevice,
}

fn new_device(i: kc::NewDeviceInfo) -> NewDevice {
    NewDevice { name: i.name, typ: i.typ }
}

impl AddDeviceOps for RealAddDevice {
    fn phrase(&self) -> &str {
        self.ad.phrase()
    }

    fn enter_phrase(&self, phrase: Secret) -> BoxFuture<()> {
        let ad = self.ad.clone();
        Box::pin(async move { ad.enter_phrase(&phrase).await.map_err(|e| BackendError(e.to_string())) })
    }

    fn hello(&self) -> BoxFuture<NewDevice> {
        let (c, ad) = (self.c.clone(), self.ad.clone());
        Box::pin(async move { c.add_device_hello(&ad).await.map(new_device).map_err(|e| BackendError(e.to_string())) })
    }

    fn finish(&self, approve: bool) -> BoxFuture<NewDevice> {
        let (c, ad) = (self.c.clone(), self.ad.clone());
        Box::pin(async move {
            c.add_device_finish(&ad, approve).await.map(new_device).map_err(|e| BackendError(e.to_string()))
        })
    }

    fn cancel(&self) {
        self.ad.cancel()
    }
}

/// The client as the source of the search across all conversations, with its hits as the GUI
/// shows messages.
struct AllSource(kc::Client);

impl kbcore::search::all::Source for AllSource {
    type Msg = ChatMessage;
    type Scan = kc::Scan;

    async fn targets(&self) -> kbcore::Result<Vec<kbcore::search::all::Target>> {
        self.0.search_targets().await
    }

    fn open(&self, conv: &str, cursor: AllCursor, carry: &[kbcore::search::all::Carried]) -> kbcore::Result<kc::Scan> {
        self.0.scan_quiet(conv, cursor, carry)
    }

    fn carry(&self, scan: &kc::Scan) -> Vec<kbcore::search::all::Carried> {
        scan.carried()
    }

    async fn cached(&self, scan: &mut kc::Scan, q: &Query) -> kbcore::Result<kbcore::search::all::Step<ChatMessage>> {
        use kbcore::search::all::Step;
        Ok(match self.0.cached(scan, q).await? {
            Step::Page(p) => Step::Page(gui_page(p)),
            Step::Server => Step::Server,
        })
    }

    async fn online(&self, scan: &mut kc::Scan, q: &Query) -> kbcore::Result<Option<kbcore::search::all::Page<ChatMessage>>> {
        Ok(self.0.online(scan, q).await?.map(gui_page))
    }
}

fn gui_page(p: kbcore::search::all::Page<kc::ChatMessage>) -> kbcore::search::all::Page<ChatMessage> {
    kbcore::search::all::Page { hits: messages(p.hits), scanned: p.scanned, oldest: p.oldest, next: p.next }
}

#[cfg(test)]
mod send_size_tests {
    use super::*;

    #[test]
    fn definitive_account_failures_keep_their_startup_retry_classification() {
        let at = std::panic::Location::caller();
        for error in [kbcore::Error::AccountUnavailable, kbcore::Error::DeviceRevoked] {
            assert!(!inbox_err(at, error).retryable);
        }
        for error in [kbcore::Error::Login("account deleted".into()), kbcore::Error::Decode("device revoked".into())] {
            assert!(inbox_err(at, error).retryable, "untyped failure text must not stop retries");
        }
    }

    #[test]
    fn an_unsupported_exploding_bot_is_a_definitive_local_rejection() {
        assert!(matches!(checked_send_result(Err(kbcore::Error::ExplodingBotUnsupported)), Ok(SendOutcome::ExplodingBotUnsupported)));
        let remote = kbcore::Error::Decode("exploding messages for bots are not supported".into());
        assert!(matches!(checked_send_result(Err(remote)), Err(kbcore::Error::Decode(_))));
    }

    #[test]
    fn an_unavailable_reply_is_returned_as_a_definitive_local_rejection() {
        assert!(matches!(checked_send_result(Err(kbcore::Error::ReplyUnavailable)), Ok(SendOutcome::ReplyUnavailable)));
    }

    #[test]
    fn only_a_typed_local_length_error_is_a_definitive_send_rejection() {
        assert!(matches!(checked_send_result(Err(kbcore::Error::MessageTooLong)), Ok(SendOutcome::TooLong)));
        let remote = kbcore::Error::Decode("remote says message is too long".into());
        assert!(matches!(checked_send_result(Err(remote)), Err(kbcore::Error::Decode(_))));
    }
}
