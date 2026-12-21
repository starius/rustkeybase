//! Senders whose sigchain moved since they were cached: a message from a device we do not
//! know yet (added after the sender was loaded) would otherwise stay "unable to decrypt" until
//! the cached user expires.
//!
//! - As Go's `CheckKIDForUID` (`libkb/upak_loader.go`, used by `chat/boxer.go
//!   ValidSenderKey`): when a message's claimed device or key is not in the cached sender,
//!   the sender is reloaded past the cache (Merkle-anchored, as every load) and the message
//!   unboxed once more. Reloads past the cache are limited to one per user every
//!   [`FORCE_EVERY`]; one asked for sooner runs when that time is up.
//!   Every message of a sender that moved is unboxed again, not only the failed ones, so its
//!   verified messages get the revocation and reset decisions of the new snapshot too.
//! - Whenever a user is loaded from the server (the cache, a forced reload, a profile, a fresh
//!   load for a team change, our own refresh) and it moved since the last load (links, resets),
//!   the loaded threads are brought up to date: the failed messages are tried again through
//!   the path thread pages take (the message cache's stubs with the edits they need, the
//!   superseders the server names, stored as a page is), and that sender's verified messages
//!   are checked again with the new snapshot by the rule unboxing applies (a key revoked at
//!   or before a message's time makes it a failure; cached pages get the same check when
//!   read). What they are shown on (an edit's target, an upload's attachment) is shown again
//!   too. The inbox snippets that failed in conversations with them are recomputed.
//! - Snapshots are published in order: one with fewer account resets (from the Merkle leaf;
//!   a reset may add no sigchain link) or a shorter chain than a snapshot already seen is not
//!   cached (the vault's tail pins also refuse it once the newer one is
//!   pinned), so a slow older load cannot undo a revocation or reset.
//! - Our own `user.key_change` pushes are coalesced into one refresh at most every
//!   [`SELF_REFRESH`] (counted from attempts, so failing ones wait too); all of this work
//!   stops when the session closes.
//!
//! The message cache keeps failures only as stubs fetched again when shown, so nothing
//! failed is kept: a message that verifies now replaces its stub.

use super::{Online, SELF_REFRESH, Unboxed};
use crate::chat::{self, Conversation, Item};
use crate::msgpack::Value;
use crate::team::Team;
use crate::user::{LinkId, User, UserSource};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// At most one reload past the cache per user in this time.
pub(super) const FORCE_EVERY: Duration = Duration::from_secs(10);
/// Failed messages tried again per loaded conversation when their sender moved.
const RETRY_MAX: usize = 200;
/// Bound for trying one user's failed messages again.
const RETRY_TIMEOUT: Duration = Duration::from_secs(60);

/// Where a snapshot stands in its account's history ([`User::version`]).
type Version = (u64, Option<(u64, LinkId)>);

pub(super) enum Job {
    /// Reload this user past the cache once its time comes.
    Reload(String),
    /// The user's sigchain moved: try its failed messages again.
    Retry(String),
}

#[derive(Default)]
pub(super) struct Reloads {
    /// Per uid: when it was last loaded from the server, and where it stood then (resets,
    /// chain tail).
    seen: Mutex<HashMap<String, (Instant, Version)>>,
    /// Last accepted verified snapshots, retained across TTL refreshes and failed loads.
    /// A network cache invalidation must never forget an already known revocation.
    latest: Mutex<HashMap<String, Arc<User>>>,
    /// When our own chain was last reloaded for a push or an unknown device of ours (tried,
    /// whether or not it loaded).
    me_attempt: Mutex<Option<Instant>>,
    /// Users with a reload waiting for its time.
    pending: Mutex<HashSet<String>>,
    tx: OnceLock<mpsc::UnboundedSender<Job>>,
    /// Conversations whose inbox snippet could not be unboxed.
    pub(super) snippet_failed: Mutex<HashSet<Vec<u8>>>,
}

impl Online {
    pub(super) fn queue_reload(&self, job: Job) {
        if let Job::Reload(uid) = &job
            && !self.reloads.pending.lock().unwrap().insert(uid.clone())
        {
            return;
        }
        if let Some(tx) = self.reloads.tx.get() {
            let _ = tx.send(job);
        }
    }

    /// A user was just loaded from the server (verified and Merkle-anchored): unless a later
    /// state of it was seen already (more resets, a longer chain), it replaces the cached copy (`cache`, not for ourselves),
    /// and if it moved since the last load (links, or a reset that adds none), the loaded threads are brought up to date.
    /// Returns whether it was taken (published in chain order: checked and cached under one
    /// lock).
    pub(super) fn user_loaded(&self, u: &User, cache: bool) -> bool {
        self.user_loaded_then(u, cache, || ())
    }

    /// [`Online::user_loaded`], running `publish` (under the same lock) only if it was taken:
    /// what installs the snapshot elsewhere (our own `Me`) cannot install an older one after a
    /// newer was taken.
    pub(super) fn user_loaded_then(&self, u: &User, cache: bool, publish: impl FnOnce()) -> bool {
        if self.check_known_own_device(u).is_err() { return false; }
        let me = self.me().user.uid.clone();
        let taken = publish_in_order(&self.reloads.seen, u, Instant::now(), || {
            // close takes the same publication lock after cancelling the session. A load
            // which completed late cannot repopulate its cleared snapshots.
            if self.is_closed() { return; }
            self.reloads.latest.lock().unwrap().insert(u.uid.clone(), Arc::new(u.clone()));
            if cache && u.uid != me {
                self.users.put(&u.uid, u.clone());
            }
            publish();
        });
        if self.is_closed() { return false; }
        let Some(prev) = taken else { return false };
        if prev.is_some_and(|v| v != u.version()) {
            self.queue_reload(Job::Retry(u.uid.clone()));
        }
        true
    }

    pub(super) fn knows_newer_user(&self, user: &User) -> bool {
        self.reloads.seen.lock().unwrap().get(&user.uid)
            .is_some_and(|(_, version)| !user.not_older_than(version))
    }

    /// Use the newest already-published sender snapshots through a pure, synchronous
    /// decision. No publisher can replace one between this check and the decision.
    pub(super) fn with_latest_users<T>(
        &self,
        uids: &BTreeSet<String>,
        users: &mut HashMap<String, User>,
        decide: impl FnOnce(&HashMap<String, User>) -> T,
    ) -> T {
        let _publication = self.reloads.seen.lock().unwrap();
        let latest = self.reloads.latest.lock().unwrap();
        for uid in uids {
            if let Some(u) = latest.get(uid)
                && users.get(uid).is_none_or(|old| u.not_older_than(&old.version()))
            {
                users.insert(uid.clone(), (**u).clone());
            }
        }
        drop(latest);
        decide(users)
    }

    pub(super) fn clear_user_snapshots(&self) {
        let _publication = self.reloads.seen.lock().unwrap();
        self.reloads.latest.lock().unwrap().clear();
    }

    /// Reload `uid` past the cache, unless it was loaded less than [`FORCE_EVERY`] ago (then
    /// the reload is queued for later and `None` returned). Ourselves: our own refresh, tried
    /// at most every [`SELF_REFRESH`] (counted from attempts, so failing ones wait too).
    pub(super) async fn force_user(&self, uid: &str) -> Option<User> {
        if uid == self.me().user.uid {
            if !take_every(&mut self.reloads.me_attempt.lock().unwrap(), SELF_REFRESH, Instant::now()) {
                self.queue_reload(Job::Reload(uid.into()));
                return None;
            }
            return match self.refresh_me().await {
                Ok(true) => Some(self.me().user.clone()),
                Ok(false) => {
                    self.queue_reload(Job::Reload(uid.into()));
                    None
                }
                Err(e) => {
                    crate::log::failed(module_path!(), "reloading our sigchain", &e);
                    None
                }
            };
        }
        let now = Instant::now();
        if !take_force(&mut self.reloads.seen.lock().unwrap(), uid, now) {
            self.queue_reload(Job::Reload(uid.into()));
            return None;
        }
        self.users.invalidate(uid);
        match self.user(uid).await {
            Ok(u) => Some(u),
            Err(e) => {
                crate::log::failed(module_path!(), "reloading a sender", &e);
                None
            }
        }
    }

    /// Messages of `boxed` that failed because the cached sender lacks their device or key:
    /// reload those senders past the cache, and if a sender's chain moved, unbox all of its
    /// messages again with the new snapshot (before the checks across messages).
    pub(super) async fn retry_unknown_senders(
        &self,
        conv: &Conversation,
        team: &Arc<Team>,
        boxed: &[Value],
        items: &mut [Item],
        users: &mut HashMap<String, User>,
        deadlines: &BTreeMap<u64, i64>,
    ) {
        self.retry_unknown_senders_with(conv, team, boxed, items, users, deadlines,
            |uid| async move { self.force_user(&uid).await }).await;
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn retry_unknown_senders_with<F: std::future::Future<Output = Option<User>>>(
        &self,
        conv: &Conversation,
        team: &Arc<Team>,
        boxed: &[Value],
        items: &mut [Item],
        users: &mut HashMap<String, User>,
        deadlines: &BTreeMap<u64, i64>,
        reload: impl Fn(String) -> F,
    ) {
        let again = chat::reload_unknown_senders(items, boxed, users, reload).await;
        if again.is_empty() {
            return;
        }
        let retry: Vec<Value> = again.iter().map(|&i| boxed[i].clone()).collect();
        let mut ek = self.ek_keys(team, &retry).await;
        ek.deadlines = deadlines.clone();
        let keys = chat::Keys::of(conv, team);
        for (&i, b) in again.iter().zip(&retry) {
            ek.now = chat::now_ms();
            items[i] = chat::unbox_with(b, conv, &keys, users, &ek);
        }
    }

    /// `uid`'s chain moved: in the loaded threads, `uid`'s verified messages are checked again
    /// with the new snapshot ([`chat::recheck_sender`]: one sent with a key revoked by then
    /// fails as a fresh unbox would; later revocations and resets add warnings), and the
    /// failed messages are tried again ([`Online::refetch_failed`]: the path cached pages
    /// take, stored as a page is); what changed is shown ([`super::Event::Changed`]) with what
    /// it is displayed on. Then the failed snippets of conversations with `uid` are
    /// recomputed.
    async fn retry_moved(&self, uid: &str) -> crate::error::Result<()> {
        let user = if uid == self.me().user.uid {
            self.me().user.clone()
        } else {
            self.user(uid).await?
        };
        let convs: Vec<Vec<u8>> = self.loaded.lock().unwrap().keys().cloned().collect();
        for conv_id in convs {
            let Ok(conv) = self.conversation(&conv_id).await else { continue };
            // What is loaded of `uid` checked again with the new snapshot.
            let (failed, flagged, unstore) = {
                let mut all = self.loaded.lock().unwrap();
                let Some(l) = all.get_mut(&conv_id) else { continue };
                l.users.insert(uid.to_string(), user.clone());
                let users = HashMap::from([(uid.to_string(), user.clone())]);
                let r = recheck_loaded(&mut l.items, &users);
                let (flagged, broke) = (r.show, r.broke);
                // Not what just failed the same check unboxing makes.
                let failed: BTreeSet<u64> = l
                    .items
                    .values()
                    .rev()
                    .filter(|i| !broke.contains(&i.id))
                    .filter(|i| i.msg.as_ref().is_err_and(|e| !e.contains(crate::ephemeral::UNAVAILABLE)))
                    .map(|i| i.id)
                    .take(RETRY_MAX)
                    .collect();
                (failed, flagged, r.unstore)
            };
            // The cache's copies go before the targets are fetched again (from the server).
            if !unstore.is_empty() && self.cache_for(&conv).await.is_some() {
                self.cache_commit(vec![crate::msgcache::Change::Unstore { conv: conv_id.clone(), ids: unstore }]).await;
            }
            // One conversation failing does not stop the others.
            let Ok(team) = self.conv_team(&conv, 0).await else { continue };
            let (got, users) = if failed.is_empty() {
                (Vec::new(), HashMap::new())
            } else {
                match self.refetch_failed(&conv, &failed).await {
                    Ok(r) => r,
                    Err(e) => {
                        crate::log::failed(module_path!(), "retrying failed messages", &e);
                        (Vec::new(), HashMap::new())
                    }
                }
            };
            let fixed: Vec<&Item> = got.iter().filter(|i| i.msg.is_ok() && failed.contains(&i.id)).collect();
            let mut show = flagged;
            show.extend(fixed.iter().map(|i| i.id));
            // What they are shown on (an edit's or upload's target, a reaction's message).
            show.extend(fixed.iter().filter_map(|i| i.msg.as_ref().ok()).flat_map(chat::targets));
            // Only for a thread still loaded (the client may have closed it meanwhile), and only
            // what it holds or just got.
            {
                let all = self.loaded.lock().unwrap();
                let Some(l) = all.get(&conv_id) else { continue };
                show.retain(|id| l.items.contains_key(id) || got.iter().any(|i| i.id == *id));
            }
            if show.is_empty() {
                continue;
            }
            // Only what verifies now replaces what is loaded (a failure stays as it was).
            let items: Vec<Item> = got.into_iter().filter(|i| i.msg.is_ok()).collect();
            let id = conv.id_hex();
            match self.show_ids(&conv, Unboxed { items, team, users }, &[], show).await {
                Ok(shown) => shown.into_iter().for_each(|m| self.emit(super::Event::Changed(id.clone(), m))),
                Err(e) => crate::log::failed(module_path!(), "showing messages tried again", &e),
            }
        }
        let snippets: Vec<Vec<u8>> = self.reloads.snippet_failed.lock().unwrap().iter().cloned().collect();
        for conv_id in snippets {
            let Some(conv) = self.convs.lock().unwrap().get(&conv_id).cloned() else {
                continue;
            };
            let Ok(team) = self.conv_team(&conv, 0).await else { continue };
            if team.members.keys().any(|uv| uv.split('%').next() == Some(uid)) {
                self.emit(super::Event::ConvMetadataUpdated(self.summary(&conv).await));
            }
        }
        Ok(())
    }

    /// Our own keys changed (a `user.key_change` push, unauthenticated): one refresh of our
    /// chain, at most every [`SELF_REFRESH`] however many pushes arrive.
    pub(super) fn key_changed(&self) {
        self.queue_reload(Job::Reload(self.me().user.uid.clone()));
    }
}

/// Loaded `items` checked again against the senders in `users` ([`chat::recheck_sender`]: a
/// message sent with a key revoked by then becomes a failure, later revocations and resets add
/// warnings). Returns what has to be shown again (the items that changed, what they are shown
/// on: an edit's or upload's target, a reaction's or delete's message, and the replies quoting
/// them), the items that became failures, and what goes from the cache with them.
fn recheck_loaded(
    items: &mut std::collections::BTreeMap<u64, Item>,
    users: &HashMap<String, User>,
) -> Rechecked {
    let (mut changed, mut broke, mut unstore) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for it in items.values_mut() {
        let Ok(m) = &it.msg else { continue };
        if !users.contains_key(&m.sender_uid) {
            continue;
        }
        let before = (m.revoked_later, m.past_incarnation);
        let targets = chat::targets(m);
        chat::recheck_sender(it, users);
        if !matches!(&it.msg, Ok(m) if (m.revoked_later, m.past_incarnation) == before) {
            if it.msg.is_err() {
                broke.insert(it.id);
                // What the cache applied of it (an edit's text) goes with it.
                unstore.insert(it.id);
            }
            changed.insert(it.id);
            changed.extend(targets);
        }
    }
    let derived = super::cached::invalid_derived(items.values());
    for id in derived {
        super::cached::reject_change_target(items.get_mut(&id).expect("derived item present"));
        unstore.insert(id);
        changed.insert(id);
    }
    let quoting: Vec<u64> = items
        .values()
        .filter(|i| {
            matches!(&i.msg, Ok(chat::Message { body: chat::Body::Text { reply_to: Some(p), .. }, .. }) if changed.contains(p))
        })
        .map(|i| i.id)
        .collect();
    changed.extend(quoting);
    Rechecked { show: changed, broke, unstore }
}

/// What [`recheck_loaded`] changed.
#[derive(Debug, Default, PartialEq, Eq)]
struct Rechecked {
    /// To show again: what changed, what it is shown on, the replies quoting it.
    show: BTreeSet<u64>,
    /// What became failures by the check unboxing makes.
    broke: BTreeSet<u64>,
    /// To make stubs in the cache: those and what the cache applied of them (their targets,
    /// failed here until fetched again).
    unstore: BTreeSet<u64>,
}

/// Take snapshot `u` at `now` unless a later state of its account was taken already, and then
/// run `publish` under the same lock (so snapshots are published in order). Returns the state
/// taken before (`None` inside: the first), or `None` if `u` is refused.
fn publish_in_order(
    seen: &Mutex<HashMap<String, (Instant, Version)>>,
    u: &User,
    now: Instant,
    publish: impl FnOnce(),
) -> Option<Option<Version>> {
    let mut seen = seen.lock().unwrap();
    let prev = seen.get(&u.uid).map(|(_, v)| *v);
    if prev.is_some_and(|p| !u.not_older_than(&p)) {
        return None;
    }
    seen.insert(u.uid.clone(), (now, u.version()));
    publish();
    Some(prev)
}

/// Whether something done at most every `every` may run at `now` (last at `*last`); if so,
/// `now` is taken.
fn take_every(last: &mut Option<Instant>, every: Duration, now: Instant) -> bool {
    if last.is_some_and(|t| now.saturating_duration_since(t) < every) {
        return false;
    }
    *last = Some(now);
    true
}

/// How long our own reload waits at `now`: [`SELF_REFRESH`] after the last attempt and after
/// the last successful refresh (from anywhere).
fn self_wait(attempt: Option<Instant>, success: Option<Instant>, now: Instant) -> Duration {
    [attempt, success]
        .into_iter()
        .flatten()
        .map(|t| SELF_REFRESH.saturating_sub(now.saturating_duration_since(t)))
        .max()
        .unwrap_or(Duration::ZERO)
}

/// Whether `uid` may be reloaded past the cache at `now` (not loaded in the last
/// [`FORCE_EVERY`]); if so, the time is taken, so concurrent failures do not reload it again.
fn take_force(seen: &mut HashMap<String, (Instant, Version)>, uid: &str, now: Instant) -> bool {
    match seen.get_mut(uid) {
        Some((at, _)) if now.saturating_duration_since(*at) < FORCE_EVERY => false,
        Some((at, _)) => {
            *at = now;
            true
        }
        None => true,
    }
}

/// The session's worker for delayed reloads and retries (one retry at a time). Everything it
/// runs stops when the session closes.
pub(super) fn spawn_reloader(o: &Arc<Online>) {
    let (tx, mut rx) = mpsc::unbounded_channel::<Job>();
    let _ = o.reloads.tx.set(tx);
    let weak = Arc::downgrade(o);
    let mut closed = o.closed.subscribe();
    tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new(); // aborted when the worker ends
        loop {
            let job = tokio::select! {
                _ = closed.wait_for(|c| *c) => return,
                j = rx.recv() => match j {
                    Some(j) => j,
                    None => return,
                },
            };
            // Finished delayed reloads are reaped.
            while tasks.try_join_next().is_some() {}
            let Some(o) = weak.upgrade() else { return };
            match job {
                Job::Reload(uid) => {
                    let wait = if uid == o.me().user.uid {
                        let success = *o.me_refreshed.lock().await;
                        let attempt = *o.reloads.me_attempt.lock().unwrap();
                        self_wait(attempt, success, Instant::now())
                    } else {
                        let at = o.reloads.seen.lock().unwrap().get(&uid).map(|(t, _)| *t);
                        at.map_or(Duration::ZERO, |t| FORCE_EVERY.saturating_sub(t.elapsed()))
                    };
                    drop(o);
                    let weak = weak.clone();
                    tasks.spawn(async move {
                        tokio::time::sleep(wait).await;
                        let Some(o) = weak.upgrade() else { return };
                        o.reloads.pending.lock().unwrap().remove(&uid);
                        // A moved chain queues the retry (`user_loaded`).
                        let _ = o.guard(async { Ok(o.force_user(&uid).await) }).await;
                    });
                }
                Job::Retry(uid) => {
                    let r = tokio::time::timeout(RETRY_TIMEOUT, o.guard(o.retry_moved(&uid))).await;
                    o.outcome(module_path!(), "retrying failed messages", &r);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forced_reloads_are_rate_limited_per_user() {
        let mut seen = HashMap::new();
        let t0 = Instant::now();
        // Never loaded: allowed (the load itself records it).
        assert!(take_force(&mut seen, "a", t0));
        seen.insert("a".to_string(), (t0, (0, None)));
        assert!(!take_force(&mut seen, "a", t0 + Duration::from_secs(3)));
        // Another user is not limited by it.
        assert!(take_force(&mut seen, "b", t0 + Duration::from_secs(3)));
        assert!(take_force(&mut seen, "a", t0 + FORCE_EVERY));
        // Taken: the next one waits again.
        assert!(!take_force(&mut seen, "a", t0 + FORCE_EVERY + Duration::from_secs(1)));
    }

    #[test]
    fn snapshots_never_go_backwards() {
        let user = |resets: u64, seqno: u64| User {
            resets,
            tail: (seqno > 0).then_some((seqno, [seqno as u8; 32])),
            ..Default::default()
        };
        let (a, b) = (user(0, 3), user(0, 4));
        assert!(a.not_older_than(&a.version()) && b.not_older_than(&a.version()));
        // An older load finishing after a newer one (a revocation) is refused.
        assert!(!a.not_older_than(&b.version()));
        assert!(!user(0, 0).not_older_than(&a.version()));
        // A reset that adds no link (the leaf's reset chain grew): another state, newer; the
        // snapshot from before it can no longer replace it.
        let reset = user(1, 4);
        assert_ne!(reset.version(), b.version());
        assert!(reset.not_older_than(&b.version()));
        assert!(!b.not_older_than(&reset.version()));
        // Neither may go back, whatever the other does.
        assert!(!user(0, 9).not_older_than(&reset.version()));
        assert!(!user(2, 3).not_older_than(&reset.version()));
    }

    /// Our own refresh installs `Me` only through [`publish_in_order`]: one that finishes
    /// after a later snapshot was taken (a profile load that knows of a revocation) is refused
    /// and installs nothing.
    #[test]
    fn older_snapshots_publish_nothing() {
        let seen = Mutex::new(HashMap::new());
        let user = |resets: u64, seqno: u64| User {
            uid: "me".into(),
            resets,
            tail: Some((seqno, [seqno as u8; 32])),
            ..Default::default()
        };
        let installed = std::cell::RefCell::new(Vec::new());
        let t = Instant::now();
        assert_eq!(publish_in_order(&seen, &user(0, 3), t, || installed.borrow_mut().push(3)), Some(None));
        let newer = user(0, 5);
        assert_eq!(publish_in_order(&seen, &newer, t, || installed.borrow_mut().push(5)), Some(Some(user(0, 3).version())));
        assert_eq!(publish_in_order(&seen, &user(0, 4), t, || installed.borrow_mut().push(4)), None);
        assert_eq!(publish_in_order(&seen, &user(1, 5), t, || installed.borrow_mut().push(6)), Some(Some(newer.version())));
        assert_eq!(publish_in_order(&seen, &newer, t, || installed.borrow_mut().push(7)), None);
        assert_eq!(*installed.borrow(), [3, 5, 6]);
    }

    #[test]
    fn own_reloads_count_from_attempts() {
        let t0 = Instant::now();
        let mut attempt = None;
        assert!(take_every(&mut attempt, SELF_REFRESH, t0));
        // A failed attempt (no success recorded) still holds the next one off.
        let soon = t0 + Duration::from_secs(1);
        assert!(!take_every(&mut attempt, SELF_REFRESH, soon));
        assert_eq!(self_wait(attempt, None, soon), SELF_REFRESH - Duration::from_secs(1));
        // The later of the last attempt and the last success counts.
        let ok = t0 + Duration::from_secs(5);
        assert_eq!(self_wait(attempt, Some(ok), soon + Duration::from_secs(5)), SELF_REFRESH - Duration::from_secs(1));
        assert_eq!(self_wait(None, None, soon), Duration::ZERO);
        assert!(take_every(&mut attempt, SELF_REFRESH, t0 + SELF_REFRESH));
        assert_eq!(attempt, Some(t0 + SELF_REFRESH));
    }

    /// A newer snapshot of a sender: what is loaded of it gets a fresh unbox's verdict, and
    /// the messages they are shown on, and the replies quoting them, are shown again.
    #[test]
    fn rechecked_messages_show_again_with_what_they_change() {
        use crate::chat::{Body, Message};
        use crate::user::{KeyInfo, KeyStatus};
        let kid = crate::crypto::Kid::from_hex(&format!("0120{}0a", "11".repeat(32))).unwrap();
        let mut u = User {
            uid: "aa".into(),
            subchain_start: 1,
            ..Default::default()
        };
        u.kid_to_device.insert(kid.clone(), "d1".into());
        u.keys.insert(
            kid.clone(),
            KeyInfo {
                kid,
                sibkey: true,
                status: KeyStatus::Revoked,
                parent: None,
                delegated_ctime: 0,
                revoked_at: Some((5, 100)), // 100 s
            },
        );
        let item = |id: u64, ctime: i64, sender: &str, body: Body| Item {
            id,
            ctime,
            msg: Ok(Message {
                id,
                ctime,
                sender_uid: sender.into(),
                sender_device: "d1".into(),
                typ: 0,
                sender_name: String::new(),
                device_name: String::new(),
                revoked_later: false,
                past_incarnation: false,
                sender_eldest_seqno: 1,
                body,
                header_hash: [0; 32],
                body_hash: None,
                prev: Vec::new(),
                outbox_id: Vec::new(),
                bot_uid: None,
            }),
            explode: None,
            sender: None,
            cached_edit: None,
        };
        let text = |reply_to| Body::Text { body: "x".into(), reply_to };
        let mut items: std::collections::BTreeMap<u64, Item> = [
            item(1, 50_000, "bb", text(None)),                                    // another sender
            item(2, 150_000, "aa", Body::Edit { target: 1, body: "y".into() }),     // after: fails
            item(3, 50_000, "aa", text(None)),                                     // before: flagged
            item(4, 60_000, "bb", text(Some(3))),                                  // quotes 3
            item(5, 60_000, "bb", text(None)),
        ]
        .into_iter()
        .map(|i| (i.id, i))
        .collect();
        let users = HashMap::from([("aa".to_string(), u)]);
        let r = recheck_loaded(&mut items, &users);
        assert_eq!(r.show, BTreeSet::from([1, 2, 3, 4]));
        assert_eq!(r.broke, BTreeSet::from([2]));
        // A forged edit by another author never modified that target in the cache.
        assert_eq!(r.unstore, BTreeSet::from([2]));
        assert!(items[&2].msg.is_err() && items[&1].msg.is_ok());
        assert!(items[&3].msg.as_ref().is_ok_and(|m| m.revoked_later));
        // Nothing new: nothing to show again.
        assert_eq!(recheck_loaded(&mut items, &users), Rechecked::default());
    }
}
