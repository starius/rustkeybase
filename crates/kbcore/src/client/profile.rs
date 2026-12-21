//! Identify, follow and devices on the client façade (S2/F7).
//!
//! Identify never sits on the chat path: the GUI runs it in the background (profile panel,
//! conversation banners), each run is bounded by [`IDENTIFY_TIMEOUT`] (and every proof fetch by
//! its own timeout inside [`identify`]), results are cached for a while, and the proof cache is
//! kept in the vault like Go's persisted proof cache.

use super::*;
use crate::devices::{self, DeviceEntry};
use crate::identify::{self, IdTable, Identity};
use crate::vault::PendingRevoke;

/// The whole identify of one user (sigchain, profile, every proof check).
const IDENTIFY_TIMEOUT: Duration = Duration::from_secs(60);
/// How long an identify result is reused for background checks.
const RESULT_TTL: Duration = Duration::from_secs(3600);
/// ... when it showed a problem (rechecked sooner, so a fixed proof clears the warning).
const BROKEN_TTL: Duration = Duration::from_secs(600);

/// How an identify runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentifyMode {
    /// The user opened the profile: run now (the proof cache still applies) and also fetch
    /// web and DNS proofs.
    Profile,
    /// Background (conversation warnings): a recent result is reused; web and DNS proofs are
    /// only fetched if we follow them (Go's passive mode).
    Background,
}

type IdCell = Arc<OnceCell<Arc<Identity>>>;

/// Identify state of a session.
#[derive(Default)]
pub(super) struct Ident {
    kits: identify::Kits,
    cache: OnceLock<identify::ProofCache>,
    net: OnceLock<std::result::Result<identify::Http, String>>,
    /// username -> (started, mode, result). Pending requests share only within a mode.
    results: Mutex<HashMap<String, (Instant, IdentifyMode, IdCell)>>,
    /// Our identity table, by our chain's tail seqno.
    mine: tokio::sync::Mutex<Option<(u64, Arc<IdTable>)>>,
    /// Held while a revocation runs (one at a time; the barrier sees it in flight).
    revoking: tokio::sync::Mutex<()>,
    /// Key publication (read) against revocation (write), see [`Online::publish_fence`].
    publish: Arc<tokio::sync::RwLock<()>>,
}

impl Ident {
    fn result_cell(&self, username: &str, mode: IdentifyMode) -> IdCell {
        let key = username.to_lowercase();
        let mut results = self.results.lock().unwrap();
        if let Some((started, pending_mode, cell)) = results.get(&key) {
            let reuse = match cell.get() {
                // Any waiter can become the initializer. A passive check must never
                // fill a profile request with unchecked web and DNS proofs.
                None => *pending_mode == mode,
                Some(result) => {
                    let ttl = if result.broken() { BROKEN_TTL } else { RESULT_TTL };
                    mode == IdentifyMode::Background && started.elapsed() < ttl
                }
            };
            if reuse {
                return cell.clone();
            }
        }
        let cell = Arc::new(OnceCell::new());
        results.insert(key, (Instant::now(), mode, cell.clone()));
        cell
    }
}

/// Keep self state stale throughout a possibly committed follow write, including
/// transport errors and cancellation. Profile reconciliation waits for this guard.
struct FollowWrite<'a> {
    freshness: tokio::sync::MutexGuard<'a, Option<Instant>>,
    ident: &'a Ident,
}

impl<'a> FollowWrite<'a> {
    fn new(mut freshness: tokio::sync::MutexGuard<'a, Option<Instant>>, ident: &'a Ident) -> Self {
        *freshness = None;
        ident.results.lock().unwrap().clear();
        Self { freshness, ident }
    }
}

impl Drop for FollowWrite<'_> {
    fn drop(&mut self) {
        *self.freshness = None;
        self.ident.results.lock().unwrap().clear();
    }
}

impl Online {
    fn proof_cache(&self) -> &identify::ProofCache {
        self.ident
            .cache
            .get_or_init(|| identify::ProofCache::load(self.store.read(|d| d.proof_cache.clone())))
    }

    async fn self_table(&self) -> Result<Arc<IdTable>> {
        let me = self.me();
        let seqno = me.user.tail.map_or(0, |t| t.0);
        let mut m = self.ident.mine.lock().await;
        if let Some((s, t)) = &*m
            && *s == seqno
        {
            return Ok(t.clone());
        }
        let t = Arc::new(identify::self_table(&self.api, &me.user).await?);
        *m = Some((seqno, t.clone()));
        Ok(t)
    }

    async fn run_identify(&self, username: &str, active: bool) -> Result<Arc<Identity>> {
        let net = self
            .ident
            .net
            .get_or_init(|| identify::Http::new().map_err(|e| e.to_string()))
            .as_ref()
            .map_err(|e| Error::Identify(e.clone()))?;
        let mine = self.self_table().await?;
        let cx = identify::Ctx {
            api: &self.api,
            merkle: &self.merkle,
            kits: &self.ident.kits,
            cache: self.proof_cache(),
            net,
        };
        let (id, u) = identify::identify_user(
            &cx,
            UserRef::Name(username),
            None,
            Some(&mine),
            true,
            active,
        )
        .await?;
        let pin = self.store.read(|d| d.user_pins.get(&u.uid).cloned());
        crate::impteam::check_eldest_pin(&u, pin.as_deref())?;
        self.pin_verified_user(&u).await?;
        if !self.user_loaded(&u, true) {
            return Err(client_err("user changed while it was loading; try again"));
        }
        if let Some(snapshot) = self.proof_cache().take_dirty() {
            // Losing a cache write only costs a recheck later.
            let _ = self
                .store
                .update(|d| {
                    d.proof_cache = snapshot;
                    Ok(true)
                })
                .await;
        }
        Ok(Arc::new(id))
    }

    async fn identify(&self, username: &str, mode: IdentifyMode) -> Result<Arc<Identity>> {
        // Reconciliation must wait for any possible follow write and refresh its
        // stale self snapshot before consulting cached comparisons in either mode.
        self.refresh_me().await?;
        let cell = self.ident.result_cell(username, mode);
        let active = mode == IdentifyMode::Profile;
        cell.get_or_try_init(|| self.run_identify(username, active))
            .await
            .cloned()
    }

    pub(super) fn forget_identify(&self, username: &str) {
        self.ident
            .results
            .lock()
            .unwrap()
            .remove(&username.to_lowercase());
    }

    /// Reload our own chain and per-user keys now.
    pub(super) async fn reload_me(&self) -> Result<()> {
        *self.me_refreshed.lock().await = None;
        self.refresh_me().await.map(drop)
    }

    async fn follow(&self, username: &str, follow: bool) -> Result<Arc<Identity>> {
        // Fresh identify (proofs checked) as the basis of the statement, like Go's track engine.
        self.forget_identify(username);
        let id = self.identify(username, IdentifyMode::Profile).await?;
        self.reload_me().await?;
        let me = self.me();
        let signer = identify::Signer {
            me: &me.user,
            key: &self.keys.sig,
        };
        let pin = me.user.eldest.clone();
        let mine = if follow { None } else { Some(self.self_table().await?) };
        let write = FollowWrite::new(self.me_refreshed.lock().await, &self.ident);
        let result = if follow {
            identify::follow(&self.api, &self.merkle, &signer, pin.as_ref(), &id).await
        } else {
            identify::unfollow(
                &self.api, &self.merkle, &signer, pin.as_ref(),
                mine.as_deref().expect("unfollow table"), &id.uid,
            ).await
        };
        drop(write);
        result?;
        self.identify(username, IdentifyMode::Profile).await
    }
}

impl Client {
    /// The users we follow, from active track/untrack statements on our verified sigchain.
    /// Reuse the normal self-refresh debounce and identity-table cache; no user identifies
    /// or server-provided display follower lists are needed.
    pub async fn following_usernames(&self) -> Result<Vec<String>> {
        let online = self.online().await?;
        online.guard(timed("following usernames", async {
            online.refresh_me().await?;
            Ok(online.self_table().await?.tracks.keys().cloned().collect())
        })).await
    }

    /// Identify `username`: verify their sigchain, check their proofs, compare with what we
    /// followed. Bounded by a timeout; run it in the background, never before showing chat.
    pub async fn identify(&self, username: &str, mode: IdentifyMode) -> Result<Arc<Identity>> {
        let o = self.online().await?;
        o.guard(timed_for(
            "identify",
            IDENTIFY_TIMEOUT,
            o.identify(username, mode),
        ))
        .await
    }

    /// Follow `username` (identify, then sign a track statement with this device's key).
    /// Returns the identity as now followed.
    pub async fn follow(&self, username: &str) -> Result<Arc<Identity>> {
        let o = self.online().await?;
        o.guard(timed("follow", o.follow(username, true))).await
    }

    /// Stop following `username` (sign an untrack statement).
    pub async fn unfollow(&self, username: &str) -> Result<Arc<Identity>> {
        let o = self.online().await?;
        o.guard(timed("unfollow", o.follow(username, false))).await
    }

    /// [`Client::change_password`] after checking that `current` opens the vault.
    pub async fn change_password_checked(&self, current: &str, new: &str) -> Result<()> {
        // Checked under this client's own lock (no other opener may take it).
        let held = super::held_lock(&*self.shared.state.lock().await).ok_or_else(super::locked)?;
        let (path, pw) = (self.path.clone(), Zeroizing::new(current.to_string()));
        blocking(move || Vault::open_with(&path, &pw, Some(held)).map(drop)).await?;
        self.change_password(new).await
    }

    /// Our devices (active first), from our freshly verified sigchain. Keep an
    /// unsettled revocation visible and retryable instead of blocking this list.
    pub async fn devices(&self) -> Result<Vec<DeviceEntry>> {
        let o = self.online().await?;
        o.guard(timed("devices", async {
            o.reload_me().await?;
            if let Some(p) = o.store.read(|d| d.pending_revoke.clone()) {
                if p.lease_id.is_empty() {
                    if let Ok(_one) = o.ident.revoking.try_lock() {
                        o.settle_revoke(&p).await?;
                    }
                } else {
                    o.reconcile_revoke(&p).await?;
                }
            }
            let used = devices::last_used_times(&o.api).await.unwrap_or_default();
            Ok(o.device_list(&used))
        }))
        .await
    }

    /// Whether logging out leaves a way back into the account (see
    /// [`devices::LogoutSafety`]), from our freshly reloaded, Merkle-anchored sigchain.
    pub async fn logout_safety(&self) -> Result<devices::LogoutSafety> {
        let o = self.online().await?;
        o.guard(timed("logout check", o.logout_safety())).await
    }

    /// Delete local credentials only after the user selects an active recovery method
    /// they can still use. The exact ID is checked again on the refreshed sigchain.
    pub fn logout_checked(&self, recovery: Option<String>) -> impl std::future::Future<Output = Result<()>> + Send + 'static {
        let client = self.clone();
        let epoch = self.epoch();
        async move { client.logout_checked_at(epoch, recovery).await }
    }

    async fn logout_checked_at(&self, epoch: u64, recovery: Option<String>) -> Result<()> {
        if self.epoch() != epoch {
            return Err(client_err(format!("{LOGOUT_UNCHECKED}: the unlocked session changed")));
        }
        if recovery.is_none() {
            return Err(client_err("Select a surviving device you can still use, or a paper key you have saved outside this app, before signing out."));
        }
        let o = self
            .online()
            .await
            .map_err(|e| client_err(format!("{LOGOUT_UNCHECKED} ({e})")))?;
        if self.epoch() != epoch {
            return Err(client_err(format!("{LOGOUT_UNCHECKED}: the unlocked session changed")));
        }
        // A revocation of ours left unsettled is settled first (outside the lock it may need).
        o.guard(o.revoke_barrier())
            .await
            .map_err(|e| client_err(format!("{LOGOUT_UNCHECKED} ({e})")))?;
        let _one = o.ident.revoking.lock().await;
        let safety = o
            .guard(timed("logout check", o.logout_safety()))
            .await
            .map_err(|e| client_err(format!("{LOGOUT_UNCHECKED} ({e})")))?;
        // Still under the revocation lock. A different surviving candidate does not
        // replace the one the user explicitly confirmed.
        self.finish_recovery_logout(&o.store, &safety, recovery.as_deref()).await
    }

    pub(super) async fn finish_recovery_logout(&self, store: &Arc<Store>, safety: &devices::LogoutSafety, recovery: Option<&str>) -> Result<()> {
        if !safety.allows(recovery) {
            return Err(client_err("Select an active surviving device you can still use, or a paper key you have saved outside this app. The selected recovery method may no longer be active."));
        }
        self.finish_checked_logout(store).await
    }

    /// The checked session may have been locked and reopened while its network check ran.
    /// Bind the final deletion to that exact store under the same lock used for replacement.
    async fn finish_checked_logout(&self, checked: &Arc<Store>) -> Result<()> {
        let mut state = self.shared.state.lock().await;
        if !matches!(&*state, Lock::Unlocked { store, .. } if Arc::ptr_eq(store, checked) && !store.closed()) {
            return Err(client_err(format!("{LOGOUT_UNCHECKED}: the unlocked session changed")));
        }
        self.logout_locked(&mut state).await.map_err(|e| client_err(format!("{LOGOUT_FAILED}: {e}")))
    }

    /// Revoke one of our devices (rotating the per-user key for the others). The device we
    /// are is refused ([`devices::NOT_THIS_DEVICE`]: log out and revoke it from another device),
    /// and so is the last device of the account.
    pub async fn revoke_device(&self, device_id: &str) -> Result<()> {
        let o = self.online().await?;
        if device_id == o.device_id {
            return Err(Error::Device(devices::NOT_THIS_DEVICE.into()));
        }
        o.guard(timed("revoke", o.revoke(device_id))).await
    }
}

/// Why logging out was refused: nothing else can sign in.
pub const LOGOUT_BLOCKED: &str = "This is your only device and you have no confirmed paper key. Signing out would lock you out of your account for good. Create a paper key and write it down first.";
/// Logging out was allowed, but deleting the vault failed (the session is closed already).
pub const LOGOUT_FAILED: &str = "Logging out failed";
/// Why logging out was not done when the check could not be made.
pub const LOGOUT_UNCHECKED: &str = "Couldn't check that you can sign in again, so nothing was deleted";

fn revoke_pending(p: &PendingRevoke) -> Error {
    Error::Device(format!(
        "the revocation of {} is not confirmed yet; keys are not published until our \
         sigchain shows it. Retry revocation of this device from Devices",
        if p.device_name.is_empty() {
            &p.device_id
        } else {
            &p.device_name
        }
    ))
}

enum RevokeStart {
    Fresh,
    Retry(PendingRevoke),
    Applied,
}

impl Online {
    async fn set_pending_revoke(&self, p: Option<PendingRevoke>) -> Result<()> {
        self.store
            .update(move |d| {
                d.pending_revoke = p;
                Ok(true)
            })
            .await
    }

    /// Forget recorded revocation `p` if it is still the recorded one.
    async fn settle_revoke(&self, p: &PendingRevoke) -> Result<()> {
        let p = p.clone();
        self.store
            .update(move |d| {
                let same = d.pending_revoke.as_ref() == Some(&p);
                if same {
                    d.pending_revoke = None;
                }
                Ok(same)
            })
            .await
    }

    /// Called only after reloading our anchored self. Unknown never clears the
    /// publication barrier, including after a cancelled or expired lease.
    async fn reconcile_revoke(&self, p: &PendingRevoke) -> Result<devices::Settled> {
        let settled = devices::settled(&self.me().user, p);
        if settled != devices::Settled::Unknown {
            self.settle_revoke(p).await?;
        }
        Ok(settled)
    }

    /// Begin an explicitly requested revocation under the revoking and publication
    /// write locks, after reloading our anchored self. Only the same target may
    /// recover an Unknown outcome; a lost reply after an applied post is success.
    async fn start_revoke(&self, device_id: &str) -> Result<RevokeStart> {
        let Some(p) = self.store.read(|d| d.pending_revoke.clone()) else {
            return Ok(RevokeStart::Fresh);
        };
        if p.lease_id.is_empty() {
            self.settle_revoke(&p).await?;
            return Ok(RevokeStart::Fresh);
        }
        match self.reconcile_revoke(&p).await? {
            devices::Settled::Applied if p.device_id == device_id => Ok(RevokeStart::Applied),
            devices::Settled::Applied | devices::Settled::NotApplied => Ok(RevokeStart::Fresh),
            devices::Settled::Unknown => {
                if p.device_id != device_id {
                    return Err(revoke_pending(&p));
                }
                // Go cancels failed leases before trying again. A lost cancel reply
                // or an already cancelled lease must not prevent requesting a new
                // lease. Cancellation is NOT settlement: retain the barrier even
                // when this call succeeds, and let preparation fail conservatively
                // if the server still refuses a new lease for these keys.
                let _ = devices::cancel_lease(&self.api, &p.lease_id).await;
                Ok(RevokeStart::Retry(p))
            }
        }
    }

    /// A retry's replacement record must continue to cover the earlier uncertain
    /// post, even when cancellation succeeded but the anchored chain still lags.
    async fn record_revoke_attempt(&self, previous: &PendingRevoke, next: &PendingRevoke) -> Result<()> {
        let mut old_kids = previous.kids.clone();
        let mut next_kids = next.kids.clone();
        old_kids.sort();
        next_kids.sort();
        if previous.device_id != next.device_id || old_kids != next_kids
            || next.seqno < previous.seqno || next.lease_id.is_empty()
        {
            return Err(Error::Device("the device or revocation keys changed; reload Devices before retrying".into()));
        }
        let previous = previous.clone();
        let next = next.clone();
        self.store.update(move |d| {
            if d.pending_revoke.as_ref() != Some(&previous) {
                return Err(Error::Device("the pending revocation changed; reload Devices before retrying".into()));
            }
            d.pending_revoke = Some(next);
            Ok(true)
        }).await
    }

    async fn post_revoke_attempt(&self, prepared: &devices::Prepared, retry: bool) -> Result<()> {
        if let Err(e) = devices::post_revoke(&self.api, prepared).await {
            // A retry can be rejected because the EARLIER post already landed but
            // the Merkle chain has not caught up. Its replacement still covers that
            // post: never clear it merely because the new request was refused.
            if !retry && crate::provision::is_rejection(&e) {
                self.settle_revoke(&prepared.record).await?;
            }
            return Err(e);
        }
        Ok(())
    }

    /// The key publication barrier: while a revocation of ours is recorded and our anchored
    /// chain does not settle it (the device's keys revoked: done; the chain past the link with
    /// them still active: it failed), no per-user, user EK, team EK or team keys are published
    /// (they could reach the device being revoked). Nothing else clears it: no timeout, no
    /// lease cancellation. A record without a lease, with no revocation running, was never
    /// posted. Our refreshed self is installed before the record is cleared.
    pub(super) async fn revoke_barrier(&self) -> Result<()> {
        let Some(p) = self.store.read(|d| d.pending_revoke.clone()) else {
            return Ok(());
        };
        if p.lease_id.is_empty() {
            if self.ident.revoking.try_lock().is_err() {
                return Err(revoke_pending(&p));
            }
            return self.settle_revoke(&p).await;
        }
        self.reload_me().await?;
        match self.reconcile_revoke(&p).await? {
            devices::Settled::Applied | devices::Settled::NotApplied => Ok(()),
            devices::Settled::Unknown => Err(revoke_pending(&p)),
        }
    }

    /// Hold off revocations while publishing keys: the returned guard (held through the post)
    /// is taken only when no revocation is unsettled. A revocation holds the write side from
    /// recording through its post and settlement.
    pub(super) async fn publish_fence(&self) -> Result<tokio::sync::OwnedRwLockReadGuard<()>> {
        let g = self.ident.publish.clone().read_owned().await;
        self.revoke_barrier().await?;
        Ok(g)
    }

    fn device_list(&self, used: &HashMap<String, i64>) -> Vec<DeviceEntry> {
        let mut list = devices::list(&self.me().user, &self.device_id, used);
        self.store.mark_unconfirmed_paper_keys(&mut list);
        if let Some(p) = self.store.read(|d| d.pending_revoke.clone()) {
            for device in &mut list {
                device.revocation_pending = device.id == p.device_id;
            }
        }
        list
    }

    async fn logout_safety(&self) -> Result<devices::LogoutSafety> {
        self.revoke_barrier().await?;
        self.reload_me().await?;
        let list = self.device_list(&HashMap::new());
        // The paper key whose phrase this vault holds (paper-key-only mode, unfinished login).
        let vault_paper = self.store.read(|d| {
            (!d.paper_phrase.expose().is_empty()).then(|| d.device_id.clone())
        });
        Ok(devices::logout_safety(&list, vault_paper.as_deref()))
    }

    async fn revoke(&self, device_id: &str) -> Result<()> {
        if device_id == self.device_id {
            return Err(Error::Device(devices::NOT_THIS_DEVICE.into()));
        }
        let _one = self.ident.revoking.lock().await;
        // Lock order: EK keygen, then the publication fence (publish_user_ek takes them so).
        let keygen = self.ephemeral.lib.lock_keygen().await;
        let _fence = self.ident.publish.write().await;
        self.reload_me().await?;
        let previous = match self.start_revoke(device_id).await? {
            RevokeStart::Applied => return Ok(()),
            RevokeStart::Fresh => None,
            RevokeStart::Retry(p) => Some(p),
        };
        let me = self.me();
        let kids = devices::device_kids(&me.user, device_id);
        // Recorded before the lease: from here on keys are not published until settled.
        let mut record = previous.clone().unwrap_or_else(|| PendingRevoke {
            device_id: device_id.to_string(),
            kids: kids.iter().map(Kid::to_hex).collect(),
            // The revoke link follows the per-user key link, if any (replaced once prepared).
            seqno: me.user.tail.map_or(0, |t| t.0) + 1 + u64::from(!me.user.puks.is_empty()),
            at: crate::provision::unix_now(),
            ..Default::default()
        });
        if previous.is_none() {
            self.set_pending_revoke(Some(record.clone())).await?;
        }
        let ek = (!self.paper_only).then(|| self.ek());
        let prepared = devices::prepare_revoke(
            &self.api,
            &self.merkle,
            &me.user,
            &me.puks,
            &self.keys,
            &self.device_id,
            device_id,
            ek.as_ref(),
            &keygen,
        )
        .await;
        let prepared = match prepared {
            Ok(p) => p,
            Err(e) => {
                if previous.is_none() {
                    self.settle_revoke(&record).await?;
                }
                return Err(e);
            }
        };
        // Durable (with the lease) before posting.
        if let Err(e) = self.record_revoke_attempt(&record, &prepared.record).await {
            // Never posted: cancelling only avoids holding an unused server lease.
            let _ = devices::cancel_lease(&self.api, &prepared.record.lease_id).await;
            return Err(e);
        }
        record = prepared.record.clone();
        self.post_revoke_attempt(&prepared, previous.is_some()).await?;
        let r = devices::finish_revoke(
            &self.api,
            &self.merkle,
            &me.user,
            &self.device_id,
            prepared,
            ek.as_ref(),
        )
        .await;
        let u = r?;
        // The verified self with our link is pinned (tail, eldest) so it cannot roll back.
        self.pin_verified_user(&u).await?;
        // Our new self (and per-user keys) next, then the barrier goes.
        self.reload_me().await?;
        self.settle_revoke(&record).await
    }
}

#[cfg(test)]
#[path = "revoke_tests.rs"]
mod revoke_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn checked_logout_cannot_delete_a_reopened_vault() {
        let dir = std::env::temp_dir().join(format!("kbcore-checked-logout-{}", hex::encode(crate::crypto::random_bytes::<8>())));
        let path = dir.join("vault.bin");
        let fast = crate::vault::KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };
        drop(Vault::create_with(&path, "password1", &VaultState::default(), fast).unwrap());
        let client = Client::new(path.clone());
        client.unlock("password1").await.unwrap();
        let checked = client.current().await.unwrap().0;
        client.lock().await;
        client.unlock("password1").await.unwrap();
        let reopened = client.current().await.unwrap().0;
        assert!(!Arc::ptr_eq(&checked, &reopened));
        let error = client.finish_checked_logout(&checked).await.unwrap_err();
        assert!(error.to_string().contains(LOGOUT_UNCHECKED));
        assert!(path.exists());
        assert!(!reopened.closed());
        // A check bound to the current store can still complete normally.
        client.finish_checked_logout(&reopened).await.unwrap();
        assert!(!path.exists());
        assert!(client.current().await.is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The GUI runs these on a multi-threaded runtime.
    #[allow(dead_code, clippy::let_underscore_future)]
    fn futures_are_send(c: &Client) {
        fn send<T: Send>(_: T) {}
        send(c.identify("x", IdentifyMode::Background));
        send(c.follow("x"));
        send(c.unfollow("x"));
        send(c.devices());
        send(c.revoke_device("x"));
    }

    #[tokio::test]
    async fn ambiguous_or_cancelled_follow_writes_leave_self_and_identity_caches_stale() {
        for cancel in [false, true] {
            let ident = Ident::default();
            let freshness = tokio::sync::Mutex::new(Some(Instant::now()));
            let old = ident.result_cell("bob", IdentifyMode::Background);
            let write = FollowWrite::new(freshness.lock().await, &ident);
            assert!(freshness.try_lock().is_err(), "refresh cannot certify a pre-write snapshot");
            let during = ident.result_cell("bob", IdentifyMode::Background);
            assert!(!Arc::ptr_eq(&old, &during));
            let request = async {
                let _write = write;
                if cancel { std::future::pending::<()>().await; }
                Err::<(), _>("response lost after commit")
            };
            if cancel {
                let mut request = Box::pin(request);
                let mut cx = std::task::Context::from_waker(futures_util::task::noop_waker_ref());
                assert!(request.as_mut().poll(&mut cx).is_pending());
                drop(request);
            } else {
                assert!(request.await.is_err());
            }
            assert!(freshness.lock().await.is_none(), "next reconciliation must reload self");
            assert!(!Arc::ptr_eq(&during, &ident.result_cell("bob", IdentifyMode::Background)));
        }
    }

    #[test]
    fn pending_identifies_share_only_the_same_proof_check_mode() {
        use IdentifyMode::{Background, Profile};
        for (first, second) in [(Background, Profile), (Profile, Background)] {
            let ident = Ident::default();
            let pending = ident.result_cell("alice", first);
            assert!(Arc::ptr_eq(&pending, &ident.result_cell("Alice", first)));
            let other = ident.result_cell("alice", second);
            assert!(!Arc::ptr_eq(&pending, &other));
            assert!(Arc::ptr_eq(&other, &ident.result_cell("alice", second)));
            assert!(!Arc::ptr_eq(&other, &ident.result_cell("bob", second)));
        }
    }
}
