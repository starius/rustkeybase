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
    /// username -> (started, result), shared by concurrent identifies of the same user.
    results: Mutex<HashMap<String, (Instant, IdCell)>>,
    /// Our identity table, by our chain's tail seqno.
    mine: tokio::sync::Mutex<Option<(u64, Arc<IdTable>)>>,
    /// Held while a revocation runs (one at a time; the barrier sees it in flight).
    revoking: tokio::sync::Mutex<()>,
    /// Key publication (read) against revocation (write), see [`Online::publish_fence`].
    publish: Arc<tokio::sync::RwLock<()>>,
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
        self.store.update(|d| pin_user(d, &u)).await?;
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
        let key = username.to_lowercase();
        let cell = {
            let mut m = self.ident.results.lock().unwrap();
            let reuse = match m.get(&key) {
                Some((_, c)) if !c.initialized() => true,
                Some((t, c)) => {
                    let ttl = if c.get().is_some_and(|i| i.broken()) {
                        BROKEN_TTL
                    } else {
                        RESULT_TTL
                    };
                    mode == IdentifyMode::Background && t.elapsed() < ttl
                }
                None => false,
            };
            if reuse {
                m[&key].1.clone()
            } else {
                let c: IdCell = Arc::new(OnceCell::new());
                m.insert(key.clone(), (Instant::now(), c.clone()));
                c
            }
        };
        let active = mode == IdentifyMode::Profile;
        cell.get_or_try_init(|| self.run_identify(username, active))
            .await
            .cloned()
    }

    fn forget_identify(&self, username: &str) {
        self.ident
            .results
            .lock()
            .unwrap()
            .remove(&username.to_lowercase());
    }

    /// Reload our own chain and per-user keys now.
    async fn reload_me(&self) -> Result<()> {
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
        if follow {
            identify::follow(&self.api, &self.merkle, &signer, pin.as_ref(), &id).await?;
        } else {
            let mine = self.self_table().await?;
            identify::unfollow(
                &self.api,
                &self.merkle,
                &signer,
                pin.as_ref(),
                &mine,
                &id.uid,
            )
            .await?;
        }
        self.reload_me().await?;
        self.forget_identify(username);
        self.identify(username, IdentifyMode::Profile).await
    }
}

impl Client {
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

    /// Our devices (active first), from our freshly verified sigchain. An unsettled
    /// revocation of ours is reconciled first (its error says if it still is not).
    pub async fn devices(&self) -> Result<Vec<DeviceEntry>> {
        let o = self.online().await?;
        o.guard(timed("devices", async {
            o.revoke_barrier().await?;
            o.reload_me().await?;
            let used = devices::last_used_times(&o.api).await.unwrap_or_default();
            Ok(devices::list(&o.me().user, &o.device_id, &used))
        }))
        .await
    }

    /// Revoke one of our devices (rotating the per-user key for the others). Revoking the
    /// device we are (`this_device`) needs `this_device` set and logs out afterwards (only if
    /// the session it started in is still the current one); the last device of the account
    /// cannot be revoked.
    pub async fn revoke_device(&self, device_id: &str, this_device: bool) -> Result<()> {
        let (_, _, epoch) = self.current().await?;
        let o = self.online().await?;
        let current = device_id == o.device_id;
        if current != this_device {
            return Err(Error::Device(if current {
                "this is the device you are using".into()
            } else {
                "not this device".into()
            }));
        }
        o.guard(timed("revoke", o.revoke(device_id, this_device)))
            .await?;
        if current {
            self.logout_at(epoch).await?;
        }
        Ok(())
    }
}

fn revoke_pending(p: &PendingRevoke) -> Error {
    Error::Device(format!(
        "the revocation of {} is not confirmed yet; keys are not published until our \
         sigchain shows it (Devices checks again)",
        if p.device_name.is_empty() {
            &p.device_id
        } else {
            &p.device_name
        }
    ))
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
        match devices::settled(&self.me().user, &p) {
            // We revoked ourselves: never cleared in this session (it is closing).
            devices::Settled::Applied if p.device_id == self.device_id => Err(Error::Device(
                "this device has been revoked; log out".into(),
            )),
            devices::Settled::Applied | devices::Settled::NotApplied => {
                self.settle_revoke(&p).await
            }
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

    async fn revoke(&self, device_id: &str, this_device: bool) -> Result<()> {
        let _one = self.ident.revoking.lock().await;
        // Lock order: EK keygen, then the publication fence (publish_user_ek takes them so).
        let keygen = self.ephemeral.lib.lock_keygen().await;
        let _fence = self.ident.publish.write().await;
        self.revoke_barrier().await?;
        self.reload_me().await?;
        let me = self.me();
        let kids = devices::device_kids(&me.user, device_id);
        // Recorded before the lease: from here on keys are not published until settled.
        let mut record = PendingRevoke {
            device_id: device_id.to_string(),
            kids: kids.iter().map(Kid::to_hex).collect(),
            // The revoke link follows the per-user key link, if any (replaced once prepared).
            seqno: me.user.tail.map_or(0, |t| t.0) + 1 + u64::from(!me.user.puks.is_empty()),
            at: crate::provision::unix_now(),
            ..Default::default()
        };
        self.set_pending_revoke(Some(record.clone())).await?;
        let ek = (!self.paper_only).then(|| self.ek());
        let prepared = devices::prepare_revoke(
            &self.api,
            &self.merkle,
            &me.user,
            &me.puks,
            &self.keys,
            &self.device_id,
            device_id,
            this_device,
            ek.as_ref(),
            &keygen,
        )
        .await;
        let prepared = match prepared {
            Ok(p) => p,
            Err(e) => {
                self.settle_revoke(&record).await?;
                return Err(e);
            }
        };
        // Durable (with the lease) before posting.
        record = prepared.record.clone();
        self.set_pending_revoke(Some(record.clone())).await?;
        if let Err(e) = devices::post_revoke(&self.api, &prepared).await {
            if crate::provision::is_rejection(&e) {
                self.settle_revoke(&record).await?;
            }
            return Err(e);
        }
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
        self.store.update(|d| pin_user(d, &u)).await?;
        if this_device {
            // This session is revoked: the barrier stays until it closes (logout deletes the
            // vault); nothing is published from it meanwhile.
            return Ok(());
        }
        // Our new self (and per-user keys) next, then the barrier goes.
        self.reload_me().await?;
        self.settle_revoke(&record).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The GUI runs these on a multi-threaded runtime.
    #[allow(dead_code, clippy::let_underscore_future)]
    fn futures_are_send(c: &Client) {
        fn send<T: Send>(_: T) {}
        send(c.identify("x", IdentifyMode::Background));
        send(c.follow("x"));
        send(c.unfollow("x"));
        send(c.devices());
        send(c.revoke_device("x", false));
    }
}
