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
        let (path, pw) = (self.path.clone(), Zeroizing::new(current.to_string()));
        blocking(move || Vault::open(&path, &pw).map(drop)).await?;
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

/// An unsettled revocation older than this whose lease can be cancelled never landed.
const REVOKE_SETTLE: i64 = 120;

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
    /// chain does not settle it (the device revoked, or the chain past the link without it),
    /// no per-user, user EK, team EK or team keys are published (they could reach the device
    /// being revoked). A record that never got a lease was never posted; one whose lease we
    /// can cancel a while later will never land.
    pub(super) async fn revoke_barrier(&self) -> Result<()> {
        let Some(p) = self.store.read(|d| d.pending_revoke.clone()) else {
            return Ok(());
        };
        let in_flight = self.ident.revoking.try_lock().is_err();
        let blocked = || {
            Err(Error::Device(format!(
                "the revocation of {} is not confirmed yet; keys are not published until it is \
                 (Devices shows it once settled)",
                if p.device_name.is_empty() {
                    &p.device_id
                } else {
                    &p.device_name
                }
            )))
        };
        if p.lease_id.is_empty() {
            if in_flight {
                return blocked();
            }
            return self.settle_revoke(&p).await;
        }
        self.reload_me().await?;
        match devices::settled(&self.me().user, &p) {
            devices::Settled::Applied | devices::Settled::NotApplied => {
                return self.settle_revoke(&p).await;
            }
            devices::Settled::Unknown => {}
        }
        if in_flight || crate::provision::unix_now() - p.at < REVOKE_SETTLE {
            return blocked();
        }
        if devices::cancel_lease(&self.api, &p.lease_id).await.is_err() {
            return blocked();
        }
        // The lease is gone: a post under it can no longer land (and one that did shows in our
        // chain from now on, the keys published then going to the remaining devices).
        self.reload_me().await?;
        self.settle_revoke(&p).await
    }

    async fn revoke(&self, device_id: &str, this_device: bool) -> Result<()> {
        let _one = self.ident.revoking.lock().await;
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
        if r.is_ok() {
            self.settle_revoke(&record).await?;
            if !this_device {
                self.reload_me().await?;
            }
        }
        r.map(drop)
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
