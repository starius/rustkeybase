//! A verified loss of this vault's device is terminal for that unlocked state. Cancellation
//! happens synchronously; retirement runs independently so it cannot await its own cache or
//! writer guard. The retained process lock authorizes only an explicit, identity-checked
//! removal of this exact revoked vault, never an unrelated replacement.

use super::*;

pub(super) fn next_store_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, SeqCst)
}

#[derive(Default)]
pub(super) struct Lifecycle {
    current: Option<u64>,
    revoked: Option<RevokedVault>,
    storage_failed: Option<u64>,
    recovery_store: Option<std::sync::Weak<Store>>,
}

impl Lifecycle {
    pub(super) fn recovery_store(&self) -> Option<Arc<Store>> {
        self.recovery_store.as_ref()?.upgrade().filter(|store| Some(store.id) == self.current)
    }
}

#[derive(Clone)]
struct RevokedVault {
    id: u64,
    lock: Option<VaultLock>,
    cleaned: watch::Receiver<bool>,
}

/// Called with the client's state lock held. The small synchronous lock also orders a
/// revocation against state replacement, so a late old event cannot target a new account.
pub(super) fn replacing(shared: &Arc<Shared>, new: &Lock) {
    let mut lifecycle = shared.lifecycle.lock().unwrap();
    lifecycle.storage_failed = None;
    lifecycle.recovery_store = match new {
        Lock::Unlocked { store, .. } => Some(Arc::downgrade(store)),
        Lock::Locked => None,
    };
    lifecycle.current = match new {
        Lock::Unlocked { store, .. } => {
            let _ = store.owner.set(Arc::downgrade(shared));
            // A revoked vault must first be explicitly forgotten. Normal locking keeps its
            // terminal record; a genuinely new unlocked state starts without one.
            lifecycle.revoked = None;
            Some(store.id)
        }
        Lock::Locked => None,
    };
}

impl Store {
    pub(super) fn write_durability_failed(&self) {
        self.write_failed.store(true, SeqCst);
        if let Some(shared) = self.owner.get().and_then(std::sync::Weak::upgrade) {
            let mut lifecycle = shared.lifecycle.lock().unwrap();
            if lifecycle.current == Some(self.id) { lifecycle.storage_failed = Some(self.id); }
        }
        self.cancel.send_replace(true);
    }

    pub(super) fn closed_error(&self) -> Error {
        if self.revoked.load(SeqCst) { Error::DeviceRevoked }
        else if self.write_failed.load(SeqCst) {
            Error::Vault("Storage could not confirm a recent local change. This account is paused. Check your disk, lock and unlock the app, then review scheduled messages before retrying; the change may already be saved.".into())
        } else { locked() }
    }

    /// Only call after a Merkle-verified snapshot no longer authorizes our stored device.
    /// Everything before spawn is synchronous and survives cancellation of the detector.
    pub(super) fn own_device_revoked(self: &Arc<Self>, events: &broadcast::Sender<Event>) {
        let Some(shared) = self.owner.get().and_then(std::sync::Weak::upgrade) else {
            self.revoked.store(true, SeqCst);
            self.cancel.send_replace(true);
            return;
        };
        let (done, cleaned) = watch::channel(false);
        {
            let mut lifecycle = shared.lifecycle.lock().unwrap();
            if lifecycle.current != Some(self.id) {
                return; // A cancelled, replaced session cannot revoke its successor.
            }
            self.revoked.store(true, SeqCst);
            self.cancel.send_replace(true);
            // This mutex only protects an Arc handle; no disk operation ever holds it.
            // Fail closed before looking at even this cheap retained handle.
            let lock = self.process_lock.lock().unwrap().clone();
            lifecycle.current = None;
            lifecycle.revoked = Some(RevokedVault { id: self.id, lock, cleaned });
        }
        // The normal event emitter deliberately suppresses events after cancellation.
        let _ = events.send(Event::DeviceRevoked { store_id: self.id });
        let store = self.clone();
        tokio::spawn(async move {
            let mut state = shared.state.lock().await;
            if matches!(&*state, Lock::Unlocked { store: current, .. } if Arc::ptr_eq(current, &store)) {
                shared.epoch.fetch_add(1, SeqCst);
                let old = std::mem::replace(&mut *state, Lock::Locked);
                retire(old).await;
            } else {
                // A concurrent user lock may already have retired it. close is idempotent.
                store.close().await;
            }
            // No secret Store/Online is retained by the terminal record after retirement.
            done.send_replace(true);
        });
    }
}

impl Online {
    /// Admission for a verified, eldest-pin-checked snapshot. Only a current snapshot of
    /// our own account can terminate this device; another user's or an older load cannot.
    pub(super) fn check_known_own_device(&self, user: &User) -> Result<()> {
        if self.is_closed() { return Err(self.store.closed_error()); }
        let mine = self.me();
        if user.uid == mine.user.uid && user.not_older_than(&mine.user.version())
            && !self.knows_newer_user(user)
            && !crate::provision::device_is_active(user, &self.device_id, &self.keys)
        {
            self.own_device_revoked();
            return Err(Error::DeviceRevoked);
        }
        Ok(())
    }

    /// Do not let a slow vault writer delay a terminal decision already established by
    /// the verified snapshot. Callers validate the requested user and eldest pin first.
    pub(super) async fn pin_verified_user(&self, user: &User) -> Result<()> {
        self.check_known_own_device(user)?;
        self.store.update(|d| pin_user(d, user)).await
    }

    pub(super) fn own_device_revoked(&self) {
        self.store.own_device_revoked(&self.events);
        self.close();
        let mut loaded = self.loaded.lock().unwrap();
        for thread in loaded.values_mut() {
            for item in thread.items.values_mut() { item.wipe(); }
        }
        loaded.clear();
        self.users.clear();
        self.teams.clear();
    }
}

impl Client {
    /// A published account change needs a fresh disk read before any further operation.
    /// A late failure from a replaced store cannot pause a new unlocked account.
    pub fn vault_write_failed(&self) -> bool {
        let lifecycle = self.shared.lifecycle.lock().unwrap();
        lifecycle.current.is_some() && lifecycle.storage_failed == lifecycle.current
    }

    /// The current known-revoked vault's opaque identity. This also replays terminal state
    /// after a lagged event receiver, and lets the GUI reject stale terminal messages.
    pub fn device_revocation(&self) -> Option<u64> {
        self.shared.lifecycle.lock().unwrap().revoked.as_ref().map(|r| r.id)
    }

    /// Wait for this terminal state's already-started retirement. A stale UI task is a
    /// harmless no-op: it never locks, retires or otherwise changes a later local account.
    pub async fn wait_revoked_device(&self, token: u64) -> Result<()> {
        let cleaned = self.shared.lifecycle.lock().unwrap().revoked.as_ref()
            .filter(|r| r.id == token).map(|r| r.cleaned.clone());
        if let Some(mut cleaned) = cleaned {
            cleaned.wait_for(|done| *done).await
                .map_err(|_| client_err("revoked-device cleanup did not finish"))?;
        }
        Ok(())
    }

    /// Explicit recovery from a known-revoked local device. No account/device is revoked on
    /// the server. The captured lock verifies the vault file's identity before deleting it.
    pub async fn forget_revoked_device(&self, token: u64) -> Result<()> {
        let mut cleaned = {
            let lifecycle = self.shared.lifecycle.lock().unwrap();
            lifecycle.revoked.as_ref().filter(|r| r.id == token)
                .ok_or_else(|| client_err("the revoked vault changed; nothing was removed"))?
                .cleaned.clone()
        };
        cleaned.wait_for(|done| *done).await
            .map_err(|_| client_err("revoked-device cleanup did not finish"))?;
        let state = self.shared.state.clone().lock_owned().await;
        let revoked = {
            let lifecycle = self.shared.lifecycle.lock().unwrap();
            if lifecycle.current.is_some() || !matches!(&*state, Lock::Locked) {
                return Err(client_err("the local session changed; nothing was removed"));
            }
            lifecycle.revoked.as_ref().filter(|r| r.id == token).cloned()
                .ok_or_else(|| client_err("the revoked vault changed; nothing was removed"))?
        };
        let lock = revoked.lock.ok_or_else(|| client_err("the revoked vault's identity is unavailable; nothing was removed"))?;
        let shared = self.shared.clone();
        let dir = msgcache::dir_for(&self.path);
        // Keep the state/process locks through deletion even if the UI caller is cancelled.
        tokio::spawn(async move {
            let _state = state;
            blocking(move || {
                lock.delete_vault()?;
                msgcache::remove_dir(&dir)
            }).await?;
            shared.lifecycle.lock().unwrap().revoked = None;
            shared.epoch.fetch_add(1, SeqCst);
            Ok(())
        }).await.map_err(client_err)?
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::user::{Device, KeyInfo, KeyStatus};

    pub(in crate::client) async fn fixture() -> (PathBuf, Client, Arc<Store>, Arc<Online>) {
        let dir = std::env::temp_dir().join(format!("kb-revoked-{}", hex::encode(crate::crypto::random_bytes::<8>())));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.bin");
        let keys = DeviceKeys::generate();
        let device_id = "11".repeat(16);
        let mut user = User { uid: "aa".repeat(16), username: "offline_fixture".into(), subchain_start: 1,
            tail: Some((1, [1; 32])), ..Default::default() };
        user.devices.insert(device_id.clone(), Device { id: device_id.clone(), name: "old computer".into(), typ: "desktop".into(), status: 1 });
        for (kid, sibkey) in [(keys.sig.kid(), true), (keys.dh.kid(), false)] {
            user.kid_to_device.insert(kid.clone(), device_id.clone());
            user.keys.insert(kid.clone(), KeyInfo { kid, sibkey, status: KeyStatus::Active,
                parent: (!sibkey).then(|| keys.sig.kid()), delegated_ctime: 0, revoked_at: None });
        }
        let data = VaultState { uid: user.uid.clone(), username: user.username.clone(),
            device: Some(StoredDevice::new(&device_id, "old computer", &keys)), ..Default::default() };
        let vault = Vault::create_with(&path, "offline test password", &data,
            crate::vault::KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }).unwrap();
        let store = Store::new(vault, data);
        let client = Client::new(path);
        let online = Arc::new(Online {
            api: Api::for_test("http://127.0.0.1:9/".into()), device_id, keys,
            merkle: store.merkle(), me: Mutex::new(Arc::new(Me { user, puks: PukRing::default() })),
            me_refreshed: Default::default(), store: store.clone(), conn: ChatConn::disconnected_for_test(),
            users: Cache::new(), teams: Cache::new(), convs: Default::default(), send_lifetimes: Default::default(), pending_sends: Default::default(),
            subteam_ids: Default::default(), auditor: Default::default(), rotations: Default::default(),
            tlf_teams: Default::default(), index: Default::default(), loaded: Default::default(), prefetch: Default::default(),
            unread: Default::default(), unread_total: Default::default(), connection_epoch: Default::default(), team_locks: Default::default(), bot_commands: Default::default(),
            teambot_keys: Default::default(), events: client.events.clone(), closed: watch::channel(false).0,
            paper_only: false, ephemeral: Default::default(), ident: Default::default(), reloads: Default::default(),
        });
        let mut state = client.shared.state.lock().await;
        client.replace(&mut state, Lock::Unlocked { store: store.clone(), session: Arc::new(OnceCell::new_with(Some(online.clone()))) }).await;
        drop(state);
        (dir, client, store, online)
    }

    async fn cleaned(client: &Client) {
        let mut done = client.shared.lifecycle.lock().unwrap().revoked.as_ref().unwrap().cleaned.clone();
        tokio::time::timeout(Duration::from_secs(5), done.wait_for(|b| *b)).await.unwrap().unwrap();
    }

    fn revoked_snapshot(o: &Online) -> User {
        let mut user = o.me().user.clone();
        user.tail = Some((2, [2; 32]));
        let key = user.keys.get_mut(&o.keys.sig.kid()).unwrap();
        key.status = KeyStatus::Revoked;
        key.revoked_at = Some((2, 1));
        user
    }

    #[tokio::test]
    async fn verified_own_revocation_is_terminal_cancels_guards_and_forbids_reopening_cache() {
        let (dir, c, store, o) = fixture().await;
        assert!(provision::device_is_active(&o.me().user, &o.device_id, &o.keys));
        assert!(store.cache().await.is_some());
        let mut events = c.subscribe();
        let (started, ready) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn({ let o = o.clone(); async move {
            o.guard(async { let _ = started.send(()); std::future::pending::<Result<()>>().await }).await
        }});
        ready.await.unwrap();
        // The same verified snapshot publication path used by a profile load.
        assert!(!o.user_loaded(&revoked_snapshot(&o), true));
        assert!(matches!(worker.await.unwrap(), Err(Error::DeviceRevoked)));
        assert!(matches!(events.recv().await.unwrap(), Event::DeviceRevoked { store_id } if store_id == store.id));
        assert_eq!(c.device_revocation(), Some(store.id));
        assert!(matches!(c.online().await, Err(Error::DeviceRevoked)));
        assert!(matches!(c.device().await, Err(Error::DeviceRevoked)));
        assert!(matches!(c.unlock("offline test password").await, Err(Error::DeviceRevoked)));
        assert!(matches!(c.create_vault("another password").await, Err(Error::DeviceRevoked)));
        assert!(store.cache().await.is_none());
        cleaned(&c).await;
        assert!(store.read(|d| d.cache.key.expose().is_empty()));
        assert!(!store.cache_dir().exists());
        assert!(c.path.exists(), "revocation never automatically deletes the vault");
        drop(o); drop(store); drop(c);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn cancelled_detector_does_not_cancel_cleanup_or_wait_on_its_own_locks() {
        let (dir, c, store, o) = fixture().await;
        let op = store.cache_op.lock().await;
        let writer = store.writer.lock().await;
        let detector = tokio::spawn({ let o = o.clone(); async move {
            o.guard(async { o.own_device_revoked(); std::future::pending::<Result<()>>().await }).await
        }});
        assert!(matches!(tokio::time::timeout(Duration::from_secs(1), detector).await.unwrap().unwrap(), Err(Error::DeviceRevoked)));
        assert_eq!(c.device_revocation(), Some(store.id));
        drop(writer); drop(op);
        cleaned(&c).await;
        assert!(store.closed());
        drop(o); drop(store); drop(c);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_blocked_vault_writer_cannot_delay_the_terminal_marker_or_cancellation() {
        let (dir, c, store, o) = fixture().await;
        let vault = store.vault.clone();
        let (held, ready) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let writer = tokio::task::spawn_blocking(move || {
            let _vault = vault.lock().unwrap();
            let _ = held.send(());
            // A regression is bounded: the fake slow writer eventually releases the mutex.
            let _ = wait.recv_timeout(Duration::from_secs(2));
        });
        ready.await.unwrap();
        let began = Instant::now();
        // The exact synchronous admission step refresh_me runs immediately after the
        // Merkle-verified user load, before attempting to persist its pins.
        assert!(matches!(o.check_known_own_device(&revoked_snapshot(&o)), Err(Error::DeviceRevoked)));
        assert!(began.elapsed() < Duration::from_secs(1), "terminal marking waited for a disk writer");
        assert_eq!(c.device_revocation(), Some(store.id));
        assert!(store.closed() && o.is_closed());
        let _ = release.send(());
        writer.await.unwrap();
        cleaned(&c).await;
        drop(o); drop(store); drop(c);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn pinning_a_verified_revoked_self_does_not_wait_for_the_vault_writer() {
        let (dir, c, store, o) = fixture().await;
        let writer = store.writer.lock().await;
        let snapshot = revoked_snapshot(&o);
        // The real admission helper used by every Online pin call must reject before it
        // even attempts the held writer, not only after a later publication or reload.
        let result = tokio::time::timeout(Duration::from_secs(1), o.pin_verified_user(&snapshot)).await.unwrap();
        assert!(matches!(result, Err(Error::DeviceRevoked)));
        assert_eq!(c.device_revocation(), Some(store.id));
        assert!(store.closed() && o.is_closed());
        drop(writer);
        cleaned(&c).await;
        drop(o); drop(store); drop(c);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn other_accounts_and_older_own_snapshots_cannot_terminate_the_current_device() {
        let (dir, c, store, o) = fixture().await;
        let mut older = revoked_snapshot(&o);
        older.tail = None; // older than the installed Me
        assert!(o.check_known_own_device(&older).is_ok());
        let mut latest = o.me().user.clone();
        latest.tail = Some((3, [3; 32]));
        assert!(o.user_loaded(&latest, true)); // newer than Me, retained by publication
        let stale_revoked = revoked_snapshot(&o); // seqno 2, between Me and latest
        assert!(o.check_known_own_device(&stale_revoked).is_ok());
        assert!(!o.user_loaded(&stale_revoked, true));
        let mut other = revoked_snapshot(&o);
        other.uid = "cc".repeat(16);
        other.tail = Some((99, [9; 32]));
        assert!(o.check_known_own_device(&other).is_ok());
        assert!(o.pin_verified_user(&latest).await.is_ok());
        assert!(c.device_revocation().is_none());
        assert!(!store.closed() && !o.is_closed());
        let mut current = revoked_snapshot(&o);
        current.tail = Some((4, [4; 32]));
        assert!(matches!(o.pin_verified_user(&current).await, Err(Error::DeviceRevoked)));
        cleaned(&c).await;
        drop(o); drop(store); drop(c);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn explicit_forget_is_bound_to_the_revoked_vault_and_stale_detector_cannot_touch_successor() {
        let (dir, c, store, o) = fixture().await;
        o.own_device_revoked();
        cleaned(&c).await;
        let token = store.id;
        assert!(c.forget_revoked_device(token + 1).await.is_err());
        assert!(c.path.exists());
        c.forget_revoked_device(token).await.unwrap();
        assert!(!c.path.exists());
        assert!(c.device_revocation().is_none());
        let data = VaultState { username: "new local account".into(), ..Default::default() };
        let vault = Vault::create_with(&c.path, "new local password", &data,
            crate::vault::KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 }).unwrap();
        let successor = Store::new(vault, data);
        c.replace(&mut *c.shared.state.lock().await, Lock::Unlocked { store: successor.clone(), session: Default::default() }).await;
        let before = std::fs::read(&c.path).unwrap();
        c.wait_revoked_device(token).await.unwrap(); // a deferred old GUI cleanup task
        o.own_device_revoked(); // old account work, delivered after the new state opened
        assert!(c.device_revocation().is_none());
        assert!(c.forget_revoked_device(token).await.is_err());
        assert_eq!(std::fs::read(&c.path).unwrap(), before);
        assert!(Arc::ptr_eq(&c.current().await.unwrap().0, &successor));
        c.lock().await;
        drop(successor); drop(o); drop(store); drop(c);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn forgetting_revoked_device_refuses_a_replacement_file() {
        let (dir, c, store, o) = fixture().await;
        o.own_device_revoked();
        cleaned(&c).await;
        std::fs::rename(&c.path, dir.join("retained-original.bin")).unwrap();
        std::fs::write(&c.path, b"replacement file must survive").unwrap();
        assert!(c.forget_revoked_device(store.id).await.is_err());
        assert_eq!(std::fs::read(&c.path).unwrap(), b"replacement file must survive");
        assert_eq!(c.device_revocation(), Some(store.id));
        drop(o); drop(store); drop(c);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
